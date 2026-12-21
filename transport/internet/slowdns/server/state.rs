//! Adapted from read-only rust_proxy/src/slowdns/server/state.rs; same queue/lifecycle wire flow.
//! One client record and one lifecycle gate; queue I/O keeps its own lock.
use crate::transport::internet::slowdns::server::packet::{ClientId, PacketBytes};
use std::sync::Mutex as StdMutex;
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};
pub(super) type Queues = Arc<Mutex<HashMap<ClientId, VecDeque<PacketBytes>>>>;
struct ClientState {
    resolver: Option<IpAddr>,
    qtype: u16,
    seen: Instant,
    generation: Option<u64>,
}
pub(super) struct ClientRegistry {
    clients: StdMutex<HashMap<ClientId, ClientState>>,
    lifecycle: Mutex<()>,
    next_generation: AtomicU64,
    pub(super) queues: Queues,
}
impl ClientRegistry {
    pub(super) fn new(queues: Queues) -> Self {
        Self {
            clients: StdMutex::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_generation: AtomicU64::new(1),
            queues,
        }
    }
    pub(super) fn contains(&self, id: &ClientId) -> bool {
        self.clients.lock().unwrap().contains_key(id)
    }
    pub(super) fn qtype(&self, id: &ClientId) -> Option<u16> {
        self.clients.lock().unwrap().get(id).map(|s| s.qtype)
    }
    pub(super) async fn observe(
        &self,
        id: ClientId,
        resolver: IpAddr,
        qtype: u16,
        limit: usize,
    ) -> bool {
        let _gate = self.lifecycle.lock().await;
        let mut clients = self.clients.lock().unwrap();
        if let Some(client) = clients.get_mut(&id) {
            client.resolver = Some(resolver);
            client.seen = Instant::now();
        } else {
            if clients.len() >= limit {
                return false;
            }
            clients.insert(
                id,
                ClientState {
                    resolver: Some(resolver),
                    qtype,
                    seen: Instant::now(),
                    generation: None,
                },
            );
        }
        true
    }
    pub(super) async fn activate(&self, id: ClientId) -> (u64, Option<IpAddr>) {
        let _gate = self.lifecycle.lock().await;
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut clients = self.clients.lock().unwrap();
        let client = clients.entry(id).or_insert(ClientState {
            resolver: None,
            qtype: 16,
            seen: Instant::now(),
            generation: None,
        });
        client.generation = Some(generation);
        (generation, client.resolver)
    }
    pub(super) async fn retire(&self, id: &ClientId, generation: u64) -> bool {
        let _gate = self.lifecycle.lock().await;
        let removed = {
            let mut clients = self.clients.lock().unwrap();
            if clients
                .get(id)
                .is_some_and(|s| s.generation == Some(generation))
            {
                clients.remove(id);
                true
            } else {
                false
            }
        };
        if removed {
            self.queues.lock().await.remove(id);
        }
        removed
    }
    pub(super) async fn expire(&self, ttl: Duration) {
        let now = Instant::now();
        let _gate = self.lifecycle.lock().await;
        let removed = {
            let mut clients = self.clients.lock().unwrap();
            let ids: Vec<_> = clients
                .iter()
                .filter(|(_, s)| {
                    s.generation.is_none() && now.saturating_duration_since(s.seen) > ttl
                })
                .map(|(id, _)| *id)
                .collect();
            for id in &ids {
                clients.remove(id);
            }
            ids
        };
        let mut queues = self.queues.lock().await;
        for id in removed {
            queues.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn reconnect_qtype_limits_and_expiry_share_one_client_lifecycle() {
        let queues = Arc::new(Mutex::new(HashMap::new()));
        let clients = ClientRegistry::new(queues.clone());
        let a = ClientId([1; 8]);
        let b = ClientId([2; 8]);
        let c = ClientId([3; 8]);
        let ip = "192.0.2.1".parse().unwrap();
        assert!(clients.observe(a, ip, 16, 2).await);
        assert!(clients.observe(a, ip, 10, 2).await);
        assert_eq!(clients.qtype(&a), Some(16));
        let (old, _) = clients.activate(a).await;
        let (new, _) = clients.activate(a).await;
        queues.lock().await.entry(a).or_default();
        assert!(!clients.retire(&a, old).await);
        assert!(clients.contains(&a) && queues.lock().await.contains_key(&a));
        assert!(clients.observe(b, ip, 10, 2).await);
        assert!(!clients.observe(c, ip, 16, 2).await);
        tokio::time::advance(Duration::from_secs(241)).await;
        clients.expire(Duration::from_secs(240)).await;
        assert!(clients.contains(&a) && !clients.contains(&b));
        assert!(clients.retire(&a, new).await);
        assert!(!clients.contains(&a) && queues.lock().await.is_empty());
    }
}
