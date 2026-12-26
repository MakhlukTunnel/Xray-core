//! Adapted from read-only rust_proxy/src/slowdns/server/state.rs; same queue/lifecycle wire flow.
//! One client record and one lifecycle gate; queue I/O keeps its own lock.
use crate::transport::internet::slowdns::{
    dns::compute_capacity,
    server::packet::{ClientId, PacketBytes},
};
use kcp_tokio::MtuHandle;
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
    size: SizeState,
    mtu_handle: Option<MtuHandle>,
}

/// Per-session proven downstream response budget (fork sc_size model).
/// Provider resolvers mix EDNS 512 and 1232, and some paths drop
/// responses over 512 even when 1232 was advertised, so a large KCP
/// segment queued at the full MTU can block the FIFO forever. Start
/// proven at 512, probe toward the ceiling with bundled small
/// segments, and only grow the KCP MTU after the client's KCP `una`
/// passes a probe segment, proving that response size arrived.
struct SizeState {
    proven: usize,
    ceiling: usize,
    target: usize,
    probe_size: usize,
    probe_at: Option<Instant>,
    fails: HashMap<usize, u8>,
    segs: VecDeque<(u32, usize)>,
}
impl SizeState {
    fn new(ceiling: usize) -> Self {
        let proven = ceiling.min(512);
        let mut state = Self {
            proven,
            ceiling,
            target: proven,
            probe_size: 0,
            probe_at: None,
            fails: HashMap::new(),
            segs: VecDeque::new(),
        };
        state.retarget();
        state
    }
    fn retarget(&mut self) {
        self.target = if self.ceiling - self.proven <= 127 {
            self.ceiling
        } else {
            self.proven + (self.ceiling - self.proven) / 2
        };
    }
    /// Effective response budget cap for one query.
    fn cap(&mut self, budget: usize) -> usize {
        if self.probe_size > 0
            && self
                .probe_at
                .is_some_and(|at| at.elapsed() > Duration::from_millis(2500))
        {
            let fails = self.fails.entry(self.probe_size).or_default();
            *fails += 1;
            if *fails >= 2 && self.probe_size < self.ceiling {
                self.ceiling = self.probe_size;
            }
            self.probe_size = 0;
            self.probe_at = None;
            self.retarget();
        }
        let soft = self.proven.min(budget);
        if self.target > self.proven && self.probe_size == 0 {
            soft.max(self.target.min(budget))
        } else {
            soft
        }
    }
    fn note_sent(&mut self, wire_len: usize, push_sns: &[u32]) {
        if wire_len > self.proven {
            self.probe_size = wire_len;
            self.probe_at = Some(Instant::now());
            for sn in push_sns {
                self.segs.push_back((*sn, wire_len));
                if self.segs.len() > 64 {
                    self.segs.pop_front();
                }
            }
        } else if !self.segs.is_empty() {
            // A segment retransmitted inside a proven-size response
            // can be acked by that small copy, so its earlier probe
            // record no longer proves the large response arrived.
            // Keeping it would falsely grow the MTU past what the
            // path carries, and the resulting large segments could
            // never fit a proven-size response again (XL TXT stall:
            // empty answers forever).
            self.segs.retain(|(sn, _)| !push_sns.contains(sn));
        }
    }
    /// Returns the new proven budget when `una` proves a probe arrived.
    fn check_una(&mut self, una: u32) -> Option<usize> {
        let mut grew = None;
        for index in 0..self.segs.len() {
            let (sn, size) = self.segs[index];
            if size > self.proven && (una.wrapping_sub(sn) as i32) > 0 {
                self.proven = size;
                grew = Some(self.proven);
                if self.probe_size <= size {
                    self.probe_size = 0;
                    self.probe_at = None;
                }
                self.retarget();
            }
        }
        grew
    }
}
pub(super) struct ClientRegistry {
    clients: StdMutex<HashMap<ClientId, ClientState>>,
    lifecycle: Mutex<()>,
    next_generation: AtomicU64,
    ceiling: usize,
    pub(super) queues: Queues,
}
impl ClientRegistry {
    pub(super) fn new(queues: Queues, ceiling: usize) -> Self {
        Self {
            clients: StdMutex::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_generation: AtomicU64::new(1),
            ceiling,
            queues,
        }
    }
    /// Response budget cap for this client's next answer.
    pub(super) fn size_cap(&self, id: &ClientId, budget: usize) -> usize {
        match self.clients.lock().unwrap().get_mut(id) {
            Some(client) => client.size.cap(budget),
            None => budget.min(512),
        }
    }
    pub(super) fn note_sent(&self, id: &ClientId, wire_len: usize, push_sns: &[u32]) {
        if let Some(client) = self.clients.lock().unwrap().get_mut(id) {
            client.size.note_sent(wire_len, push_sns);
        }
    }
    /// Feed client KCP packets' `una`; on proof, grow the live MTU.
    pub(super) fn check_una(&self, id: &ClientId, packets: &[bytes::Bytes]) {
        let mut clients = self.clients.lock().unwrap();
        let Some(client) = clients.get_mut(id) else {
            return;
        };
        if client.size.segs.is_empty() {
            return;
        }
        let mut grew = None;
        for packet in packets {
            if packet.len() >= 24 {
                let una = u32::from_le_bytes(packet[16..20].try_into().unwrap());
                if let Some(proven) = client.size.check_una(una) {
                    grew = Some(proven);
                }
            }
        }
        if let (Some(proven), Some(handle)) = (grew, &client.mtu_handle) {
            let mtu = compute_capacity(client.qtype, proven)
                .saturating_sub(2)
                .max(80) as u32;
            handle.set_mtu(mtu);
            crate::common::errors::log_debug_fmt(format_args!(
                "SlowDNS client {id} response size proven {proven}, KCP MTU grown to {mtu}"
            ));
        }
    }
    pub(super) fn set_mtu_handle(&self, id: &ClientId, handle: MtuHandle) {
        if let Some(client) = self.clients.lock().unwrap().get_mut(id) {
            // Apply already-proven growth to a reconnected session.
            let mtu = compute_capacity(client.qtype, client.size.proven)
                .saturating_sub(2)
                .max(80) as u32;
            handle.set_mtu(mtu);
            client.mtu_handle = Some(handle);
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
        // Fast path: known client only refreshes resolver/seen under
        // the std lock; the async lifecycle gate is only needed to
        // admit a new client without racing retire/expire.
        {
            let mut clients = self.clients.lock().unwrap();
            if let Some(client) = clients.get_mut(&id) {
                client.resolver = Some(resolver);
                client.seen = Instant::now();
                return true;
            }
        }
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
                    size: SizeState::new(self.ceiling),
                    mtu_handle: None,
                },
            );
        }
        true
    }
    pub(super) async fn activate(&self, id: ClientId) -> (u64, Option<IpAddr>) {
        let _gate = self.lifecycle.lock().await;
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut clients = self.clients.lock().unwrap();
        let ceiling = self.ceiling;
        let client = clients.entry(id).or_insert(ClientState {
            resolver: None,
            qtype: 16,
            seen: Instant::now(),
            generation: None,
            size: SizeState::new(ceiling),
            mtu_handle: None,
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
    #[test]
    fn size_state_probes_and_grows_only_on_proof() {
        let mut size = SizeState::new(1232);
        // Soft cap starts at the 512 budget; first probe may bundle
        // up to the midpoint target.
        assert_eq!(size.cap(1232), 872);
        assert_eq!(size.cap(512), 512);
        size.note_sent(872, &[10]);
        // Probe outstanding: back to proven until una proves it.
        assert_eq!(size.cap(1232), 512);
        assert_eq!(size.check_una(10), None);
        assert_eq!(size.check_una(11), Some(872));
        assert_eq!(size.cap(1232), 1052);
        size.note_sent(1052, &[15]);
        assert_eq!(size.check_una(16), Some(1052));
        assert_eq!(size.cap(1232), 1142);
        size.note_sent(1142, &[18]);
        assert_eq!(size.check_una(19), Some(1142));
        assert_eq!(size.cap(1232), 1232);
        size.note_sent(1232, &[20]);
        assert_eq!(size.check_una(21), Some(1232));
        assert_eq!(size.cap(1232), 1232);
        // A 512-only path never proves more: cap stays usable.
        let mut xl = SizeState::new(1232);
        xl.note_sent(872, &[1]);
        assert_eq!(xl.cap(1232), 512);
        assert_eq!(xl.cap(512), 512);
        // The probe response is dropped on the XL path and the same
        // segment is retransmitted inside a 512 response; its ack
        // must not prove the 872 response arrived.
        xl.note_sent(512, &[1]);
        assert_eq!(xl.check_una(2), None);
        assert_eq!(xl.proven, 512);
    }
    #[tokio::test(start_paused = true)]
    async fn reconnect_qtype_limits_and_expiry_share_one_client_lifecycle() {
        let queues = Arc::new(Mutex::new(HashMap::new()));
        let clients = ClientRegistry::new(queues.clone(), 1232);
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
