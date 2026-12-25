//! XHTTP client slots: flow usage, request budget and retirement are independent.
use super::{client::DialerClient, config::XmuxConfig};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicI32, Ordering},
};
use tokio::time::Instant;

pub type ClientFactory = Arc<dyn Fn() -> Arc<dyn DialerClient> + Send + Sync>;
pub struct XmuxClient {
    pub id: u64,
    pub connection: Arc<dyn DialerClient>,
    pub running: AtomicI32,
    left_usage: AtomicI32,
    pub left_requests: AtomicI32,
    pub unreusable_at: Option<Instant>,
    pub not_used: AtomicBool,
}
impl XmuxClient {
    pub fn add_running(&self) {
        self.running.fetch_add(1, Ordering::SeqCst);
    }
    pub fn done_running(&self) {
        self.running.fetch_sub(1, Ordering::SeqCst);
        self.maybe_close();
    }
    fn maybe_close(&self) {
        if self.not_used.load(Ordering::SeqCst) && self.running.load(Ordering::SeqCst) <= 0 {
            self.connection.close();
        }
    }
    pub fn is_reusable(&self) -> bool {
        !self.connection.is_closed()
            && self.left_usage.load(Ordering::SeqCst) != 0
            && self.left_requests.load(Ordering::SeqCst) > 0
            && !self.expired()
    }
    pub fn expired(&self) -> bool {
        self.unreusable_at.is_some_and(|at| Instant::now() > at)
    }
}
pub struct XmuxManager {
    config: XmuxConfig,
    concurrency: i32,
    connections: i32,
    factory: ClientFactory,
    pub clients: Vec<Arc<XmuxClient>>,
    next_id: u64,
}
impl XmuxManager {
    pub fn new(config: XmuxConfig, factory: ClientFactory) -> Self {
        Self {
            concurrency: config.max_concurrency.map_or(0, |r| r.rand()),
            connections: config.max_connections.map_or(0, |r| r.rand()),
            config,
            factory,
            clients: Vec::new(),
            next_id: 1,
        }
    }
    fn create(&mut self) -> Arc<XmuxClient> {
        let reuse = self.config.c_max_reuse_times.map_or(0, |r| r.rand());
        let requests = self.config.h_max_request_times.map_or(0, |r| r.rand());
        let secs = self.config.h_max_reusable_secs.map_or(0, |r| r.rand());
        let client = Arc::new(XmuxClient {
            id: self.next_id,
            connection: (self.factory)(),
            running: AtomicI32::new(0),
            left_usage: AtomicI32::new(if reuse > 0 { reuse - 1 } else { -1 }),
            left_requests: AtomicI32::new(if requests > 0 { requests } else { i32::MAX }),
            unreusable_at: if secs > 0 {
                Some(Instant::now() + std::time::Duration::from_secs(secs as u64))
            } else {
                None
            },
            not_used: AtomicBool::new(false),
        });
        self.next_id += 1;
        self.clients.push(client.clone());
        client
    }
    fn get(&mut self, create: bool) -> Option<Arc<XmuxClient>> {
        self.clients.retain(|client| {
            if client.is_reusable() {
                true
            } else {
                crate::common::errors::log_debug_fmt(format_args!(
                    "XMUX: removing xmuxClient, IsClosed() = {}, Running = {}, leftUsage = {}, LeftRequests = {}, UnreusableAt = {:?}",
                    client.connection.is_closed(),
                    client.running.load(Ordering::SeqCst),
                    client.left_usage.load(Ordering::SeqCst),
                    client.left_requests.load(Ordering::SeqCst),
                    client.unreusable_at
                ));
                client.not_used.store(true, Ordering::SeqCst);
                client.maybe_close();
                false
            }
        });
        if self.clients.is_empty() {
            if create {
                crate::common::errors::log_debug(
                    "XMUX: creating xmuxClient because xmuxClients is empty",
                );
            }
            return create.then(|| self.create());
        }
        if create && self.connections > 0 && self.clients.len() < (self.connections as usize) {
            crate::common::errors::log_debug_fmt(format_args!(
                "XMUX: creating xmuxClient because maxConnections was not hit, xmuxClients = {}",
                self.clients.len()
            ));
            return Some(self.create());
        }
        let candidates: Vec<usize> = self
            .clients
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                self.concurrency <= 0 || c.running.load(Ordering::SeqCst) < self.concurrency
            })
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            if create {
                crate::common::errors::log_debug_fmt(format_args!(
                    "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = {}",
                    self.clients.len()
                ));
            }
            return create.then(|| self.create());
        }
        use rand::RngExt;
        let index = candidates[rand::rng().random_range(0..candidates.len())];
        let result = self.clients[index].clone();
        if result.left_usage.load(Ordering::SeqCst) > 0 {
            result.left_usage.fetch_sub(1, Ordering::SeqCst);
        }
        Some(result)
    }
    pub fn get_client(&mut self) -> Arc<XmuxClient> {
        self.get(true).unwrap()
    }
    pub fn get_existing_client(&mut self) -> Option<Arc<XmuxClient>> {
        self.get(false)
    }
}
pub type SplitHttpMux = XmuxManager;

pub type SharedManager = Arc<tokio::sync::Mutex<XmuxManager>>;
pub(super) struct RunningLease {
    slot: Arc<XmuxClient>,
    finished: AtomicBool,
}
impl RunningLease {
    pub fn new(slot: Arc<XmuxClient>) -> Self {
        slot.add_running();
        Self {
            slot,
            finished: AtomicBool::new(false),
        }
    }
    pub fn finish(&self) {
        if !self.finished.swap(true, Ordering::SeqCst) {
            self.slot.done_running();
        }
    }
}
impl Drop for RunningLease {
    fn drop(&mut self) {
        self.finish();
    }
}
pub(super) struct ManagedClient {
    pub manager: SharedManager,
    pub current: tokio::sync::Mutex<Arc<XmuxClient>>,
    pub initial: Arc<XmuxClient>,
}
#[async_trait::async_trait]
impl DialerClient for ManagedClient {
    fn waits_for_packet_write(&self) -> bool {
        self.initial.connection.waits_for_packet_write()
    }
    fn is_closed(&self) -> bool {
        self.initial.connection.is_closed()
    }
    fn scheme(&self) -> &str {
        self.initial.connection.scheme()
    }
    fn server_name(&self) -> Option<&str> {
        self.initial.connection.server_name()
    }
    fn http_version(&self) -> &str {
        self.initial.connection.http_version()
    }
    async fn open_stream(
        &self,
        url: &str,
        id: &str,
        body: Option<super::http::Reader>,
        upload: bool,
    ) -> crate::common::errors::Result<(
        super::http::Reader,
        Option<std::net::SocketAddr>,
        Option<std::net::SocketAddr>,
    )> {
        self.initial.left_requests.fetch_sub(1, Ordering::SeqCst);
        self.initial
            .connection
            .open_stream(url, id, body, upload)
            .await
    }
    async fn post_packet(
        &self,
        url: &str,
        id: &str,
        seq: &str,
        payload: Vec<u8>,
    ) -> crate::common::errors::Result<()> {
        self.post_packet_traced(
            url,
            id,
            seq,
            payload,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
    }
    async fn post_packet_traced(
        &self,
        url: &str,
        id: &str,
        seq: &str,
        payload: Vec<u8>,
        wrote: tokio_util::sync::CancellationToken,
    ) -> crate::common::errors::Result<()> {
        let client = {
            let mut current = self.current.lock().await;
            if current.left_requests.fetch_sub(1, Ordering::SeqCst) <= 1 || current.expired() {
                *current = self.manager.lock().await.get_client();
            }
            current.connection.clone()
        };
        client
            .post_packet_traced(url, id, seq, payload, wrote)
            .await
    }
}
