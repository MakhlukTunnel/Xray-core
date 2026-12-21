use super::config::INTERNAL_DOMAIN;
use super::config_pb::{Control, ControlState};
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::protocol::SessionContext;
use crate::common::session::Inbound;
use crate::features::outbound::OutboundHandler;
use crate::proxy::vless::multiplex::ClientWorker;
use async_trait::async_trait;
use prost::Message;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Go heartbeat cadence: a tick every 2s, ACTIVE written every fifth tick.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
/// Go `signal.CancelAfterInactivity(..., 24*time.Hour)` on the worker,
/// refreshed by every control write.
const WORKER_INACTIVITY: Duration = Duration::from_secs(24 * 60 * 60);
/// Go drains a worker once it has carried more than 256 sessions.
const DRAIN_TOTAL_CONNECTIONS: u32 = 256;

/// One intranet carrier accepted by the public endpoint, Go `PublicWorker`.
pub struct PublicWorker {
    client: ClientWorker,
    /// Guarded logically by endpoint admission; zero is ACTIVE.
    state: AtomicI32,
    /// Milliseconds since worker creation of the last control write.
    last_control_ms: AtomicU64,
    epoch: std::time::Instant,
}

impl PublicWorker {
    fn state(&self) -> ControlState {
        ControlState::try_from(self.state.load(Ordering::Acquire)).unwrap_or(ControlState::Active)
    }

    fn set_state(&self, state: ControlState) {
        self.state.store(state as i32, Ordering::Release);
    }

    async fn close(&self) {
        self.client.close().await;
    }

    /// Go `PublicWorker.writeControl`.
    async fn write_control(&self, control: &mut BoxStream, state: ControlState) -> Result<()> {
        let mut message = Control {
            state: state as i32,
            random: Vec::new(),
        };
        message.fill_in_random();
        let bytes = message.encode_to_vec();
        self.last_control_ms
            .store(self.epoch.elapsed().as_millis() as u64, Ordering::Release);
        control.write_all(&bytes).await?;
        control.flush().await?;
        Ok(())
    }
}

#[derive(Default)]
struct PublicState {
    closed: bool,
    workers: Vec<Arc<PublicWorker>>,
}

/// The public (portal) side of VLESS Reverse, Go `PublicEndpoint`. It is
/// registered as an outbound handler under the reverse user's tag; routed
/// traffic is admitted onto intranet carriers that dialed in with the Rvs
/// command.
pub struct PublicEndpoint {
    tag: String,
    observer: Option<Arc<crate::app::observatory::Observatory>>,
    state: Mutex<PublicState>,
}

impl PublicEndpoint {
    pub fn new(
        tag: impl Into<String>,
        observer: Option<Arc<crate::app::observatory::Observatory>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            observer,
            state: Mutex::new(PublicState::default()),
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn worker_count(&self) -> usize {
        self.state.lock().unwrap().workers.len()
    }

    /// Go `PublicEndpoint.Accept`: wrap the Rvs carrier as a multiplex
    /// client worker, open the control session, heartbeat until the
    /// carrier closes, then deregister.
    pub async fn accept(self: &Arc<Self>, stream: BoxStream) -> Result<()> {
        let client = ClientWorker::new(stream);
        let target = Destination::udp(Address::Domain(INTERNAL_DOMAIN.into()), 0);
        let control = match client.try_admit_control(target).await {
            Ok(Some(control)) => control,
            Ok(None) => {
                client.close().await;
                return Err(Error::Protocol(
                    "failed to admit reverse control session".into(),
                ));
            }
            Err(error) => {
                client.close().await;
                return Err(error);
            }
        };
        let worker = Arc::new(PublicWorker {
            client,
            state: AtomicI32::new(ControlState::Active as i32),
            last_control_ms: AtomicU64::new(0),
            epoch: std::time::Instant::now(),
        });
        let rejected = {
            let mut state = self.state.lock().unwrap();
            if state.closed || worker.client.closed() {
                true
            } else {
                state.workers.push(worker.clone());
                false
            }
        };
        if rejected {
            worker.close().await;
            return Ok(());
        }
        if let Some(observer) = &self.observer {
            observer.check(vec![self.tag.clone()]);
        }
        let heartbeat = tokio::spawn(heartbeat(worker.clone(), control));
        worker.client.wait_closed().await;
        heartbeat.abort();
        worker.close().await;
        let mut state = self.state.lock().unwrap();
        state
            .workers
            .retain(|current| !Arc::ptr_eq(current, &worker));
        Ok(())
    }

    /// Go `PublicEndpoint.Close`.
    pub fn close_endpoint(&self) {
        let workers = {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
            std::mem::take(&mut state.workers)
        };
        for worker in workers {
            let worker = worker.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move { worker.close().await });
            }
        }
    }

    /// Go `PublicEndpoint.Admit`: prefer ACTIVE workers, then the least
    /// loaded; a failed reservation moves out of the candidate prefix.
    async fn admit_stream(
        &self,
        target: Destination,
        inbound: Option<Inbound>,
    ) -> Result<BoxStream> {
        let mut candidates = self.candidates()?;
        let mut remaining = candidates.len();
        while remaining > 0 {
            let best = best_worker(&candidates[..remaining]);
            let worker = candidates[best].clone();
            if let Some(child) = worker
                .client
                .try_admit_stream(target.clone(), inbound.clone())
                .await?
            {
                return Ok(child);
            }
            remaining -= 1;
            candidates.swap(best, remaining);
        }
        Err(Error::Protocol("no mux client worker available".into()))
    }

    async fn admit_packet(
        &self,
        target: Destination,
        inbound: Option<Inbound>,
    ) -> Result<BoxPacketConn> {
        let mut candidates = self.candidates()?;
        let mut remaining = candidates.len();
        while remaining > 0 {
            let best = best_worker(&candidates[..remaining]);
            let worker = candidates[best].clone();
            if let Some(child) = worker
                .client
                .try_admit_packet(target.clone(), inbound.clone())
                .await?
            {
                return Ok(child);
            }
            remaining -= 1;
            candidates.swap(best, remaining);
        }
        Err(Error::Protocol("no mux client worker available".into()))
    }

    fn candidates(&self) -> Result<Vec<Arc<PublicWorker>>> {
        let state = self.state.lock().unwrap();
        if state.closed || state.workers.is_empty() {
            return Err(Error::Protocol("empty worker list".into()));
        }
        Ok(state.workers.clone())
    }
}

fn best_worker(workers: &[Arc<PublicWorker>]) -> usize {
    let mut best = 0;
    for (index, worker) in workers.iter().enumerate().skip(1) {
        let current = &workers[best];
        if (worker.state() as i32) < (current.state() as i32)
            || (worker.state() == current.state()
                && worker.client.active_connections() < current.client.active_connections())
        {
            best = index;
        }
    }
    best
}

/// Go `PublicEndpoint.heartbeat`.
async fn heartbeat(worker: Arc<PublicWorker>, mut control: BoxStream) {
    if worker
        .write_control(&mut control, ControlState::Active)
        .await
        .is_err()
    {
        worker.close().await;
        return;
    }
    // 24h inactivity guard, refreshed by control writes like Go's timer.
    let watchdog = {
        let worker = worker.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let idle_ms = (worker.epoch.elapsed().as_millis() as u64)
                    .saturating_sub(worker.last_control_ms.load(Ordering::Acquire));
                if idle_ms >= WORKER_INACTIVITY.as_millis() as u64 {
                    worker.close().await;
                    return;
                }
            }
        })
    };
    let mut counter = 1u32;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(HEARTBEAT_INTERVAL) => {}
            _ = worker.client.wait_closed() => break,
        }
        if worker.client.closed() {
            break;
        }
        counter = (counter + 1) % 5;
        if worker.client.total_connections() > DRAIN_TOTAL_CONNECTIONS {
            worker.set_state(ControlState::Drain);
            let _ = worker
                .write_control(&mut control, ControlState::Drain)
                .await;
            break;
        }
        if counter == 1
            && worker
                .write_control(&mut control, ControlState::Active)
                .await
                .is_err()
        {
            break;
        }
    }
    watchdog.abort();
    let _ = control.shutdown().await;
}

/// External inbound endpoints announced on the reverse New frame, Go
/// `session.Inbound` carried by a reverse mux session.
fn inbound_endpoints(session: &SessionContext) -> Option<Inbound> {
    let network = session.destination.network;
    let endpoint = |address: Option<std::net::SocketAddr>| {
        address.map(|address| Destination {
            network,
            address: Address::from(address.ip()),
            port: address.port(),
        })
    };
    let source = endpoint(session.source);
    let local = endpoint(session.local);
    if source.is_none() && local.is_none() {
        return None;
    }
    Some(Inbound {
        source,
        local,
        ..Inbound::default()
    })
}

/// Go `buf.EndpointOverrideReader/Writer` for UDP whose sniffed target
/// differs from the original destination.
struct EndpointOverride {
    inner: BoxPacketConn,
    dest: Destination,
    original: Destination,
}

#[async_trait]
impl PacketConn for EndpointOverride {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.inner.send_to(payload, &self.dest).await
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }

    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let destination = if destination.address == self.original.address
            && destination.port == self.original.port
        {
            &self.dest
        } else {
            destination
        };
        self.inner.send_to(payload, destination).await
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let (payload, mut source) = self.inner.recv_from().await?;
        if source.address == self.dest.address && source.port == self.dest.port {
            source = self.original.clone();
        }
        Ok((payload, source))
    }

    fn close(&self) {
        self.inner.close();
    }
}

#[async_trait]
impl OutboundHandler for PublicEndpoint {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        self.close_endpoint();
        Ok(())
    }

    fn shutdown(&self) {
        self.close_endpoint();
    }

    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network == Network::Udp {
            let child = self.connect_packet(session).await?;
            return Ok(
                crate::proxy::vless::multiplex::client_pool::packet_child_stream(
                    child,
                    session.destination.clone(),
                ),
            );
        }
        match self
            .admit_stream(session.destination.clone(), inbound_endpoints(session))
            .await
        {
            Ok(child) => Ok(child),
            Err(error) => {
                crate::common::errors::log_info_inner(
                    &error,
                    "failed to process reverse connection",
                );
                Err(error)
            }
        }
    }

    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        if session.destination.network != Network::Udp {
            return Err(Error::Config(
                "reverse packet connector requires UDP".into(),
            ));
        }
        let child = self
            .admit_packet(session.destination.clone(), inbound_endpoints(session))
            .await?;
        if let Some(original) = &session.original_destination
            && (original.address != session.destination.address
                || original.port != session.destination.port)
        {
            return Ok(Arc::new(EndpointOverride {
                inner: child,
                dest: session.destination.clone(),
                original: original.clone(),
            }));
        }
        Ok(child)
    }
}

/// Process-wide public-endpoint registry. The outbound manager owns the
/// handler Arc; this registry recovers the concrete endpoint Arc for a tag
/// (Go type-asserts the manager handler to `*PublicEndpoint`).
static ENDPOINTS: Mutex<
    Option<std::collections::HashMap<String, std::sync::Weak<PublicEndpoint>>>,
> = Mutex::new(None);

pub fn register_endpoint(endpoint: &Arc<PublicEndpoint>) {
    let mut guard = ENDPOINTS.lock().unwrap();
    guard
        .get_or_insert_with(Default::default)
        .insert(endpoint.tag.clone(), Arc::downgrade(endpoint));
}

pub fn lookup_endpoint(tag: &str) -> Option<Arc<PublicEndpoint>> {
    let guard = ENDPOINTS.lock().unwrap();
    guard.as_ref()?.get(tag)?.upgrade()
}

pub fn unregister_endpoint(tag: &str) {
    let mut guard = ENDPOINTS.lock().unwrap();
    if let Some(endpoints) = guard.as_mut() {
        endpoints.remove(tag);
    }
}
