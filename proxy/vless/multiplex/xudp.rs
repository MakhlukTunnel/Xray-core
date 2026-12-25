use super::server::CarrierWriter;
use super::writer::{Offer, SessionWriter, end_frame};
use crate::common::errors::{Error, Result};
use crate::common::net::{Destination, Network, PacketConn};
use async_trait::async_trait;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// How long an unbound XUDP association survives for a later carrier to
/// rebind it, Go `Expire = now + time.Minute` in `Session.closeLocked`.
pub(super) const XUDP_EXPIRE: Duration = Duration::from_secs(60);

type Packet = (Destination, Vec<u8>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowError {
    Eof,
    Closed,
}

struct Binding {
    generation: u64,
    session_id: u16,
    writer: CarrierWriter,
    stop: CancellationToken,
}

#[derive(Default)]
struct FlowState {
    request: VecDeque<Packet>,
    request_bytes: usize,
    request_err: Option<FlowError>,
    response: VecDeque<Packet>,
    response_bytes: usize,
    response_err: Option<FlowError>,
    binding: Option<Binding>,
    expire: Option<Instant>,
}

/// One UDP association, the counterpart of Go `inboundFlow`. The dispatched
/// route reads request packets and writes response packets through the
/// `PacketConn` side; whichever carrier is currently bound claims responses
/// and writes them as `Keep` frames. A non-zero GlobalID flow outlives its
/// carrier: unbinding starts the expiry clock instead of sealing the route,
/// so a later carrier presenting the same GlobalID resumes the association.
pub(super) struct InboundFlow {
    global_id: [u8; 8],
    limit: i32,
    state: Mutex<FlowState>,
    request_ready: Notify,
    response_ready: Notify,
    response_space: Notify,
    request_space: Notify,
}

impl InboundFlow {
    pub(super) fn new(global_id: [u8; 8], limit: i32) -> Arc<Self> {
        Arc::new(Self {
            global_id,
            limit,
            state: Mutex::new(FlowState::default()),
            request_ready: Notify::new(),
            response_ready: Notify::new(),
            response_space: Notify::new(),
            request_space: Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FlowState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits one request packet from the bound carrier, waiting while the
    /// queued bytes exceed the per-connection buffer policy (Go `accept`).
    /// Rejected packets stay with the caller.
    pub(super) async fn accept(
        &self,
        generation: u64,
        destination: Destination,
        payload: Vec<u8>,
    ) -> Result<()> {
        loop {
            let wait = self.request_space.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            {
                let mut state = self.lock();
                let bound = state
                    .binding
                    .as_ref()
                    .is_some_and(|binding| binding.generation == generation);
                if state.request_err.is_some() || !bound {
                    return Err(Error::Closed);
                }
                if self.limit < 0 || state.request_bytes <= self.limit as usize {
                    state.request_bytes += payload.len();
                    state.request.push_back((destination, payload));
                    drop(state);
                    self.request_ready.notify_waiters();
                    return Ok(());
                }
            }
            wait.await;
        }
    }

    /// Binds this flow to a carrier session, replacing any previous binding.
    /// The replaced session gets an `End` frame on its old carrier, like Go
    /// closing the previous session in `bindXUDP`. Returns the binding
    /// generation the caller uses for `accept`/`unbind`.
    pub(super) fn bind(
        self: &Arc<Self>,
        generation: u64,
        session_id: u16,
        writer: CarrierWriter,
        carrier_shutdown: CancellationToken,
    ) {
        let previous = {
            let mut state = self.lock();
            state.expire = None;
            state.binding.replace(Binding {
                generation,
                session_id,
                writer: writer.clone(),
                stop: CancellationToken::new(),
            })
        };
        if let Some(previous) = previous {
            previous.stop.cancel();
            let wire = end_frame(previous.session_id, true);
            tokio::spawn(async move {
                let mut writer = previous.writer.lock().await;
                let _ = writer.write_all(&wire).await;
                let _ = writer.flush().await;
            });
        }
        self.spawn_response_sender(generation, session_id, writer, carrier_shutdown);
    }

    fn spawn_response_sender(
        self: &Arc<Self>,
        generation: u64,
        session_id: u16,
        writer: CarrierWriter,
        carrier_shutdown: CancellationToken,
    ) {
        let flow = self.clone();
        tokio::spawn(async move {
            let mut encoder = SessionWriter::new(
                session_id,
                Destination::udp(
                    crate::common::net::Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
                    0,
                ),
            )
            .announced();
            loop {
                let wait = flow.response_ready.notified();
                tokio::pin!(wait);
                wait.as_mut().enable();
                let (packets, terminal, stop) = {
                    let mut state = flow.lock();
                    let Some(binding) = &state.binding else {
                        return;
                    };
                    if binding.generation != generation {
                        return;
                    }
                    let stop = binding.stop.clone();
                    let mut packets = VecDeque::new();
                    while packets.len() < 4 {
                        let Some((destination, payload)) = state.response.pop_front() else {
                            break;
                        };
                        state.response_bytes -= payload.len();
                        packets.push_back(Offer::packet(destination, payload));
                    }
                    let terminal = packets.is_empty() && state.response_err.is_some();
                    (packets, terminal, stop)
                };
                if !packets.is_empty() {
                    flow.response_space.notify_waiters();
                }
                if terminal {
                    // Route finished: close the child on this carrier and
                    // retire the association.
                    flow.unbind(generation, true);
                    let wire = end_frame(session_id, false);
                    let mut writer = writer.lock().await;
                    let _ = writer.write_all(&wire).await;
                    let _ = writer.flush().await;
                    return;
                }
                if packets.is_empty() {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return,
                        _ = carrier_shutdown.cancelled() => return,
                        _ = wait => continue,
                    }
                }
                let mut offers = packets;
                while !offers.is_empty() {
                    let wire = match encoder.encode_batch(&mut offers) {
                        Ok(wire) => wire,
                        Err(_) => return,
                    };
                    let mut writer = writer.lock().await;
                    if stop.is_cancelled() || carrier_shutdown.is_cancelled() {
                        return;
                    }
                    if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                        carrier_shutdown.cancel();
                        return;
                    }
                }
            }
        });
    }

    /// Removes the binding if it is still the current one. Non-zero
    /// GlobalID flows start their expiry clock; zero-ID flows seal like Go:
    /// request EOF, response closed. `route_done` seals regardless.
    pub(super) fn unbind(&self, generation: u64, route_done: bool) {
        let mut state = self.lock();
        let current = state
            .binding
            .as_ref()
            .is_some_and(|binding| binding.generation == generation);
        if !current {
            return;
        }
        if let Some(binding) = state.binding.take() {
            binding.stop.cancel();
        }
        if route_done || self.global_id == [0; 8] {
            if state.request_err.is_none() {
                state.request_err = Some(FlowError::Eof);
            }
            if state.response_err.is_none() {
                state.response_err = Some(FlowError::Closed);
            }
            state.response.clear();
            state.response_bytes = 0;
            state.expire = Some(Instant::now());
        } else {
            state.expire = Some(Instant::now() + XUDP_EXPIRE);
        }
        drop(state);
        self.request_ready.notify_waiters();
        self.response_ready.notify_waiters();
        self.response_space.notify_waiters();
        self.request_space.notify_waiters();
    }

    /// Go `Interrupt`: native request abort, dropping queued requests.
    pub(super) fn interrupt(&self) {
        let mut state = self.lock();
        state.request_err = Some(FlowError::Closed);
        state.request.clear();
        state.request_bytes = 0;
        drop(state);
        self.request_ready.notify_waiters();
        self.request_space.notify_waiters();
    }

    /// Go `flowOutput.Close`/`Interrupt` from the dispatched route.
    pub(super) fn finish(&self, abort: bool) {
        let mut state = self.lock();
        if abort {
            state.response_err = Some(FlowError::Closed);
            state.response.clear();
            state.response_bytes = 0;
        } else if state.response_err.is_none() {
            state.response_err = Some(FlowError::Eof);
        }
        drop(state);
        self.response_ready.notify_waiters();
        self.response_space.notify_waiters();
    }

    fn expire(&self) {
        let mut state = self.lock();
        if state.request_err.is_none() {
            state.request_err = Some(FlowError::Eof);
        }
        drop(state);
        self.request_ready.notify_waiters();
        self.finish(true);
    }

    fn is_expired(&self, now: Instant) -> bool {
        let state = self.lock();
        state.binding.is_none() && state.expire.is_some_and(|expire| now > expire)
    }
}

#[async_trait]
impl PacketConn for InboundFlow {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &Destination::default()).await
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }

    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let mut destination = destination.clone();
        destination.network = Network::Udp;
        loop {
            let wait = self.response_space.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            {
                let mut state = self.lock();
                if state.response_err.is_some() {
                    return Err(Error::Closed);
                }
                if payload.is_empty() {
                    return Ok(());
                }
                if self.limit < 0 || state.response_bytes <= self.limit as usize {
                    state.response_bytes += payload.len();
                    state.response.push_back((destination, payload.to_vec()));
                    drop(state);
                    self.response_ready.notify_waiters();
                    return Ok(());
                }
            }
            wait.await;
        }
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        loop {
            let wait = self.request_ready.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            {
                let mut state = self.lock();
                if let Some((destination, payload)) = state.request.pop_front() {
                    state.request_bytes -= payload.len();
                    drop(state);
                    self.request_space.notify_waiters();
                    return Ok((payload, destination));
                }
                match state.request_err {
                    Some(FlowError::Eof) => return Err(Error::Closed),
                    Some(FlowError::Closed) => return Err(Error::Closed),
                    None => {}
                }
            }
            wait.await;
        }
    }

    fn close(&self) {
        self.finish(false);
    }
}

/// Process-wide XUDP association registry, Go `XUDPManager`. Keyed by
/// GlobalID; only non-zero IDs are registered (zero-ID UDP children are
/// ordinary sessions owned by their carrier).
pub(super) struct XudpManager {
    flows: Mutex<HashMap<[u8; 8], Arc<InboundFlow>>>,
}

static MANAGER: OnceLock<Arc<XudpManager>> = OnceLock::new();

pub(super) fn manager() -> Arc<XudpManager> {
    MANAGER
        .get_or_init(|| {
            let manager = Arc::new(XudpManager {
                flows: Mutex::new(HashMap::new()),
            });
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let sweeper = manager.clone();
                runtime.spawn(async move {
                    loop {
                        tokio::time::sleep(XUDP_EXPIRE).await;
                        sweeper.sweep(Instant::now());
                    }
                });
            }
            manager
        })
        .clone()
}

impl XudpManager {
    /// Returns the existing flow for `global_id` or registers a fresh one.
    /// The boolean reports whether the caller must dispatch the route.
    pub(super) fn get_or_create(&self, global_id: [u8; 8], limit: i32) -> (Arc<InboundFlow>, bool) {
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flow) = flows.get(&global_id) {
            if !flow.is_expired(Instant::now()) {
                return (flow.clone(), false);
            }
            flows.remove(&global_id);
        }
        let flow = InboundFlow::new(global_id, limit);
        flows.insert(global_id, flow.clone());
        (flow, true)
    }

    pub(super) fn remove(&self, flow: &Arc<InboundFlow>) {
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if flows
            .get(&flow.global_id)
            .is_some_and(|current| Arc::ptr_eq(current, flow))
        {
            flows.remove(&flow.global_id);
        }
    }

    /// Go `sweepXUDP`: expire unbound associations past their deadline.
    pub(super) fn sweep(&self, now: Instant) {
        let expired: Vec<Arc<InboundFlow>> = {
            let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<[u8; 8]> = flows
                .iter()
                .filter(|(_, flow)| flow.is_expired(now))
                .map(|(id, _)| *id)
                .collect();
            ids.iter().filter_map(|id| flows.remove(id)).collect()
        };
        for flow in expired {
            crate::common::errors::log_debug_fmt(format_args!(
                "XUDP del [{}]",
                flow.global_id
                    .iter()
                    .map(|byte| byte.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            flow.expire();
        }
    }
}

/// Go `xudp.GetGlobalID` (common/xudp): blake3 keyed association ID
/// for stable UDP inbound endpoints, with `xray.xudp.show` logging.
pub(super) fn global_id(
    inbound_name: Option<&str>,
    source: Option<std::net::SocketAddr>,
) -> [u8; 8] {
    crate::common::xudp::get_global_id(inbound_name, source)
}
