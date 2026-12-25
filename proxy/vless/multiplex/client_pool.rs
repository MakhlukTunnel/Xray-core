use super::client::establish_carrier;
use super::frame::{FrameMetadata, OPTION_DATA, OPTION_ERROR, SessionStatus};
use super::reader::StreamPayload;
use super::writer::{Offer, SessionWriter, end_frame};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::session::Inbound;
use crate::common::uuid::Uuid;
use async_trait::async_trait;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

const STREAM_CHUNK_SIZE: usize = 8 * 1024;
const CHILD_PIPE_CAPACITY: usize = 64 * 1024;
const MAX_CONNECTION_SESSIONS: usize = 1024;
const CARRIER_IDLE_TIMEOUT: Duration = Duration::from_secs(16);
const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(100);

/// A client-side VLESS Mux pool. Each physical carrier admits up to
/// `max_concurrency` children (TCP streams or UDP/XUDP packet sessions,
/// depending on which pool the outbound built) and is retired after 1024
/// sessions, matching Go's client strategy defaults.
pub struct ClientPool {
    max_concurrency: usize,
    max_reuse_times: usize,
    user_id: Uuid,
    flow: Option<String>,
    carriers: Arc<Mutex<Vec<Arc<ClientCarrier>>>>,
    closed: Arc<AtomicBool>,
}

impl ClientPool {
    pub fn new(max_concurrency: usize, user_id: Uuid, flow: Option<String>) -> Self {
        Self::with_reuse(max_concurrency, MAX_CONNECTION_SESSIONS, user_id, flow)
    }
    pub fn with_reuse(
        max_concurrency: usize,
        max_reuse_times: usize,
        user_id: Uuid,
        flow: Option<String>,
    ) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            max_reuse_times: if max_reuse_times == 0 {
                MAX_CONNECTION_SESSIONS
            } else {
                max_reuse_times
            },
            user_id,
            flow,
            carriers: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Admits a child on an existing carrier or establishes a new one. Opening
    /// is serialized so concurrent callers do not all create spare carriers.
    pub async fn open<F, Fut>(&self, target: Destination, dial: F) -> Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxStream>>,
    {
        if target.network != Network::Tcp {
            return Err(Error::Unsupported(
                "VLESS multiplex client pool currently supports TCP children only".into(),
            ));
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Protocol(
                "VLESS multiplex client pool is closed".into(),
            ));
        }

        let mut carriers = self.carriers.lock().await;
        carriers.retain(|carrier| carrier.is_usable());
        for carrier in carriers.iter() {
            if let Some(child) = carrier.open_child(target.clone()).await? {
                return Ok(child);
            }
        }

        let physical = dial().await?;
        let physical = establish_carrier(physical, self.user_id, self.flow.as_deref()).await?;
        let carrier = ClientCarrier::new(physical, self.max_concurrency, self.max_reuse_times);
        let Some(child) = carrier.open_child(target).await? else {
            carrier.close().await;
            return Err(Error::Protocol(
                "new VLESS multiplex carrier rejected its first child".into(),
            ));
        };
        if self.closed.load(Ordering::Acquire) {
            carrier.close().await;
            return Err(Error::Protocol(
                "VLESS multiplex client pool is closed".into(),
            ));
        }
        carriers.push(carrier);
        Ok(child)
    }

    /// Admits a UDP/XUDP child. The first packet carries the `New` frame
    /// with the session target and GlobalID; later packets are `Keep`
    /// frames with per-packet destinations.
    pub async fn open_udp<F, Fut>(
        &self,
        target: Destination,
        global_id: [u8; 8],
        dial: F,
    ) -> Result<BoxPacketConn>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxStream>>,
    {
        if target.network != Network::Udp {
            return Err(Error::Unsupported(
                "VLESS multiplex XUDP pool requires a UDP target".into(),
            ));
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Protocol(
                "VLESS multiplex client pool is closed".into(),
            ));
        }
        let mut carriers = self.carriers.lock().await;
        carriers.retain(|carrier| carrier.is_usable());
        for carrier in carriers.iter() {
            if let Some(child) = carrier.open_udp_child(target.clone(), global_id).await? {
                return Ok(child);
            }
        }
        let physical = dial().await?;
        let physical = establish_carrier(physical, self.user_id, self.flow.as_deref()).await?;
        let carrier = ClientCarrier::new(physical, self.max_concurrency, self.max_reuse_times);
        let Some(child) = carrier.open_udp_child(target, global_id).await? else {
            carrier.close().await;
            return Err(Error::Protocol(
                "new VLESS multiplex carrier rejected its first child".into(),
            ));
        };
        if self.closed.load(Ordering::Acquire) {
            carrier.close().await;
            return Err(Error::Protocol(
                "VLESS multiplex client pool is closed".into(),
            ));
        }
        carriers.push(carrier);
        Ok(child)
    }

    /// Stops accepting children and closes active physical carriers.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let carriers = self.carriers.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let carriers = std::mem::take(&mut *carriers.lock().await);
                for carrier in carriers {
                    carrier.close().await;
                }
            });
        }
    }
}

/// One established multiplex carrier owned by the caller, Go
/// `multiplex.ClientWorker`. Reverse public endpoints admit children on it
/// directly; the strategy is unlimited (Go `ClientStrategy{}`), bounded only
/// by the uint16 session ID space.
pub struct ClientWorker {
    carrier: Arc<ClientCarrier>,
}

impl ClientWorker {
    pub fn new(physical: BoxStream) -> Self {
        Self {
            carrier: ClientCarrier::new(physical, u16::MAX as usize, u16::MAX as usize),
        }
    }

    pub fn active_connections(&self) -> u32 {
        self.carrier.active_connections() as u32
    }

    pub fn total_connections(&self) -> u32 {
        self.carrier.total_connections() as u32
    }

    pub fn closed(&self) -> bool {
        self.carrier.closed.load(Ordering::Acquire)
    }

    pub async fn wait_closed(&self) {
        self.carrier.shutdown.cancelled().await;
    }

    pub async fn close(&self) {
        self.carrier.close().await;
    }

    /// Admits one stream child announcing the external inbound endpoints,
    /// Go `TryAdmit` for a reverse session. `None` means the carrier is
    /// full or closed and another worker should be tried.
    pub async fn try_admit_stream(
        &self,
        target: Destination,
        inbound: Option<Inbound>,
    ) -> Result<Option<BoxStream>> {
        self.carrier.open_child_inner(target, inbound, false).await
    }

    /// Admits the reverse control session: UDP `reverse:0` target, stream
    /// framing, no inbound endpoints.
    pub async fn try_admit_control(&self, target: Destination) -> Result<Option<BoxStream>> {
        self.carrier.open_child_inner(target, None, true).await
    }

    /// Admits one UDP packet child announcing the external inbound
    /// endpoints instead of an XUDP GlobalID.
    pub async fn try_admit_packet(
        &self,
        target: Destination,
        inbound: Option<Inbound>,
    ) -> Result<Option<BoxPacketConn>> {
        self.carrier
            .open_udp_child_inner(target, [0; 8], inbound)
            .await
    }
}

struct ClientCarrier {
    max_sessions: usize,
    writer: Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    sessions: Arc<Mutex<HashMap<u16, (mpsc::Sender<CarrierEvent>, bool)>>>,
    slots: Arc<Semaphore>,
    max_concurrency: usize,
    next_session_id: AtomicUsize,
    closed: Arc<AtomicBool>,
    shutdown: CancellationToken,
}

enum CarrierEvent {
    Payload(Vec<u8>),
    Packet(Destination, Vec<u8>),
    End(bool),
    Failed(String),
}

impl ClientCarrier {
    fn new(physical: BoxStream, max_concurrency: usize, max_sessions: usize) -> Arc<Self> {
        let (reader, writer) = tokio::io::split(physical);
        let carrier = Arc::new(Self {
            max_sessions,
            writer: Arc::new(Mutex::new(writer)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            slots: Arc::new(Semaphore::new(max_concurrency)),
            max_concurrency,
            next_session_id: AtomicUsize::new(0),
            closed: Arc::new(AtomicBool::new(false)),
            shutdown: CancellationToken::new(),
        });

        let reader_sessions = carrier.sessions.clone();
        let reader_closed = carrier.closed.clone();
        let reader_shutdown = carrier.shutdown.clone();
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = reader_shutdown.cancelled() => Ok(()),
                result = read_carrier(reader, reader_sessions.clone()) => result,
            };
            if let Err(error) = &result {
                crate::common::errors::log_info_inner(error, "failed to process multiplex frame");
            }
            reader_closed.store(true, Ordering::Release);
            reader_shutdown.cancel();
            let message = result
                .err()
                .map(|error| CarrierEvent::Failed(error.to_string()))
                .unwrap_or(CarrierEvent::End(false));
            let sessions = std::mem::take(&mut *reader_sessions.lock().await);
            for (_, (sender, _)) in sessions {
                let event = match &message {
                    CarrierEvent::Failed(error) => CarrierEvent::Failed(error.clone()),
                    CarrierEvent::End(error) => CarrierEvent::End(*error),
                    CarrierEvent::Payload(_) | CarrierEvent::Packet(..) => unreachable!(),
                };
                let _ = sender.send(event).await;
            }
        });

        let weak: Weak<Self> = Arc::downgrade(&carrier);
        let idle_shutdown = carrier.shutdown.clone();
        // Match Go's 16-second samples: close only if both samples have no
        // active children and the admission count has not changed between them.
        let mut previous_active = 0;
        let mut previous_count = 0;
        let mut deadline = tokio::time::Instant::now() + CARRIER_IDLE_TIMEOUT;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = idle_shutdown.cancelled() => return,
                    _ = tokio::time::sleep_until(deadline) => {}
                }
                let Some(carrier) = weak.upgrade() else {
                    return;
                };
                if carrier.closed.load(Ordering::Acquire) {
                    return;
                }
                let active = carrier.max_concurrency - carrier.slots.available_permits();
                let count = carrier.next_session_id.load(Ordering::Relaxed);
                if active == 0 && previous_active == 0 && count == previous_count {
                    carrier.close().await;
                    return;
                }
                previous_active = active;
                previous_count = count;
                deadline = tokio::time::Instant::now() + CARRIER_IDLE_TIMEOUT;
            }
        });

        carrier
    }

    fn is_usable(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self.next_session_id.load(Ordering::Relaxed) < self.max_sessions
    }

    fn active_connections(&self) -> usize {
        self.max_concurrency - self.slots.available_permits()
    }

    fn total_connections(&self) -> usize {
        self.next_session_id.load(Ordering::Relaxed)
    }

    async fn open_child(self: &Arc<Self>, target: Destination) -> Result<Option<BoxStream>> {
        self.open_child_inner(target, None, false).await
    }

    async fn open_child_inner(
        self: &Arc<Self>,
        target: Destination,
        inbound: Option<Inbound>,
        force_stream: bool,
    ) -> Result<Option<BoxStream>> {
        if !self.is_usable() {
            return Ok(None);
        }
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return Ok(None);
        };
        let session_number = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        if session_number > self.max_sessions {
            return Ok(None);
        }
        let session_id = session_number as u16;
        let (sender, receiver) = mpsc::channel(16);
        self.sessions
            .lock()
            .await
            .insert(session_id, (sender, false));

        let (child, carrier_child) = tokio::io::duplex(CHILD_PIPE_CAPACITY);
        tokio::spawn(run_child(
            carrier_child,
            receiver,
            self.writer.clone(),
            self.sessions.clone(),
            self.shutdown.clone(),
            self.clone(),
            session_id,
            target,
            permit,
            inbound,
            force_stream,
        ));
        Ok(Some(Box::pin(child)))
    }

    async fn open_udp_child(
        self: &Arc<Self>,
        target: Destination,
        global_id: [u8; 8],
    ) -> Result<Option<BoxPacketConn>> {
        self.open_udp_child_inner(target, global_id, None).await
    }

    async fn open_udp_child_inner(
        self: &Arc<Self>,
        target: Destination,
        global_id: [u8; 8],
        inbound: Option<Inbound>,
    ) -> Result<Option<BoxPacketConn>> {
        if !self.is_usable() {
            return Ok(None);
        }
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return Ok(None);
        };
        let session_number = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        if session_number > self.max_sessions {
            return Ok(None);
        }
        let session_id = session_number as u16;
        crate::common::errors::log_info_fmt(format_args!(
            "dispatching request to {}",
            target.go_string()
        ));
        let (sender, receiver) = mpsc::channel(64);
        self.sessions
            .lock()
            .await
            .insert(session_id, (sender, true));
        Ok(Some(Arc::new(UdpChild {
            writer: self.writer.clone(),
            sessions: self.sessions.clone(),
            shutdown: self.shutdown.clone(),
            _carrier: self.clone(),
            session_id,
            target: target.clone(),
            encoder: Mutex::new(
                SessionWriter::new(session_id, target)
                    .with_global_id(global_id)
                    .with_inbound(inbound),
            ),
            events: Mutex::new(receiver),
            closed: AtomicBool::new(false),
            _permit: permit,
        })))
    }

    async fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.shutdown.cancel();
        let _ = self.writer.lock().await.shutdown().await;
        let sessions = std::mem::take(&mut *self.sessions.lock().await);
        for (_, (sender, _)) in sessions {
            let _ = sender.send(CarrierEvent::End(false)).await;
        }
    }
}

impl Drop for ClientCarrier {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn read_carrier<R>(
    mut reader: R,
    sessions: Arc<Mutex<HashMap<u16, (mpsc::Sender<CarrierEvent>, bool)>>>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let Some(frame) = FrameMetadata::read_from(&mut reader, false).await? else {
            return Ok(());
        };
        let mut entry = match frame.session_status {
            SessionStatus::Keep => sessions.lock().await.get(&frame.session_id).cloned(),
            SessionStatus::End => {
                let entry = sessions.lock().await.remove(&frame.session_id);
                if let Some((sender, _)) = &entry {
                    let _ = sender
                        .send(CarrierEvent::End(frame.option & OPTION_ERROR != 0))
                        .await;
                }
                entry
            }
            // A forward client has no accept callback for New. Go ignores it,
            // draining DATA just as it does for KeepAlive or an unknown ID.
            SessionStatus::KeepAlive | SessionStatus::New => None,
        };
        if frame.option & OPTION_DATA != 0 {
            let udp = entry.as_ref().is_some_and(|(_, udp)| *udp)
                || frame
                    .target
                    .as_ref()
                    .is_some_and(|target| target.network == Network::Udp);
            if udp {
                // Whole packet with its per-packet source destination.
                let payload = super::server::read_packet(&mut reader).await?;
                if let Some((sender, _)) = &entry
                    && frame.session_status == SessionStatus::Keep
                {
                    let destination = frame.target.clone().unwrap_or_default();
                    if sender
                        .send(CarrierEvent::Packet(destination, payload))
                        .await
                        .is_err()
                    {
                        entry = None;
                    }
                }
            } else {
                let mut payload = StreamPayload::read_from(&mut reader).await?;
                while let Some(chunk) = payload.read_chunk().await? {
                    if let Some((sender, _)) = &entry
                        && frame.session_status == SessionStatus::Keep
                        && sender.send(CarrierEvent::Payload(chunk)).await.is_err()
                    {
                        entry = None;
                    }
                }
            }
        }
    }
}

/// One UDP/XUDP child session as a packet connection.
struct UdpChild {
    writer: Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    sessions: Arc<Mutex<HashMap<u16, (mpsc::Sender<CarrierEvent>, bool)>>>,
    shutdown: CancellationToken,
    _carrier: Arc<ClientCarrier>,
    session_id: u16,
    target: Destination,
    encoder: Mutex<SessionWriter>,
    events: Mutex<mpsc::Receiver<CarrierEvent>>,
    closed: AtomicBool,
    _permit: OwnedSemaphorePermit,
}

impl UdpChild {
    fn finish(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let writer = self.writer.clone();
        let sessions = self.sessions.clone();
        let session_id = self.session_id;
        let announced = self
            .encoder
            .try_lock()
            .map(|encoder| !encoder.is_first())
            .unwrap_or(true);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                sessions.lock().await.remove(&session_id);
                if announced {
                    let wire = end_frame(session_id, false);
                    let mut writer = writer.lock().await;
                    let _ = writer.write_all(&wire).await;
                    let _ = writer.flush().await;
                }
            });
        }
    }
}

impl Drop for UdpChild {
    fn drop(&mut self) {
        self.finish();
    }
}

#[async_trait]
impl PacketConn for UdpChild {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(payload, &self.target.clone()).await
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.recv_from().await?.0)
    }

    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        if self.closed.load(Ordering::Acquire) || self.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        if payload.len() > u16::MAX as usize {
            return Err(Error::BufferOverflow);
        }
        let mut destination = destination.clone();
        destination.network = Network::Udp;
        let wire = {
            let mut encoder = self.encoder.lock().await;
            let mut offers = VecDeque::from([Offer::packet(destination, payload.to_vec())]);
            encoder.encode_batch(&mut offers)?
        };
        let mut writer = self.writer.lock().await;
        writer.write_all(&wire).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let mut events = self.events.lock().await;
        loop {
            match events.recv().await {
                Some(CarrierEvent::Packet(destination, payload)) => {
                    return Ok((payload, destination));
                }
                Some(CarrierEvent::Payload(payload)) => {
                    return Ok((payload, self.target.clone()));
                }
                Some(CarrierEvent::End(_)) | Some(CarrierEvent::Failed(_)) | None => {
                    return Err(Error::Closed);
                }
            }
        }
    }

    fn close(&self) {
        self.finish();
    }
}

async fn run_child(
    child: tokio::io::DuplexStream,
    mut events: mpsc::Receiver<CarrierEvent>,
    writer: Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    sessions: Arc<Mutex<HashMap<u16, (mpsc::Sender<CarrierEvent>, bool)>>>,
    shutdown: CancellationToken,
    _carrier: Arc<ClientCarrier>,
    session_id: u16,
    target: Destination,
    _permit: OwnedSemaphorePermit,
    inbound: Option<Inbound>,
    force_stream: bool,
) {
    let (mut child_reader, mut child_writer) = tokio::io::split(child);
    crate::common::errors::log_info_fmt(format_args!(
        "dispatching request to {}",
        target.go_string()
    ));
    let mut encoder = SessionWriter::new(session_id, target).with_inbound(inbound);
    if force_stream {
        encoder = encoder.force_stream();
    }
    let mut buffer = vec![0u8; STREAM_CHUNK_SIZE];
    let first_payload_timeout = tokio::time::sleep(FIRST_PAYLOAD_TIMEOUT);
    tokio::pin!(first_payload_timeout);

    loop {
        tokio::select! {
            biased;
            event = events.recv() => match event {
                Some(CarrierEvent::Payload(payload)) => {
                    if child_writer.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                Some(CarrierEvent::Packet(_, payload)) => {
                    if child_writer.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                Some(CarrierEvent::End(_)) | None => {
                    let _ = child_writer.shutdown().await;
                    break;
                }
                Some(CarrierEvent::Failed(error)) => {
                    let _ = child_writer.shutdown().await;
                    crate::common::errors::log_debug_fmt(format_args!("VLESS multiplex carrier ended: {error}"));
                    break;
                }
            },
            _ = shutdown.cancelled() => {
                let _ = child_writer.shutdown().await;
                break;
            }
            _ = &mut first_payload_timeout, if encoder.is_first() => {
                let mut offers = VecDeque::new();
                let wire = encoder.encode_batch(&mut offers).unwrap_or_default();
                if let Err(error) = write_wire(&writer, &wire).await {
                    crate::common::errors::log_info_inner(
                        error,
                        "failed to write first payload",
                    );
                    break;
                }
            }
            read = child_reader.read(&mut buffer) => {
                match read {
                    Ok(0) => {
                        if encoder.is_first() {
                            let mut offers = VecDeque::new();
                            if let Ok(wire) = encoder.encode_batch(&mut offers) {
                                let _ = write_wire(&writer, &wire).await;
                            }
                        }
                        let _ = write_wire(&writer, &end_frame(session_id, false)).await;
                        break;
                    }
                    Ok(length) => {
                        let was_first = encoder.is_first();
                        let mut offers = VecDeque::from([Offer::stream(
                            buffer[..length].to_vec(),
                        )]);
                        let mut failure = None;
                        while !offers.is_empty() {
                            match encoder.encode_batch(&mut offers) {
                                Ok(wire) => {
                                    if let Err(error) = write_wire(&writer, &wire).await {
                                        failure = Some(error);
                                        break;
                                    }
                                }
                                Err(error) => {
                                    failure = Some(error);
                                    break;
                                }
                            }
                        }
                        if let Some(error) = failure {
                            if was_first {
                                crate::common::errors::log_info_inner(
                                    error,
                                    "failed to write first payload",
                                );
                            } else {
                                crate::common::errors::log_info_inner(
                                    error,
                                    "failed to fetch all input",
                                );
                            }
                            break;
                        }
                    }
                    Err(error) => {
                        if encoder.is_first() {
                            crate::common::errors::log_info_inner(
                                error,
                                "failed to write first payload",
                            );
                            let mut offers = VecDeque::new();
                            if let Ok(wire) = encoder.encode_batch(&mut offers) {
                                let _ = write_wire(&writer, &wire).await;
                            }
                        } else {
                            crate::common::errors::log_info_inner(
                                error,
                                "failed to fetch all input",
                            );
                        }
                        let _ = write_wire(&writer, &end_frame(session_id, true)).await;
                        break;
                    }
                }
            }
        }
    }
    sessions.lock().await.remove(&session_id);
}

async fn write_wire(
    writer: &Arc<Mutex<tokio::io::WriteHalf<BoxStream>>>,
    wire: &[u8],
) -> Result<()> {
    let mut writer = writer.lock().await;
    writer.write_all(wire).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests;

/// Stream surface over a UDP child with the same packet semantics as the
/// non-mux VLESS UDP stream: each write is one packet, reads return packet
/// payloads. Used when a UDP session arrives through stream dispatch.
pub fn packet_child_stream(child: BoxPacketConn, target: Destination) -> BoxStream {
    Box::pin(PacketChildStream {
        child,
        target,
        read_buffer: VecDeque::new(),
        read_future: std::sync::Mutex::new(None),
        write_future: std::sync::Mutex::new(None),
        eof: false,
    })
}

type PacketReadFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<(Vec<u8>, Destination)>> + Send>>;
type PacketWriteFuture = std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>;

struct PacketChildStream {
    child: BoxPacketConn,
    target: Destination,
    read_buffer: VecDeque<u8>,
    read_future: std::sync::Mutex<Option<PacketReadFuture>>,
    write_future: std::sync::Mutex<Option<PacketWriteFuture>>,
    eof: bool,
}

impl tokio::io::AsyncRead for PacketChildStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if !self.read_buffer.is_empty() {
                let length = output.remaining().min(self.read_buffer.len());
                let chunk: Vec<u8> = self.read_buffer.drain(..length).collect();
                output.put_slice(&chunk);
                return std::task::Poll::Ready(Ok(()));
            }
            if self.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut slot = self
                .read_future
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if slot.is_none() {
                let child = self.child.clone();
                *slot = Some(Box::pin(async move { child.recv_from().await }));
            }
            let future = slot.as_mut().expect("read future");
            match future.as_mut().poll(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok((payload, _))) => {
                    *slot = None;
                    drop(slot);
                    self.read_buffer.extend(payload);
                }
                std::task::Poll::Ready(Err(_)) => {
                    *slot = None;
                    drop(slot);
                    self.eof = true;
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for PacketChildStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut slot = self
            .write_future
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if slot.is_none() {
            if bytes.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            let child = self.child.clone();
            let target = self.target.clone();
            let payload = bytes.to_vec();
            *slot = Some(Box::pin(
                async move { child.send_to(&payload, &target).await },
            ));
            // Report the write as accepted once queued, like the buffered
            // VLESS UDP stream; completion is observed on flush/next write.
            return std::task::Poll::Ready(Ok(bytes.len()));
        }
        let future = slot.as_mut().expect("write future");
        match future.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(result) => {
                *slot = None;
                drop(slot);
                match result {
                    // Previous packet flushed; queue this write now.
                    Ok(()) => self.poll_write(cx, bytes),
                    Err(error) => {
                        std::task::Poll::Ready(Err(std::io::Error::other(error.to_string())))
                    }
                }
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut slot = self
            .write_future
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(future) = slot.as_mut() {
            match future.as_mut().poll(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(result) => {
                    *slot = None;
                    if let Err(error) = result {
                        return std::task::Poll::Ready(Err(std::io::Error::other(
                            error.to_string(),
                        )));
                    }
                }
            }
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let result = self.as_mut().poll_flush(cx);
        if result.is_ready() {
            self.child.close();
        }
        result
    }
}
