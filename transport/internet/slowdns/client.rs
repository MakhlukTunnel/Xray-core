//! DNS-backed KCP/Noise/smux client carrier.
//!
//! The resolver link carries the same dnstt DNS wire used by MT-Box and
//! rust_proxy. Protocol handshakes run on smux streams above this module.

use super::{
    config::{ResolverAddress, ResolverTransport, Settings},
    dns::{codec, query::QueryEncoder},
    session::Session,
};
use kcp_tokio::transport::Transport;
use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, Notify, mpsc},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const SEND_QUEUE: usize = 256;
const RECEIVE_QUEUE: usize = 256;
const INITIAL_POLL: Duration = Duration::from_millis(20);
const MAX_POLL: Duration = Duration::from_millis(500);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

struct DnsPacketConn {
    socket: Arc<UdpSocket>,
    resolver: SocketAddr,
    stopped: Arc<AtomicBool>,
    cancel: CancellationToken,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsPacketConn {
    async fn open(
        resolver: SocketAddr,
        domain: Vec<Vec<u8>>,
        qtype: u16,
        udp_limit: u16,
        parallel_polls: usize,
        parent: &CancellationToken,
    ) -> io::Result<Arc<Self>> {
        let bind = crate::transport::internet::system_dialer::gateway_bind_addr(resolver);
        let socket = UdpSocket::bind(bind).await?;
        crate::transport::internet::system_dialer::protect_udp_socket(&socket)
            .map_err(io::Error::other)?;
        let socket = Arc::new(socket);
        socket.connect(resolver).await?;
        let cancel = parent.child_token();
        let stopped = Arc::new(AtomicBool::new(false));
        let pending_ids = Arc::new(Mutex::new(HashSet::new()));
        let (outgoing_tx, outgoing_rx) = mpsc::channel(SEND_QUEUE);
        let (incoming_tx, incoming_rx) = mpsc::channel(RECEIVE_QUEUE);
        let poll = Arc::new(Notify::new());

        // Parallel poll workers share one client id and one outgoing
        // queue: downstream capacity scales with outstanding queries
        // without splitting the KCP session across client ids.
        let client_id = rand::random();
        let outgoing_rx = Arc::new(AsyncMutex::new(outgoing_rx));
        let mut tasks: Vec<JoinHandle<()>> = (0..parallel_polls.max(1))
            .map(|worker| {
                tokio::spawn(send_loop(
                    socket.clone(),
                    domain.clone(),
                    qtype,
                    udp_limit,
                    client_id,
                    pending_ids.clone(),
                    outgoing_rx.clone(),
                    poll.clone(),
                    cancel.clone(),
                    worker,
                ))
            })
            .collect();
        tasks.push(tokio::spawn(receive_loop(
            socket.clone(),
            domain,
            qtype,
            pending_ids.clone(),
            incoming_tx,
            poll,
            cancel.clone(),
        )));

        Ok(Arc::new(Self {
            socket,
            resolver,
            stopped,
            cancel,
            outgoing: outgoing_tx,
            incoming: AsyncMutex::new(incoming_rx),
            tasks,
        }))
    }

    fn stop(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            for task in &self.tasks {
                task.abort();
            }
        }
    }
}

impl Drop for DnsPacketConn {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Transport for DnsPacketConn {
    type Addr = SocketAddr;

    async fn send_to(&self, packet: &[u8], _target: &SocketAddr) -> io::Result<usize> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SlowDNS packet connection stopped",
            ));
        }
        let length = packet.len();
        self.outgoing.send(packet.to_vec()).await.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "SlowDNS query sender stopped")
        })?;
        Ok(length)
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut incoming = self.incoming.lock().await;
        let packet = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "SlowDNS packet connection stopped")),
            packet = incoming.recv() => packet.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "SlowDNS response receiver stopped"))?,
        };
        if packet.len() > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SlowDNS response exceeds KCP receive buffer",
            ));
        }
        buffer[..packet.len()].copy_from_slice(&packet);
        Ok((packet.len(), self.resolver))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

struct LiveSession {
    session: Session,
    _packet: Arc<DnsPacketConn>,
    lifetime: CancellationToken,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.lifetime.cancel();
    }
}

/// Reusable SlowDNS carrier shared by stream-based outbound handlers.
pub struct Client {
    settings: Settings,
    stopped: CancellationToken,
    live: AsyncMutex<Option<Arc<LiveSession>>>,
}

impl Client {
    pub fn new(settings: Settings) -> Arc<Self> {
        Arc::new(Self {
            settings,
            stopped: CancellationToken::new(),
            live: AsyncMutex::new(None),
        })
    }

    /// Open a multiplexed stream, establishing DNS/KCP/Noise/smux lazily.
    pub async fn open_stream(&self) -> crate::common::errors::Result<SlowDnsStream> {
        let mut live = self.live.lock().await;
        if self.stopped.is_cancelled() {
            return Err(crate::common::errors::Error::Closed);
        }
        if live
            .as_ref()
            .is_none_or(|session| session.session.is_closed())
        {
            let session = tokio::select! {
                biased;
                _ = self.stopped.cancelled() => return Err(crate::common::errors::Error::Closed),
                session = self.connect_session() => Arc::new(session?),
            };
            let weak = Arc::downgrade(&session);
            let stopped = self.stopped.clone();
            let lifetime = session.lifetime.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = stopped.cancelled() => {},
                    _ = lifetime.cancelled() => return,
                }
                if let Some(session) = weak.upgrade() {
                    let _ = session.session.close().await;
                    session._packet.stop();
                }
            });
            *live = Some(session);
        }
        let session = live.as_ref().expect("SlowDNS session installed").clone();
        let stream = session
            .session
            .open_stream()
            .await
            .map_err(|error| crate::common::errors::Error::Protocol(error.to_string()))?;
        Ok(SlowDnsStream {
            stream,
            _session: session,
        })
    }

    pub fn shutdown(&self) {
        self.stopped.cancel();
    }

    async fn connect_session(&self) -> crate::common::errors::Result<LiveSession> {
        let labels = self.settings.domain_labels();
        let upload_mtu = super::dns::query::max_datagram(&labels, 3);
        if upload_mtu < 80 {
            return Err(crate::common::errors::Error::Config(format!(
                "SlowDNS domain leaves KCP upload MTU {upload_mtu}, minimum is 80"
            )));
        }
        let qtypes = self.settings.qtype_candidates();

        let mut last_error = None;
        for resolver in &self.settings.resolvers {
            if resolver.transport != ResolverTransport::Udp {
                last_error = Some(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SlowDNS client currently requires a UDP resolver",
                ));
                continue;
            }
            let port = if resolver.port != 0 {
                resolver.port
            } else if self.settings.port != 0 {
                self.settings.port
            } else {
                resolver.transport.default_port()
            };
            let addresses = match resolve_resolver(&resolver.address, port).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            for address in addresses {
                for qtype in &qtypes {
                    if self.stopped.is_cancelled() {
                        return Err(crate::common::errors::Error::Closed);
                    }
                    let downstream_mtu =
                        codec::compute_capacity(*qtype, usize::from(self.settings.udp_limit))
                            .saturating_sub(2);
                    let mtu = upload_mtu.min(downstream_mtu);
                    if mtu < 80 {
                        last_error = Some(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("SlowDNS QTYPE {qtype} leaves KCP MTU {mtu}, minimum is 80"),
                        ));
                        continue;
                    }
                    let packet = match DnsPacketConn::open(
                        address,
                        labels.clone(),
                        *qtype,
                        self.settings.udp_limit,
                        self.settings.parallel_polls,
                        &self.stopped,
                    )
                    .await
                    {
                        Ok(packet) => packet,
                        Err(error) => {
                            last_error = Some(error);
                            continue;
                        }
                    };
                    match Session::connect_client(
                        packet.clone(),
                        address,
                        mtu as u32,
                        HANDSHAKE_TIMEOUT,
                        self.settings.public_key.as_ref(),
                        self.settings.kcp_window,
                    )
                    .await
                    {
                        Ok(session) => {
                            return Ok(LiveSession {
                                session,
                                _packet: packet,
                                lifetime: CancellationToken::new(),
                            });
                        }
                        Err(error) => {
                            packet.stop();
                            last_error = Some(error);
                        }
                    }
                }
            }
        }
        Err(crate::common::errors::Error::Io(last_error.unwrap_or_else(
            || io::Error::new(io::ErrorKind::NotFound, "SlowDNS has no usable resolver"),
        )))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[async_trait::async_trait]
impl crate::transport::internet::ByteStreamCarrier for Client {
    async fn open_stream(&self) -> crate::common::errors::Result<crate::common::net::BoxStream> {
        Ok(Box::pin(Client::open_stream(self).await?))
    }

    fn shutdown(&self) {
        Client::shutdown(self);
    }
}

pub struct SlowDnsStream {
    stream: smux::Stream,
    _session: Arc<LiveSession>,
}

#[cfg(test)]
#[path = "client_interop_test.rs"]
mod interop_test;

impl std::fmt::Debug for SlowDnsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlowDnsStream")
            .field("stream_id", &self.stream.stream_id())
            .finish_non_exhaustive()
    }
}

impl tokio::io::AsyncRead for SlowDnsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl tokio::io::AsyncWrite for SlowDnsStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn resolve_resolver(address: &ResolverAddress, port: u16) -> io::Result<Vec<SocketAddr>> {
    match address {
        ResolverAddress::Ip(ip) => Ok(vec![SocketAddr::new(*ip, port)]),
        ResolverAddress::Domain(domain) => {
            let resolved = tokio::net::lookup_host((domain.as_str(), port)).await?;
            let addresses: Vec<_> = resolved.collect();
            if addresses.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("SlowDNS resolver {domain} resolved to no addresses"),
                ))
            } else {
                Ok(addresses)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_loop(
    socket: Arc<UdpSocket>,
    domain: Vec<Vec<u8>>,
    qtype: u16,
    udp_limit: u16,
    client_id: [u8; 8],
    pending_ids: Arc<Mutex<HashSet<u16>>>,
    outgoing: Arc<AsyncMutex<mpsc::Receiver<Vec<u8>>>>,
    poll: Arc<Notify>,
    cancel: CancellationToken,
    worker: usize,
) {
    let mut encoder = QueryEncoder::new(client_id, &domain);
    // StdRng is Send; ThreadRng held across awaits is not.
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(rand::random());
    let mut next_id = rand::random::<u16>().wrapping_add(worker as u16 * 8192);
    let mut delay = INITIAL_POLL;
    // Stagger workers so parallel polls spread over the interval
    // instead of bursting in lockstep.
    let mut deadline = Instant::now() + INITIAL_POLL * worker as u32 / 4;
    loop {
        // One worker holds the queue lock waiting for data; the rest
        // still wake on poll notifications and their own deadlines.
        let packet = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            mut outgoing = outgoing.lock() => tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                packet = outgoing.recv() => match packet { Some(packet) => Some(packet), None => return },
                _ = poll.notified() => Some(Vec::new()),
                _ = tokio::time::sleep_until(deadline) => None,
            },
            _ = poll.notified() => Some(Vec::new()),
            _ = tokio::time::sleep_until(deadline) => None,
        };
        let (packet, padding) = match packet {
            Some(packet) if packet.is_empty() => {
                delay = INITIAL_POLL;
                (None, 8)
            }
            Some(packet) => {
                delay = INITIAL_POLL;
                (Some(packet), 3)
            }
            None => {
                delay = (delay * 2).min(MAX_POLL);
                (None, 8)
            }
        };
        deadline = Instant::now() + delay;
        // Sequential ids from a random per-worker start: unique via
        // the pending set, no RNG draw per query.
        let mut id = next_id;
        {
            let mut pending = pending_ids.lock().unwrap();
            for _ in 0..u16::MAX {
                if pending.insert(id) {
                    break;
                }
                id = id.wrapping_add(1);
            }
        }
        next_id = id.wrapping_add(1);
        let encoded = encoder
            .encode(
                id,
                qtype,
                packet.as_deref().unwrap_or_default(),
                padding,
                udp_limit,
                &mut rng,
            )
            .map(|query| query.len());
        let sent = match encoded {
            // Send straight from the encoder buffer, no copy.
            Ok(_) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = socket.send(encoder.wire()) => result.is_ok(),
                }
            }
            Err(error) => {
                crate::common::errors::log_debug_fmt(format_args!(
                    "SlowDNS query encoding failed: {error}"
                ));
                pending_ids.lock().unwrap().remove(&id);
                continue;
            }
        };
        if !sent {
            pending_ids.lock().unwrap().remove(&id);
            cancel.cancel();
            return;
        }
    }
}

async fn receive_loop(
    socket: Arc<UdpSocket>,
    domain: Vec<Vec<u8>>,
    qtype: u16,
    pending_ids: Arc<Mutex<HashSet<u16>>>,
    incoming: mpsc::Sender<Vec<u8>>,
    poll: Arc<Notify>,
    cancel: CancellationToken,
) {
    let mut wire = vec![0u8; usize::from(u16::MAX)];
    loop {
        let length = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            result = socket.recv(&mut wire) => match result {
                Ok(length) => length,
                // Windows reports ICMP port-unreachable as WSAECONNRESET
                // on the next recv; that is not a fatal carrier error.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => { cancel.cancel(); return; }
            }
        };
        if length < 2 {
            continue;
        }
        let id = u16::from_be_bytes([wire[0], wire[1]]);
        if !pending_ids.lock().unwrap().remove(&id) {
            continue;
        }
        let Some(packets) = codec::decode_downstream(&wire[..length], qtype, &domain) else {
            continue;
        };
        let had_data = !packets.is_empty();
        for packet in packets {
            if incoming.send(packet).await.is_err() {
                return;
            }
        }
        // One replacement poll per response datagram, not per KCP
        // packet inside it: per-packet notify amplified query rate
        // (and server CPU) by the bundle size.
        if had_data {
            poll.notify_one();
        }
    }
}
