use packet::{NetworkPacket, NetworkTuple, TransportHeader};
use std::collections::HashMap;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    select,
    sync::mpsc::{self, Receiver, Sender},
    task::JoinHandle,
};

/// TCP packets get backpressure at bounded queues; UDP drops.
pub(crate) fn is_tcp_packet(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(9) == Some(&6),
        Some(6) => packet.get(6) == Some(&6),
        _ => false,
    }
}

pub(crate) type PacketSender = Sender<NetworkPacket>;
pub(crate) type PacketReceiver = Receiver<NetworkPacket>;
/// Bounded queues everywhere: a flooded session/device drops packets
/// (TCP retransmits, UDP is lossy) instead of growing RAM unbounded.
/// The device loop only ever `try_send`s, so it cannot deadlock.
pub(crate) const SESSION_QUEUE: usize = 256;
pub(crate) const UP_QUEUE: usize = 1024;
pub(crate) const ACCEPT_QUEUE: usize = 128;
pub(crate) const DEVICE_QUEUE: usize = 512;
pub(crate) type SessionCollection = HashMap<NetworkTuple, PacketSender>;

mod error;
pub(crate) mod headers;
pub(crate) mod packet;
mod stream;

pub use self::error::{IpStackError, Result};
pub use self::headers::IpNumber;
pub use self::stream::{
    IpStackStream, IpStackTcpStream, IpStackUdpStream, IpStackUnknownTransport,
};
pub use self::stream::{TcpConfig, TcpOptions};

#[cfg(unix)]
const TTL: u8 = 64;

#[cfg(windows)]
const TTL: u8 = 128;

#[cfg(unix)]
const TUN_FLAGS: [u8; 2] = [0x00, 0x00];

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "espidf"
))]
const TUN_PROTO_IP6: [u8; 2] = [0x86, 0xdd];
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "espidf"
))]
const TUN_PROTO_IP4: [u8; 2] = [0x08, 0x00];

#[cfg(any(target_os = "macos", target_os = "ios"))]
const TUN_PROTO_IP6: [u8; 2] = [0x00, 0x0A];
#[cfg(any(target_os = "macos", target_os = "ios"))]
const TUN_PROTO_IP4: [u8; 2] = [0x00, 0x02];

const MIN_MTU: u16 = 1280;

#[non_exhaustive]
pub struct IpStackConfig {
    pub mtu: u16,
    pub packet_information: bool,
    pub tcp_config: Arc<TcpConfig>,
    pub udp_timeout: Duration,
    /// Client stacks (MASQUE outbound) do not accept inbound flows;
    /// unsolicited packets are refused/dropped like a netstack with
    /// no listeners.
    pub accept_enabled: bool,
}

impl Default for IpStackConfig {
    fn default() -> Self {
        IpStackConfig {
            mtu: MIN_MTU,
            packet_information: false,
            tcp_config: Arc::new(TcpConfig::default()),
            udp_timeout: Duration::from_secs(30),
            accept_enabled: true,
        }
    }
}

impl IpStackConfig {
    pub fn with_tcp_config(&mut self, config: TcpConfig) -> &mut Self {
        self.tcp_config = Arc::new(config);
        self
    }

    pub fn udp_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.udp_timeout = timeout;
        self
    }

    pub fn mtu(&mut self, mtu: u16) -> Result<&mut Self, IpStackError> {
        if mtu < MIN_MTU {
            return Err(IpStackError::InvalidMtuSize(mtu));
        }
        self.mtu = mtu;
        Ok(self)
    }

    pub fn mtu_unchecked(&mut self, mtu: u16) -> &mut Self {
        self.mtu = mtu;
        self
    }

    pub fn packet_information(&mut self, packet_information: bool) -> &mut Self {
        self.packet_information = packet_information;
        self
    }
}

pub struct IpStack {
    accept_receiver: tokio::sync::Mutex<Receiver<IpStackStream>>,
    cmd_sender: Sender<DialCommand>,
    handle: JoinHandle<Result<()>>,
}

struct DialCommand {
    tcp: bool,
    remote: std::net::SocketAddr,
    local: std::net::SocketAddr,
    reply: tokio::sync::oneshot::Sender<
        std::io::Result<(
            IpStackStream,
            Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>>,
        )>,
    >,
}

/// Packet-oriented device for user-space stacks over a tunnel
/// (MASQUE): whole IP packets in both directions, one per read.
pub struct PacketDevice {
    inbound: Receiver<Vec<u8>>,
    outbound: Sender<Vec<u8>>,
    pending: Option<Vec<u8>>,
}

/// Handle to feed packets into / receive packets from a
/// [`PacketDevice`]-backed stack.
pub struct PacketDeviceHandle {
    pub inject: Sender<Vec<u8>>,
    pub packets: Receiver<Vec<u8>>,
}

impl tokio::io::AsyncRead for PacketDevice {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pending.is_none() {
            match self.inbound.poll_recv(cx) {
                std::task::Poll::Ready(Some(packet)) => self.pending = Some(packet),
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let packet = self.pending.take().unwrap();
        let n = packet.len().min(buf.remaining());
        buf.put_slice(&packet[..n]);
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for PacketDevice {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Full device queue drops the packet (like a NIC ring);
        // never Pending here, which would stall the stack loop.
        match self.outbound.try_send(buf.to_vec()) {
            Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Full(_)) => std::task::Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
            }
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl IpStack {
    pub fn new<Device>(config: IpStackConfig, device: Device) -> IpStack
    where
        Device: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_sender, accept_receiver) = mpsc::channel::<IpStackStream>(ACCEPT_QUEUE);
        let (cmd_sender, cmd_receiver) = mpsc::channel::<DialCommand>(64);
        IpStack {
            accept_receiver: tokio::sync::Mutex::new(accept_receiver),
            cmd_sender,
            handle: run(config, device, accept_sender, cmd_receiver),
        }
    }

    /// Stack over an in-memory packet device (tunnel glue).
    pub fn new_packet_device(config: IpStackConfig) -> (IpStack, PacketDeviceHandle) {
        let (inject, inbound) = mpsc::channel::<Vec<u8>>(DEVICE_QUEUE);
        let (outbound, packets) = mpsc::channel::<Vec<u8>>(DEVICE_QUEUE);
        let device = PacketDevice {
            inbound,
            outbound,
            pending: None,
        };
        (
            IpStack::new(config, device),
            PacketDeviceHandle { inject, packets },
        )
    }

    async fn dial(
        &self,
        tcp: bool,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    ) -> std::io::Result<(
        IpStackStream,
        Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>>,
    )> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.cmd_sender
            .send(DialCommand {
                tcp,
                remote,
                local,
                reply,
            })
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        rx.await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?
    }

    /// Active-open TCP from `local` (assigned tunnel address) to
    /// `remote`; resolves after the handshake, like Go netstack Dial.
    pub async fn dial_tcp(
        &self,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    ) -> std::io::Result<IpStackTcpStream> {
        let (stream, established) = self.dial(true, local, remote).await?;
        let IpStackStream::Tcp(stream) = stream else {
            unreachable!()
        };
        if let Some(established) = established {
            established
                .await
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))??;
        }
        Ok(stream)
    }

    /// Connected UDP from `local` to `remote` (netstack DialUDP).
    pub async fn dial_udp(
        &self,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    ) -> std::io::Result<IpStackUdpStream> {
        let (stream, _) = self.dial(false, local, remote).await?;
        let IpStackStream::Udp(stream) = stream else {
            unreachable!()
        };
        Ok(stream)
    }

    pub async fn accept(&self) -> Result<IpStackStream, IpStackError> {
        self.accept_receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(IpStackError::AcceptError)
    }
}

impl Drop for IpStack {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn run<Device: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    config: IpStackConfig,
    mut device: Device,
    accept_sender: Sender<IpStackStream>,
    mut cmd_receiver: Receiver<DialCommand>,
) -> JoinHandle<Result<()>> {
    let mut sessions: SessionCollection = HashMap::new();
    let (session_remove_tx, mut session_remove_rx) = mpsc::channel::<NetworkTuple>(1024);
    let pi = config.packet_information;
    let offset = if pi && cfg!(unix) { 4 } else { 0 };
    let mut buffer = vec![0_u8; config.mtu as usize + offset];
    let (up_pkt_sender, mut up_pkt_receiver) = mpsc::channel::<NetworkPacket>(UP_QUEUE);

    tokio::spawn(async move {
        loop {
            select! {
                Ok(n) = device.read(&mut buffer) => {
                    if let Err(e) = process_device_read(&buffer[offset..n], &mut sessions, &session_remove_tx, &up_pkt_sender, &config, &accept_sender).await {
                        let io_err: std::io::Error = e.into();
                        if io_err.kind() == std::io::ErrorKind::ConnectionRefused {
                            tracing::trace!("Received junk data: {io_err}");
                        } else {
                            tracing::warn!("process_device_read error: {io_err}");
                        }
                    }
                }
                Some(network_tuple) = session_remove_rx.recv() => {
                    sessions.remove(&network_tuple);
                    tracing::debug!("session destroyed: {network_tuple}");
                }
                Some(packet) = up_pkt_receiver.recv() => {
                    process_upstream_recv(packet, &mut device, #[cfg(unix)]pi).await?;
                }
                Some(cmd) = cmd_receiver.recv() => {
                    handle_dial(cmd, &mut sessions, &session_remove_tx, &up_pkt_sender, &config);
                }
            }
        }
    })
}

fn handle_dial(
    cmd: DialCommand,
    sessions: &mut SessionCollection,
    session_remove_tx: &Sender<NetworkTuple>,
    up_pkt_sender: &PacketSender,
    config: &IpStackConfig,
) {
    // Session key is the incoming tuple: remote -> local.
    let tuple = NetworkTuple::new(cmd.remote, cmd.local, cmd.tcp);
    if sessions.contains_key(&tuple) {
        let _ = cmd.reply.send(Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "tuple already in use",
        )));
        return;
    }
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (stream, established) = if cmd.tcp {
        let (stream, established) = IpStackTcpStream::connect(
            cmd.remote,
            cmd.local,
            up_pkt_sender.clone(),
            config.mtu,
            Some(tx),
            config.tcp_config.clone(),
        );
        (IpStackStream::Tcp(stream), Some(established))
    } else {
        // Same orientation as the passive side: src = remote,
        // dst = local, so writes emit local -> remote. No first
        // payload on a dialed socket.
        let mut stream = IpStackUdpStream::new(
            cmd.remote,
            cmd.local,
            Vec::new(),
            up_pkt_sender.clone(),
            config.mtu,
            config.udp_timeout,
            Some(tx),
        );
        stream.clear_first_payload();
        (IpStackStream::Udp(stream), None)
    };
    let session_remove_tx = session_remove_tx.clone();
    tokio::spawn(async move {
        rx.await.ok();
        let _ = session_remove_tx.send(tuple).await;
    });
    match stream.stream_sender() {
        Ok(sender) => {
            sessions.insert(tuple, sender);
            let _ = cmd.reply.send(Ok((stream, established)));
        }
        Err(error) => {
            let _ = cmd.reply.send(Err(error));
        }
    }
}

async fn process_device_read(
    data: &[u8],
    sessions: &mut SessionCollection,
    session_remove_tx: &Sender<NetworkTuple>,
    up_pkt_sender: &PacketSender,
    config: &IpStackConfig,
    accept_sender: &Sender<IpStackStream>,
) -> Result<()> {
    let Ok(packet) = NetworkPacket::parse(data) else {
        if config.accept_enabled {
            let stream = IpStackStream::UnknownNetwork(data.to_owned());
            let _ = accept_sender.try_send(stream);
        }
        return Ok(());
    };

    if let TransportHeader::Unknown = packet.transport_header() {
        if !config.accept_enabled {
            return Ok(());
        }
        let stream = IpStackStream::UnknownTransport(IpStackUnknownTransport::new(
            packet.src_addr().ip(),
            packet.dst_addr().ip(),
            packet.payload.unwrap_or_default(),
            &packet.ip,
            config.mtu,
            up_pkt_sender.clone(),
        ));
        let _ = accept_sender.try_send(stream);
        return Ok(());
    }

    let network_tuple = packet.network_tuple();
    match sessions.entry(network_tuple) {
        std::collections::hash_map::Entry::Occupied(entry) => {
            let len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
            tracing::trace!("packet sent to stream: {network_tuple} len {len}");
            match entry.get().try_send(packet) {
                Ok(()) => {}
                // Session queue full: drop (TCP retransmits).
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(std::io::Error::other("session closed").into());
                }
            }
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            if !config.accept_enabled {
                // No listeners on a client stack: refuse TCP like a
                // netstack would, drop the rest.
                if let TransportHeader::Tcp(h) = packet.transport_header()
                    && !h.rst
                {
                    let _ = crate::proxy::tun::ipstack::stream::tcp::write_packet_to_device(
                        up_pkt_sender,
                        network_tuple,
                        &crate::proxy::tun::ipstack::stream::tcb::Tcb::new(
                            (h.sequence_number).into(),
                            config.mtu,
                            config.tcp_config.max_unacked_bytes,
                            config.tcp_config.read_buffer_size,
                            config.tcp_config.max_count_for_dup_ack,
                            config.tcp_config.rto,
                            config.tcp_config.max_retransmit_count,
                        ),
                        None,
                        crate::proxy::tun::ipstack::packet::tcp_flags::ACK
                            | crate::proxy::tun::ipstack::packet::tcp_flags::RST,
                        None,
                        None,
                    );
                }
                return Ok(());
            }
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let ip_stack_stream = create_stream(packet, config, up_pkt_sender.clone(), Some(tx))?;
            let session_remove_tx = session_remove_tx.clone();
            tokio::spawn(async move {
                rx.await.ok();
                if let Err(e) = session_remove_tx.send(network_tuple).await {
                    tracing::error!("Failed to send session removal for {network_tuple}: {e}");
                }
            });
            let packet_sender = ip_stack_stream.stream_sender()?;
            // Accept queue full: drop the new session rather than
            // queueing streams unbounded; peer retransmits.
            if accept_sender.try_send(ip_stack_stream).is_ok() {
                entry.insert(packet_sender);
            }
            tracing::debug!("session created: {network_tuple}");
        }
    }
    Ok(())
}

fn create_stream(
    packet: NetworkPacket,
    cfg: &IpStackConfig,
    up_pkt_sender: PacketSender,
    msgr: Option<::tokio::sync::oneshot::Sender<()>>,
) -> Result<IpStackStream> {
    let src_addr = packet.src_addr();
    let dst_addr = packet.dst_addr();
    match packet.transport_header() {
        TransportHeader::Tcp(h) => {
            let stream = IpStackTcpStream::new(
                src_addr,
                dst_addr,
                h.clone(),
                up_pkt_sender,
                cfg.mtu,
                msgr,
                cfg.tcp_config.clone(),
            )?;
            Ok(IpStackStream::Tcp(stream))
        }
        TransportHeader::Udp(_) => {
            let payload = packet.payload.unwrap_or_default();
            let stream = IpStackUdpStream::new(
                src_addr,
                dst_addr,
                payload,
                up_pkt_sender,
                cfg.mtu,
                cfg.udp_timeout,
                msgr,
            );
            Ok(IpStackStream::Udp(stream))
        }
        TransportHeader::Unknown => Err(IpStackError::UnsupportedTransportProtocol),
    }
}

async fn process_upstream_recv<Device: AsyncWrite + Unpin + 'static>(
    up_packet: NetworkPacket,
    device: &mut Device,
    #[cfg(unix)] packet_information: bool,
) -> Result<()> {
    #[allow(unused_mut)]
    let Ok(mut packet_bytes) = up_packet.to_bytes() else {
        tracing::warn!("to_bytes error");
        return Ok(());
    };
    #[cfg(unix)]
    if packet_information {
        let proto = if up_packet.src_addr().is_ipv4() {
            TUN_PROTO_IP4
        } else {
            TUN_PROTO_IP6
        };
        packet_bytes.reserve(4);
        let old_len = packet_bytes.len();
        packet_bytes.resize(old_len + 4, 0);
        packet_bytes.copy_within(0..old_len, 4);
        packet_bytes[..2].copy_from_slice(&TUN_FLAGS);
        packet_bytes[2..4].copy_from_slice(&proto);
    }
    device.write_all(&packet_bytes).await?;

    Ok(())
}
