use crate::common::errors::{Error, Result};
use crate::common::net::{Address, BoxStream, Destination, Network};
use crate::transport::internet::sockopt::SocketOptions;
use async_trait::async_trait;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::RwLock;

pub type ControllerFunc = Arc<dyn Fn(&str, &str) -> Result<()> + Send + Sync>;

/// Like internet.RegisterDialerController, provide access to the socket
/// before binding or connecting it, including the sockets used by localdns.
pub type DialerController = Arc<dyn Fn(&str, &str, &socket2::Socket) -> Result<()> + Send + Sync>;
static CONTROLLERS: std::sync::RwLock<Vec<DialerController>> = std::sync::RwLock::new(Vec::new());

pub fn register_dialer_controller(controller: DialerController) {
    CONTROLLERS.write().unwrap().push(controller);
}

tokio::task_local! {
    /// Go `session.Outbound.Gateway`: the sendThrough source address
    /// for the outbound currently dialing. Set by the outbound
    /// wrapper around connect/connect_packet; every system socket
    /// created underneath (TCP, UDP, QUIC, KCP) binds it, exactly
    /// where Go's DialSystem reads `ob.Gateway`. Absent when the
    /// outbound has no sendThrough or dials through dialerProxy
    /// (Go SetOutboundGateway/DialSystem both skip then).
    static OUTBOUND_GATEWAY: Option<IpAddr>;
}

/// Run `future` with the outbound gateway installed.
pub async fn with_outbound_gateway<F: std::future::Future>(
    gateway: Option<IpAddr>,
    future: F,
) -> F::Output {
    OUTBOUND_GATEWAY.scope(gateway, future).await
}

/// The sendThrough source for sockets dialed in this task, if any.
pub fn outbound_gateway() -> Option<IpAddr> {
    OUTBOUND_GATEWAY.try_with(|gateway| *gateway).ok().flatten()
}

/// Bind address for a client UDP socket toward `remote`: the
/// gateway when sendThrough is active, else the family wildcard.
pub fn gateway_bind_addr(remote: SocketAddr) -> SocketAddr {
    match outbound_gateway() {
        Some(ip) => SocketAddr::new(ip, 0),
        None if remote.is_ipv6() => SocketAddr::from(([0; 16], 0)),
        None => SocketAddr::from(([0; 4], 0)),
    }
}

/// Go outbound `ParseRandomIP`: a uniform random address inside
/// `addr/prefix` (the whole subnet, network/broadcast included).
/// An unparseable prefix is a config-time impossibility in Go
/// (ParseCIDR error ignored, nil ipnet panics); here it yields the
/// base address instead of panicking.
pub fn parse_random_ip(addr: IpAddr, prefix: &str) -> IpAddr {
    let Ok(prefix) = prefix.parse::<u32>() else {
        return addr;
    };
    match addr {
        IpAddr::V4(ip) => {
            if prefix > 32 {
                return addr;
            }
            let host_bits = 32 - prefix;
            let network = u32::from(ip)
                & if prefix == 0 {
                    0
                } else {
                    u32::MAX << host_bits
                };
            let offset = if host_bits == 0 {
                0
            } else {
                rand::random::<u32>() & (u32::MAX >> prefix)
            };
            IpAddr::V4((network | offset).into())
        }
        IpAddr::V6(ip) => {
            if prefix > 128 {
                return addr;
            }
            let host_bits = 128 - prefix;
            let network = u128::from(ip)
                & if prefix == 0 {
                    0
                } else {
                    u128::MAX << host_bits
                };
            let offset = if host_bits == 0 {
                0
            } else {
                rand::random::<u128>() & (u128::MAX >> prefix)
            };
            IpAddr::V6((network | offset).into())
        }
    }
}

/// Android VpnService.protect hook for outbound sockets that
/// bypass the system dialer (QUIC/UDP carriers, SlowDNS, DNS).
/// The protector itself is registered through
/// `proxy::tun::socket_helpers::register_android_protect_fn`
/// by the embedder; with none registered this is a no-op.
/// A protector returning false fails the dial instead of
/// silently routing the socket back into the TUN.
pub fn protect_outbound_socket(fd: i32) -> Result<()> {
    if crate::proxy::tun::socket_helpers::protect_android_socket(fd) {
        Ok(())
    } else {
        Err(new_bind_error(Error::Other(
            "VpnService.protect returned false".into(),
        )))
    }
}

/// Protect a bound outbound UDP socket (QUIC carriers,
/// SlowDNS, finalmask) before it sends anything.
pub(crate) fn protect_udp_socket(socket: &UdpSocket) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        protect_outbound_socket(socket.as_raw_fd())?;
    }
    #[cfg(not(unix))]
    let _ = socket;
    Ok(())
}

pub(crate) fn dialer_controllers() -> Vec<DialerController> {
    CONTROLLERS.read().unwrap().clone()
}

/// Apply the registered dialer controllers to a socket created
/// outside the system dialer (freedom UDP), like Go dialing UDP
/// through `internet.DialSystem` so the TUN outbound-interface
/// controller binds it to the physical interface.
pub fn apply_dialer_controllers(
    socket: &socket2::Socket,
    network: &str,
    target: SocketAddr,
) -> Result<()> {
    apply_controllers(socket, network, target, &dialer_controllers(), &[])
}

pub(crate) fn canonical_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(addr) if addr.ip().to_ipv4_mapped().is_some() => {
            SocketAddr::new(address.ip().to_canonical(), address.port())
        }
        _ => address,
    }
}

pub(crate) fn controlled_socket(
    addr: SocketAddr,
    tcp: bool,
) -> io::Result<(socket2::Socket, &'static str)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let v4 = addr.ip().to_canonical().is_ipv4();
    let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
    let (kind, protocol, network) = if tcp {
        (
            Type::STREAM,
            Protocol::TCP,
            if v4 { "tcp4" } else { "tcp6" },
        )
    } else {
        (Type::DGRAM, Protocol::UDP, if v4 { "udp4" } else { "udp6" })
    };
    let socket = Socket::new(domain, kind, Some(protocol))?;
    socket.set_nonblocking(true)?;
    Ok((socket, network))
}

fn prepare_socket(
    target: SocketAddr,
    tcp: bool,
    controllers: &[DialerController],
    local: &[ControllerFunc],
) -> Result<socket2::Socket> {
    let (socket, network) = controlled_socket(target, tcp)?;
    apply_controllers(&socket, network, target, controllers, local)?;
    Ok(socket)
}

fn apply_controllers(
    socket: &socket2::Socket,
    network: &str,
    target: SocketAddr,
    controllers: &[DialerController],
    local: &[ControllerFunc],
) -> Result<()> {
    let address = target.to_string();
    // Android: keep outbound sockets out of the TUN capture.
    #[cfg(unix)]
    if !target.ip().is_loopback() {
        use std::os::fd::AsRawFd;
        protect_outbound_socket(socket.as_raw_fd())?;
    }
    let failure = |e: Error| e.context("transport/internet: failed to apply external controller");
    for ctl in controllers {
        ctl(network, &address, socket).map_err(failure)?;
    }
    for ctl in local {
        ctl(network, &address).map_err(failure)?;
    }
    Ok(())
}

/// Go `internet.NewBindError`: dial should fail on bind errors, and a
/// controller returns this to indicate one. The marker rides in
/// `Error::SocketOp`, whose display is Go's `BindError.Error()` text.
pub fn new_bind_error(err: Error) -> Error {
    Error::SocketOp {
        message: format!("failed to bind to interface: {err}"),
        source: Arc::new(err),
    }
}

/// Go `errors.As(err, &bindErr)`: find a bind error through context
/// wrappers, as the dialer controller wrapping produces.
pub fn is_bind_error(err: &Error) -> bool {
    match err {
        Error::SocketOp { message, .. } => message.starts_with("failed to bind to interface: "),
        Error::Context(context) => is_bind_error(&context.inner),
        _ => false,
    }
}

/// The socket kinds a UDP dial can attempt, in Go's terms: a dual-stack
/// socket first on Windows, then a socket of the destination's version
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpBindKind {
    Dual,
    Udp4,
    Udp6,
}

impl UdpBindKind {
    #[cfg(test)]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
        }
    }
    /// Network name a dialer controller sees: Go's dual-stack socket is
    /// an IPv6 socket with `IPV6_V6ONLY` off, reported as `udp6`.
    pub(crate) fn network(self) -> &'static str {
        match self {
            Self::Dual | Self::Udp6 => "udp6",
            Self::Udp4 => "udp4",
        }
    }
    pub(crate) fn family(dest: IpAddr) -> Self {
        if dest.to_canonical().is_ipv4() {
            Self::Udp4
        } else {
            Self::Udp6
        }
    }
}

/// Go `DefaultSystemDialer.Dial` UDP bind fallback: on Windows a
/// dual-stack attempt that fails with a bind error (the interface
/// cannot bind both families) retries once with a socket of the
/// destination's version only; every other failure is final. The
/// decision is platform-independent so it is tested on any target; the
/// caller selects `Dual` as the first attempt only on Windows.
pub(crate) fn dial_udp_with_bind_fallback<T>(
    is_windows: bool,
    dest: IpAddr,
    first: UdpBindKind,
    mut attempt: impl FnMut(UdpBindKind) -> Result<T>,
) -> Result<T> {
    match attempt(first) {
        Err(err) if is_windows && first == UdpBindKind::Dual && is_bind_error(&err) => {
            attempt(UdpBindKind::family(dest))
        }
        result => result,
    }
}

fn prepare_udp_socket(
    kind: UdpBindKind,
    target: SocketAddr,
    source: Option<IpAddr>,
    controllers: &[DialerController],
    local: &[ControllerFunc],
) -> Result<socket2::Socket> {
    let socket = match kind {
        UdpBindKind::Dual => {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            socket.set_nonblocking(true)?;
            socket.set_only_v6(false)?;
            socket
        }
        UdpBindKind::Udp4 | UdpBindKind::Udp6 => controlled_socket(target, false)?.0,
    };
    apply_controllers(&socket, kind.network(), target, controllers, local)?;
    let bind = match source {
        Some(ip) => SocketAddr::new(ip, 0),
        None if kind == UdpBindKind::Udp4 => SocketAddr::from(([0; 4], 0)),
        None => SocketAddr::from(([0; 16], 0)),
    };
    socket.bind(&bind.into())?;
    Ok(socket)
}

async fn connect_socket(socket: socket2::Socket, target: SocketAddr) -> Result<TcpStream> {
    socket.set_nodelay(true)?;
    let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    let stream = tokio::time::timeout(std::time::Duration::from_secs(16), socket.connect(target))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok(stream)
}

#[async_trait]
pub trait SystemDialerTrait: Send + Sync {
    async fn dial(
        &self,
        src: Option<&Address>,
        dest: &Destination,
        sockopt: Option<&SocketOptions>,
    ) -> Result<BoxStream>;
    fn dest_ip_address(&self) -> Option<IpAddr>;
}

pub struct PacketConnWrapper {
    pub socket: Arc<UdpSocket>,
    pub dest: SocketAddr,
}

impl PacketConnWrapper {
    pub fn new(socket: UdpSocket, dest: SocketAddr) -> Self {
        Self {
            socket: Arc::new(socket),
            dest,
        }
    }
    pub fn remote_addr(&self) -> SocketAddr {
        self.dest
    }
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }
}

impl AsyncRead for PacketConnWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.socket.poll_recv_from(cx, buf).map(|res| match res {
            Ok(_addr) => Ok(()),
            Err(e) => Err(e),
        })
    }
}

impl AsyncWrite for PacketConnWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_send_to(cx, buf, self.dest)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct DefaultSystemDialer {
    controllers: RwLock<Vec<ControllerFunc>>,
}

impl DefaultSystemDialer {
    pub fn new() -> Self {
        Self {
            controllers: RwLock::new(Vec::new()),
        }
    }
    pub async fn add_controller(&self, ctl: ControllerFunc) {
        let mut list = self.controllers.write().await;
        list.push(ctl);
    }
}

impl Default for DefaultSystemDialer {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SystemDialerTrait for DefaultSystemDialer {
    async fn dial(
        &self,
        src: Option<&Address>,
        dest: &Destination,
        _sockopt: Option<&SocketOptions>,
    ) -> Result<BoxStream> {
        crate::common::errors::log_debug(format!("dialing to {}", dest.go_string()));
        let addr_str = match &dest.address {
            Address::Ipv6(ip) => format!("[{}]:{}", ip, dest.port),
            _ => format!("{}:{}", dest.address, dest.port),
        };
        let target_addr = tokio::net::lookup_host(&addr_str)
            .await?
            .next()
            .ok_or_else(|| Error::NotFound(format!("Failed to resolve {}", addr_str)))?;
        let controllers = dialer_controllers();
        let local = self.controllers.read().await.clone();
        // Go DialSystem: src is the outbound gateway unless
        // dialerProxy is set (the wrapper leaves it unset then).
        let source = src
            .and_then(Address::as_ip)
            .or_else(outbound_gateway)
            .map(|ip| ip.to_canonical())
            .filter(|ip| !ip.is_unspecified());
        if !controllers.is_empty() || !local.is_empty() || source.is_some() {
            let target = canonical_addr(target_addr);
            if dest.network == Network::Tcp {
                let socket = prepare_socket(target, true, &controllers, &local)?;
                if let Some(ip) = source {
                    socket.bind(&SocketAddr::new(ip, 0).into())?;
                }
                return Ok(Box::pin(connect_socket(socket, target).await?));
            }
            // Go keeps dual-stack UDP on Windows when possible and
            // falls back to the destination's family on a bind error.
            // A pinned source address keeps its own family socket.
            let first = if cfg!(target_os = "windows") && source.is_none() {
                UdpBindKind::Dual
            } else {
                UdpBindKind::family(target.ip())
            };
            let socket = dial_udp_with_bind_fallback(
                cfg!(target_os = "windows"),
                target.ip(),
                first,
                |kind| prepare_udp_socket(kind, target, source, &controllers, &local),
            )?;
            let socket = UdpSocket::from_std(socket.into())?;
            return Ok(Box::pin(PacketConnWrapper::new(socket, target)));
        }
        if dest.network == Network::Udp {
            #[cfg(any(target_os = "windows", target_os = "android"))]
            let socket = {
                let iface = crate::proxy::tun::DEFAULT_OUTBOUND_INTERFACE.read().await;
                crate::proxy::tun::socket_helpers::new_udp_socket(
                    None,
                    iface.as_ref(),
                    Some(target_addr),
                )
                .await?
            };
            #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
            let socket = UdpSocket::bind(if target_addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            return Ok(Box::pin(PacketConnWrapper::new(socket, target_addr)));
        }
        crate::app::pingora_bridge::PingoraCoreConnector::dial_tcp(target_addr).await
    }
    fn dest_ip_address(&self) -> Option<IpAddr> {
        None
    }
}

pub struct SystemDialer;

impl SystemDialer {
    pub async fn dial_tcp(dest: &Destination) -> Result<TcpStream> {
        let addr_str = match &dest.address {
            Address::Ipv6(ip) => format!("[{}]:{}", ip, dest.port),
            _ => format!("{}:{}", dest.address, dest.port),
        };
        let addrs = tokio::net::lookup_host(&addr_str).await?;
        let mut last_err = None;
        for addr in addrs {
            match Self::dial_addr(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Failed to resolve or connect to {}", addr_str),
            ))
        }))
    }
    pub async fn dial_addr(addr: SocketAddr) -> Result<TcpStream> {
        let controllers = dialer_controllers();
        let gateway = outbound_gateway();
        if !controllers.is_empty() || gateway.is_some() {
            let target = canonical_addr(addr);
            let socket = prepare_socket(target, true, &controllers, &[])?;
            if let Some(ip) = gateway {
                socket.bind(&SocketAddr::new(ip.to_canonical(), 0).into())?;
            }
            return connect_socket(socket, target).await;
        }
        #[cfg(any(target_os = "windows", target_os = "android"))]
        let stream = {
            let iface = crate::proxy::tun::DEFAULT_OUTBOUND_INTERFACE.read().await;
            crate::proxy::tun::socket_helpers::new_tcp_stream(addr, iface.as_ref()).await?
        };
        #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
    pub async fn dial(
        src: Option<&Address>,
        dest: &Destination,
        sockopt: Option<&SocketOptions>,
    ) -> Result<BoxStream> {
        let dialer = DefaultSystemDialer::new();
        dialer.dial(src, dest, sockopt).await
    }
}
