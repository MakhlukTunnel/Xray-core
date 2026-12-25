use super::platform::must_bind_socket_on_interface;
use crate::proxy::tun::OutboundInterface;
use socket2::TcpKeepalive;
use std::sync::{Arc, RwLock};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};

pub type AndroidProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

static ANDROID_PROTECT_FN: RwLock<Option<AndroidProtectFn>> = RwLock::new(None);

pub fn register_android_protect_fn(protector: Option<AndroidProtectFn>) {
    if let Ok(mut guard) = ANDROID_PROTECT_FN.write() {
        *guard = protector;
    }
}

/// Host TUN flow admission (Android FFI): called once per TUN
/// flow with (flow id, IP protocol 6/17, source, destination)
/// before dispatch. `Ok(false)` denies the flow; `Err(())` is
/// an unavailable/exceptional callback and denies too (the
/// fail-open policy covers only a callback that does not
/// answer within `timeout_ms`).
pub type TunAdmissionFn =
    Arc<dyn Fn(i64, i32, SocketAddr, SocketAddr) -> Result<bool, ()> + Send + Sync>;

#[derive(Clone)]
pub struct TunAdmission {
    pub callback: TunAdmissionFn,
    pub timeout_ms: u32,
    pub fail_open: bool,
}

static TUN_ADMISSION: RwLock<Option<TunAdmission>> = RwLock::new(None);

pub fn register_tun_admission(admission: Option<TunAdmission>) {
    if let Ok(mut guard) = TUN_ADMISSION.write() {
        *guard = admission;
    }
}

pub fn tun_admission() -> Option<TunAdmission> {
    TUN_ADMISSION.read().ok().and_then(|guard| guard.clone())
}

pub fn protect_android_socket(fd: i32) -> bool {
    if let Ok(guard) = ANDROID_PROTECT_FN.read()
        && let Some(ref f) = *guard
    {
        return f(fd);
    }
    true
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(1));
    #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
    let ka = ka.with_retries(3);
    socket2::SockRef::from(s).set_tcp_keepalive(&ka)?;
    s.set_nodelay(true)
}

pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
) -> std::io::Result<TcpStream> {
    let family = if endpoint.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(family, socket2::Type::STREAM, None)?;
    crate::common::errors::log_debug_fmt(format_args!("created tcp socket for {}", endpoint));
    #[cfg(target_os = "android")]
    if !endpoint.ip().is_loopback() {
        use std::os::fd::AsRawFd;
        protect_android_socket(socket.as_raw_fd());
    }
    if !cfg!(target_os = "android")
        && !endpoint.ip().is_loopback()
        && let Some(iface) = iface
    {
        must_bind_socket_on_interface(&socket, iface, family)?;
        crate::common::errors::log_debug_fmt(format_args!(
            "tcp socket bound to interface: {socket:?}"
        ));
    }
    socket.set_keepalive(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;
    timeout(
        Duration::from_secs(10),
        TcpSocket::from_std_stream(socket.into()).connect(endpoint),
    )
    .await?
}

pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    let (socket, family) = match (family_hint, src, iface) {
        (Some(hint), ..) => {
            let d = socket2::Domain::for_address(hint);
            (socket2::Socket::new(d, socket2::Type::DGRAM, None)?, d)
        }
        (None, Some(src), _) if src.is_ipv6() => (
            try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
            socket2::Domain::IPV6,
        ),
        (None, _, Some(iface)) if iface.addr_v6.is_some() => (
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV6,
        ),
        _ => (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV4,
        ),
    };
    crate::common::errors::log_debug("created udp socket");
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        protect_android_socket(socket.as_raw_fd());
    }
    if !cfg!(target_os = "android") {
        let dst_is_loopback = family_hint.is_some_and(|a| a.ip().is_loopback());
        match (src, iface) {
            (_, Some(iface)) if !dst_is_loopback => {
                must_bind_socket_on_interface(&socket, iface, family).inspect_err(|x| {
                    crate::common::errors::log_error_fmt(format_args!(
                        "failed to bind socket to interface: {}",
                        x
                    ));
                })?;
                #[cfg(target_os = "windows")]
                if let Some(addr) = src {
                    socket.bind(&socket2::SockAddr::from(addr))?;
                }
                crate::common::errors::log_debug_fmt(format_args!(
                    "udp socket bound: {socket:?} iface={iface:?}"
                ));
            }
            (Some(src), _) => {
                socket.bind(&src.into())?;
                crate::common::errors::log_debug_fmt(format_args!(
                    "udp socket bound: {socket:?} src={src:?}"
                ));
            }
            (None, _) => {
                #[cfg(target_os = "windows")]
                {
                    let bind_addr: SocketAddr = if family == socket2::Domain::IPV6 {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    }
                    .parse()
                    .unwrap();
                    socket.bind(&socket2::SockAddr::from(bind_addr))?;
                    crate::common::errors::log_debug_fmt(format_args!(
                        "udp socket bound to default address on Windows: {socket:?} addr={bind_addr:?}"
                    ));
                }
                #[cfg(not(target_os = "windows"))]
                crate::common::errors::log_debug_fmt(format_args!(
                    "udp socket not bound to any specific address: {socket:?}"
                ));
            }
        }
    }
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    socket_type: socket2::Type,
) -> std::io::Result<(socket2::Socket, socket2::Domain)> {
    let domain = socket2::Domain::for_address(addr);
    let socket = socket2::Socket::new(domain, socket_type, None)?;
    if domain == socket2::Domain::IPV6 {
        let _ = socket.set_only_v6(false);
    }
    Ok((socket, domain))
}
