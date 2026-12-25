use crate::common::errors::Result;
use crate::transport::internet::sockopt::SocketOptions;
use std::net::SocketAddr;

#[cfg(target_os = "linux")]
pub fn apply_inbound_socket_options(
    _addr: &SocketAddr,
    socket: &socket2::Socket,
    opts: &SocketOptions,
) -> Result<()> {
    if opts.mark != 0 {
        socket.set_mark(opts.mark)?;
    }
    if socket.r#type()? == socket2::Type::STREAM {
        apply_keepalive(socket, opts)?;
        if let Some(name) = opts
            .tcp_congestion
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            socket.set_tcp_congestion(name.as_bytes())?;
        }
    } else if opts.receive_original_dest_address && socket.r#type()? == socket2::Type::DGRAM {
        // Match Go: try both families, and fail only when both setters fail.
        let v6 = socket.set_recv_orig_dst_v6(true);
        let v4 = socket.set_recv_orig_dst_v4(true);
        if let (Err(error), Err(_)) = (v6, v4) {
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_keepalive(socket: &socket2::Socket, opts: &SocketOptions) -> Result<()> {
    use std::time::Duration;
    if opts.tcp_keep_alive_idle > 0 || opts.tcp_keep_alive_interval > 0 {
        let mut keepalive = socket2::TcpKeepalive::new();
        if opts.tcp_keep_alive_idle > 0 {
            keepalive = keepalive.with_time(Duration::from_secs(opts.tcp_keep_alive_idle as u64));
        }
        if opts.tcp_keep_alive_interval > 0 {
            keepalive =
                keepalive.with_interval(Duration::from_secs(opts.tcp_keep_alive_interval as u64));
        }
        socket.set_tcp_keepalive(&keepalive)?;
    } else if opts.tcp_keep_alive_idle < 0 || opts.tcp_keep_alive_interval < 0 {
        socket.set_keepalive(false)?;
    }
    Ok(())
}

pub(crate) fn apply_accepted_socket_options(
    stream: &tokio::net::TcpStream,
    opts: Option<&SocketOptions>,
) {
    #[cfg(target_os = "linux")]
    if let Some(opts) = opts {
        let socket = socket2::SockRef::from(stream);
        // SockRef dereferences to Socket without taking ownership of the fd.
        if let Err(error) = apply_keepalive(&socket, opts) {
            crate::common::errors::log_info_fmt(format_args!(
                "failed to apply keepalive to accepted connection: {error}"
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (stream, opts);
}

#[cfg(not(target_os = "linux"))]
pub fn apply_inbound_socket_options(
    _addr: &SocketAddr,
    _socket: &socket2::Socket,
    _opts: &SocketOptions,
) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn apply_outbound_socket_options(
    _addr: &SocketAddr,
    socket: &socket2::Socket,
    opts: &SocketOptions,
) -> Result<()> {
    let _ = socket.set_tcp_nodelay(true);
    if opts.mark != 0 {
        let _ = socket.set_mark(opts.mark);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_outbound_socket_options(
    _addr: &SocketAddr,
    _socket: &socket2::Socket,
    _opts: &SocketOptions,
) -> Result<()> {
    Ok(())
}
