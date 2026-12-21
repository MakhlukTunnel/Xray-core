use super::system_dialer::ControllerFunc;
use crate::common::errors::{Error, Result};
use crate::transport::internet::filelocker::FileLocker;
use crate::transport::internet::sockopt::SocketOptions;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::RwLock;

// net.ListenConfig wraps socket errors in net.OpError and os.SyscallError.
// Keep the original errno available even when formatting a CLI diagnostic.
fn listen_error(
    network: &str,
    address: SocketAddr,
    operation: &str,
    error: std::io::Error,
) -> Error {
    let description = error.to_string();
    let reason = description
        .split(" (os error ")
        .next()
        .unwrap()
        .to_ascii_lowercase();
    Error::SocketOp {
        message: format!("listen {network} {address}: {operation}: {reason}"),
        source: Arc::new(Error::Io(error)),
    }
}

pub struct UnixListenerWrapper {
    pub lock_path: Option<String>,
}

impl Drop for UnixListenerWrapper {
    fn drop(&mut self) {
        if let Some(ref path) = self.lock_path {
            let mut locker = FileLocker::new(path);
            locker.release();
        }
    }
}

pub struct SystemListener {
    listener: TcpListener,
    controllers: Arc<RwLock<Vec<ControllerFunc>>>,
    sockopt: Option<SocketOptions>,
}

impl SystemListener {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        Self::listen_tcp(addr, None).await
    }
    pub async fn listen_tcp(addr: SocketAddr, sockopt: Option<&SocketOptions>) -> Result<Self> {
        Ok(Self {
            listener: Self::bind_tcp_socket(addr, sockopt)?,
            controllers: Arc::new(RwLock::new(Vec::new())),
            sockopt: sockopt.cloned(),
        })
    }
    pub(crate) fn bind_tcp_socket(
        addr: SocketAddr,
        sockopt: Option<&SocketOptions>,
    ) -> Result<TcpListener> {
        if let Some(opts) = sockopt
            && opts
                .tcp_keep_alive_idle
                .wrapping_mul(opts.tcp_keep_alive_interval)
                < 0
        {
            return Err(Error::Config(
                "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value".into(),
            ));
        }
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(Error::Io)?;
        // Windows SO_REUSEADDR would let a second listener hijack a bound
        // port; Go uses SO_EXCLUSIVEADDRUSE there. Unix keeps reuse.
        #[cfg(windows)]
        let _ = socket.set_exclusive_address_use(true);
        #[cfg(not(windows))]
        let _ = socket.set_reuse_address(true);
        if let Some(opts) = sockopt
            && let Err(error) =
                crate::transport::internet::sockopt_linux::apply_inbound_socket_options(
                    &addr, &socket, opts,
                )
        {
            crate::common::errors::log_info_inner(
                &error,
                "failed to apply socket options to incoming connection",
            );
        }
        set_reuse_port(&socket);
        socket
            .bind(&addr.into())
            .map_err(|e| listen_error("tcp", addr, "bind", e))?;
        socket
            .listen(1024)
            .map_err(|e| listen_error("tcp", addr, "listen", e))?;
        socket.set_nonblocking(true).map_err(Error::Io)?;
        TcpListener::from_std(socket.into()).map_err(Error::Io)
    }
    pub async fn listen_packet(
        addr: SocketAddr,
        sockopt: Option<&SocketOptions>,
    ) -> Result<UdpSocket> {
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        if let Some(opts) = sockopt
            && let Err(error) =
                crate::transport::internet::sockopt_linux::apply_inbound_socket_options(
                    &addr, &socket, opts,
                )
        {
            crate::common::errors::log_info_inner(
                &error,
                "failed to apply socket options to incoming connection",
            );
        }
        set_reuse_port(&socket);
        socket
            .bind(&addr.into())
            .map_err(|e| listen_error("udp", addr, "bind", e))?;
        socket.set_nonblocking(true)?;
        Ok(UdpSocket::from_std(socket.into())?)
    }

    /// Bind a Unix-domain stream listener using the same socket2 construction
    /// path as TCP/UDP listeners.  A leading `@` follows Xray's convention for
    /// Linux abstract namespace sockets (`@@` is stripped to `@` and padded
    /// to the sockaddr path length, as in Go's system listener and
    /// `utils.ResolveSocketPath`); ordinary paths remain filesystem
    /// sockets and are removed by the owning inbound when it closes.
    #[cfg(unix)]
    pub fn bind_unix(path: &str) -> Result<tokio::net::UnixListener> {
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        let resolved = crate::common::utils::unixsocket::resolve_socket_path(path);
        let name = if let Some(name) = resolved.strip_prefix('@') {
            let mut bytes = Vec::with_capacity(name.len() + 1);
            bytes.push(0);
            bytes.extend_from_slice(name.as_bytes());
            std::ffi::OsStr::from_bytes(&bytes).to_owned()
        } else {
            std::ffi::OsString::from(resolved)
        };
        let sockaddr = socket2::SockAddr::unix(Path::new(&name)).map_err(Error::Io)?;
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
            .map_err(Error::Io)?;
        socket.bind(&sockaddr).map_err(Error::Io)?;
        socket.listen(1024).map_err(Error::Io)?;
        socket.set_nonblocking(true).map_err(Error::Io)?;
        let listener: std::os::unix::net::UnixListener = socket.into();
        tokio::net::UnixListener::from_std(listener).map_err(Error::Io)
    }
    pub async fn add_controller(&self, ctl: ControllerFunc) {
        let mut list = self.controllers.write().await;
        list.push(ctl);
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }
    pub async fn accept(&self) -> Result<(TcpStream, SocketAddr)> {
        let (stream, remote_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        super::sockopt_linux::apply_accepted_socket_options(&stream, self.sockopt.as_ref());
        {
            let ctls = self.controllers.read().await;
            for ctl in ctls.iter() {
                if let Err(error) = ctl("tcp", &remote_addr.to_string()) {
                    crate::common::errors::log_info_inner(
                        &error,
                        "failed to apply external controller",
                    );
                }
            }
        }
        Ok((stream, remote_addr))
    }
}

fn set_reuse_port(socket: &socket2::Socket) {
    // Go's getControlFunc ignores the error returned by setReusePort.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    let _ = socket.set_reuse_port(true);
    #[cfg(target_os = "freebsd")]
    let _ = socket
        .set_reuse_port_lb(true)
        .or_else(|_| socket.set_reuse_port(true));
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    )))]
    let _ = socket;
}
