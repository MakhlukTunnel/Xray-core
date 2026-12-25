#[cfg(not(target_os = "linux"))]
use crate::common::errors::Error;
use crate::common::errors::Result;
use std::net::SocketAddr;

pub fn fake_udp_linux(addr: SocketAddr, mark: u32) -> Result<tokio::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if mark != 0 {
            socket.set_mark(mark)?;
        }
        socket.set_ip_transparent_v4(true)?;
        // The Go helper ignores errors from reuse options.
        let _ = socket.set_reuse_address(true);
        let _ = socket.set_reuse_port(true);
        socket.bind(&socket2::SockAddr::from(addr))?;
        socket.set_nonblocking(true)?;
        Ok(tokio::net::UdpSocket::from_std(socket.into())?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (addr, mark);
        Err(Error::Unsupported(
            "fake UDP is only supported on Linux".into(),
        ))
    }
}

pub fn is_tproxy_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_is_tproxy_supported_flag() {
        let _ = is_tproxy_supported();
    }
}
