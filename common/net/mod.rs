pub mod address;
pub mod cnc;
pub mod destination;
pub mod find_process;
pub mod find_process_android;
// Pure matcher is exercised by tests everywhere; the libproc backend
// only exists on macOS, so items are dead on other hosts.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub mod find_process_darwin;
pub mod find_process_ios;
pub mod find_process_linux;
pub mod find_process_others;
pub mod find_process_windows;
pub mod interfaces;
pub mod net;
pub mod network;
pub mod packet;
pub mod port;
pub mod system;

#[cfg(test)]
pub mod address_test;
#[cfg(test)]
pub mod destination_test;
#[cfg(test)]
pub mod find_process_darwin_test;
#[cfg(test)]
pub mod find_process_linux_test;
#[cfg(test)]
pub mod find_process_test;
#[cfg(test)]
pub mod port_test;

use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

pub use address::{Address, domain_address, ip_address, parse_address};
pub use cnc::CncConnection;
pub use destination::{Destination, parse_destination, tcp_destination, udp_destination};
pub use find_process::ProcessFinder;
pub use network::{Network, NetworkList};
pub use packet::{
    BoxPacketConn, ConnectedUdp, DatagramSocket, PacketConn, PacketStream, packet_conn_stream,
};
pub use port::{Port, PortList, PortRange};
pub use system::SystemListener;

pub type BoxStream = Pin<Box<dyn AsyncStream>>;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + std::any::Any {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Stream wrapper carrying the local socket address, like Go
/// `net.Conn.LocalAddr()` surviving the dialer wrappers. The
/// REALITY `show` lines read it back by downcast.
pub struct LocalAddrStream {
    pub inner: BoxStream,
    pub local_addr: Option<std::net::SocketAddr>,
}

impl AsyncRead for LocalAddrStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalAddrStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}
#[cfg(test)]
mod common_net_full_test;
