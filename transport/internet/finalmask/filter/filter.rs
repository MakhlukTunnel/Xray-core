//! Port of Go `transport/internet/finalmask/filter/filter.go`:
//! source-IP filtering installed at the listener (TCP, after the
//! handshake, before higher-level masks) and on the server packet
//! conn (UDP). Blocked sources are closed/dropped; when an
//! allowlist is present, sources outside it — including unknown or
//! missing addresses, which cannot satisfy an allowlist — are
//! rejected too.
use crate::common::errors::Result;
use crate::common::geodata::ip_registry::{DynamicIpMatcher, IP_REG};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::config_pb::Config;

#[derive(Clone)]
pub struct Filter {
    blocked: Option<Arc<DynamicIpMatcher>>,
    allowed: Option<Arc<DynamicIpMatcher>>,
}

impl Filter {
    /// Go `(*Config).buildFilter`: no rules at all means no filter.
    pub fn build(config: &Config) -> Result<Option<Self>> {
        if config.blocked_source_ips.is_empty() && config.allowed_source_ips.is_empty() {
            return Ok(None);
        }
        let blocked = if config.blocked_source_ips.is_empty() {
            None
        } else {
            Some(IP_REG.build_ip_matcher(&config.blocked_source_ips)?)
        };
        let allowed = if config.allowed_source_ips.is_empty() {
            None
        } else {
            Some(IP_REG.build_ip_matcher(&config.allowed_source_ips)?)
        };
        Ok(Some(Self { blocked, allowed }))
    }

    /// Go `(*filter).rejects`: `None` is an unknown/missing source
    /// address (Go's default switch arm).
    pub fn rejects(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return self.allowed.is_some();
        };
        if self.blocked.as_ref().is_some_and(|m| m.matches(ip)) {
            return true;
        }
        self.allowed.as_ref().is_some_and(|m| !m.matches(ip))
    }
}

/// A connection whose source address the filter can inspect, like
/// Go `net.Conn.RemoteAddr`. A PROXY-protocol conn reports the
/// header address here, which is what Go filters on.
pub trait SourceConn: Send {
    fn remote_ip(&self) -> Option<IpAddr>;
    fn close(&mut self);
}

impl SourceConn for TcpStream {
    fn remote_ip(&self) -> Option<IpAddr> {
        self.peer_addr().ok().map(|a| a.ip())
    }
    fn close(&mut self) {
        // Dropping the stream right after (accept loop) closes it,
        // like Go conn.Close.
    }
}

/// Go `net.Listener` as the filter wraps it.
#[async_trait::async_trait]
pub trait Listener: Send {
    type Conn: SourceConn;
    async fn accept(&mut self) -> std::io::Result<Self::Conn>;
}

#[async_trait::async_trait]
impl Listener for TcpListener {
    type Conn = TcpStream;
    async fn accept(&mut self) -> std::io::Result<TcpStream> {
        Ok(TcpListener::accept(self).await?.0)
    }
}

/// Go `filter.listener`: rejected connections are closed and the
/// accept loop continues, so blocked sources never reach the next
/// mask and no handshake data is read from them.
pub struct FilterListener<L> {
    inner: L,
    filter: Filter,
}

impl<L: Listener> FilterListener<L> {
    pub fn new(inner: L, filter: Filter) -> Self {
        Self { inner, filter }
    }

    pub async fn accept(&mut self) -> std::io::Result<L::Conn> {
        loop {
            let mut conn = self.inner.accept().await?;
            if self.filter.rejects(conn.remote_ip()) {
                conn.close();
                continue;
            }
            return Ok(conn);
        }
    }

    pub fn into_inner(self) -> L {
        self.inner
    }
}

/// Go `net.PacketConn` read shape: data, source and error can all
/// be present at once, and the filter judges the data first.
#[async_trait::async_trait]
pub trait PacketConn: Send + Sync {
    async fn read_from(
        &self,
        buf: &mut [u8],
    ) -> (usize, Option<SocketAddr>, Option<std::io::Error>);
    async fn write_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize>;
}

#[async_trait::async_trait]
impl PacketConn for UdpSocket {
    async fn read_from(
        &self,
        buf: &mut [u8],
    ) -> (usize, Option<SocketAddr>, Option<std::io::Error>) {
        match UdpSocket::recv_from(self, buf).await {
            Ok((n, addr)) => (n, Some(addr), None),
            Err(e) => (0, None, Some(e)),
        }
    }
    async fn write_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        UdpSocket::send_to(self, buf, addr).await
    }
}

/// Go `filter.packetConn`: datagrams from rejected sources are
/// dropped without closing the shared socket; a read error that
/// arrives with blocked data is returned with no data, while
/// unblocked partial data passes through unchanged.
pub struct FilterPacketConn<P> {
    inner: P,
    filter: Filter,
}

impl<P: PacketConn> FilterPacketConn<P> {
    pub fn new(inner: P, filter: Filter) -> Self {
        Self { inner, filter }
    }

    pub async fn read_from(
        &self,
        buf: &mut [u8],
    ) -> (usize, Option<SocketAddr>, Option<std::io::Error>) {
        loop {
            let (n, addr, err) = self.inner.read_from(buf).await;
            if self.filter.rejects(addr.map(|a| a.ip())) {
                if err.is_some() {
                    return (0, None, err);
                }
                continue;
            }
            return (n, addr, err);
        }
    }

    pub async fn write_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        self.inner.write_to(buf, addr).await
    }

    pub fn into_inner(self) -> P {
        self.inner
    }
}
