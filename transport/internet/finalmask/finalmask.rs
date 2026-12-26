use super::header::custom::udp::{UdpCustomClient, UdpCustomServer};
use super::header::dns::conn::DnsPacketConn;
use super::header::dtls::conn::DtlsPacketConn;
use super::header::srtp::conn::SrtpPacketConn;
use super::header::utp::conn::UtpPacketConn;
use super::header::wechat::conn::WeChatPacketConn;
use super::header::wireguard::conn::WireguardPacketConn;
use super::mkcp::header::HeaderConn as MkcpHeaderConn;
use crate::common::errors::{Error, Result};
use std::sync::Arc;

pub const FINALMASK_VERSION: u32 = 1;
pub const UDP_SIZE: usize = 4096;

pub trait HeaderMask: Send + Sync {
    fn size(&self) -> usize;
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8>;
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]>;
}

impl HeaderMask for DtlsPacketConn {
    fn size(&self) -> usize {
        self.size()
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for WeChatPacketConn {
    fn size(&self) -> usize {
        self.size()
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for DnsPacketConn {
    fn size(&self) -> usize {
        self.size()
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for SrtpPacketConn {
    fn size(&self) -> usize {
        4
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for UtpPacketConn {
    fn size(&self) -> usize {
        4
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for WireguardPacketConn {
    fn size(&self) -> usize {
        4
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet)
    }
}

impl HeaderMask for UdpCustomClient {
    fn size(&self) -> usize {
        self.size()
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet).ok()
    }
}

impl HeaderMask for UdpCustomServer {
    fn size(&self) -> usize {
        self.size()
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        self.wrap_payload(payload)
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        self.unwrap_payload(packet).ok()
    }
}

// Go headerManagerConn semantics for mkcp header masks: reserve
// Size() headroom, Serialize in place on write, strip Size() bytes
// on read without validating the header contents.
impl HeaderMask for MkcpHeaderConn {
    fn size(&self) -> usize {
        MkcpHeaderConn::size(self)
    }
    fn wrap_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; self.size() + payload.len()];
        buf[self.size()..].copy_from_slice(payload);
        self.write_to(&mut buf);
        buf
    }
    fn unwrap_packet<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        if packet.len() < self.size() {
            return None;
        }
        Some(&packet[self.size()..])
    }
}

pub struct HeaderManager {
    headers: Vec<Box<dyn HeaderMask>>,
}

impl HeaderManager {
    pub fn new(headers: Vec<Box<dyn HeaderMask>>) -> Self {
        Self { headers }
    }
    pub fn total_size(&self) -> usize {
        self.headers.iter().map(|h| h.size()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }
    pub fn len(&self) -> usize {
        self.headers.len()
    }
    pub fn wrap_outgoing(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.total_size() + payload.len() > UDP_SIZE {
            return Err(Error::Protocol(
                "packet size exceeds finalmask UDP limit".into(),
            ));
        }
        let mut buf = payload.to_vec();
        for h in self.headers.iter_mut().rev() {
            buf = h.wrap_packet(&buf);
        }
        Ok(buf)
    }
    pub fn unwrap_incoming<'a>(&self, packet: &'a [u8]) -> Result<&'a [u8]> {
        let sum = self.total_size();
        if packet.len() < sum {
            return Err(Error::Protocol("packet too short for header stack".into()));
        }
        let mut current = packet;
        for h in &self.headers {
            current = h
                .unwrap_packet(current)
                .ok_or_else(|| Error::Protocol("finalmask header validation failed".into()))?;
        }
        Ok(current)
    }
}

pub trait UdpMask: Send + Sync {
    fn wrap_client(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    fn unwrap_client<'a>(&self, packet: &'a [u8]) -> Result<&'a [u8]>;
    fn wrap_server(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    fn unwrap_server<'a>(&self, packet: &'a [u8]) -> Result<&'a [u8]>;
}

pub struct UdpmaskManager {
    headers: Option<HeaderManager>,
    masks: Vec<Box<dyn UdpMask>>,
}

impl UdpmaskManager {
    pub fn new(headers: Option<HeaderManager>, masks: Vec<Box<dyn UdpMask>>) -> Self {
        Self { headers, masks }
    }
    pub fn wrap_client(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut current = payload.to_vec();
        for mask in &mut self.masks {
            current = mask.wrap_client(&current)?;
        }
        if let Some(ref mut hm) = self.headers {
            current = hm.wrap_outgoing(&current)?;
        }
        Ok(current)
    }
    pub fn unwrap_client<'a>(&'a self, packet: &'a [u8]) -> Result<&'a [u8]> {
        let mut current = packet;
        if let Some(ref hm) = self.headers {
            current = hm.unwrap_incoming(current)?;
        }
        for mask in &self.masks {
            current = mask.unwrap_client(current)?;
        }
        Ok(current)
    }
    pub fn wrap_server(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut current = payload.to_vec();
        for mask in &mut self.masks {
            current = mask.wrap_server(&current)?;
        }
        if let Some(ref mut hm) = self.headers {
            current = hm.wrap_outgoing(&current)?;
        }
        Ok(current)
    }
    pub fn unwrap_server<'a>(&'a self, packet: &'a [u8]) -> Result<&'a [u8]> {
        let mut current = packet;
        if let Some(ref hm) = self.headers {
            current = hm.unwrap_incoming(current)?;
        }
        for mask in &self.masks {
            current = mask.unwrap_server(current)?;
        }
        Ok(current)
    }
}

pub trait TcpMask: Send + Sync {
    fn name(&self) -> &str;
}

pub struct TcpmaskManager {
    masks: Vec<Arc<dyn TcpMask>>,
}

impl TcpmaskManager {
    pub fn new(masks: Vec<Arc<dyn TcpMask>>) -> Self {
        Self { masks }
    }
    pub fn len(&self) -> usize {
        self.masks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }
}

pub trait TcpMaskConn {
    fn splice(&self) -> bool {
        true
    }
}

pub fn unwrap_tcp_mask<T: TcpMaskConn>(conn: &T) -> bool {
    conn.splice()
}

// ---------------------------------------------------------------------------
// FinalMask manager: port of Go `transport/internet/finalmask/finalmask.go`.
//
// Layers are stored in configuration order. Go `NewFinalMask` reverses both
// slices and then wraps sequentially, so the last configured layer is the
// innermost (closest to the wire) and the first configured layer is the
// outermost (closest to the transport above). Header conns (mkcp-legacy,
// plain salamander) are grouped into a headerManagerConn that owns the
// socket and reserves `Size()` bytes of headroom per header, exactly like
// Go; a group is flushed whenever a non-header mask follows it.
// ---------------------------------------------------------------------------

use super::filter;
use super::fragment;
use super::header::custom;
use super::mkcp;
use super::noise;
use super::proxyprotocol;
use super::realm;
use super::salamander;
use super::udphop;
#[cfg(not(feature = "client-only"))]
use super::xdns;
use crate::common::net::{BoxStream, Destination};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use tokio::net::UdpSocket;

/// One configured TCP finalmask layer (Go `TCPMask` implementations).
#[derive(Clone)]
pub enum TcpMaskLayer {
    Filter(filter::Config),
    ProxyProtocol(proxyprotocol::Config),
    Fragment(fragment::Config),
    HeaderCustom(custom::TCPConfig),
    #[cfg(not(feature = "client-only"))]
    Sudoku(super::sudoku::SudokuConfig),
    #[cfg(not(feature = "client-only"))]
    Xmc(super::xmc::Config),
}

/// Go `mkcp-legacy` builds one of three header conns.
#[derive(Clone)]
pub enum MkcpLegacyLayer {
    Original,
    Aes128Gcm { password: String },
    Header(mkcp::header::Config),
}

/// One configured UDP finalmask layer (Go `UDPMask` implementations).
#[derive(Clone)]
pub enum UdpMaskLayer {
    Filter(filter::Config),
    Noise(Arc<noise::Config>),
    MkcpLegacy(MkcpLegacyLayer),
    Salamander(salamander::Config),
    Gecko(salamander::GeckoConfig),
    UdpHop(udphop::Config),
    HeaderCustom(custom::UDPConfig),
    HeaderCustomStandalone(custom::UDPStandaloneConfig),
    Realm(realm::Config),
    #[cfg(not(feature = "client-only"))]
    Xdns(xdns::Config),
    #[cfg(not(feature = "client-only"))]
    Sudoku(super::sudoku::SudokuConfig),
    #[cfg(not(feature = "client-only"))]
    Xicmp(super::xicmp::conn::Config),
    #[cfg(not(feature = "client-only"))]
    Turn(super::turn::Config),
}

impl UdpMaskLayer {
    fn go_type(&self) -> &'static str {
        match self {
            Self::Filter(_) => "*filter.Config",
            Self::Noise(_) => "*noise.Config",
            Self::MkcpLegacy(MkcpLegacyLayer::Original) => "*original.Config",
            Self::MkcpLegacy(MkcpLegacyLayer::Aes128Gcm { .. }) => "*aes128gcm.Config",
            Self::MkcpLegacy(MkcpLegacyLayer::Header(_)) => "*header.Config",
            Self::Salamander(_) => "*salamander.Config",
            Self::Gecko(_) => "*salamander.GeckoConfig",
            Self::UdpHop(_) => "*udphop.Config",
            Self::HeaderCustom(_) => "*custom.UDPConfig",
            Self::HeaderCustomStandalone(_) => "*custom.UDPStandaloneConfig",
            Self::Realm(_) => "*realm.Config",
            #[cfg(not(feature = "client-only"))]
            Self::Xdns(_) => "*xdns.Config",
            #[cfg(not(feature = "client-only"))]
            Self::Sudoku(_) => "*sudoku.Config",
            #[cfg(not(feature = "client-only"))]
            Self::Xicmp(_) => "*xicmp.Config",
            #[cfg(not(feature = "client-only"))]
            Self::Turn(_) => "*turn.Config",
        }
    }
    /// Go `HeaderConn()` marker: in-place header writers managed by the
    /// header manager instead of standalone packet conns.
    fn is_header_conn(&self) -> bool {
        matches!(self, Self::MkcpLegacy(_) | Self::Salamander(_))
    }
    /// Go `HandleDial()` marker: the mask owns the dial itself.
    fn handles_dial(&self) -> bool {
        #[cfg(not(feature = "client-only"))]
        if matches!(self, Self::Xicmp(_) | Self::Turn(_)) {
            return true;
        }
        matches!(self, Self::UdpHop(_))
    }
    /// Go `HandleListen` marker (xicmp server owns its socket).
    #[allow(dead_code)]
    fn handles_listen(&self) -> bool {
        #[cfg(not(feature = "client-only"))]
        {
            matches!(self, Self::Xicmp(_))
        }
        #[cfg(feature = "client-only")]
        {
            false
        }
    }
}

/// Go `net.PacketConn` as the manager and its masks consume it.
#[async_trait::async_trait]
pub trait MaskPacketConn: Send + Sync {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
    fn local_addr(&self) -> Result<SocketAddr>;
    fn close(&self) {}
}

pub type BoxMaskPacketConn = Arc<dyn MaskPacketConn>;

#[async_trait::async_trait]
impl MaskPacketConn for UdpSocket {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        Ok(UdpSocket::send_to(self, payload, addr).await?)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok(UdpSocket::recv_from(self, buf).await?)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(UdpSocket::local_addr(self)?)
    }
}

/// Adapter so noise/gecko (which wrap a `PacketSink`) can sit above any
/// manager packet conn, like Go masks wrapping `net.PacketConn`.
struct SinkAdapter(BoxMaskPacketConn);

#[async_trait::async_trait]
impl noise::conn::PacketSink for SinkAdapter {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.0.send_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

#[async_trait::async_trait]
impl salamander::PacketSink for SinkAdapter {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.0.send_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
    fn close(&self) {
        self.0.close();
    }
}

#[async_trait::async_trait]
impl MaskPacketConn for noise::conn::NoiseConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.write_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        noise::conn::NoiseConn::recv_from(self, buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Err(Error::Unsupported(
            "noise packet conn has no local address".into(),
        ))
    }
}

#[async_trait::async_trait]
impl MaskPacketConn for salamander::GeckoConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.write_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.read_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Err(Error::Unsupported(
            "gecko packet conn has no local address".into(),
        ))
    }
    fn close(&self) {
        salamander::GeckoConn::close(self);
    }
}

/// Realm conns close by value in Rust; the manager holds them in a slot.
struct RealmClientConn(std::sync::Mutex<Option<Arc<realm::RealmConnClient>>>);
struct RealmServerConn(std::sync::Mutex<Option<Arc<realm::RealmConnServer>>>);

#[async_trait::async_trait]
impl MaskPacketConn for RealmClientConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        let conn = self.0.lock().unwrap().clone().ok_or(Error::Closed)?;
        conn.write_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let conn = self.0.lock().unwrap().clone().ok_or(Error::Closed)?;
        conn.read_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.0
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(Error::Closed)?
            .local_addr()
    }
    fn close(&self) {
        if let Some(conn) = self.0.lock().unwrap().take()
            && let Ok(conn) = Arc::try_unwrap(conn)
        {
            tokio::spawn(conn.close());
        }
    }
}

#[async_trait::async_trait]
impl MaskPacketConn for RealmServerConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        let conn = self.0.lock().unwrap().clone().ok_or(Error::Closed)?;
        conn.write_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        // Go realm server ReadFrom consumes STUN/punch packets internally.
        let conn = self.0.lock().unwrap().clone().ok_or(Error::Closed)?;
        conn.read_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.0
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(Error::Closed)?
            .local_addr()
    }
    fn close(&self) {
        if let Some(conn) = self.0.lock().unwrap().take()
            && let Ok(conn) = Arc::try_unwrap(conn)
        {
            tokio::spawn(conn.close());
        }
    }
}

#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for xdns::XdnsClient {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.write_to(payload, addr)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.read_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(xdns::XdnsClient::local_addr(self))
    }
    fn close(&self) {
        xdns::XdnsClient::close(self);
    }
}

#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for xdns::XdnsServer {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.write_to(payload, addr)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.read_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        xdns::XdnsServer::local_addr(self)
    }
    fn close(&self) {
        xdns::XdnsServer::close(self);
    }
}

struct HopConn(Arc<udphop::UdpHopConn>);

#[async_trait::async_trait]
impl MaskPacketConn for HopConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.0.write_to(payload, Some(addr)).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (n, addr) = self.0.read_from(buf).await?;
        Ok((
            n,
            addr.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
        ))
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Err(Error::Unsupported(
            "udphop packet conn local address is async".into(),
        ))
    }
    fn close(&self) {
        let conn = self.0.clone();
        tokio::spawn(async move {
            let _ = conn.close().await;
        });
    }
}

/// Preserves the inner local address through masks whose Rust conn does
/// not expose it (noise/gecko), like Go `LocalAddr` delegation.
struct WithLocal {
    inner: BoxMaskPacketConn,
    local: SocketAddr,
}

#[async_trait::async_trait]
impl MaskPacketConn for WithLocal {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.inner.send_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
    fn close(&self) {
        self.inner.close();
    }
}

fn with_local(inner: &BoxMaskPacketConn, wrapped: BoxMaskPacketConn) -> BoxMaskPacketConn {
    match inner.local_addr() {
        Ok(local) => Arc::new(WithLocal {
            inner: wrapped,
            local,
        }),
        Err(_) => wrapped,
    }
}

/// Filter packet conn over a manager conn (Go `filter.packetConn`).
struct FilterConn {
    inner: BoxMaskPacketConn,
    filter: filter::filter::Filter,
}

#[async_trait::async_trait]
impl MaskPacketConn for FilterConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        self.inner.send_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = self.inner.recv_from(buf).await?;
            if self.filter.rejects(Some(addr.ip())) {
                continue;
            }
            return Ok((n, addr));
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) {
        self.inner.close();
    }
}

/// Header/custom UDP prefix conn (Go `udpCustomClientConn` /
/// `udpCustomServerConn`): mismatch drops the packet, evaluation failure
/// drops the write and reports 0, like Go.
enum CustomUdpState {
    Client(UdpCustomClient),
    Server(UdpCustomServer),
}

struct CustomUdpConn {
    inner: BoxMaskPacketConn,
    state: CustomUdpState,
}

#[async_trait::async_trait]
impl MaskPacketConn for CustomUdpConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        // Go #7723: drop UDP packets that do not fit the mask buffer.
        let header_size = match &self.state {
            CustomUdpState::Client(c) => c.size(),
            CustomUdpState::Server(c) => c.size(),
        };
        if header_size + payload.len() > UDP_SIZE {
            crate::common::errors::log_error_fmt(format_args!(
                "[mask] drop packet to {addr} with size {}",
                payload.len()
            ));
            return Ok(0);
        }
        let local = self.inner.local_addr().ok();
        let wrapped = match &self.state {
            CustomUdpState::Client(c) => c.wrap_payload_to(payload, local, Some(addr)),
            CustomUdpState::Server(c) => c.wrap_payload_to(payload, local, Some(addr)),
        };
        match wrapped {
            Ok(bytes) => match self.inner.send_to(&bytes, addr).await {
                Ok(_) => Ok(payload.len()),
                Err(e) => {
                    crate::common::errors::log_error_inner(
                        &e,
                        format!("[mask] drop packet to {addr} with size {}", payload.len()),
                    );
                    Err(e)
                }
            },
            Err(e) => {
                if e.to_string() == "header size mismatch" {
                    crate::common::errors::log_error_fmt(format_args!(
                        "[mask] drop packet to {addr} with size {} > header size mismatch",
                        payload.len()
                    ));
                } else {
                    crate::common::errors::log_error_inner(
                        &e,
                        format!("[mask] drop packet to {addr} with size {}", payload.len()),
                    );
                }
                Ok(0)
            }
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut packet = vec![0u8; UDP_SIZE.max(buf.len())];
        loop {
            let (n, addr) = self.inner.recv_from(&mut packet).await?;
            let payload = match &self.state {
                CustomUdpState::Client(c) => c.unwrap_payload_from(&packet[..n], Some(addr)),
                CustomUdpState::Server(c) => c.unwrap_payload_from(&packet[..n], Some(addr)),
            };
            match payload {
                Ok(payload) => {
                    let n = payload.len().min(buf.len());
                    buf[..n].copy_from_slice(&payload[..n]);
                    return Ok((n, addr));
                }
                Err(_) => {
                    crate::common::errors::log_error_fmt(format_args!(
                        "[mask] drop packet from {addr} with size {n} > header mismatch"
                    ));
                    continue;
                }
            }
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) {
        self.inner.close();
    }
}

/// Header/custom UDP standalone conn: handshake packets are consumed and
/// answered; payload passes through once established (client) or always
/// (server), mirroring Go `udpCustomStandalone*Conn`.
enum StandaloneState {
    Client(custom::udp::UdpCustomStandaloneClient),
    Server(custom::udp::UdpCustomStandaloneServer),
}

struct StandaloneUdpConn {
    inner: BoxMaskPacketConn,
    state: StandaloneState,
}

#[async_trait::async_trait]
impl MaskPacketConn for StandaloneUdpConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        if let StandaloneState::Client(client) = &self.state
            && !client.established(Some(addr))
        {
            let local = self.inner.local_addr().ok();
            let request = client.handshake_request(local, Some(addr))?;
            self.inner.send_to(&request, addr).await?;
            // Go waits for the exact-size reply before payload flows.
            let mut buf = vec![0u8; UDP_SIZE];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    client.cancel_handshake(Some(addr));
                    return Err(Error::Timeout);
                }
                match tokio::time::timeout(remaining, self.inner.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) => {
                        if client.try_complete_handshake(Some(from), &buf[..n]) {
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        client.cancel_handshake(Some(addr));
                        return Err(e);
                    }
                    Err(_) => {
                        client.cancel_handshake(Some(addr));
                        return Err(Error::Timeout);
                    }
                }
            }
        }
        self.inner.send_to(payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = self.inner.recv_from(buf).await?;
            if let StandaloneState::Server(server) = &self.state {
                let local = self.inner.local_addr().ok();
                if let Some(response) = server.handle_packet(local, Some(addr), &buf[..n])? {
                    self.inner.send_to(&response, addr).await?;
                    continue;
                }
            }
            return Ok((n, addr));
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) {
        self.inner.close();
    }
}

/// In-place header conn (Go `HeaderConn` + `Size()`): `buf` carries
/// `size()` bytes of headroom followed by the payload on write, and the
/// whole wire packet on read; both return the payload length.
trait HeaderConn: Send + Sync {
    fn size(&self) -> usize;
    fn read_in_place(&mut self, buf: &mut [u8]) -> Result<usize>;
    /// Payload is at `buf[size..end]`; capacity past `end` is room
    /// for an appended tag (aes128gcm). Returns wire length.
    fn write_in_place(&mut self, buf: &mut [u8], end: usize) -> Result<usize>;
}

impl HeaderConn for salamander::SalamanderConn {
    fn size(&self) -> usize {
        salamander::SalamanderConn::size(self)
    }
    fn read_in_place(&mut self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.read_from_in_place(buf))
    }
    fn write_in_place(&mut self, buf: &mut [u8], end: usize) -> Result<usize> {
        Ok(self.write_to_in_place(&mut buf[..end]))
    }
}

impl HeaderConn for MkcpHeaderConn {
    fn size(&self) -> usize {
        MkcpHeaderConn::size(self)
    }
    fn read_in_place(&mut self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.read_from(buf))
    }
    fn write_in_place(&mut self, buf: &mut [u8], end: usize) -> Result<usize> {
        Ok(self.write_to(&mut buf[..end]))
    }
}

struct OriginalHeaderConn(mkcp::original::conn::OriginalPacketConn);
impl HeaderConn for OriginalHeaderConn {
    fn size(&self) -> usize {
        self.0.size()
    }
    fn read_in_place(&mut self, buf: &mut [u8]) -> Result<usize> {
        let plain = self.0.unwrap(buf)?;
        let size = self.size();
        buf[size..size + plain.len()].copy_from_slice(&plain);
        Ok(plain.len())
    }
    fn write_in_place(&mut self, buf: &mut [u8], end: usize) -> Result<usize> {
        let sealed = self.0.wrap(&buf[self.size()..end]);
        buf[..sealed.len()].copy_from_slice(&sealed);
        Ok(sealed.len())
    }
}

struct AesHeaderConn(mkcp::aes128gcm::conn::Aes128GcmPacketConn);
impl HeaderConn for AesHeaderConn {
    fn size(&self) -> usize {
        self.0.size()
    }
    fn read_in_place(&mut self, buf: &mut [u8]) -> Result<usize> {
        let plain = self.0.unwrap(buf)?;
        let size = self.size();
        buf[size..size + plain.len()].copy_from_slice(&plain);
        Ok(plain.len())
    }
    fn write_in_place(&mut self, buf: &mut [u8], end: usize) -> Result<usize> {
        // Go Seal appends the GCM tag past the payload; the manager
        // buffer has room after `end` for it.
        let sealed = self.0.wrap(&buf[self.size()..end])?;
        buf[..sealed.len()].copy_from_slice(&sealed);
        Ok(sealed.len())
    }
}

/// Go `headerManagerConn`: owns the socket, reserves headroom, drops
/// short/invalid packets on read and oversize packets on write.
struct HeaderManagerConn {
    inner: BoxMaskPacketConn,
    headers: std::sync::Mutex<Vec<Box<dyn HeaderConn>>>,
}

#[async_trait::async_trait]
impl MaskPacketConn for HeaderManagerConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        let wire = {
            let mut headers = self.headers.lock().unwrap();
            let sum: usize = headers.iter().map(|h| h.size()).sum();
            if sum + payload.len() > UDP_SIZE {
                crate::common::errors::log_error_fmt(format_args!(
                    "[mask] drop packet to {addr} with size {}",
                    payload.len()
                ));
                return Ok(0);
            }
            let mut buf = vec![0u8; UDP_SIZE];
            buf[sum..sum + payload.len()].copy_from_slice(payload);
            let mut start = sum;
            let mut end = sum + payload.len();
            for header in headers.iter_mut().rev() {
                start -= header.size();
                let n = match header.write_in_place(&mut buf[start..end + 16], end - start) {
                    Ok(n) => n,
                    Err(e) => {
                        crate::common::errors::log_error_inner(
                            &e,
                            format!("[mask] drop packet to {addr} with size {}", payload.len()),
                        );
                        return Ok(0);
                    }
                };
                end = start + n;
            }
            buf[start..end].to_vec()
        };
        if wire.len() > UDP_SIZE {
            crate::common::errors::log_error_fmt(format_args!(
                "[mask] drop packet to {addr} with size {}",
                payload.len()
            ));
            return Ok(0);
        }
        self.inner.send_to(&wire, addr).await?;
        Ok(payload.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut packet = vec![0u8; UDP_SIZE.max(buf.len())];
        loop {
            let (n, addr) = self.inner.recv_from(&mut packet).await?;
            let result = {
                let mut headers = self.headers.lock().unwrap();
                let sum: usize = headers.iter().map(|h| h.size()).sum();
                if n < sum {
                    crate::common::errors::log_error_fmt(format_args!(
                        "[mask] drop packet from {addr} with size {n}"
                    ));
                    None
                } else {
                    let mut start = 0usize;
                    let mut end = n;
                    let mut ok = true;
                    for header in headers.iter_mut() {
                        match header.read_in_place(&mut packet[start..end]) {
                            Ok(payload_len) => {
                                start += header.size();
                                end = start + payload_len;
                            }
                            Err(e) => {
                                crate::common::errors::log_error_inner(
                                    &e,
                                    format!("[mask] drop packet from {addr} with size {n}"),
                                );
                                ok = false;
                                break;
                            }
                        }
                    }
                    ok.then_some((start, end))
                }
            };
            let Some((start, end)) = result else {
                continue;
            };
            let n = (end - start).min(buf.len());
            buf[..n].copy_from_slice(&packet[start..start + n]);
            return Ok((n, addr));
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) {
        self.inner.close();
    }
}

/// `BoxStream` requires `Sync`; proxy-protocol and header/custom conns
/// hold a handshake future that is only `Send`. Serialize polls through
/// a mutex (held only for the duration of one poll), like Go's conn,
/// which is safe for concurrent read/write goroutines.
trait AsyncReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T> AsyncReadWrite for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

struct SyncStream(std::sync::Mutex<Pin<Box<dyn AsyncReadWrite>>>);

impl tokio::io::AsyncRead for SyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut inner = self.0.lock().unwrap();
        Pin::new(&mut *inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut inner = self.0.lock().unwrap();
        Pin::new(&mut *inner).poll_write(cx, buf)
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut inner = self.0.lock().unwrap();
        Pin::new(&mut *inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut inner = self.0.lock().unwrap();
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

fn sync_stream<S>(stream: S) -> BoxStream
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    Box::pin(SyncStream(std::sync::Mutex::new(Box::pin(stream))))
}

/// The finalmask manager (Go `finalmask.FinalMask`).
#[derive(Clone, Default)]
pub struct FinalMask {
    tcp_masks: Vec<TcpMaskLayer>,
    udp_masks: Vec<UdpMaskLayer>,
}

pub type DialUdpFuture = Pin<Box<dyn Future<Output = Result<Arc<UdpSocket>>> + Send>>;
/// Dials a fresh raw UDP socket for `dest` (Go `DialSystem` UDP).
pub type DialUdpFn = Arc<dyn Fn(SocketAddr) -> DialUdpFuture + Send + Sync>;

impl FinalMask {
    pub fn new(tcp_masks: Vec<TcpMaskLayer>, udp_masks: Vec<UdpMaskLayer>) -> Self {
        Self {
            tcp_masks,
            udp_masks,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.tcp_masks.is_empty() && self.udp_masks.is_empty()
    }
    pub fn has_tcp(&self) -> bool {
        !self.tcp_masks.is_empty()
    }
    pub fn has_udp(&self) -> bool {
        !self.udp_masks.is_empty()
    }
    pub fn tcp_len(&self) -> usize {
        self.tcp_masks.len()
    }
    pub fn udp_len(&self) -> usize {
        self.udp_masks.len()
    }

    /// Go `DialTCP`: dial raw, then wrap innermost-first (reverse config
    /// order). `source` is the inbound source for proxy-protocol, like
    /// Go's `Dialer.Source`.
    pub async fn dial_tcp<F, Fut>(
        &self,
        dest: &Destination,
        source: Option<SocketAddr>,
        dial: F,
    ) -> Result<BoxStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BoxStream>>,
    {
        let mut conn = dial().await?;
        for mask in self.tcp_masks.iter().rev() {
            conn = match mask {
                TcpMaskLayer::Filter(_) => conn,
                TcpMaskLayer::ProxyProtocol(config) => {
                    config
                        .wrap_conn_client_addrs(
                            conn,
                            source.map(proxyprotocol::Addr::Tcp),
                            dest.to_socket_addr().map(proxyprotocol::Addr::Tcp),
                        )
                        .await?
                }
                TcpMaskLayer::Fragment(config) => Box::pin(config.wrap_conn_client(conn)?),
                TcpMaskLayer::HeaderCustom(config) => sync_stream(config.wrap_conn_client(conn)),
                #[cfg(not(feature = "client-only"))]
                TcpMaskLayer::Sudoku(config) => sudoku_tcp_stream(conn, config, true)?,
                #[cfg(not(feature = "client-only"))]
                TcpMaskLayer::Xmc(config) => {
                    super::xmc::wrap_conn_client(conn, config, dest).await?
                }
            };
        }
        Ok(conn)
    }

    /// Go `Listen` + `TCPListener.Accept` collapsed per connection: masks
    /// wrap innermost-first; a filter layer judges the socket source at
    /// its position and rejected sources are closed before outer masks
    /// run (Go's filter listener continues its accept loop instead).
    pub fn wrap_conn_server(
        &self,
        mut conn: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Result<BoxStream> {
        for mask in self.tcp_masks.iter().rev() {
            conn = match mask {
                TcpMaskLayer::Filter(config) => {
                    if let Some(filter) = config.build_filter()?
                        && filter.rejects(Some(remote.ip()))
                    {
                        return Err(Error::Closed);
                    }
                    conn
                }
                TcpMaskLayer::ProxyProtocol(config) => {
                    sync_stream(config.wrap_conn_server_addrs(conn, Some(local), Some(remote)))
                }
                TcpMaskLayer::Fragment(config) => Box::pin(config.wrap_conn_server(conn)?),
                TcpMaskLayer::HeaderCustom(config) => sync_stream(config.wrap_conn_server(conn)),
                #[cfg(not(feature = "client-only"))]
                TcpMaskLayer::Sudoku(config) => sudoku_tcp_stream(conn, config, false)?,
                #[cfg(not(feature = "client-only"))]
                TcpMaskLayer::Xmc(config) => super::xmc::wrap_conn_server(conn, config)?,
            };
        }
        Ok(conn)
    }

    fn header_conn(&self, mask: &UdpMaskLayer, client: bool) -> Result<Box<dyn HeaderConn>> {
        Ok(match mask {
            UdpMaskLayer::Salamander(config) => Box::new(if client {
                config.wrap_packet_conn_client()?
            } else {
                config.wrap_packet_conn_server()?
            }),
            UdpMaskLayer::MkcpLegacy(MkcpLegacyLayer::Original) => Box::new(OriginalHeaderConn(
                mkcp::original::conn::OriginalPacketConn::default(),
            )),
            UdpMaskLayer::MkcpLegacy(MkcpLegacyLayer::Aes128Gcm { password }) => Box::new(
                AesHeaderConn(mkcp::aes128gcm::conn::Aes128GcmPacketConn::new(password)),
            ),
            UdpMaskLayer::MkcpLegacy(MkcpLegacyLayer::Header(config)) => Box::new(if client {
                config.wrap_packet_conn_client()?
            } else {
                config.wrap_packet_conn_server()?
            }),
            _ => unreachable!("header_conn on non-header mask"),
        })
    }

    /// Wrap one non-header UDP mask around `inner`. `raw_socket` is the
    /// still-unwrapped socket when the stack so far is exactly it; realm
    /// and xdns-server runtimes need the real socket (Go passes the
    /// PacketConn, their Rust ports take `Arc<UdpSocket>`).
    #[allow(clippy::too_many_arguments)]
    async fn wrap_udp_mask(
        &self,
        mask: &UdpMaskLayer,
        inner: Option<BoxMaskPacketConn>,
        raw_socket: Option<Arc<UdpSocket>>,
        dest: &mut SocketAddr,
        dial_udp: &DialUdpFn,
        client: bool,
    ) -> Result<BoxMaskPacketConn> {
        let need_inner = |inner: Option<BoxMaskPacketConn>| {
            inner.ok_or_else(|| {
                Error::Message(format!(
                    "finalmask {} requires a packet conn below it",
                    mask.go_type()
                ))
            })
        };
        Ok(match mask {
            UdpMaskLayer::Filter(config) => {
                let inner = need_inner(inner)?;
                if client {
                    inner
                } else {
                    match config.build_filter()? {
                        Some(filter) => Arc::new(FilterConn { inner, filter }),
                        None => inner,
                    }
                }
            }
            UdpMaskLayer::Noise(config) => {
                let inner = need_inner(inner)?;
                let wrapped: BoxMaskPacketConn = Arc::new(noise::conn::new_conn_client_with_sink(
                    config.clone(),
                    Arc::new(SinkAdapter(inner.clone())),
                )?);
                with_local(&inner, wrapped)
            }
            UdpMaskLayer::Gecko(config) => {
                let inner = need_inner(inner)?;
                let wrapped: BoxMaskPacketConn =
                    Arc::new(config.wrap_packet_sink_client(Arc::new(SinkAdapter(inner.clone())))?);
                with_local(&inner, wrapped)
            }
            UdpMaskLayer::UdpHop(config) => {
                if !client {
                    return Err(config.wrap_packet_conn_server().unwrap_err());
                }
                struct HopDialer(DialUdpFn);
                #[async_trait::async_trait]
                impl udphop::UdpDialer for HopDialer {
                    async fn dial_udp(
                        &self,
                        dest: SocketAddr,
                    ) -> Result<Arc<dyn udphop::HopSocket>> {
                        Ok((self.0)(dest).await?)
                    }
                }
                Arc::new(HopConn(
                    config
                        .wrap_packet_conn_client(dest, Arc::new(HopDialer(dial_udp.clone())))
                        .await?,
                ))
            }
            UdpMaskLayer::HeaderCustom(config) => {
                let inner = need_inner(inner)?;
                let state = if client {
                    CustomUdpState::Client(config.wrap_packet_conn_client()?)
                } else {
                    CustomUdpState::Server(config.wrap_packet_conn_server()?)
                };
                Arc::new(CustomUdpConn { inner, state })
            }
            UdpMaskLayer::HeaderCustomStandalone(config) => {
                let inner = need_inner(inner)?;
                let state = if client {
                    StandaloneState::Client(config.wrap_packet_conn_client()?)
                } else {
                    StandaloneState::Server(config.wrap_packet_conn_server()?)
                };
                Arc::new(StandaloneUdpConn { inner, state })
            }
            UdpMaskLayer::Realm(config) => {
                let socket = raw_socket.ok_or_else(|| {
                    Error::Unsupported(
                        "realm finalmask must be the innermost UDP layer in xray-rs".into(),
                    )
                })?;
                if client {
                    Arc::new(RealmClientConn(std::sync::Mutex::new(Some(Arc::new(
                        config.wrap_packet_conn_client(socket).await?,
                    )))))
                } else {
                    Arc::new(RealmServerConn(std::sync::Mutex::new(Some(Arc::new(
                        config.wrap_packet_conn_server(socket).await?,
                    )))))
                }
            }
            #[cfg(not(feature = "client-only"))]
            UdpMaskLayer::Xdns(config) => {
                if client {
                    // Go NewClient ignores the passed conn and dials its
                    // resolvers through the finalmask dialer.
                    config.wrap_packet_conn_client().await?
                } else {
                    let socket = raw_socket.ok_or_else(|| {
                        Error::Unsupported(
                            "xdns finalmask must be the innermost UDP layer in xray-rs".into(),
                        )
                    })?;
                    config.wrap_packet_conn_server(socket).await?
                }
            }
            #[cfg(not(feature = "client-only"))]
            UdpMaskLayer::Sudoku(config) => {
                let inner = need_inner(inner)?;
                Arc::new(SudokuUdpMaskConn {
                    inner,
                    conn: super::sudoku::SudokuUdpConn::new(config)?,
                })
            }
            #[cfg(not(feature = "client-only"))]
            UdpMaskLayer::Xicmp(config) => {
                if client {
                    super::xicmp::conn::ClientConn::new(config, *dest)?
                } else {
                    super::xicmp::conn::ServerConn::new(config)?
                }
            }
            #[cfg(not(feature = "client-only"))]
            UdpMaskLayer::Turn(config) => {
                if !client {
                    return Err(Error::Message("turn: client only".into()));
                }
                let dial = dial_udp.clone();
                let alloc = super::turn::acquire(config, move |server| {
                    let dial = dial.clone();
                    async move { dial(server).await }
                })
                .await?;
                Arc::new(alloc.new_conn(*dest))
            }
            UdpMaskLayer::MkcpLegacy(_) | UdpMaskLayer::Salamander(_) => {
                unreachable!("header masks are grouped by the manager")
            }
        })
    }

    async fn wrap_udp_stack(
        &self,
        mut conn: Option<BoxMaskPacketConn>,
        mut raw_socket: Option<Arc<UdpSocket>>,
        dest: &mut SocketAddr,
        dial_udp: &DialUdpFn,
        client: bool,
    ) -> Result<BoxMaskPacketConn> {
        // Go reverses the slice in NewFinalMask, then wraps in order.
        let masks: Vec<&UdpMaskLayer> = self.udp_masks.iter().rev().collect();
        for (i, mask) in masks.iter().enumerate() {
            if i > 0 && mask.handles_dial() {
                return Err(Error::Message(format!(
                    "incorrect index: {} {}",
                    i,
                    mask.go_type()
                )));
            }
        }
        let mut headers: Vec<Box<dyn HeaderConn>> = Vec::new();
        for mask in masks {
            if mask.is_header_conn() {
                headers.push(self.header_conn(mask, client)?);
                continue;
            }
            if !headers.is_empty() {
                let inner = conn.take().ok_or_else(|| {
                    Error::Message("finalmask header masks require a packet conn".into())
                })?;
                conn = Some(Arc::new(HeaderManagerConn {
                    inner,
                    headers: std::sync::Mutex::new(std::mem::take(&mut headers)),
                }));
                raw_socket = None;
            }
            conn = Some(
                self.wrap_udp_mask(mask, conn.take(), raw_socket.take(), dest, dial_udp, client)
                    .await?,
            );
            raw_socket = None;
        }
        if !headers.is_empty() {
            let inner = conn.take().ok_or_else(|| {
                Error::Message("finalmask header masks require a packet conn".into())
            })?;
            conn = Some(Arc::new(HeaderManagerConn {
                inner,
                headers: std::sync::Mutex::new(headers),
            }));
        }
        conn.ok_or_else(|| Error::Message("finalmask: no packet conn".into()))
    }

    /// Go `DialUDP`: unless the innermost mask handles the dial itself
    /// (udphop), a raw socket is dialed first, then masks wrap it.
    pub async fn dial_udp(
        &self,
        mut dest: SocketAddr,
        dial_udp: DialUdpFn,
    ) -> Result<BoxMaskPacketConn> {
        let innermost_handles_dial = self
            .udp_masks
            .last()
            .is_some_and(|mask| mask.handles_dial());
        let (conn, raw_socket) = if innermost_handles_dial {
            (None, None)
        } else {
            let socket = dial_udp(dest).await?;
            (Some(socket.clone() as BoxMaskPacketConn), Some(socket))
        };
        self.wrap_udp_stack(conn, raw_socket, &mut dest, &dial_udp, true)
            .await
    }

    /// Go `ListenPacket`: wrap the bound socket innermost-first.
    pub async fn listen_packet(
        &self,
        socket: Arc<UdpSocket>,
        addr: SocketAddr,
    ) -> Result<BoxMaskPacketConn> {
        let dial_udp: DialUdpFn = system_dial_udp();
        let mut dest = addr;
        self.wrap_udp_stack(
            Some(socket.clone() as BoxMaskPacketConn),
            Some(socket),
            &mut dest,
            &dial_udp,
            false,
        )
        .await
    }
}

/// Adapts a manager packet conn to the common fixed-peer packet conn.
pub struct MaskPacketAdapter {
    pub inner: BoxMaskPacketConn,
    pub dest: SocketAddr,
}

#[async_trait::async_trait]
impl crate::common::net::PacketConn for MaskPacketAdapter {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.inner.send_to(payload, self.dest).await?;
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let (n, _) = self.inner.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let target = destination
            .to_socket_addr()
            .ok_or_else(|| Error::Other(format!("cannot resolve destination: {destination}")))?;
        self.inner.send_to(payload, target).await?;
        Ok(())
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let mut buf = vec![0u8; 65535];
        let (n, source) = self.inner.recv_from(&mut buf).await?;
        buf.truncate(n);
        let mut destination = Destination::from(source);
        destination.network = crate::common::net::Network::Udp;
        Ok((buf, destination))
    }
    fn close(&self) {
        self.inner.close();
    }
}

/// Inbound reply socket over a manager packet conn.
pub struct MaskDatagramSocket(pub BoxMaskPacketConn);

#[async_trait::async_trait]
impl crate::common::net::packet::DatagramSocket for MaskDatagramSocket {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        self.0
            .send_to(payload, addr)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0
            .local_addr()
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

/// Sudoku TCP stream: plaintext duplex relayed through the sudoku
/// codec (client pure-up/packed-down, server packed-down/pure-up).
#[cfg(not(feature = "client-only"))]
fn sudoku_tcp_stream(
    stream: BoxStream,
    config: &super::sudoku::SudokuConfig,
    is_client: bool,
) -> Result<BoxStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut encoder = super::sudoku::SudokuTcpConn::new(config, is_client)?;
    let mut decoder = super::sudoku::SudokuTcpConn::new(config, is_client)?;
    let (plain, plain_peer) = tokio::io::duplex(64 * 1024);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    tokio::spawn(async move {
        let (mut plain_read, mut plain_write) = tokio::io::split(plain_peer);
        let reader = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = read_half.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let decoded = decoder.decode_stream(&buf[..n])?;
                if !decoded.is_empty() {
                    plain_write.write_all(&decoded).await?;
                }
            }
            plain_write.shutdown().await?;
            Ok::<(), Error>(())
        };
        let writer = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = plain_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let encoded = encoder.encode_stream(&buf[..n])?;
                write_half.write_all(&encoded).await?;
            }
            write_half.shutdown().await?;
            Ok::<(), Error>(())
        };
        tokio::select! {
            _ = reader => {}
            _ = writer => {}
        }
    });
    Ok(Box::pin(plain))
}

#[cfg(not(feature = "client-only"))]
struct SudokuUdpMaskConn {
    inner: BoxMaskPacketConn,
    conn: super::sudoku::SudokuUdpConn,
}
#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for SudokuUdpMaskConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        let wire = self.conn.mask(payload)?;
        self.inner.send_to(&wire, addr).await?;
        Ok(payload.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut packet = vec![0u8; UDP_SIZE.max(buf.len()) * 4];
        loop {
            let (n, addr) = self.inner.recv_from(&mut packet).await?;
            match self.conn.unmask(&packet[..n]) {
                Ok(payload) => {
                    let n = payload.len().min(buf.len());
                    buf[..n].copy_from_slice(&payload[..n]);
                    return Ok((n, addr));
                }
                Err(_) => continue,
            }
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn close(&self) {
        self.inner.close();
    }
}

#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for super::xicmp::conn::ClientConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        super::xicmp::conn::ClientConn::send_to(self, payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        super::xicmp::conn::ClientConn::recv_from(self, buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(super::xicmp::conn::ClientConn::local_addr(self))
    }
    fn close(&self) {
        super::xicmp::conn::ClientConn::close(self);
    }
}

#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for super::xicmp::conn::ServerConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        super::xicmp::conn::ServerConn::send_to(self, payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        super::xicmp::conn::ServerConn::recv_from(self, buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(super::xicmp::conn::ServerConn::local_addr(self))
    }
    fn close(&self) {
        super::xicmp::conn::ServerConn::close(self);
    }
}

#[cfg(not(feature = "client-only"))]
#[async_trait::async_trait]
impl MaskPacketConn for super::turn::TurnConn {
    async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        super::turn::TurnConn::send_to(self, payload, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        super::turn::TurnConn::recv_from(self, buf).await
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(super::turn::TurnConn::local_addr(self))
    }
    fn close(&self) {
        super::turn::TurnConn::close(self);
    }
}

// ---------------------------------------------------------------------------
// QUIC adapter: Go hands the finalmask `net.PacketConn` straight to
// quic-go; quinn wants an `AsyncUdpSocket`, so bridge the async
// send_to/recv_from conn through two tasks and channels. Sends are
// enqueued (try_send never blocks) and written in order by one task;
// receives are buffered by one task into an mpsc the endpoint polls.
// ---------------------------------------------------------------------------

/// Raw system UDP dial for finalmask stacks: bind the unspecified
/// address of the destination's family on an ephemeral port (Go
/// `DialSystem` UDP), so transports do not duplicate it.
pub fn system_dial_udp() -> DialUdpFn {
    Arc::new(|dest| {
        Box::pin(async move {
            let bind = super::super::system_dialer::gateway_bind_addr(dest);
            let socket = UdpSocket::bind(bind).await?;
            super::super::system_dialer::protect_udp_socket(&socket)?;
            Ok(Arc::new(socket))
        })
    })
}

type QuinnRecvItem = std::io::Result<(Vec<u8>, SocketAddr)>;

struct QuinnMaskSocket {
    local: SocketAddr,
    recv_rx: std::sync::Mutex<tokio::sync::mpsc::Receiver<QuinnRecvItem>>,
    send_tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    // Dropping the socket ends the recv task and closes the mask conn,
    // like Go closing the quic transport's packet conn.
    conn: BoxMaskPacketConn,
    drop_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl std::fmt::Debug for QuinnMaskSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnMaskSocket")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl Drop for QuinnMaskSocket {
    fn drop(&mut self) {
        if let Some(tx) = self.drop_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        self.conn.close();
    }
}

struct QuinnMaskPoller;

impl std::fmt::Debug for QuinnMaskPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnMaskPoller").finish()
    }
}

impl quinn::UdpPoller for QuinnMaskPoller {
    fn poll_writable(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Sends only enqueue; the send task absorbs backpressure.
        std::task::Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for QuinnMaskSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(QuinnMaskPoller)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        let closed =
            || std::io::Error::new(std::io::ErrorKind::BrokenPipe, "finalmask send task closed");
        match transmit.segment_size {
            Some(segment) if segment > 0 && transmit.contents.len() > segment => {
                for chunk in transmit.contents.chunks(segment) {
                    self.send_tx
                        .send((chunk.to_vec(), transmit.destination))
                        .map_err(|_| closed())?;
                }
                Ok(())
            }
            _ => self
                .send_tx
                .send((transmit.contents.to_vec(), transmit.destination))
                .map_err(|_| closed()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut rx = self.recv_rx.lock().unwrap();
        let first = match rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(item)) => item?,
            std::task::Poll::Ready(None) => {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "finalmask packet conn closed",
                )));
            }
            std::task::Poll::Pending => return std::task::Poll::Pending,
        };
        let mut count = 0;
        let mut item = Some(first);
        while count < bufs.len() && count < meta.len() {
            let (data, addr) = match item.take() {
                Some(pair) => pair,
                None => match rx.try_recv() {
                    Ok(Ok(pair)) => pair,
                    // A queued error surfaces on the next poll_recv;
                    // packets already filled are delivered first. The
                    // error item is consumed here only when nothing
                    // was filled yet, which cannot happen (first was
                    // Ok), so dropping it loses just the error report
                    // after the channel closes behind it.
                    Ok(Err(_)) | Err(_) => break,
                },
            };
            let len = data.len().min(bufs[count].len());
            bufs[count][..len].copy_from_slice(&data[..len]);
            meta[count] = quinn::udp::RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        std::task::Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

/// QUIC client endpoint on a socket that has been through the
/// Android VpnService.protect hook (no-op elsewhere), unlike
/// `quinn::Endpoint::client` which hides its socket.
/// Go ChromeParrot endpoint shape (increment 235): zero-length
/// local connection IDs (quic-go
/// ZeroLengthConnectionIDGenerator), grease_quic_bit off.
pub fn chrome_parrot_endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    config.cid_generator(|| {
        Box::new(quinn_proto::RandomConnectionIdGenerator::new(0))
            as Box<dyn quinn_proto::ConnectionIdGenerator>
    });
    config.grease_quic_bit(false);
    config
}

/// ChromeParrot client config shape: initial destination CID
/// fixed at 8 bytes (Go GenerateChromeConnectionIDForInitial).
pub fn chrome_parrot_client_config(config: &mut quinn::ClientConfig) {
    use quinn_proto::ConnectionIdGenerator as _;
    config.initial_dst_cid_provider(std::sync::Arc::new(|| {
        quinn_proto::RandomConnectionIdGenerator::new(8).generate_cid()
    }));
}

pub fn quinn_client_endpoint(bind: SocketAddr) -> Result<quinn::Endpoint> {
    quinn_client_endpoint_parrot(bind, false)
}

pub fn quinn_client_endpoint_parrot(
    bind: SocketAddr,
    chrome_parrot: bool,
) -> Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(bind)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        super::super::system_dialer::protect_outbound_socket(socket.as_raw_fd())?;
    }
    let runtime =
        quinn::default_runtime().ok_or_else(|| Error::Message("no async runtime found".into()))?;
    Ok(quinn::Endpoint::new(
        if chrome_parrot {
            chrome_parrot_endpoint_config()
        } else {
            quinn::EndpointConfig::default()
        },
        None,
        socket,
        runtime,
    )?)
}

/// Adapt a finalmask packet conn to quinn's abstract UDP socket for
/// `Endpoint::new_with_abstract_socket`. `local_addr` is the fallback
/// when the mask stack cannot report one (e.g. udphop). Must be
/// called inside a tokio runtime; without one the socket reports
/// closed-channel errors instead of panicking.
pub fn quinn_socket(
    conn: BoxMaskPacketConn,
    local_addr: SocketAddr,
) -> Arc<dyn quinn::AsyncUdpSocket> {
    let local = conn.local_addr().unwrap_or(local_addr);
    let (recv_tx, recv_rx) = tokio::sync::mpsc::channel::<QuinnRecvItem>(1024);
    let (send_tx, mut send_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
    let (drop_tx, mut drop_rx) = tokio::sync::oneshot::channel::<()>();
    if tokio::runtime::Handle::try_current().is_ok() {
        let recv_conn = conn.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    _ = &mut drop_rx => break,
                    result = recv_conn.recv_from(&mut buf) => match result {
                        Ok((n, addr)) => {
                            if recv_tx.send(Ok((buf[..n].to_vec(), addr))).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = recv_tx
                                .send(Err(std::io::Error::other(e.to_string())))
                                .await;
                            break;
                        }
                    },
                }
            }
        });
        let send_conn = conn.clone();
        tokio::spawn(async move {
            while let Some((data, addr)) = send_rx.recv().await {
                // try_send already reported success to quinn; a wire
                // error (e.g. ICMP unreachable) drops this packet.
                let _ = send_conn.send_to(&data, addr).await;
            }
        });
    }
    Arc::new(QuinnMaskSocket {
        local,
        recv_rx: std::sync::Mutex::new(recv_rx),
        send_tx,
        conn,
        drop_tx: std::sync::Mutex::new(Some(drop_tx)),
    })
}
