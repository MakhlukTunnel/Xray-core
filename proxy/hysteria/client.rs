//! Port of Go `proxy/hysteria/client.go`: TCP request/response
//! over a QUIC stream, UDPWriter/UDPReader with fragmentation,
//! and the outbound handler caching one authenticated client
//! (Go's client manager outcome).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, BoxStream, Destination, Network, PacketConn};
use crate::common::protocol::SessionContext;
use crate::features::outbound::OutboundHandler;
use crate::transport::internet::hysteria::conn::InterConn;
use crate::transport::internet::hysteria::dialer::{Client as TransportClient, DialSettings, dial};

use super::frag::{Defragger, UDPMessage, frag_udp_message, parse_udp_message_with_last};
use super::protocol::{read_tcp_response, write_tcp_request};

/// Datagram sink/source the UDP writer/reader run over (Go
/// `*hysteria.InterConn` in production, a fake in tests).
#[async_trait]
pub trait DatagramConn: Send + Sync {
    fn send_datagram(&self, msg: &[u8]) -> Result<()>;
    fn max_datagram_size(&self) -> Option<usize>;
    async fn recv_datagram(&self) -> Result<Vec<u8>>;
}

#[async_trait]
impl DatagramConn for InterConn {
    fn send_datagram(&self, msg: &[u8]) -> Result<()> {
        self.write_datagram(msg)
    }
    fn max_datagram_size(&self) -> Option<usize> {
        InterConn::max_datagram_size(self)
    }
    async fn recv_datagram(&self) -> Result<Vec<u8>> {
        Ok(self.read_datagram().await?.to_vec())
    }
}

/// Go `UDPWriter`. Not concurrent-safe in Go; here a Mutex
/// serializes the address cache.
pub struct UDPWriter {
    conn: Arc<dyn DatagramConn>,
    default_addr: String,
    last_dest: Mutex<Option<Destination>>,
    last_addr: Mutex<String>,
    buf: Mutex<Vec<u8>>,
}

impl UDPWriter {
    pub fn new(conn: Arc<dyn DatagramConn>, default_addr: String) -> Self {
        Self {
            conn,
            default_addr,
            last_dest: Mutex::new(None),
            last_addr: Mutex::new(String::new()),
            buf: Mutex::new(vec![0u8; 64 * 1024]),
        }
    }
    fn send_message(&self, msg: &UDPMessage) -> Result<()> {
        let mut buf = self.buf.lock().unwrap();
        match msg.serialize_into(&mut buf) {
            // Go silently drops when Serialize returns -1.
            None => Ok(()),
            Some(n) => {
                let data = buf[..n].to_vec();
                drop(buf);
                self.conn.send_datagram(&data)
            }
        }
    }
    /// Go `WriteMultiBuffer` for one buffer: `dest` is the
    /// per-packet UDP destination when present.
    pub fn write_packet(&self, data: &[u8], dest: Option<&Destination>) -> Result<()> {
        let addr = match dest {
            Some(dest) => {
                let mut last_dest = self.last_dest.lock().unwrap();
                let mut last_addr = self.last_addr.lock().unwrap();
                if last_dest.as_ref() != Some(dest) {
                    *last_dest = Some(dest.clone());
                    *last_addr = dest.net_addr();
                }
                last_addr.clone()
            }
            None => self.default_addr.clone(),
        };
        let mut msg = UDPMessage {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            address: addr,
            data: data.to_vec(),
        };
        if let Some(max) = self.conn.max_datagram_size()
            && msg.size() > max
        {
            // Go reacts to DatagramTooLargeError by
            // fragmenting with a random packet ID.
            msg.packet_id = rand::rng().random_range(1..=0xFFFF);
            for frag in frag_udp_message(&msg, max) {
                self.send_message(&frag)?;
            }
            return Ok(());
        }
        self.send_message(&msg)
    }
}

/// Go `UDPReader`.
pub struct UDPReader {
    conn: Arc<dyn DatagramConn>,
    defragger: Mutex<Defragger>,
    last_addr: Mutex<String>,
    last_dest: Mutex<Option<Destination>>,
    first: Mutex<Option<(Vec<u8>, Destination)>>,
}

impl UDPReader {
    pub fn new(conn: Arc<dyn DatagramConn>) -> Self {
        Self {
            conn,
            defragger: Mutex::new(Defragger::new()),
            last_addr: Mutex::new(String::new()),
            last_dest: Mutex::new(None),
            first: Mutex::new(None),
        }
    }
    pub fn set_first(&self, packet: (Vec<u8>, Destination)) {
        *self.first.lock().unwrap() = Some(packet);
    }
    /// Go `ReadMultiBuffer` for one packet. The returned
    /// destination is a copy; mutating it does not pollute the
    /// cache.
    pub async fn read_packet(&self) -> Result<(Vec<u8>, Destination)> {
        if let Some(first) = self.first.lock().unwrap().take() {
            return Ok(first);
        }
        loop {
            let datagram = self.conn.recv_datagram().await?;
            let last_addr = self.last_addr.lock().unwrap().clone();
            let Ok(msg) = parse_udp_message_with_last(&datagram, &last_addr) else {
                continue;
            };
            let Some(msg) = self.defragger.lock().unwrap().feed(msg) else {
                continue;
            };
            let dest = {
                let mut last_addr = self.last_addr.lock().unwrap();
                let mut last_dest = self.last_dest.lock().unwrap();
                if msg.address != *last_addr {
                    match Destination::parse_str(&msg.address, Network::Udp) {
                        Ok(parsed) => {
                            *last_addr = msg.address.clone();
                            *last_dest = Some(parsed);
                        }
                        Err(_) => continue,
                    }
                }
                last_dest.clone().unwrap()
            };
            return Ok((msg.data, dest));
        }
    }
}

/// PacketConn over one UDP session (client connect_packet and
/// server UDP dispatch share it).
pub struct UdpPacketConn {
    writer: UDPWriter,
    reader: UDPReader,
    inter: Arc<InterConn>,
    /// Host stream-limit permit (client UDP sessions only).
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl UdpPacketConn {
    pub fn new(inter: InterConn, default_addr: String) -> Arc<Self> {
        let inter = Arc::new(inter);
        let conn: Arc<dyn DatagramConn> = inter.clone();
        Arc::new(Self {
            writer: UDPWriter::new(conn.clone(), default_addr),
            reader: UDPReader::new(conn),
            inter,
            _permit: None,
        })
    }
    pub fn set_first(&self, packet: (Vec<u8>, Destination)) {
        self.reader.set_first(packet);
    }
}

#[async_trait]
impl PacketConn for UdpPacketConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.writer.write_packet(payload, None)
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        Ok(self.reader.read_packet().await?.0)
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        self.writer.write_packet(payload, Some(destination))
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        self.reader.read_packet().await
    }
    fn close(&self) {
        self.inter.close();
    }
}

/// TCP stream wrapper: writes the TCP request first, consumes
/// the TCP response before any downlink bytes (Go runs both
/// directions concurrently; ordering on the wire is the same).
struct TcpConnStream {
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    inner: BoxStream,
    request: Option<Vec<u8>>,
    request_written: usize,
    response: Mutex<Option<Pin<Box<dyn Future<Output = Result<BoxStream>> + Send>>>>,
}

impl TcpConnStream {
    fn new(inner: BoxStream, target: &Destination) -> Self {
        Self {
            _permit: None,
            inner,
            request: Some(write_tcp_request(&target.net_addr())),
            request_written: 0,
            response: Mutex::new(None),
        }
    }
}

impl AsyncRead for TcpConnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.response.lock().unwrap().is_none() && self.request.is_some() {
            // Response cannot arrive before the request is out;
            // drive the write first.
            match self.as_mut().poll_write_request(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.as_mut().poll_response(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_read(cx, buf),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl TcpConnStream {
    fn poll_response(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut response = self.response.lock().unwrap().take();
        if let Some(fut) = response.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(stream)) => {
                    self.inner = stream;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        e.to_string(),
                    )));
                }
                Poll::Pending => {
                    *self.response.lock().unwrap() = response;
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
    fn poll_write_request(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(request) = self.request.clone() else {
            return Poll::Ready(Ok(()));
        };
        while self.request_written < request.len() {
            let written = self.request_written;
            match Pin::new(&mut self.inner).poll_write(cx, &request[written..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.request_written += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.request = None;
        // Now read the response header from the same stream.
        let mut stream =
            std::mem::replace(&mut self.inner, Box::pin(tokio::io::empty()) as BoxStream);
        *self.response.lock().unwrap() = Some(Box::pin(async move {
            let (ok, msg) = read_tcp_response(&mut stream).await?;
            if !ok {
                return Err(Error::Message(msg));
            }
            Ok(stream)
        }));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpConnStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.request.is_some() {
            match self.as_mut().poll_write_request(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // Uplink may flow while the response is still pending
        // (Go copies both directions concurrently); the stream is
        // temporarily owned by the response future, so buffer by
        // returning Pending until it resolves. The server writes
        // its response immediately, so this does not stall data.
        match self.as_mut().poll_response(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Host-set concurrent flow limits per Hysteria outbound
/// (Android FFI `HysteriaStreamLimits`); unset means the
/// QUIC transport limits alone apply, as in Go. Clients built
/// after registration capture the limits; excess flows wait
/// for a slot instead of opening more streams/sessions.
static STREAM_LIMITS: Mutex<Option<(usize, usize)>> = Mutex::new(None);

pub fn register_stream_limits(limits: Option<(usize, usize)>) {
    *STREAM_LIMITS.lock().unwrap() = limits;
}

pub struct HysteriaClient {
    pub tag: String,
    pub server: Destination,
    settings: DialSettings,
    cached: tokio::sync::Mutex<Option<Arc<TransportClient>>>,
    tcp_limit: Option<Arc<tokio::sync::Semaphore>>,
    udp_limit: Option<Arc<tokio::sync::Semaphore>>,
}

impl HysteriaClient {
    pub fn new(tag: impl Into<String>, server: Destination, settings: DialSettings) -> Self {
        let limits = *STREAM_LIMITS.lock().unwrap();
        Self {
            tag: tag.into(),
            server,
            settings,
            cached: tokio::sync::Mutex::new(None),
            tcp_limit: limits.map(|(tcp, _)| Arc::new(tokio::sync::Semaphore::new(tcp.max(1)))),
            udp_limit: limits.map(|(_, udp)| Arc::new(tokio::sync::Semaphore::new(udp.max(1)))),
        }
    }
    async fn client(&self) -> Result<Arc<TransportClient>> {
        let mut cached = self.cached.lock().await;
        if let Some(client) = cached.as_ref()
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        let client = dial(&self.server, &self.settings).await?;
        *cached = Some(client.clone());
        Ok(client)
    }
}

#[async_trait]
impl OutboundHandler for HysteriaClient {
    fn tag(&self) -> &str {
        &self.tag
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        if session.destination.network == Network::Udp {
            let conn = self.connect_packet(session).await?;
            return Ok(crate::common::net::packet_conn_stream(conn));
        }
        let permit = match &self.tcp_limit {
            Some(limit) => Some(
                limit
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::Message("hysteria stream limit closed".into()))?,
            ),
            None => None,
        };
        let client = self.client().await?;
        crate::common::errors::log_info(format!(
            "tunneling request to {} via TCP:{}",
            session.destination.go_string(),
            self.server.net_addr()
        ));
        let stream = client.tcp().await?;
        let mut wrapped = TcpConnStream::new(stream, &session.destination);
        wrapped._permit = permit;
        // Flush the TCP request eagerly like Go's buffered writer.
        wrapped.write_all(&[]).await.map_err(Error::Io)?;
        Ok(Box::pin(wrapped))
    }
    async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
        let permit = match &self.udp_limit {
            Some(limit) => Some(
                limit
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::Message("hysteria stream limit closed".into()))?,
            ),
            None => None,
        };
        let client = self.client().await?;
        crate::common::errors::log_info(format!(
            "tunneling request to {} via UDP:{}",
            session.destination.go_string(),
            self.server.net_addr()
        ));
        if !client.udp_enabled {
            return Err(Error::Message("udp requires hysteria udp transport".into()));
        }
        let inter = client.udp();
        let mut conn = UdpPacketConn::new(inter, session.destination.net_addr());
        if let Some(conn) = Arc::get_mut(&mut conn) {
            conn._permit = permit;
        }
        Ok(conn as BoxPacketConn)
    }
}
