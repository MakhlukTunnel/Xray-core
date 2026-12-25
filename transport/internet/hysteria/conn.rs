//! Port of Go `transport/internet/hysteria/conn.go` plus the
//! minimal HTTP/3 auth exchange. Go uses quic-go's http3 server
//! with a StreamDispatcher intercepting frame type 0x401; here the
//! auth request/response and SETTINGS are spoken directly over
//! quinn streams with stateless QPACK (capacity 0 advertised, so
//! peers must not use the dynamic table), which leaves raw bidi
//! streams free for TCP requests exactly like the dispatcher.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::proxy::hysteria::account::config::MemoryUser;

use super::config::{
    AUTH_REQUEST_PADDING, AUTH_RESPONSE_PADDING, COMMON_HEADER_CC_RX, COMMON_HEADER_PADDING,
    FRAME_TYPE_TCP_REQUEST, REQUEST_HEADER_AUTH, RESPONSE_HEADER_UDP_ENABLED, STATUS_AUTH_OK,
    UDP_MESSAGE_CHAN_SIZE, URL_HOST, URL_PATH,
};

/// Byte counters kept from the earlier stub (transport test).
pub struct HysteriaConn {
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
}

impl HysteriaConn {
    pub fn new() -> Self {
        Self {
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
        }
    }
    pub fn record_sent(&self, n: usize) {
        self.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn record_recv(&self, n: usize) {
        self.bytes_recv.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn total_sent(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed)
    }
    pub fn total_recv(&self) -> u64 {
        self.bytes_recv.load(Ordering::Relaxed)
    }
}

impl Default for HysteriaConn {
    fn default() -> Self {
        Self::new()
    }
}

// ---- QUIC varint helpers (shared with proxy protocol) ----

pub fn varint_write(val: u64, buf: &mut Vec<u8>) {
    crate::proxy::hysteria::protocol::QuicVarint::write(val, buf)
}

pub async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        recv.read_exact(&mut rest)
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        for b in rest {
            val = (val << 8) | b as u64;
        }
    }
    Ok(val)
}

/// Read one HTTP/3 frame: type varint + length varint + payload.
pub async fn read_frame(recv: &mut quinn::RecvStream) -> Result<(u64, Vec<u8>)> {
    let ty = read_varint(recv).await?;
    let len = read_varint(recv).await? as usize;
    if len > 1 << 20 {
        return Err(Error::Message("h3 frame too large".into()));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
    }
    Ok((ty, payload))
}

pub fn frame_bytes(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload.len() + 4);
    varint_write(ty, &mut buf);
    varint_write(payload.len() as u64, &mut buf);
    buf.extend_from_slice(payload);
    buf
}

/// SETTINGS frame advertising QPACK capacity 0 and blocked
/// streams 0, so the peer encodes headers statelessly.
pub fn settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    varint_write(0x01, &mut payload); // QPACK_MAX_TABLE_CAPACITY
    varint_write(0, &mut payload);
    varint_write(0x07, &mut payload); // QPACK_BLOCKED_STREAMS
    varint_write(0, &mut payload);
    frame_bytes(0x04, &payload)
}

/// Open the control stream and send SETTINGS; also open QPACK
/// encoder/decoder streams (empty, capacity 0) like Go's http3.
pub async fn open_control_streams(conn: &quinn::Connection) -> Result<Vec<quinn::SendStream>> {
    let mut keep = Vec::new();
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let mut buf = vec![0x00]; // control stream type
    buf.extend_from_slice(&settings_frame());
    control
        .write_all(&buf)
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    keep.push(control);
    for ty in [0x02u8, 0x03] {
        // QPACK encoder / decoder stream types.
        let mut s = conn
            .open_uni()
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        s.write_all(&[ty])
            .await
            .map_err(|e| Error::Message(e.to_string()))?;
        keep.push(s);
    }
    Ok(keep)
}

pub type Headers = Vec<(String, String)>;

pub fn encode_headers(headers: &[(String, String)]) -> Vec<u8> {
    let fields: Vec<h3::qpack::HeaderField> = headers
        .iter()
        .map(|(n, v)| h3::qpack::HeaderField::new(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    let mut buf = Vec::new();
    let _ = h3::qpack::encode_stateless(&mut buf, fields.iter());
    buf
}

pub fn decode_headers(payload: &[u8]) -> Result<Headers> {
    let mut slice: &[u8] = payload;
    let decoded = h3::qpack::decode_stateless(&mut slice, 1 << 20)
        .map_err(|e| Error::Message(format!("qpack decode: {e}")))?;
    Ok(decoded
        .fields
        .iter()
        .map(|f| {
            (
                String::from_utf8_lossy(&f.name).into_owned(),
                String::from_utf8_lossy(&f.value).into_owned(),
            )
        })
        .collect())
}

pub fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Client side of Go `clientImpl.authenticate`: POST
/// https://hysteria/auth, expect status 233. Returns
/// (udp_enabled, cc_rx).
pub async fn client_authenticate(
    conn: &quinn::Connection,
    auth: &str,
    brutal_down: u64,
) -> Result<(bool, u64)> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let headers: Headers = vec![
        (":method".into(), "POST".into()),
        (":scheme".into(), "https".into()),
        (":authority".into(), URL_HOST.into()),
        (":path".into(), URL_PATH.into()),
        (REQUEST_HEADER_AUTH.into(), auth.to_string()),
        (COMMON_HEADER_CC_RX.into(), brutal_down.to_string()),
        (
            COMMON_HEADER_PADDING.into(),
            AUTH_REQUEST_PADDING.generate_string(),
        ),
        ("content-length".into(), "0".into()),
    ];
    send.write_all(&frame_bytes(0x01, &encode_headers(&headers)))
        .await
        .map_err(|e| Error::Message(e.to_string()))?;
    let _ = send.finish();
    let (ty, payload) = read_frame(&mut recv).await?;
    if ty != 0x01 {
        return Err(Error::Message(format!("unexpected h3 frame {ty}")));
    }
    let resp = decode_headers(&payload)?;
    let status: u16 = header(&resp, ":status")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != STATUS_AUTH_OK {
        return Err(Error::Message(format!("auth failed code {status}")));
    }
    let udp = header(&resp, RESPONSE_HEADER_UDP_ENABLED) == Some("true");
    let cc_rx = header(&resp, COMMON_HEADER_CC_RX)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((udp, cc_rx))
}

/// Server auth response headers (Go hub.go auth handler).
pub fn auth_ok_headers(udp_enabled: bool, brutal_down: u64) -> Headers {
    vec![
        (":status".into(), STATUS_AUTH_OK.to_string()),
        (RESPONSE_HEADER_UDP_ENABLED.into(), udp_enabled.to_string()),
        (COMMON_HEADER_CC_RX.into(), brutal_down.to_string()),
        (
            COMMON_HEADER_PADDING.into(),
            AUTH_RESPONSE_PADDING.generate_string(),
        ),
        ("content-length".into(), "0".into()),
    ]
}

// ---- TCP stream (Go interConn over a QUIC stream) ----

/// A QUIC bidi stream presented as a byte stream. On the client
/// the first write is prefixed with frame type 0x401 (Go
/// interConn.Write); the server consumes that varint before
/// handing the stream up.
pub struct TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    write_prefix: Option<Vec<u8>>,
    pub user: Option<Arc<MemoryUser>>,
    pub remote: std::net::SocketAddr,
}

impl TcpStream {
    pub fn client(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        remote: std::net::SocketAddr,
    ) -> Self {
        let mut prefix = Vec::new();
        varint_write(FRAME_TYPE_TCP_REQUEST, &mut prefix);
        Self {
            send,
            recv,
            write_prefix: Some(prefix),
            user: None,
            remote,
        }
    }
    pub fn server(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        user: Option<Arc<MemoryUser>>,
        remote: std::net::SocketAddr,
    ) -> Self {
        Self {
            send,
            recv,
            write_prefix: None,
            user,
            remote,
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        match self.recv.poll_read(cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                e.to_string(),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(prefix) = self.write_prefix.take() {
            // Go prepends the frame type to the first payload write
            // under the same lock; a partial prefix write is not
            // possible with quinn's poll_write for 2 bytes in
            // practice, but loop via write_all semantics below.
            let mut combined = prefix;
            combined.extend_from_slice(buf);
            return match Pin::new(&mut self.send).poll_write(cx, &combined) {
                Poll::Ready(Ok(n)) => {
                    if n < 2 {
                        self.write_prefix = Some(combined[n..2].to_vec());
                        Poll::Ready(Ok(0))
                    } else {
                        Poll::Ready(Ok(n - 2))
                    }
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                ))),
                Poll::Pending => {
                    self.write_prefix = Some(combined[..2].to_vec());
                    Poll::Pending
                }
            };
        }
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.send).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

// ---- UDP sessions (Go udpSessionManager + InterConn) ----

struct Session {
    tx: mpsc::Sender<Bytes>,
    last_active: Instant,
}

/// Go `udpSessionManager`.
pub struct UdpSessionManager {
    sessions: Mutex<HashMap<u32, Session>>,
    next_id: AtomicU64,
    conn: quinn::Connection,
}

pub type AddConnFn = Arc<dyn Fn(InterConn) + Send + Sync>;

impl UdpSessionManager {
    pub fn new(conn: quinn::Connection) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            conn,
        })
    }
    /// Client side: allocate a session (Go `udp()`).
    pub fn udp(self: &Arc<Self>, user: Option<Arc<MemoryUser>>) -> InterConn {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u32;
        let (tx, rx) = mpsc::channel(UDP_MESSAGE_CHAN_SIZE);
        self.sessions.lock().unwrap().insert(
            id,
            Session {
                tx,
                last_active: Instant::now(),
            },
        );
        InterConn {
            id,
            rx: Mutex::new(Some(rx)),
            manager: self.clone(),
            user,
            remote: self.conn.remote_address(),
        }
    }
    /// Server side: feed one datagram (Go `feed`); unknown session
    /// IDs create a session and invoke `add_conn` once.
    pub fn feed(
        self: &Arc<Self>,
        msg: Bytes,
        add_conn: &AddConnFn,
        user: &Option<Arc<MemoryUser>>,
    ) {
        if msg.len() < 4 {
            return;
        }
        let id = u32::from_be_bytes(msg[0..4].try_into().unwrap());
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(&id) {
            session.last_active = Instant::now();
            let _ = session.tx.try_send(msg);
            return;
        }
        let (tx, rx) = mpsc::channel(UDP_MESSAGE_CHAN_SIZE);
        let _ = tx.try_send(msg);
        sessions.insert(
            id,
            Session {
                tx,
                last_active: Instant::now(),
            },
        );
        drop(sessions);
        add_conn(InterConn {
            id,
            rx: Mutex::new(Some(rx)),
            manager: self.clone(),
            user: user.clone(),
            remote: self.conn.remote_address(),
        });
    }
    fn remove(&self, id: u32) {
        self.sessions.lock().unwrap().remove(&id);
    }
    fn close_all(&self) {
        self.sessions.lock().unwrap().clear();
    }
    /// Go cleanup ticker: close sessions idle longer than timeout.
    pub fn spawn_cleanup(self: &Arc<Self>, idle_timeout: Duration) {
        if idle_timeout.is_zero() {
            return;
        }
        let manager = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                if manager.conn.close_reason().is_some() {
                    break;
                }
                let now = Instant::now();
                manager
                    .sessions
                    .lock()
                    .unwrap()
                    .retain(|_, s| now.duration_since(s.last_active) <= idle_timeout);
            }
        });
    }
    /// Datagram receive loop; closes all sessions on error (Go).
    pub fn spawn_recv_loop(
        self: &Arc<Self>,
        add_conn: Option<AddConnFn>,
        user: Option<Arc<MemoryUser>>,
    ) {
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                match manager.conn.read_datagram().await {
                    Ok(msg) => match &add_conn {
                        Some(add) => manager.feed(msg, add, &user),
                        None => {
                            if msg.len() >= 4 {
                                let id = u32::from_be_bytes(msg[0..4].try_into().unwrap());
                                let mut sessions = manager.sessions.lock().unwrap();
                                if let Some(session) = sessions.get_mut(&id) {
                                    session.last_active = Instant::now();
                                    let _ = session.tx.try_send(msg);
                                }
                            }
                        }
                    },
                    Err(_) => break,
                }
            }
            manager.close_all();
        });
    }
}

/// Go `InterConn` for UDP: one datagram per read/write, session ID
/// stamped on write.
pub struct InterConn {
    pub id: u32,
    rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
    manager: Arc<UdpSessionManager>,
    pub user: Option<Arc<MemoryUser>>,
    pub remote: std::net::SocketAddr,
}

impl InterConn {
    pub async fn read_datagram(&self) -> Result<Bytes> {
        let mut rx = {
            let mut guard = self.rx.lock().unwrap();
            guard.take().ok_or(Error::Closed)?
        };
        let msg = rx.recv().await;
        *self.rx.lock().unwrap() = Some(rx);
        msg.ok_or(Error::Closed)
    }
    /// Go InterConn.Write: overwrite first 4 bytes with session ID.
    pub fn write_datagram(&self, msg: &[u8]) -> Result<()> {
        self.write_datagram_owned(BytesMut::from(msg))
    }
    /// Stamp the session ID into the headroom and hand the buffer
    /// to QUIC as-is: one allocation end to end.
    pub fn write_datagram_owned(&self, mut msg: BytesMut) -> Result<()> {
        if msg.len() < 4 {
            return Err(Error::Message("message too short".into()));
        }
        msg[0..4].copy_from_slice(&self.id.to_be_bytes());
        self.manager
            .conn
            .send_datagram(msg.freeze())
            .map_err(|e| Error::Message(e.to_string()))
    }
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.manager.conn.max_datagram_size()
    }
    pub fn close(&self) {
        self.manager.remove(self.id);
    }
}

pub fn boxed_tcp(stream: TcpStream) -> BoxStream {
    Box::pin(stream)
}
