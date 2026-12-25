//! MASQUE tunnel connection, mirroring Go
//! `transport/internet/masque/conn.go`: an IP-packet connection over
//! a CONNECT-IP [`connectip::Conn`], plus the server-side
//! [`ServerConn`] handed to the proxy by the hub (Go `hub.go`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use tokio::sync::{Mutex, Notify};

use super::connectip::capsule::AssignedAddress;
use super::connectip::{self, Prefix};
use crate::common::errors::{Error, Result};

/// Go `PacketTooBigError`: the packet did not fit the tunnel; the
/// ICMP Packet Too Big packet to send back to the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketTooBigError {
    pub icmp: Vec<u8>,
}

impl std::fmt::Display for PacketTooBigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("packet too big for the tunnel")
    }
}

impl std::error::Error for PacketTooBigError {}

/// The underlying HTTP connection, for addresses and teardown
/// (Go `httpConn`): a QUIC connection or an HTTP/2 connection.
pub trait HttpConn: Send + Sync {
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
    fn close(&self);
}

/// Go `quicConn`: closing sends H3_NO_ERROR. quinn only exposes
/// the local IP, so the endpoint address is carried alongside.
pub struct QuicHttpConn {
    pub conn: quinn::Connection,
    pub local: Option<SocketAddr>,
    /// Kept alive for the tunnel's lifetime: dropping a quinn
    /// endpoint closes its connections.
    pub _endpoint: quinn::Endpoint,
}

impl HttpConn for QuicHttpConn {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.conn.remote_address())
    }
    fn close(&self) {
        self.conn.close(quinn::VarInt::from_u32(0x100), b""); // H3_NO_ERROR
    }
}

/// Go `masque.Conn`: the client tunnel.
pub struct Conn {
    ip_conn: Arc<connectip::conn::Conn>,
    http_conn: Arc<dyn HttpConn>,
    /// The connectip client that opened the tunnel. Dropping it
    /// drops the H3 `SendRequest`, which lets the client driver
    /// go idle and close the QUIC connection.
    _client: Arc<dyn std::any::Any + Send + Sync>,
    local: Vec<IpAddr>,
    closed: AtomicBool,
}

impl Conn {
    pub(crate) fn new(
        ip_conn: Arc<connectip::conn::Conn>,
        http_conn: Arc<dyn HttpConn>,
        client: Arc<dyn std::any::Any + Send + Sync>,
        local: Vec<IpAddr>,
    ) -> Arc<Self> {
        let conn = Arc::new(Self {
            ip_conn,
            http_conn,
            _client: client,
            local,
            closed: AtomicBool::new(false),
        });
        tokio::spawn(serve_address_assignments(conn.clone()));
        tokio::spawn(serve_address_requests(conn.clone()));
        conn
    }

    pub fn local_addrs(&self) -> &[IpAddr] {
        &self.local
    }

    pub fn ip_conn(&self) -> &Arc<connectip::conn::Conn> {
        &self.ip_conn
    }

    /// Go `Conn.Read`: one IP packet.
    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        self.ip_conn.read_packet(buf).await
    }

    /// Go `Conn.Write`: on failure the tunnel is closed; a packet
    /// that does not fit yields [`PacketTooBigError`] (as
    /// `Error::Message` carrying the text, with the ICMP packet
    /// available via [`Conn::write_packet_icmp`]).
    pub async fn write_packet(&self, packet: &mut [u8]) -> Result<usize> {
        match self.write_packet_icmp(packet).await {
            Ok(None) => Ok(packet.len()),
            Ok(Some(icmp)) => Err(Error::Message(PacketTooBigError { icmp }.to_string())),
            Err(e) => Err(e),
        }
    }

    /// Like [`Conn::write_packet`], returning the ICMP Packet Too
    /// Big packet instead of an error, for the proxy netstack.
    pub async fn write_packet_icmp(&self, packet: &mut [u8]) -> Result<Option<Vec<u8>>> {
        match self.ip_conn.write_packet(packet).await {
            Ok(icmp) => Ok(icmp),
            Err(e) => {
                // Go logs and closes the tunnel on any send failure.
                if super::connectip::icmp::is_mtu_too_small(&e) {
                    crate::common::errors::log_warning_fmt(format_args!(
                        "MASQUE: closing the tunnel as it cannot carry {}-byte packets",
                        super::dialer::MIN_PACKET_SIZE
                    ));
                } else {
                    crate::common::errors::log_info_inner(
                        &e,
                        "MASQUE: closing the tunnel as sending failed",
                    );
                }
                self.close().await;
                Err(e)
            }
        }
    }

    /// Go `Conn.Close` (idempotent).
    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.ip_conn.close().await;
        self.http_conn.close();
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.http_conn.local_addr()
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.http_conn.remote_addr()
    }
}

/// Go `Conn.serveAddressAssignments`: close the tunnel when the
/// proxy withdraws a local address.
async fn serve_address_assignments(conn: Arc<Conn>) {
    loop {
        let assigned = match conn.ip_conn.receive_address_assignment().await {
            Ok(assigned) => assigned,
            Err(_) => return,
        };
        for addr in &conn.local {
            let kept = assigned
                .iter()
                .any(|a: &AssignedAddress| !a.rejected() && a.ip_prefix.contains(*addr));
            if !kept {
                crate::common::errors::log_info_fmt(format_args!(
                    "MASQUE: closing the tunnel as the proxy withdrew {addr}"
                ));
                conn.close().await;
                return;
            }
        }
        // Another IP family assigned later is only used after the
        // tunnel is set up again (Go logs this).
        let assigned_local = assigned.iter().filter(|a| !a.rejected()).count();
        if assigned_local > conn.local.len() {
            crate::common::errors::log_info(
                "MASQUE: the proxy assigned another IP family, which is used once the tunnel is set up again",
            );
        }
    }
}

/// Go `Conn.serveAddressRequests`: reject every address request
/// from the proxy.
async fn serve_address_requests(conn: Arc<Conn>) {
    loop {
        let request = match conn.ip_conn.receive_address_request().await {
            Ok(request) => request,
            Err(_) => return,
        };
        let rejected: Vec<Option<Prefix>> = vec![None; request.prefixes().len()];
        if request.respond(&rejected, &[]).await.is_err() {
            return;
        }
    }
}

/// The request that opened a server tunnel (Go `ServerConn.Request`
/// exposes the `*http.Request`; the proxy reads method, path,
/// headers and the `:protocol` token).
#[derive(Debug, Clone)]
pub struct ServerRequest {
    pub method: String,
    /// `:protocol` pseudo-header value, empty when absent.
    pub protocol: String,
    pub path: String,
    pub authority: String,
    pub headers: HashMap<String, Vec<String>>,
}

impl ServerRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }
}

/// How a [`ServerConn`] is answered: the hub owns the HTTP stream
/// halves until accept/reject.
pub(crate) enum Answer {
    /// HTTP/3 request stream plus its datagram router.
    H3 {
        stream: h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
        router: Arc<connectip::conn::DatagramRouter>,
    },
    /// HTTP/2 response sender plus request body stream.
    H2 {
        send_response: h2::server::SendResponse<bytes::Bytes>,
        recv: h2::RecvStream,
        bare: bool,
    },
    /// Test double: records the answer instead of writing HTTP.
    #[cfg(test)]
    Record {
        status: Arc<StdMutex<Option<(u16, HashMap<String, Vec<String>>)>>>,
        ip_conn: Arc<connectip::conn::Conn>,
    },
}

/// Go `masque.ServerConn`: one inbound CONNECT-IP request awaiting
/// the proxy's accept/reject decision.
pub struct ServerConn {
    request: ServerRequest,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    answer: Mutex<Option<Answer>>,
    ip_conn: StdMutex<Option<Arc<connectip::conn::Conn>>>,
    answered: AtomicBool,
    done: Notify,
    closed: AtomicBool,
}

impl ServerConn {
    pub(crate) fn new(
        request: ServerRequest,
        answer: Answer,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Arc<Self> {
        Arc::new(Self {
            request,
            local,
            remote,
            answer: Mutex::new(Some(answer)),
            ip_conn: StdMutex::new(None),
            answered: AtomicBool::new(false),
            done: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }

    pub fn request(&self) -> &ServerRequest {
        &self.request
    }

    /// Go `ServerConn.Accept`: answer 200 + Capsule-Protocol and
    /// return the CONNECT-IP connection. A second answer fails.
    pub async fn accept(&self) -> Result<Arc<connectip::conn::Conn>> {
        let answer = self
            .answer
            .lock()
            .await
            .take()
            .ok_or_else(|| Error::Message("the request was already answered".into()))?;
        self.answered.store(true, Ordering::SeqCst);
        let ip_conn = match answer {
            Answer::H3 { stream, router } => {
                connectip::proxy::Proxy::proxy_h3(stream, router).await?
            }
            Answer::H2 {
                send_response,
                recv,
                bare,
            } => connectip::proxy::Proxy::proxy_h2(send_response, recv, bare)?,
            #[cfg(test)]
            Answer::Record { status, ip_conn } => {
                *status.lock().unwrap() = Some((
                    200,
                    HashMap::from([("Capsule-Protocol".to_string(), vec!["?1".to_string()])]),
                ));
                ip_conn
            }
        };
        *self.ip_conn.lock().unwrap() = Some(ip_conn.clone());
        Ok(ip_conn)
    }

    /// Go `ServerConn.Reject`: answer with a status and headers.
    /// A no-op once answered.
    pub async fn reject(&self, status: u16, headers: &[(String, String)]) {
        let Some(answer) = self.answer.lock().await.take() else {
            return;
        };
        self.answered.store(true, Ordering::SeqCst);
        let mut builder = http::Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = builder.body(()).unwrap();
        match answer {
            Answer::H3 { stream, .. } => {
                let (mut send, _recv) = stream.split();
                let _ = send.send_response(response).await;
                send.finish().await.ok();
            }
            Answer::H2 {
                mut send_response, ..
            } => {
                if let Ok(mut send) = send_response.send_response(response, false) {
                    let _ = send.send_data(bytes::Bytes::new(), true);
                }
            }
            #[cfg(test)]
            Answer::Record { status: record, .. } => {
                let mut map: HashMap<String, Vec<String>> = HashMap::new();
                for (name, value) in headers {
                    map.entry(name.clone()).or_default().push(value.clone());
                }
                *record.lock().unwrap() = Some((status, map));
            }
        }
    }

    fn tunnel(&self) -> Option<Arc<connectip::conn::Conn>> {
        self.ip_conn.lock().unwrap().clone()
    }

    /// Go `ServerConn.Read`: `io.ErrClosedPipe` before accept.
    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        match self.tunnel() {
            Some(ip_conn) => ip_conn.read_packet(buf).await,
            None => Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            ))),
        }
    }

    /// Go `ServerConn.Write`.
    pub async fn write_packet(&self, packet: &mut [u8]) -> Result<usize> {
        match self.tunnel() {
            Some(ip_conn) => match ip_conn.write_packet(packet).await? {
                Some(icmp) => Err(Error::Message(PacketTooBigError { icmp }.to_string())),
                None => Ok(packet.len()),
            },
            None => Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            ))),
        }
    }

    /// Like [`ServerConn::write_packet`], returning the ICMP
    /// Packet Too Big packet for the proxy netstack.
    pub async fn write_packet_icmp(&self, packet: &mut [u8]) -> Result<Option<Vec<u8>>> {
        match self.tunnel() {
            Some(ip_conn) => ip_conn.write_packet(packet).await,
            None => Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            ))),
        }
    }

    /// Go `ServerConn.Close`: reject 500 if unanswered, close the
    /// tunnel, unblock the hub handler.
    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.reject(500, &[]).await;
        if let Some(ip_conn) = self.tunnel() {
            let _ = ip_conn.close().await;
        }
        self.done.notify_waiters();
    }

    pub(crate) async fn wait_done(&self) {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }
}
