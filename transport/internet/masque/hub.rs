//! MASQUE transport hub (listener), mirroring Go
//! `transport/internet/masque/hub.go`: HTTP/3 and/or HTTP/2 by
//! ALPN, path matching, CONNECT-IP request validation, and
//! [`ServerConn`] delivery to the proxy handler.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Mutex;

use super::config_pb::Config;
use super::conn::{Answer, ServerConn, ServerRequest};
use super::connectip;
use super::dialer::{server_values, transport_from_values};
use super::http2_server::{HTTP2_HANDSHAKE_TIMEOUT, Http2RequestHandler, serve_http2};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::transport::internet::config_pb::QuicParams;
use crate::transport::internet::finalmask::FinalMask;
use crate::transport::internet::finalmask::finalmask::quinn_socket;
use crate::transport::internet::hysteria::congestion::utils::{
    CongestionHandle, effective_params, masque_choice,
};
use crate::transport::internet::tls::TlsServer;

/// Go `internet.ConnHandler` for MASQUE: receives each inbound
/// tunnel request; the proxy accepts or rejects it.
pub type ConnHandler = Arc<dyn Fn(Arc<ServerConn>) + Send + Sync>;

/// Listen inputs, mirroring Go's `MemoryStreamConfig` slice.
pub struct ListenSettings {
    pub config: Config,
    pub tls: Option<Arc<TlsServer>>,
    pub alpn: Vec<String>,
    pub quic_params: Option<QuicParams>,
    pub finalmask: Option<Arc<FinalMask>>,
}

/// Go `serverVersions`.
pub fn server_versions(alpn: &[String]) -> (bool, bool) {
    let h2 = alpn.iter().any(|p| p == "h2");
    let h3 = alpn.iter().any(|p| p == "h3") || !h2;
    (h2, h3)
}

/// Go `pathMatcher`: exact path plus exact query values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMatcher {
    path: String,
    query: Vec<(String, Vec<String>)>,
}

impl PathMatcher {
    pub fn new(path: &str) -> Result<Self> {
        // Go url.ParseRequestURI + leading slash requirement.
        if !path.starts_with('/') || path.contains(' ') || path.contains('#') {
            return Err(Error::Message(format!("invalid path: {path}")));
        }
        let (path_part, query_part) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path, None),
        };
        Ok(Self {
            path: percent_decode_path(path_part),
            query: parse_query(query_part.unwrap_or_default()),
        })
    }

    pub fn matches(&self, request_path: &str) -> bool {
        let (path_part, query_part) = match request_path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (request_path, None),
        };
        percent_decode_path(path_part) == self.path
            && parse_query(query_part.unwrap_or_default()) == self.query
    }
}

fn percent_decode_path(path: &str) -> String {
    // Go URL.Path is percent-decoded (%2A matches *).
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(value) = u8::from_str_radix(&path[i + 1..i + 3], 16)
        {
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> Vec<(String, Vec<String>)> {
    let mut map: Vec<(String, Vec<String>)> = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_path(&key.replace('+', " "));
        let value = percent_decode_path(&value.replace('+', " "));
        match map.iter_mut().find(|(k, _)| *k == key) {
            Some((_, values)) => values.push(value),
            None => map.push((key, vec![value])),
        }
    }
    map.sort();
    map
}

/// Go `masque.Listener`.
pub struct Listener {
    addr: SocketAddr,
    cancel: Arc<AtomicBool>,
    endpoint: Option<quinn::Endpoint>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Listener {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Go `Listener.Close`.
    pub async fn close(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(quinn::VarInt::from_u32(0x100), b"");
        }
        for task in self.tasks.lock().await.drain(..) {
            task.abort();
        }
    }
}

/// Go `masque.Listen`.
pub async fn listen(
    address: SocketAddr,
    settings: &ListenSettings,
    handler: ConnHandler,
) -> Result<Arc<Listener>> {
    let Some(tls) = &settings.tls else {
        return Err(Error::Message("tls config is nil".into()));
    };
    let path = PathMatcher::new(&settings.config.path)?;
    let (h2, h3) = server_versions(&settings.alpn);
    let cancel = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();
    let mut endpoint = None;
    let mut bound = address;

    if h3 {
        // Go hub.go listenHTTP3: quicParams nil -> BbrProfile
        // standard; unknown congestion is rejected before
        // binding the UDP socket.
        let params = effective_params(settings.quic_params.as_ref());
        let choice = masque_choice(&params).map_err(Error::Message)?;
        let mut tls_config = tls.rustls_config().as_ref().clone();
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| Error::Message(e.to_string()))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        // Go applies the congestion switch per connection in
        // ConnContext; the choice is config-fixed, so one
        // preset handle is equivalent.
        let handle = CongestionHandle::new();
        handle.apply(choice);
        let mut transport = transport_from_values(&params, &server_values(&params), &handle);
        transport.disable_stateless_reset(params.disable_stateless_reset);
        server_config.transport_config(Arc::new(transport));
        // Go hub.go: finalMask.ListenPacket packet conn under quic-go.
        let ep = match settings.finalmask.as_ref().filter(|mask| mask.has_udp()) {
            Some(mask) => {
                let socket = Arc::new(tokio::net::UdpSocket::bind(address).await.map_err(|e| {
                    Error::Message(format!("failed to listen UDP on {address} > {e}"))
                })?);
                let bound_addr = socket.local_addr().unwrap_or(address);
                let conn = mask.listen_packet(socket, bound_addr).await?;
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| Error::Message("no async runtime found".into()))?;
                quinn::Endpoint::new_with_abstract_socket(
                    super::dialer::endpoint_config(),
                    Some(server_config),
                    quinn_socket(conn, bound_addr),
                    runtime,
                )
                .map_err(|e| Error::Message(format!("failed to listen UDP on {address} > {e}")))?
            }
            None => {
                let socket = std::net::UdpSocket::bind(address).map_err(|e| {
                    Error::Message(format!("failed to listen UDP on {address} > {e}"))
                })?;
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| Error::Message("no async runtime found".into()))?;
                quinn::Endpoint::new(
                    super::dialer::endpoint_config(),
                    Some(server_config),
                    socket,
                    runtime,
                )
                .map_err(|e| Error::Message(format!("failed to listen UDP on {address} > {e}")))?
            }
        };
        bound = ep.local_addr().unwrap_or(address);
        crate::common::errors::log_info_fmt(format_args!(
            "listening UDP for MASQUE over HTTP/3 on {}:{}",
            address.ip(),
            address.port()
        ));
        let accept_endpoint = ep.clone();
        let handler = handler.clone();
        let path = path.clone();
        let cancel = cancel.clone();
        tasks.push(tokio::spawn(async move {
            while !cancel.load(Ordering::SeqCst) {
                let Some(incoming) = accept_endpoint.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let path = path.clone();
                tokio::spawn(async move {
                    let Ok(quic_conn) = incoming.await else {
                        return;
                    };
                    serve_h3_conn(quic_conn, bound, path, handler).await;
                });
            }
        }));
        endpoint = Some(ep);
    }

    if h2 {
        // Same port as H3 when both run (Go binds UDP+TCP on the
        // configured port; with port 0 the H3 choice wins here so
        // tests can reach both).
        let tcp_address = if h3 { bound } else { address };
        let listener = tokio::net::TcpListener::bind(tcp_address)
            .await
            .map_err(|e| Error::Message(format!("failed to listen TCP on {address} > {e}")))?;
        if !h3 {
            bound = listener.local_addr().unwrap_or(address);
        }
        crate::common::errors::log_info_fmt(format_args!(
            "listening TCP for MASQUE over HTTP/2 on {}:{}",
            address.ip(),
            address.port()
        ));
        let tls = tls.clone();
        let handler = handler.clone();
        let path = path.clone();
        let cancel = cancel.clone();
        let finalmask = settings.finalmask.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    () = async {
                        while !cancel.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    } => break,
                };
                let (tcp, remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        if cancel.load(Ordering::SeqCst) {
                            break;
                        }
                        crate::common::errors::log_warning_inner(
                            &e,
                            "failed to accept MASQUE connections",
                        );
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                };
                let local = tcp.local_addr().ok();
                let tls = tls.clone();
                let handler = handler.clone();
                let path = path.clone();
                let cancel = cancel.clone();
                let finalmask = finalmask.clone();
                tokio::spawn(async move {
                    serve_h2_conn(
                        tcp,
                        local,
                        Some(remote),
                        tls,
                        path,
                        handler,
                        cancel,
                        finalmask,
                    )
                    .await;
                });
            }
        }));
    }

    Ok(Arc::new(Listener {
        addr: bound,
        cancel,
        endpoint,
        tasks: Mutex::new(tasks),
    }))
}

async fn serve_h3_conn(
    quic_conn: quinn::Connection,
    bound: SocketAddr,
    path: PathMatcher,
    handler: ConnHandler,
) {
    let local = Some(bound);
    let remote = Some(quic_conn.remote_address());
    let datagrams = h3_quinn::Connection::new(quic_conn.clone()).datagram_handle();
    let router = connectip::conn::DatagramRouter::new(datagrams);
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let Ok(mut h3_conn) = builder.build(h3_quinn::Connection::new(quic_conn)).await else {
        return;
    };
    loop {
        let resolver = match h3_conn.accept().await {
            Ok(Some(resolver)) => resolver,
            _ => break,
        };
        let (request, stream) = match resolver.resolve_request().await {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let server_request = server_request(&request);
        if !path.matches(&server_request.path) {
            reject_h3(stream, 404).await;
            continue;
        }
        if let Err(error) = connectip::proxy::parse_proxy_request_h3(&request) {
            reject_h3(stream, error.http_status).await;
            continue;
        }
        let conn = ServerConn::new(
            server_request,
            Answer::H3 {
                stream,
                router: router.clone(),
            },
            local,
            remote,
        );
        handler(conn.clone());
        // Go ServeHTTP blocks until the proxy closes the conn or
        // the listener shuts down.
        tokio::spawn(async move {
            conn.wait_done().await;
        });
    }
}

async fn reject_h3(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: u16,
) {
    let (mut send, _recv) = stream.split();
    let response = http::Response::builder().status(status).body(()).unwrap();
    let _ = send.send_response(response).await;
    let _ = send.finish().await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2_conn(
    tcp: tokio::net::TcpStream,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    tls: Arc<TlsServer>,
    path: PathMatcher,
    handler: ConnHandler,
    cancel: Arc<AtomicBool>,
    finalmask: Option<Arc<FinalMask>>,
) {
    // Go hub.go: finalMask.Listen wraps each accepted conn before TLS.
    let stream: BoxStream = match finalmask.as_ref().filter(|mask| mask.has_tcp()) {
        Some(mask) => {
            let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
            match mask.wrap_conn_server(
                Box::pin(tcp),
                remote.unwrap_or(unspecified),
                local.unwrap_or(unspecified),
            ) {
                Ok(stream) => stream,
                Err(_) => return,
            }
        }
        None => Box::pin(tcp),
    };
    // Go: TLS handshake with timeout, ALPN must be h2.
    let handshake = tls.accept_with_alpn(stream);
    let (stream, alpn) = match tokio::time::timeout(HTTP2_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            crate::common::errors::log_debug_inner(&e, "MASQUE: TLS handshake failed");
            return;
        }
        Err(e) => {
            crate::common::errors::log_debug_inner(&e, "MASQUE: TLS handshake failed");
            return;
        }
    };
    if alpn.as_deref() != Some(b"h2".as_slice()) {
        crate::common::errors::log_debug_fmt(format_args!(
            "MASQUE: the client negotiated {} instead of h2",
            alpn.as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default()
        ));
        return;
    }
    let request_handler: Http2RequestHandler = Arc::new(
        move |request: http::Request<()>,
              respond: h2::server::SendResponse<Bytes>,
              recv: h2::RecvStream,
              local: Option<SocketAddr>,
              remote: Option<SocketAddr>| {
            let server_request = server_request(&request);
            if !path.matches(&server_request.path) {
                reject_h2(respond, 404);
                return;
            }
            if let Err(error) = connectip::proxy::parse_proxy_request_h2(&request) {
                reject_h2(respond, error.http_status);
                return;
            }
            let conn = ServerConn::new(
                server_request,
                Answer::H2 {
                    send_response: respond,
                    recv,
                    bare: false,
                },
                local,
                remote,
            );
            handler(conn.clone());
            tokio::spawn(async move {
                conn.wait_done().await;
            });
        },
    );
    serve_http2(stream, local, remote, request_handler, cancel).await;
}

fn reject_h2(mut respond: h2::server::SendResponse<Bytes>, status: u16) {
    let response = http::Response::builder().status(status).body(()).unwrap();
    if let Ok(mut send) = respond.send_response(response, false) {
        let _ = send.send_data(Bytes::new(), true);
    }
}

fn server_request<T>(request: &http::Request<T>) -> ServerRequest {
    let protocol = request
        .extensions()
        .get::<h3::ext::Protocol>()
        .map(|p| p.as_str().to_string())
        .or_else(|| {
            request
                .extensions()
                .get::<h2::ext::Protocol>()
                .map(|p| String::from_utf8_lossy(p.as_ref()).into_owned())
        })
        .unwrap_or_default();
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in request.headers() {
        headers
            .entry(name.as_str().to_string())
            .or_default()
            .push(value.to_str().unwrap_or_default().to_string());
    }
    if !protocol.is_empty() {
        headers.insert(":protocol".into(), vec![protocol.clone()]);
    }
    let path = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    ServerRequest {
        method: request.method().as_str().to_string(),
        protocol,
        path,
        authority: request
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default(),
        headers,
    }
}
