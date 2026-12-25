use super::{
    config::SplitHttpConfig,
    connection::SplitConn,
    http::{self, Body, Reader},
    request,
    upload_queue::UploadQueue,
};
use crate::common::base64::Engine;
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    sync::{Mutex, mpsc},
};
use tokio_util::sync::CancellationToken;

pub struct HttpSession {
    pub upload_queue: UploadQueue,
    connected: AtomicBool,
    stop: CancellationToken,
}
impl HttpSession {
    pub fn new(max_buffered: usize) -> Self {
        Self {
            upload_queue: UploadQueue::new(max_buffered),
            connected: AtomicBool::new(false),
            stop: CancellationToken::new(),
        }
    }
}
type Sessions = Arc<Mutex<HashMap<String, Arc<HttpSession>>>>;
pub struct Requests {
    rx: mpsc::Receiver<Option<(BoxStream, SocketAddr)>>,
    stop: CancellationToken,
}
impl Requests {
    pub async fn recv(&mut self) -> Option<Option<BoxStream>> {
        self.rx
            .recv()
            .await
            .map(|item| item.map(|(stream, _remote)| stream))
    }
    /// Like `recv`, keeping each logical stream's resolved
    /// client address (forwarded headers believed only from a
    /// loopback peer or with a trusted CDN marker).
    pub async fn recv_with_remote(&mut self) -> Option<Option<(BoxStream, SocketAddr)>> {
        self.rx.recv().await
    }
}
impl Drop for Requests {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
pub struct SplitHttpServer {
    config: SplitHttpConfig,
    sessions: Sessions,
}
impl SplitHttpServer {
    pub fn new(config: SplitHttpConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    pub fn config(&self) -> &SplitHttpConfig {
        &self.config
    }
    pub fn requests(&self, stream: BoxStream, remote: SocketAddr) -> Requests {
        self.requests_with_trusted(stream, remote, Vec::new())
    }
    /// Like `requests`, with the `sockopt.trustedXForwardedFor`
    /// marker list for resolving the real client IP behind a
    /// CDN (without it, only a loopback peer is believed).
    pub fn requests_with_trusted(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        trusted_x_forwarded_for: Vec<String>,
    ) -> Requests {
        let (tx, rx) = mpsc::channel(64);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let cfg = self.config.normalized();
        let sessions = self.sessions.clone();
        tokio::spawn(async move {
            let Ok(cfg) = cfg else {
                return;
            };
            let mut stream = BufReader::new(stream);
            let h2 = match tokio::time::timeout(std::time::Duration::from_secs(4), async {
                // BufReader::fill_buf may expose only part of an H2 preface.
                let mut prefix = Vec::new();
                loop {
                    let available = stream.fill_buf().await?;
                    if available.is_empty() {
                        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                    }
                    let count = available.len().min(24 - prefix.len());
                    prefix.extend_from_slice(&available[..count]);
                    stream.consume(count);
                    if !b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".starts_with(&prefix)
                        || prefix.len() == 24
                    {
                        break;
                    }
                }
                let h2 = prefix == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                let raw: BoxStream = Box::pin(
                    crate::transport::internet::websocket::connection::PrefixedStream {
                        prefix,
                        offset: 0,
                        inner: Box::pin(stream),
                    },
                );
                Ok((h2, raw))
            })
            .await
            {
                Ok(Ok(pair)) => pair,
                _ => return,
            };
            let (h2, stream) = h2;
            let flush = (!h2).then(|| Arc::new(super::response_writer::FlushAcks::default()));
            let stream: BoxStream = if let Some(acks) = &flush {
                Box::pin(super::response_writer::FlushIo {
                    inner: stream,
                    acks: acks.clone(),
                })
            } else {
                stream
            };
            let trusted = std::sync::Arc::new(trusted_x_forwarded_for);
            let service = hyper::service::service_fn(move |req| {
                let (cfg, sessions, tx) = (cfg.clone(), sessions.clone(), tx.clone());
                let trusted = trusted.clone();
                let flush = flush.clone();
                async move {
                    let req = req.map(http::reader);
                    let response = serve(req, remote, &trusted, &cfg, &sessions, &tx, flush).await;
                    let response = response.unwrap_or_else(|_| {
                        Response::builder().status(500).body(http::empty()).unwrap()
                    });
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            if h2 {
                let future = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service);
                tokio::select! {_ = cancel.cancelled()=>{},_ = future=>{}}
            } else {
                let mut builder = hyper::server::conn::http1::Builder::new();
                builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(std::time::Duration::from_secs(4));
                let future = builder.serve_connection(TokioIo::new(stream), service);
                tokio::select! {_ = cancel.cancelled()=>{},_ = future=>{}}
            }
        });
        Requests { rx, stop }
    }
    pub async fn accept_stream(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<Option<BoxStream>> {
        Ok(self
            .accept_stream_with_remote(stream, remote, Vec::new())
            .await?
            .map(|(stream, _remote)| stream))
    }
    /// Like `accept_stream`, also returning the resolved
    /// client address of the logical stream.
    pub async fn accept_stream_with_remote(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        trusted_x_forwarded_for: Vec<String>,
    ) -> Result<Option<(BoxStream, SocketAddr)>> {
        let mut requests = self.requests_with_trusted(stream, remote, trusted_x_forwarded_for);
        let result = requests.recv_with_remote().await.flatten();
        // Retain the driver until this logical stream is dropped. Core runtime
        // uses requests() instead, so multiplexed sessions are all dispatched.
        if let Some((stream, remote)) = result {
            Ok(Some((
                Box::pin(DriverStream {
                    inner: stream,
                    _driver: requests,
                }),
                remote,
            )))
        } else {
            Ok(None)
        }
    }
    /// HTTP/3 counterpart of `requests()`: accept QUIC connections
    /// from a caller-built endpoint (TLS server config with ALPN
    /// "h3", finalmask UDP socket if any — both are the caller's,
    /// this server holds no certificates) and route every request
    /// stream through the same session logic as TCP. Dropping the
    /// returned `Requests` stops accepting and closes the endpoint.
    pub fn serve_h3(&self, endpoint: quinn::Endpoint, remote_fallback: SocketAddr) -> Requests {
        self.serve_h3_with_trusted(endpoint, remote_fallback, Vec::new())
    }
    /// Like `serve_h3`, with the trusted CDN marker list.
    pub fn serve_h3_with_trusted(
        &self,
        endpoint: quinn::Endpoint,
        remote_fallback: SocketAddr,
        trusted_x_forwarded_for: Vec<String>,
    ) -> Requests {
        if let Ok(addr) = endpoint.local_addr() {
            crate::common::errors::log_info(format!(
                "listening QUIC for XHTTP/3 on {}:{}",
                addr.ip(),
                addr.port()
            ));
        }
        let (tx, rx) = mpsc::channel(64);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let cfg = self.config.normalized();
        let sessions = self.sessions.clone();
        tokio::spawn(async move {
            let Ok(cfg) = cfg else {
                return;
            };
            loop {
                let incoming = tokio::select! {
                    _ = cancel.cancelled() => break,
                    incoming = endpoint.accept() => incoming,
                };
                let Some(incoming) = incoming else {
                    break;
                };
                let (cfg, sessions, tx, cancel) =
                    (cfg.clone(), sessions.clone(), tx.clone(), cancel.clone());
                let trusted = trusted_x_forwarded_for.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    serve_h3_conn(conn, remote_fallback, &trusted, cfg, sessions, tx, cancel).await;
                });
            }
            endpoint.close(quinn::VarInt::from_u32(0x100), b"");
        });
        Requests { rx, stop }
    }
}

async fn serve_h3_conn(
    conn: quinn::Connection,
    remote_fallback: SocketAddr,
    trusted_x_forwarded_for: &[String],
    cfg: SplitHttpConfig,
    sessions: Sessions,
    accepted: mpsc::Sender<Option<(BoxStream, SocketAddr)>>,
    cancel: CancellationToken,
) {
    let remote = conn.remote_address();
    let remote = if remote.ip().is_unspecified() {
        remote_fallback
    } else {
        remote
    };
    let Ok(mut h3_conn) = h3::server::builder()
        .build(h3_quinn::Connection::new(conn))
        .await
    else {
        return;
    };
    loop {
        let resolver = tokio::select! {
            _ = cancel.cancelled() => break,
            resolver = h3_conn.accept() => resolver,
        };
        let resolver = match resolver {
            Ok(Some(resolver)) => resolver,
            _ => break,
        };
        let (cfg, sessions, accepted) = (cfg.clone(), sessions.clone(), accepted.clone());
        let trusted = trusted_x_forwarded_for.to_vec();
        tokio::spawn(async move {
            let Ok((request, stream)) = resolver.resolve_request().await else {
                return;
            };
            let (reader, send) = super::h3_conn::split_server(stream);
            let request = request.map(|()| reader);
            let response = serve(request, remote, &trusted, &cfg, &sessions, &accepted, None)
                .await
                .unwrap_or_else(|_| Response::builder().status(500).body(http::empty()).unwrap());
            super::h3_conn::respond(send, response).await;
        });
    }
}
struct DriverStream {
    inner: BoxStream,
    _driver: Requests,
}
impl tokio::io::AsyncRead for DriverStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for DriverStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}
struct ResponseReader {
    inner: Reader,
    stop: CancellationToken,
}
impl Drop for ResponseReader {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
impl tokio::io::AsyncRead for ResponseReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}
async fn session(id: &str, cfg: &SplitHttpConfig, sessions: &Sessions) -> Arc<HttpSession> {
    let mut map = sessions.lock().await;
    if let Some(session) = map.get(id) {
        return session.clone();
    }
    let session = Arc::new(HttpSession::new(cfg.get_normalized_sc_max_buffered_posts()));
    map.insert(id.into(), session.clone());
    let (entry, sessions, id) = (session.clone(), sessions.clone(), id.to_string());
    tokio::spawn(async move {
        tokio::select! {_ = entry.stop.cancelled()=>{},_ = tokio::time::sleep(std::time::Duration::from_secs(30))=>{if !entry.connected.load(Ordering::SeqCst){entry.stop.cancel();}}}
        entry.stop.cancelled().await;
        entry.upload_queue.close().await;
        let mut map = sessions.lock().await;
        if map
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, &entry))
        {
            map.remove(&id);
        }
    });
    session
}
async fn serve(
    mut req: Request<Reader>,
    remote: SocketAddr,
    trusted_x_forwarded_for: &[String],
    cfg: &SplitHttpConfig,
    sessions: &Sessions,
    accepted: &mpsc::Sender<Option<(BoxStream, SocketAddr)>>,
    flush: Option<Arc<super::response_writer::FlushAcks>>,
) -> Result<Response<Body>> {
    let headers = req.headers().clone();
    // Real client IP behind a localhost proxy / CDN; the
    // download (GET) request carries it for packet-up sessions.
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str(), value)))
        .collect();
    let remote = crate::common::protocol::http::parse_x_forwarded_for(
        &header_refs,
        trusted_x_forwarded_for,
        remote,
    );
    let path = cfg.get_normalized_path();
    let options = req.method() == "OPTIONS";
    let respond = |status, body, stream| {
        let mut response = request::response(cfg, status, body, &headers, stream)?;
        if options {
            for (target, source) in [
                (
                    "access-control-allow-methods",
                    "access-control-request-method",
                ),
                (
                    "access-control-allow-headers",
                    "access-control-request-headers",
                ),
            ] {
                response.headers_mut().insert(
                    target,
                    headers
                        .get(source)
                        .filter(|v| !v.is_empty())
                        .cloned()
                        .unwrap_or_else(|| "*".parse().unwrap()),
                );
            }
        }
        Ok(response)
    };
    let host = req
        .uri()
        .authority()
        .map(|v| v.as_str())
        .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
        .unwrap_or("");
    let host = host
        .parse::<::http::uri::Authority>()
        .ok()
        .map(|a| a.host().to_string())
        .unwrap_or(host.into());
    // Go returns before applying CORS and padding for host/path failures.
    if !cfg.host.is_empty() && !host.eq_ignore_ascii_case(&cfg.host) {
        crate::common::errors::log_info(format!(
            "failed to validate host, request:{host}, config:{}",
            cfg.host
        ));
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(http::empty())
            .unwrap());
    }
    if !req.uri().path().starts_with(&path) {
        crate::common::errors::log_info(format!(
            "failed to validate path, request:{}, config:{path}",
            req.uri().path()
        ));
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(http::empty())
            .unwrap());
    }
    let (head, query, cookies) = request::maps(&headers, req.uri());
    if req.method() == "OPTIONS"
        && headers
            .get("access-control-request-method")
            .is_some_and(|v| !v.is_empty())
    {
        let mut response = respond(StatusCode::OK, http::empty(), false)?;
        for (target, source) in [
            (
                "access-control-allow-methods",
                "access-control-request-method",
            ),
            (
                "access-control-allow-headers",
                "access-control-request-headers",
            ),
        ] {
            response.headers_mut().insert(
                target,
                headers
                    .get(source)
                    .cloned()
                    .unwrap_or_else(|| "*".parse().unwrap()),
            );
        }
        return Ok(response);
    }
    if !request::valid_padding(cfg, &headers, &query, &cookies) {
        let (padding_value, padding_placement) =
            request::extract_padding(cfg, &headers, &query, &cookies);
        crate::common::errors::log_info(format!(
            "invalid padding ({padding_placement}) length:{}",
            padding_value.len() as i32
        ));
        return respond(StatusCode::BAD_REQUEST, http::empty(), false);
    }
    let (id, seq) = cfg.extract_meta_from_request(req.uri().path(), &path, &head, &query, &cookies);
    let mode = cfg.mode.as_str();
    let auto = mode.is_empty() || mode == "auto";
    if id.is_empty() && !auto && !matches!(mode, "stream-one" | "stream-up") {
        crate::common::errors::log_info("stream-one mode is not allowed");
        return respond(StatusCode::BAD_REQUEST, http::empty(), false);
    }
    let upload = req.method() != "GET" || !seq.is_empty();
    if upload && !id.is_empty() {
        let entry = session(&id, cfg, sessions).await;
        if seq.is_empty() {
            if !auto && mode != "stream-up" {
                crate::common::errors::log_info("stream-up mode is not allowed");
                return respond(StatusCode::BAD_REQUEST, http::empty(), false);
            }
            if let Err(e) = entry.upload_queue.push_stream(req.into_body()).await {
                crate::common::errors::log_info_inner(&e, "failed to upload (PushReader)");
                return respond(StatusCode::CONFLICT, http::empty(), false);
            }
            // Padding has already been validated above. Obfuscated requests
            // are marked by that accepted value; legacy query alone is not.
            let marked =
                cfg.x_padding_obfs_mode || headers.get("referer").is_some_and(|v| !v.is_empty());
            let body = super::stream_up::body(cfg, marked, entry.stop.clone());
            let _ = accepted.send(None).await;
            let mut response = respond(StatusCode::OK, body, true)?;
            // Go applies SSE only to stream-down/one, never stream-up.
            response.headers_mut().remove("content-type");
            return Ok(response);
        }
        if !auto && mode != "packet-up" {
            crate::common::errors::log_info("packet-up mode is not allowed");
            return respond(StatusCode::BAD_REQUEST, http::empty(), false);
        }
        let placement = cfg.get_normalized_uplink_data_placement();
        let mut bytes = Vec::new();
        for kind in ["header", "cookie"] {
            if !matches!(placement, "auto" | "") && placement != kind {
                continue;
            }
            let mut encoded = String::new();
            for i in 0.. {
                let key = if kind == "header" {
                    format!("{}-{i}", cfg.payload_key())
                } else {
                    format!("{}_{i}", cfg.payload_key())
                };
                let value = if kind == "header" {
                    headers.get(&key).and_then(|v| v.to_str().ok())
                } else {
                    cookies.get(&key).map(|v| v.as_str())
                };
                match value {
                    Some(value) if !value.is_empty() => encoded.push_str(value),
                    _ => break,
                }
            }
            match crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded) {
                Ok(data) => bytes.extend(data),
                Err(e) => {
                    // Go distinguishes header vs cookie payload here.
                    if kind == "header" {
                        crate::common::errors::log_info(format!(
                            "Invalid base64 in header's payload: {e}"
                        ));
                    } else {
                        crate::common::errors::log_info(format!(
                            "Invalid base64 in cookies' payload: {e}"
                        ));
                    }
                    return respond(StatusCode::BAD_REQUEST, http::empty(), false);
                }
            }
        }
        let limit = cfg.get_normalized_sc_max_each_post_bytes().to as usize;
        if matches!(placement, "body" | "auto" | "") {
            let mut chunk = [0u8; 8192];
            loop {
                let n = match req.body_mut().read(&mut chunk).await {
                    Ok(n) => n,
                    Err(e) => {
                        crate::common::errors::log_info_inner(&e, "failed to read body payload");
                        return respond(StatusCode::BAD_REQUEST, http::empty(), false);
                    }
                };
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() > limit {
                    crate::common::errors::log_info(format!(
                        "Too large upload. scMaxEachPostBytes is set to {limit}but request size exceed it. Adjust scMaxEachPostBytes on the server to be at least as large as client."
                    ));
                    return respond(StatusCode::PAYLOAD_TOO_LARGE, http::empty(), false);
                }
            }
        }
        if bytes.len() > limit {
            crate::common::errors::log_info(format!(
                "Too large upload. scMaxEachPostBytes is set to {limit}but request size exceed it. Adjust scMaxEachPostBytes on the server to be at least as large as client."
            ));
            return respond(StatusCode::PAYLOAD_TOO_LARGE, http::empty(), false);
        }
        let seq = match seq.parse::<u64>() {
            Ok(seq) => seq,
            Err(e) => {
                crate::common::errors::log_info_inner(&e, "failed to upload (ParseUint)");
                return respond(StatusCode::INTERNAL_SERVER_ERROR, http::empty(), false);
            }
        };
        if let Err(e) = entry.upload_queue.push(bytes, seq).await {
            crate::common::errors::log_info_inner(&e, "failed to upload (PushPayload)");
            return respond(StatusCode::INTERNAL_SERVER_ERROR, http::empty(), false);
        }
        let _ = accepted.send(None).await;
        return respond(StatusCode::OK, http::empty(), false);
    }
    if req.method() != "GET" && !id.is_empty() {
        crate::common::errors::log_info(format!("unsupported method: {}", req.method()));
        return respond(StatusCode::METHOD_NOT_ALLOWED, http::empty(), false);
    }
    let stop;
    let reader: Reader;
    if id.is_empty() {
        stop = CancellationToken::new();
        reader = req.into_body();
    } else {
        let entry = session(&id, cfg, sessions).await;
        if entry.connected.swap(true, Ordering::SeqCst) {
            // Go #7579: duplicate GET on an active session -> 403
            crate::common::errors::log_info("duplicate GET request on session");
            return respond(StatusCode::FORBIDDEN, http::empty(), false);
        }
        stop = entry.stop.clone();
        reader = entry.upload_queue.reader();
    }
    let (down_writer, down_body) = if let Some(acks) = flush {
        super::response_writer::pipe(acks, stop.clone())
    } else {
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        (
            Box::pin(writer) as std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send + Sync>>,
            http::body(Box::pin(ResponseReader {
                inner: Box::pin(reader),
                stop: stop.clone(),
            })),
        )
    };
    let onclose = stop.clone();
    let logical: BoxStream = Box::pin(
        SplitConn::new(
            reader,
            down_writer,
            None,
            Some(remote),
            Some(Arc::new(move || onclose.cancel())),
        )
        .keep_response_open_until_close(),
    );
    accepted
        .send(Some((logical, remote)))
        .await
        .map_err(|_| Error::Closed)?;
    respond(StatusCode::OK, down_body, true)
}

pub struct SplitHttpHub {
    local_addr: SocketAddr,
    server: Arc<SplitHttpServer>,
    conn_rx: Mutex<mpsc::Receiver<(BoxStream, SocketAddr)>>,
    stop: CancellationToken,
}
impl Drop for SplitHttpHub {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
impl SplitHttpHub {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        Self::listen(addr, SplitHttpConfig::default()).await
    }
    pub async fn listen(addr: SocketAddr, config: SplitHttpConfig) -> Result<Self> {
        let config = config.normalized()?;
        let listener = super::super::system_listener::SystemListener::bind_tcp_socket(addr, None)?;
        let local_addr = listener.local_addr()?;
        crate::common::errors::log_info(format!(
            "listening tcp for XHTTP on {}:{}",
            addr.ip(),
            addr.port()
        ));
        let server = Arc::new(SplitHttpServer::new(config));
        let (tx, rx) = mpsc::channel(64);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let shared = server.clone();
        tokio::spawn(async move {
            loop {
                let result =
                    tokio::select! {_ = cancel.cancelled()=>break,result=listener.accept()=>result};
                let Ok((stream, remote)) = result else {
                    break;
                };
                let mut requests = shared.requests(Box::pin(stream), remote);
                let tx = tx.clone();
                let stop = cancel.clone();
                tokio::spawn(async move {
                    loop {
                        let next = tokio::select! {_ = stop.cancelled()=>break,next=requests.recv_with_remote()=>next};
                        match next {
                            Some(Some((stream, remote))) => {
                                if tx.send((stream, remote)).await.is_err() {
                                    break;
                                }
                            }
                            Some(None) => {}
                            None => break,
                        }
                    }
                });
            }
        });
        Ok(Self {
            local_addr,
            server,
            conn_rx: Mutex::new(rx),
            stop,
        })
    }
    pub fn sessions(&self) -> &Sessions {
        &self.server.sessions
    }
    pub fn config(&self) -> &SplitHttpConfig {
        self.server.config()
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }
    pub async fn accept(&self) -> Result<(BoxStream, SocketAddr)> {
        self.conn_rx.lock().await.recv().await.ok_or(Error::Closed)
    }
}
pub use SplitHttpHub as Listener;
