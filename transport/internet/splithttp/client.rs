use super::{
    config::SplitHttpConfig,
    http::{self, Body, Reader},
    request,
};
use crate::common::hyper_rt::TokioIo;
use crate::{
    common::{
        errors::Result,
        net::{BoxStream, Destination},
    },
    transport::internet::{
        TlsClient, config_pb::QuicParams, finalmask::FinalMask, system_dialer::SystemDialer,
    },
};
use async_trait::async_trait;
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;

#[async_trait]
pub trait DialerClient: Send + Sync {
    fn is_closed(&self) -> bool;
    fn close(&self) {}
    fn waits_for_packet_write(&self) -> bool {
        false
    }
    fn scheme(&self) -> &str {
        "http"
    }
    fn server_name(&self) -> Option<&str> {
        None
    }
    fn http_version(&self) -> &str {
        ""
    }
    async fn open_stream(
        &self,
        url: &str,
        session_id: &str,
        body: Option<Reader>,
        upload_only: bool,
    ) -> Result<(Reader, Option<SocketAddr>, Option<SocketAddr>)>;
    async fn post_packet_traced(
        &self,
        url: &str,
        session_id: &str,
        seq_str: &str,
        payload: Vec<u8>,
        wrote: CancellationToken,
    ) -> Result<()> {
        let result = self.post_packet(url, session_id, seq_str, payload).await;
        wrote.cancel();
        result
    }
    async fn post_packet(
        &self,
        url: &str,
        session_id: &str,
        seq_str: &str,
        payload: Vec<u8>,
    ) -> Result<()>;
}
pub struct DefaultDialerClient {
    pub transport_config: SplitHttpConfig,
    pub dest: Destination,
    pub http_version: String,
    pub closed: Arc<AtomicBool>,
    pub tls_client: Option<(Arc<TlsClient>, String)>,
    pub finalmask: Option<Arc<FinalMask>>,
    pub quic_params: Option<QuicParams>,
    tcp_dialer: Option<StreamDial>,
    upload_raw_pool: std::sync::Mutex<Vec<super::h1_conn::H1Conn>>,
    pool: tokio::sync::Mutex<HttpPool>,
    lifetime: Arc<HttpLifetime>,
}
#[derive(Default)]
struct HttpPool {
    h2: Vec<(
        super::h2_conn::Client,
        Option<SocketAddr>,
        Option<SocketAddr>,
    )>,
    h3: Vec<super::h3_conn::Client>,
}
pub type StreamDial = Arc<
    dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Result<BoxStream>> + Send>> + Send + Sync,
>;
impl DefaultDialerClient {
    pub fn new(
        transport_config: SplitHttpConfig,
        dest: Destination,
        http_version: impl Into<String>,
    ) -> Self {
        Self {
            transport_config,
            dest,
            http_version: http_version.into(),
            closed: Arc::new(AtomicBool::new(false)),
            tls_client: None,
            finalmask: None,
            quic_params: None,
            tcp_dialer: None,
            upload_raw_pool: Default::default(),
            pool: Default::default(),
            lifetime: Arc::new(HttpLifetime(CancellationToken::new())),
        }
    }
    pub fn with_tls(mut self, tls: Arc<TlsClient>, sni: impl Into<String>) -> Self {
        self.http_version = match tls.alpn_protocols() {
            [protocol] if protocol == b"http/1.1" => "1.1",
            [protocol] if protocol == b"h3" => "3",
            _ => "2",
        }
        .into();
        self.tls_client = Some((tls, sni.into()));
        self
    }
    pub fn with_finalmask(mut self, finalmask: Option<Arc<FinalMask>>) -> Self {
        self.finalmask = finalmask;
        self
    }
    pub fn with_quic_params(mut self, quic_params: Option<QuicParams>) -> Self {
        self.quic_params = quic_params;
        self
    }
    pub fn with_tcp_dialer(mut self, dialer: StreamDial) -> Self {
        self.tcp_dialer = Some(dialer);
        self
    }
    async fn dial_stream(
        &self,
    ) -> Result<(BoxStream, Option<SocketAddr>, Option<SocketAddr>, bool)> {
        let (tcp, local, remote): (BoxStream, _, _) = if let Some(dial) = &self.tcp_dialer {
            (dial().await?, None, None)
        } else if let Some(mask) = &self.finalmask
            && mask.has_tcp()
        {
            // Go dialContext: FinalMask.DialTCP below TLS/REALITY.
            let addrs = Arc::new(std::sync::Mutex::new((None, None)));
            let captured = addrs.clone();
            let stream = mask
                .dial_tcp(&self.dest, None, || async move {
                    let tcp = SystemDialer::dial_tcp(&self.dest).await?;
                    *captured.lock().unwrap() = (tcp.local_addr().ok(), tcp.peer_addr().ok());
                    Ok(Box::pin(tcp) as BoxStream)
                })
                .await?;
            let (local, remote) = *addrs.lock().unwrap();
            (stream, local, remote)
        } else {
            let tcp = SystemDialer::dial_tcp(&self.dest).await?;
            let (local, remote) = (tcp.local_addr().ok(), tcp.peer_addr().ok());
            (Box::pin(tcp), local, remote)
        };
        let (stream, h2) = if let Some((tls, sni)) = &self.tls_client {
            let (stream, alpn) = tls.connect_with_alpn(sni, tcp).await?;
            if alpn.as_deref() == Some(b"h3") {
                return Err(http::error("XHTTP HTTP/3 requires QUIC"));
            }
            (stream, alpn.as_deref() == Some(b"h2"))
        } else {
            (tcp, self.http_version == "2")
        };
        Ok((stream, local, remote, h2))
    }
    async fn send(
        &self,
        request: hyper::Request<Body>,
        packet: bool,
        wrote: Option<CancellationToken>,
    ) -> Result<(
        tokio::sync::oneshot::Receiver<std::io::Result<hyper::Response<Reader>>>,
        Option<SocketAddr>,
        Option<SocketAddr>,
        CancellationToken,
    )> {
        let stop = CancellationToken::new();
        let closed = self.closed.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.http_version == "3" {
            return self.send_h3(request, wrote, stop, tx, rx).await;
        }
        let mut pool = self.pool.lock().await;
        pool.h2.retain(|(sender, _, _)| !sender.dead.is_cancelled());
        if let Some((sender, local, remote)) = pool
            .h2
            .iter()
            .find(|(sender, _, _)| sender.can_take_request())
        {
            let (local, remote) = (*local, *remote);
            let response = sender
                .request(request, wrote, stop.clone())
                .inspect_err(|_| {
                    closed.store(true, Ordering::SeqCst);
                })?;
            drop(pool);
            let cancel = stop.clone();
            tokio::spawn(async move {
                let response = tokio::select! {
                    _ = cancel.cancelled() => return,
                    response = response => response,
                };
                if response.is_err() {
                    closed.store(true, Ordering::SeqCst);
                }
                let _ = tx.send(response);
            });
            return Ok((rx, local, remote, stop));
        }
        let (stream, local, remote, h2) = self.dial_stream().await?;
        let request_stop = stop.clone();
        if h2 {
            let sender = super::h2_conn::Client::connect(stream, self.lifetime.0.clone()).await?;
            let response = sender
                .request(request, wrote, stop.clone())
                .inspect_err(|_| {
                    closed.store(true, Ordering::SeqCst);
                })?;
            pool.h2.push((sender, local, remote));
            drop(pool);
            tokio::spawn(async move {
                let response = response.await;
                if response.is_err() {
                    closed.store(true, Ordering::SeqCst);
                }
                let _ = tx.send(response);
            });
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(http::error)?;
            drop(pool);
            let cancel = if packet {
                self.lifetime.0.clone()
            } else {
                stop.clone()
            };
            tokio::spawn(async move {
                tokio::select! {_ = cancel.cancelled()=>{},_ = connection=>{}}
            });
            return self
                .send_h1(sender, request, local, remote, stop, tx, rx, packet)
                .await;
        }
        // The per-request token cancels its send/body, never a shared H2 driver.
        Ok((rx, local, remote, request_stop))
    }
    async fn send_h3(
        &self,
        request: hyper::Request<Body>,
        wrote: Option<CancellationToken>,
        stop: CancellationToken,
        tx: tokio::sync::oneshot::Sender<std::io::Result<hyper::Response<Reader>>>,
        rx: tokio::sync::oneshot::Receiver<std::io::Result<hyper::Response<Reader>>>,
    ) -> Result<(
        tokio::sync::oneshot::Receiver<std::io::Result<hyper::Response<Reader>>>,
        Option<SocketAddr>,
        Option<SocketAddr>,
        CancellationToken,
    )> {
        let Some((tls, sni)) = &self.tls_client else {
            return Err(http::error("XHTTP HTTP/3 requires TLS"));
        };
        let mut pool = self.pool.lock().await;
        pool.h3.retain(|client| !client.is_closed());
        let client = match pool.h3.first() {
            Some(client) => client.clone(),
            None => {
                let client = super::h3_conn::Client::connect(
                    &self.dest,
                    tls,
                    sni,
                    &self.finalmask,
                    self.quic_params.as_ref(),
                    self.transport_config
                        .xmux
                        .as_ref()
                        .map_or(0, |xmux| xmux.h_keep_alive_period),
                    self.lifetime.0.clone(),
                )
                .await
                .inspect_err(|_| {
                    self.closed.store(true, Ordering::SeqCst);
                })?;
                pool.h3.push(client.clone());
                client
            }
        };
        let (local, remote) = (client.local, client.remote);
        drop(pool);
        let closed = self.closed.clone();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let response = client.request(request, wrote, cancel).await;
            if response.is_err() {
                closed.store(true, Ordering::SeqCst);
            }
            let _ = tx.send(response);
        });
        Ok((rx, local, remote, stop))
    }
    async fn send_h1(
        &self,
        mut sender: hyper::client::conn::http1::SendRequest<Body>,
        mut request: hyper::Request<Body>,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        stop: CancellationToken,
        tx: tokio::sync::oneshot::Sender<std::io::Result<hyper::Response<Reader>>>,
        rx: tokio::sync::oneshot::Receiver<std::io::Result<hyper::Response<Reader>>>,
        packet: bool,
    ) -> Result<(
        tokio::sync::oneshot::Receiver<std::io::Result<hyper::Response<Reader>>>,
        Option<SocketAddr>,
        Option<SocketAddr>,
        CancellationToken,
    )> {
        let host = request
            .uri()
            .authority()
            .map(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        request
            .headers_mut()
            .insert("host", host.parse().map_err(http::error)?);
        // Match Go's stream transport DisableKeepAlives. In particular,
        // net/http must not drain an unfinished stream-one request before
        // flushing its response on a reusable HTTP/1 connection.
        // Fixed H1 uploads use the separate raw pool. This path handles
        // streaming HTTP/1 and an ALPN fallback from the H2 transport.
        if !packet {
            request
                .headers_mut()
                .insert("connection", "close".parse().unwrap());
        }
        let path = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        *request.uri_mut() = path.parse().map_err(http::error)?;
        let cancel = stop.clone();
        let closed = self.closed.clone();
        tokio::spawn(async move {
            let response = tokio::select! {_ = cancel.cancelled()=>return,response=async {
                sender.ready().await?;
                sender.send_request(request).await.map(|response|response.map(http::reader))
            }=>response.map_err(std::io::Error::other)};
            if response.is_err() {
                closed.store(true, Ordering::SeqCst);
            }
            let _ = tx.send(response);
        });
        Ok((rx, local, remote, stop))
    }

    async fn post_packet_h1(
        &self,
        request: hyper::Request<Body>,
        body_present: bool,
    ) -> Result<()> {
        let bytes = super::h1_conn::encode_request(request, body_present).await?;
        loop {
            // Release the pool lock before dialing/writing; simultaneous uploads
            // may each own a socket, as with Go's sync.Pool.
            let pooled = self.upload_raw_pool.lock().unwrap().pop();
            let fresh = pooled.is_none();
            let mut conn = match pooled {
                Some(conn) => conn,
                None => super::h1_conn::H1Conn::new(self.dial_stream().await?.0),
            };
            // Upstream never increments UnreadedResponsesCount in PostPacket.
            // Consequently normal pooled uploads do not read their responses.
            // Serialize once so a failed pooled write retries the same bytes.
            let result = conn.write_packet(&bytes).await;
            match result {
                Ok(()) => {
                    self.upload_raw_pool.lock().unwrap().push(conn);
                    return Ok(());
                }
                Err(err) if fresh => return Err(err.into()),
                Err(_) => {}
            }
        }
    }
}
struct HttpLifetime(CancellationToken);
impl Drop for HttpLifetime {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
#[async_trait]
impl DialerClient for DefaultDialerClient {
    // Like Go, explicit slot retirement does not close H1/H2 requests.
    // Their drivers finish when the last client/body owner is dropped.
    fn close(&self) {}

    fn scheme(&self) -> &str {
        if self.tls_client.is_some() {
            "https"
        } else {
            "http"
        }
    }
    fn server_name(&self) -> Option<&str> {
        self.tls_client.as_ref().map(|(_, name)| name.as_str())
    }
    fn http_version(&self) -> &str {
        &self.http_version
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    async fn open_stream(
        &self,
        url: &str,
        session_id: &str,
        body: Option<Reader>,
        upload_only: bool,
    ) -> Result<(Reader, Option<SocketAddr>, Option<SocketAddr>)> {
        let cfg = self.transport_config.normalized()?;
        let streaming = body.is_some();
        let method = if streaming {
            cfg.get_normalized_uplink_http_method().to_string()
        } else {
            "GET".to_string()
        };
        let body = body.map(http::body).unwrap_or_else(http::empty);
        let request = match request::build(&cfg, url, session_id, "", None, streaming, body) {
            Ok(request) => request,
            Err(e) => {
                crate::common::errors::log_info_inner(
                    &e,
                    format!("failed to create HTTP request for {url}"),
                );
                return Err(e);
            }
        };
        let (rx, local, remote, stop) = match self.send(request, false, None).await {
            Ok(parts) => parts,
            Err(e) => {
                if !upload_only {
                    self.closed.store(true, Ordering::SeqCst);
                    crate::common::errors::log_info_inner(&e, format!("failed to {method} {url}"));
                }
                return Err(e);
            }
        };
        // Do not wait for response headers: streaming upload can need caller's
        // first Write before the server has enough bytes to answer.
        let waiting = async move {
            let response = rx.await.map_err(std::io::Error::other)??;
            if response.status() != 200 && !upload_only {
                crate::common::errors::log_info_fmt(format_args!(
                    "unexpected status {}",
                    response.status().as_u16()
                ));
            }
            if response.status() != 200 {
                return Err(std::io::Error::other(format!(
                    "XHTTP response {}",
                    response.status()
                )));
            }
            Ok::<_, std::io::Error>(response.into_body())
        };
        let reader: Reader = Box::pin(LazyReader {
            waiting: Box::pin(waiting),
            inner: None,
        });
        let reader: Reader = Box::pin(CancelReader {
            inner: reader,
            stop,
            _lifetime: self.lifetime.clone(),
        });
        if upload_only {
            // Go drains the upload response (including periodic padding) while
            // request body is still flowing; caller discards this reader.
            tokio::spawn(async move {
                let mut reader = reader;
                let _ = tokio::io::copy(&mut reader, &mut tokio::io::sink()).await;
            });
            Ok((Box::pin(tokio::io::empty()), local, remote))
        } else {
            Ok((reader, local, remote))
        }
    }
    fn waits_for_packet_write(&self) -> bool {
        true
    }
    async fn post_packet(
        &self,
        url: &str,
        session_id: &str,
        seq_str: &str,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.post_packet_inner(url, session_id, seq_str, payload, None)
            .await
    }
    async fn post_packet_traced(
        &self,
        url: &str,
        session_id: &str,
        seq_str: &str,
        payload: Vec<u8>,
        wrote: CancellationToken,
    ) -> Result<()> {
        let result = self
            .post_packet_inner(url, session_id, seq_str, payload, Some(wrote.clone()))
            .await;
        wrote.cancel();
        result
    }
}
type WaitingReader =
    Pin<Box<dyn std::future::Future<Output = std::io::Result<Reader>> + Send + Sync>>;
struct LazyReader {
    waiting: WaitingReader,
    inner: Option<Reader>,
}
impl AsyncRead for LazyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.inner.is_none() {
            match self.waiting.as_mut().poll(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Ready(Ok(reader)) => self.inner = Some(reader),
            }
        }
        self.inner.as_mut().unwrap().as_mut().poll_read(cx, buf)
    }
}
struct CancelReader {
    _lifetime: Arc<HttpLifetime>,
    inner: Reader,
    stop: CancellationToken,
}
impl Drop for CancelReader {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
impl AsyncRead for CancelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}
pub struct SplitHttpClient {
    pub config: SplitHttpConfig,
    pub session_id: String,
}

impl SplitHttpClient {
    pub fn new(config: SplitHttpConfig, session_id: impl Into<String>) -> Self {
        Self {
            config,
            session_id: session_id.into(),
        }
    }
    pub fn format_download_request(&self) -> String {
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nX-Session-Id: {}\r\n",
            self.config.path, self.config.host, self.session_id
        );
        for (k, v) in &self.config.headers {
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        req.push_str("\r\n");
        req
    }
    pub fn format_upload_request(&self, payload_len: usize) -> String {
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nX-Session-Id: {}\r\n",
            self.config.path, self.config.host, payload_len, self.session_id
        );
        for (k, v) in &self.config.headers {
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        req.push_str("\r\n");
        req
    }
}

impl DefaultDialerClient {
    async fn post_packet_inner(
        &self,
        url: &str,
        session_id: &str,
        seq_str: &str,
        payload: Vec<u8>,
        wrote: Option<CancellationToken>,
    ) -> Result<()> {
        let cfg = self.transport_config.normalized()?;
        let payload = bytes::Bytes::from(payload);
        let request = request::build(
            &cfg,
            url,
            session_id,
            seq_str,
            Some(&payload),
            false,
            http::full(payload.clone()),
        )?;
        if self.http_version == "1.1" {
            let body_present =
                matches!(cfg.get_normalized_uplink_data_placement(), "body" | "auto");
            let result = self.post_packet_h1(request, body_present).await;
            if let Some(wrote) = wrote {
                wrote.cancel();
            }
            return result;
        }
        let (response, _, _, stop) = self.send(request, true, wrote).await?;
        let _cancel = stop.clone().drop_guard();
        let result = async {
            let response = response.await.map_err(http::error)?.map_err(http::error)?;
            let status = response.status();
            let mut reader = response.into_body();
            let _ = tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
            if status != 200 {
                return Err(http::error(format!("packet upload response {}", status)));
            }
            Ok(())
        }
        .await;
        stop.cancel();
        result
    }
}
