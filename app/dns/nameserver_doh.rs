use crate::app::dns::hosts::StaticHosts;
use crate::app::dns::nameserver::{NameServer, QueryBatch};
use crate::common::errors::{Error, Result, log_error, log_error_inner, log_info};
use crate::common::net::net::{CHROME_H2_KEEP_ALIVE_PERIOD, CONN_IDLE_TIMEOUT};
use crate::common::net::{Address, BoxStream, Destination};
use crate::common::protocol::SessionContext;
use crate::transport::internet::tls::{TlsClient, TrustRoots};
use async_trait::async_trait;
use bytes::Bytes;
use rand::Rng;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use tokio::time::Instant;

// Read-idle counts completed HTTP/2 frames, including control frames. The
// separate pool timeout starts when the last query releases its stream.
#[derive(Default)]
struct FrameClock {
    header: [u8; 9],
    filled: usize,
    remaining: usize,
}

impl FrameClock {
    fn observe(&mut self, mut data: &[u8]) -> bool {
        let mut complete = false;
        while !data.is_empty() {
            if self.filled < 9 {
                let n = data.len().min(9 - self.filled);
                self.header[self.filled..self.filled + n].copy_from_slice(&data[..n]);
                data = &data[n..];
                self.filled += n;
                if self.filled != 9 {
                    break;
                }
                let [a, b, c, ..] = self.header;
                self.remaining = u32::from_be_bytes([0, a, b, c]) as usize;
            }
            let n = data.len().min(self.remaining);
            data = &data[n..];
            self.remaining -= n;
            if self.remaining == 0 {
                complete = true;
                self.filled = 0;
            }
        }
        complete
    }
}

struct H2Io {
    stream: BoxStream,
    frames: FrameClock,
    last_read: watch::Sender<Instant>,
}

impl AsyncRead for H2Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buf.filled().len();
        let result = self.stream.as_mut().poll_read(cx, buf);
        if self.frames.observe(&buf.filled()[start..]) {
            self.last_read.send_replace(Instant::now());
        }
        result
    }
}
impl AsyncWrite for H2Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.stream.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.stream.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.stream.as_mut().poll_shutdown(cx)
    }
}

struct H2Client {
    sender: h2::client::SendRequest<Bytes>,
    activity: watch::Sender<Activity>,
}

#[derive(Default)]
struct Activity {
    users: usize,
    retired: bool,
}

struct Lease(watch::Sender<Activity>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.send_modify(|state| state.users -= 1);
    }
}
impl H2Client {
    fn acquire(&self) -> Option<Lease> {
        self.activity
            .send_if_modified(|state| {
                if state.retired {
                    return false;
                }
                state.users += 1;
                true
            })
            .then(|| Lease(self.activity.clone()))
    }
}

async fn idle_timeout(activity: watch::Sender<Activity>) {
    let mut changes = activity.subscribe();
    loop {
        let idle = changes.borrow_and_update().users == 0;
        tokio::select! {
            _ = changes.changed() => (),
            _ = tokio::time::sleep(CONN_IDLE_TIMEOUT), if idle => {
                if activity.send_if_modified(|state| {
                    if state.users != 0 || changes.has_changed().unwrap_or(true) { return false; }
                    state.retired = true;
                    true
                }) { return; }
            }
        }
    }
}

async fn health_checks(mut pings: h2::PingPong, mut reads: watch::Receiver<Instant>) {
    loop {
        let deadline = *reads.borrow_and_update() + CHROME_H2_KEEP_ALIVE_PERIOD;
        tokio::time::sleep_until(deadline).await;
        if *reads.borrow() + CHROME_H2_KEEP_ALIVE_PERIOD > Instant::now() {
            continue;
        }
        if !matches!(
            tokio::time::timeout(Duration::from_secs(15), pings.ping(h2::Ping::opaque())).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
}

pub struct DohRoutingCtx {
    pub dispatcher: Weak<crate::app::dispatcher::DefaultDispatcher>,
}

impl DohRoutingCtx {
    pub fn dispatcher(&self) -> Result<Arc<crate::app::dispatcher::DefaultDispatcher>> {
        self.dispatcher.upgrade().ok_or(Error::Closed)
    }
}

pub struct DohNameServer {
    name: String,
    url: String,
    timeout: Duration,
    tag: Option<String>,
    routing: Option<Arc<OnceLock<DohRoutingCtx>>>,
    client_ip: Option<IpAddr>,
    h2c: bool,
    h2_client: Mutex<Option<H2Client>>,
    shutdown: tokio_util::sync::CancellationToken,
}

impl DohNameServer {
    pub(super) fn from_address(
        address: &str,
        tag: Option<String>,
        routing: Arc<OnceLock<DohRoutingCtx>>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<Self>> {
        let Some((scheme, _)) = address.split_once("://") else {
            return Ok(None);
        };
        let server = match scheme.to_ascii_lowercase().as_str() {
            "https+local" | "h2c+local" => Self::new_local_with_ecs(address, client_ip),
            "https" | "h2c" | "http" => Self::new_routed(address, tag, routing, client_ip),
            _ => return Ok(None),
        };
        server.uri()?;
        Ok(Some(server))
    }
    pub fn new(url: impl Into<String>) -> Self {
        Self::new_local_with_ecs(url, None)
    }
    pub fn new_local_with_ecs(url: impl Into<String>, client_ip: Option<IpAddr>) -> Self {
        Self::create(url.into(), None, None, client_ip)
    }
    pub fn new_routed(
        url: impl Into<String>,
        tag: Option<String>,
        routing: Arc<OnceLock<DohRoutingCtx>>,
        client_ip: Option<IpAddr>,
    ) -> Self {
        Self::create(url.into(), tag, Some(routing), client_ip)
    }
    fn create(
        address: String,
        tag: Option<String>,
        routing: Option<Arc<OnceLock<DohRoutingCtx>>>,
        client_ip: Option<IpAddr>,
    ) -> Self {
        let (scheme, rest) = address
            .trim()
            .split_once("://")
            .unwrap_or(("https", address.trim()));
        let h2c = scheme.eq_ignore_ascii_case("h2c") || scheme.eq_ignore_ascii_case("h2c+local");
        // Xray rewrites the URL even for cleartext HTTP/2. Only the dial changes.
        let scheme = if scheme.eq_ignore_ascii_case("http") {
            "http"
        } else {
            "https"
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let mode = if routing.is_some() { "DOH" } else { "DOHL" };
        log_info(format!(
            "DNS: created {mode} client for {scheme}://{rest}, with h2c {h2c}"
        ));
        Self {
            name: format!("{mode}//{authority}"),
            url: format!("{scheme}://{rest}"),
            h2c,
            timeout: Duration::from_secs(5),
            tag,
            routing,
            client_ip,
            h2_client: Mutex::new(None),
            shutdown: tokio_util::sync::CancellationToken::new(),
        }
    }
    pub fn with_timeout(url: impl Into<String>, timeout: Duration) -> Self {
        let mut server = Self::new(url);
        server.timeout = timeout;
        server
    }
    pub fn url(&self) -> &str {
        &self.url
    }
    fn uri(&self) -> Result<http::Uri> {
        let uri = self
            .url
            .parse::<http::Uri>()
            .map_err(|e| Error::Config(format!("Invalid DoH URL: {e}")))?;
        let authority = uri
            .authority()
            .ok_or_else(|| Error::Config("missing DoH authority".into()))?;
        let suffix = authority
            .as_str()
            .strip_prefix(authority.host())
            .unwrap_or_default();
        if !matches!(suffix, "" | ":") && authority.port_u16().is_none() {
            return Err(Error::Config("invalid DoH port".into()));
        }
        let path = uri.path().as_bytes();
        for (i, byte) in path.iter().enumerate() {
            if *byte == b'%'
                && !path
                    .get(i + 1..i + 3)
                    .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
            {
                return Err(Error::Config("invalid DoH URL escape".into()));
            }
        }
        Ok(uri)
    }
    async fn dial_direct(
        &self,
        host: &str,
        port: u16,
        hosts: Option<&StaticHosts>,
    ) -> Result<BoxStream> {
        let mut addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else if let Some(ips) = hosts.and_then(|h| h.lookup(host)) {
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        } else {
            Vec::new()
        };
        if addrs.is_empty() {
            addrs.extend(
                tokio::net::lookup_host(format!("{}:{}", host, port))
                    .await
                    .map_err(Error::Io)?,
            );
        }
        let mut last_err = None;
        for addr in addrs {
            match crate::app::pingora_bridge::PingoraCoreConnector::dial_tcp(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Failed to connect to {}:{}", host, port),
            ))
        }))
    }
    async fn dial_transport(&self, host: &str, port: u16) -> Result<BoxStream> {
        let Some(routing) = &self.routing else {
            return self.dial_direct(host, port, None).await;
        };
        let dispatcher = routing
            .get()
            .ok_or_else(|| Error::Config("DNS dispatcher not initialized".into()))?
            .dispatcher()?;
        let addr = host
            .parse::<IpAddr>()
            .map(Address::ip)
            .unwrap_or_else(|_| Address::Domain(host.to_string()));
        let mut session = SessionContext::new(
            self.tag.as_deref().unwrap_or(""),
            Destination::new(addr, port),
        );
        session.sniffed_protocol = Some("https".into());
        session.skip_dns_resolve = true;
        if self.h2c {
            session.mitm_server_name = Some(host.to_owned());
            session.mitm_alpn_11 = false;
        }
        Ok(dispatcher.dispatch_link(session))
    }
    async fn get_or_connect_h2(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(h2::client::SendRequest<Bytes>, Lease)> {
        if self.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        let mut guard = self.h2_client.lock().await;
        if let Some(existing) = guard.as_ref() {
            if let Some(lease) = existing.acquire()
                && let Ok(ready) = existing.sender.clone().ready().await
            {
                return Ok((ready, lease));
            }
            *guard = None;
        }
        let tcp_stream = self.dial_transport(host, port).await?;
        let stream: BoxStream = if self.h2c {
            tcp_stream
        } else {
            // NewDoHNameServer uses the URL host for certificate verification,
            // even when routing changes the TCP endpoint.
            let tls_client = tokio::task::spawn_blocking(|| {
                TlsClient::with_versions(
                    crate::transport::internet::tls::PeerPolicy::Standard,
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    "chrome",
                    &[],
                    TrustRoots::Dns,
                    rustls::DEFAULT_VERSIONS,
                )
            })
            .await
            .map_err(|err| Error::Protocol(format!("DoH TLS configuration failed: {err}")))??;
            match tls_client.handshake(host, tcp_stream)?.await {
                Ok(stream) => Box::pin(stream),
                Err((error, mut link)) => {
                    // rustls has queued a fatal alert. Dropping a dispatched link
                    // aborts its relay, so let the peer read the alert and close.
                    if self.routing.is_some() && error.kind() == std::io::ErrorKind::InvalidData {
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            link.shutdown().await?;
                            tokio::io::copy(&mut link.take(65536), &mut tokio::io::sink()).await
                        })
                        .await;
                    }
                    return Err(Error::Protocol(format!(
                        "TLS handshake failed with '{host}': {error}"
                    )));
                }
            }
        };
        let (last_read, reads) = watch::channel(Instant::now());
        let stream = H2Io {
            stream,
            frames: FrameClock::default(),
            last_read,
        };
        let (send_req, mut h2_conn) = h2::client::Builder::new()
            .initial_window_size(65536)
            .initial_connection_window_size(262144)
            .handshake(stream)
            .await
            .map_err(|e| {
                Error::Protocol(format!("DoH H2 handshake failed with '{}': {}", host, e))
            })?;
        let shutdown = self.shutdown.clone();
        let pings = h2_conn.ping_pong().expect("fresh HTTP/2 connection");
        let activity = watch::Sender::new(Activity::default());
        let client = H2Client {
            sender: send_req.clone(),
            activity: activity.clone(),
        };
        let lease = client.acquire().expect("fresh DNS connection");
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown.cancelled() => {},
                _ = h2_conn => {},
                _ = idle_timeout(activity.clone()) => {},
                _ = health_checks(pings, reads) => {},
            }
            // Retire only this generation, never a newer pooled connection.
            activity.send_modify(|state| state.retired = true);
        });
        *guard = Some(client);
        Ok((send_req, lease))
    }
    async fn send_h2_query(
        &self,
        host: &str,
        port: u16,
        uri: http::Uri,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let mut headers =
            std::collections::HashMap::from([("Accept".into(), "application/dns-message".into())]);
        crate::common::utils::browser::try_default_headers_with(&mut headers, "fetch");
        let mut req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, query.len())
            .header(
                "X-Padding",
                crate::common::h2_base62_pad(rand::thread_rng().gen_range(100..1000)),
            );
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let req = req
            .body(())
            .map_err(|e| Error::Protocol(format!("DoH H2 request build error: {}", e)))?;
        let payload = Bytes::copy_from_slice(query);
        let mut retry = 0;
        let (resp, _lease) = loop {
            let (mut ready, lease) = self.get_or_connect_h2(host, port).await?;
            let mut sid = None;
            let result = async {
                let (response, mut stream) = ready.send_request(req.clone(), false)?;
                sid = Some(stream.stream_id().as_u32());
                stream.send_data(payload.clone(), true)?;
                response.await
            }
            .await;
            match result {
                Ok(resp) => break (resp, lease),
                Err(err) if retry <= 6 && retryable(&err, sid) => {
                    drop(lease);
                    if retry != 0 {
                        let backoff = (1u64 << (retry - 1)) as f64;
                        let seconds = backoff * rand::thread_rng().gen_range(1.0..1.1);
                        tokio::time::sleep(Duration::from_secs(seconds as u64)).await;
                    }
                    retry += 1;
                }
                Err(err) => return Err(Error::Protocol(format!("DoH H2 request failed: {err}"))),
            }
        };
        let status = resp.status();
        let mut body_stream = resp.into_body();
        let mut out = Vec::with_capacity(512);
        while let Some(chunk_res) = body_stream.data().await {
            let chunk = chunk_res
                .map_err(|e| Error::Protocol(format!("DoH H2 body chunk error: {}", e)))?;
            let _ = body_stream.flow_control().release_capacity(chunk.len());
            if status == http::StatusCode::OK {
                if out.len() + chunk.len() > 65536 {
                    return Err(Error::BufferOverflow);
                }
                out.extend_from_slice(&chunk);
            }
        }
        if status != http::StatusCode::OK {
            return Err(Error::Protocol(format!(
                "DoH server responded with HTTP {}",
                status.as_u16()
            )));
        }
        if out.is_empty() {
            return Err(Error::Protocol("Invalid or empty DoH H2 response".into()));
        }
        Ok(out)
    }
    async fn execute_doh(
        &self,
        domain: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(Error::Closed),
            result = tokio::time::timeout_at(batch.deadline, self.exchange(domain, qtype, batch)) => result.map_err(|_|Error::Timeout)?,
        }
    }
    async fn exchange(
        &self,
        domain: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        batch.log_once("querying", || {
            log_info(format!(
                "{} querying: {}",
                self.name,
                super::dnscommon::fqdn(domain)
            ))
        });
        let uri = self.uri().map_err(|error| {
            log_error_inner(
                &error,
                format!(
                    "failed to retrieve response for {}",
                    super::dnscommon::fqdn(domain)
                ),
            );
            error
        })?;
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .to_owned();
        let is_h2 = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if is_h2 { 443 } else { 80 });
        let clean = domain.trim_end_matches('.');
        if self.name == format!("DOH//{clean}") {
            batch.log_once("self", || {
                log_error(format!(
                    "{} tries to resolve itself! Use IP or set \"hosts\" instead",
                    self.name
                ))
            });
            return Err(Error::Protocol(format!(
                "DoH server '{}' tries to resolve itself",
                self.url
            )));
        }
        let padding = if is_h2 {
            *batch
                .doh_padding
                .get_or_init(|| rand::thread_rng().gen_range(100..300))
        } else {
            0
        };
        let query = super::dnscommon::build_query(clean, qtype, 0, self.client_ip, padding)
            .map_err(|error| {
                batch.log_once("build", || {
                    log_error_inner(
                        &error,
                        format!(
                            "failed to build dns query for {}",
                            super::dnscommon::fqdn(clean)
                        ),
                    )
                });
                error
            })?;
        if is_h2 {
            let body = self
                .send_h2_query(&host, port, uri, &query)
                .await
                .map_err(|error| {
                    log_error_inner(
                        &error,
                        format!(
                            "failed to retrieve response for {}",
                            super::dnscommon::fqdn(clean)
                        ),
                    );
                    error
                })?;
            return super::dnscommon::parse_response(&body).map_err(|error| {
                log_error_inner(
                    &error,
                    format!(
                        "failed to handle DOH response for {}",
                        super::dnscommon::fqdn(clean)
                    ),
                );
                error
            });
        }
        let body = self
            .exchange_http1(&host, port, &uri, &query)
            .await
            .map_err(|error| {
                log_error_inner(
                    &error,
                    format!(
                        "failed to retrieve response for {}",
                        super::dnscommon::fqdn(clean)
                    ),
                );
                error
            })?;
        super::dnscommon::parse_response(&body).map_err(|error| {
            log_error_inner(
                &error,
                format!(
                    "failed to handle DOH response for {}",
                    super::dnscommon::fqdn(clean)
                ),
            );
            error
        })
    }
    async fn exchange_http1(
        &self,
        host: &str,
        port: u16,
        uri: &http::Uri,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let mut stream = self.dial_transport(host, port).await?;
        let host_hdr = if port == 80 {
            host.to_owned()
        } else {
            format!("{}:{}", host, port)
        };
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xray/dns\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            path,
            host_hdr,
            query.len()
        );
        pingora_timeout::timeout(self.timeout, async {
            stream.write_all(req.as_bytes()).await?;
            stream.write_all(&query).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Io)?;
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        let (mut header_len, mut content_len, mut is_chunked, mut decoded_chunked) =
            (0, None, false, None);
        while buf.len() < 65536 {
            let n = pingora_timeout::timeout(self.timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| {
                    Error::Protocol(format!(
                        "DoH HTTP read timeout (buf_len={}, header_len={}, chunked={})",
                        buf.len(),
                        header_len,
                        is_chunked
                    ))
                })?
                .map_err(Error::Io)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_len == 0 {
                let mut headers = [httparse::EMPTY_HEADER; 32];
                let mut resp = httparse::Response::new(&mut headers);
                if let Ok(httparse::Status::Complete(hlen)) = resp.parse(&buf) {
                    header_len = hlen;
                    if let Some(code) = resp.code
                        && code != 200
                    {
                        return Err(Error::Protocol(format!(
                            "DoH server responded with HTTP {}",
                            code
                        )));
                    }
                    for h in resp.headers.iter() {
                        let Ok(s) = std::str::from_utf8(h.value) else {
                            continue;
                        };
                        if h.name.eq_ignore_ascii_case("content-length") {
                            content_len = s.trim().parse::<usize>().ok();
                        } else if h.name.eq_ignore_ascii_case("transfer-encoding")
                            && s.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        }
                    }
                }
            }
            if header_len > 0 {
                if content_len.is_some_and(|clen| buf.len() >= header_len + clen) {
                    break;
                }
                if content_len.is_none()
                    && is_chunked
                    && let Some(decoded) = decode_chunked_complete(&buf[header_len..])
                {
                    decoded_chunked = Some(decoded);
                    break;
                }
            }
        }
        if header_len == 0 || buf.len() <= header_len {
            return Err(Error::Protocol("Invalid or empty DoH response".into()));
        }
        if let Some(body) = decoded_chunked {
            return Ok(body);
        }
        let end = content_len.map_or(buf.len(), |clen| (header_len + clen).min(buf.len()));
        Ok(buf[header_len..end].to_vec())
    }
}

// h2 reports remote GOAWAY to streams above the peer's last processed ID.
// Go treats a nonzero error on stream one as terminal even in that case.
fn retryable(error: &h2::Error, sid: Option<u32>) -> bool {
    error.is_remote()
        && ((error.is_reset() && error.reason() == Some(h2::Reason::REFUSED_STREAM))
            || (error.is_go_away()
                && (sid != Some(1) || error.reason() == Some(h2::Reason::NO_ERROR))))
}

fn decode_chunked_complete(input: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut pos) = (Vec::new(), 0);
    loop {
        let rest = input.get(pos..)?;
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let chunk_size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line_end])
                .ok()?
                .split(';')
                .next()?
                .trim(),
            16,
        )
        .ok()?;
        pos += line_end + 2;
        if chunk_size == 0 {
            let trailer = input.get(pos..)?;
            return (trailer.starts_with(b"\r\n") || trailer.windows(4).any(|w| w == b"\r\n\r\n"))
                .then_some(out);
        }
        if input.len() < pos + chunk_size + 2 {
            return None;
        }
        out.extend_from_slice(&input[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }
}

#[async_trait]
impl NameServer for DohNameServer {
    async fn query_record(&self, domain: &str, qtype: u16) -> Result<super::dnscommon::IPRecord> {
        let batch = QueryBatch::new(Instant::now() + self.timeout);
        self.execute_doh(domain, qtype, &batch).await
    }
    async fn query_batch_record(
        &self,
        domain: &str,
        qtype: u16,
        batch: &QueryBatch,
    ) -> Result<super::dnscommon::IPRecord> {
        self.execute_doh(domain, qtype, batch).await
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn routes_via_proxy(&self) -> bool {
        // Remote DNS must not bootstrap its own outbound's hostname lookup.
        self.routing.is_some()
    }
    fn shutdown(&self) {
        self.shutdown.cancel();
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_ip_with_opt(domain, true, false)
            .await
            .map(|(ips, _)| ips)
    }
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let batch = QueryBatch::new(Instant::now() + self.timeout);
        let family = async |enabled: bool, qtype| {
            if enabled {
                Some(
                    self.execute_doh(domain, qtype, &batch)
                        .await
                        .and_then(|record| record.into_result()),
                )
            } else {
                None
            }
        };
        let (v4, v6) = tokio::join!(family(ipv4, 1), family(ipv6, 28));
        let (mut ips, mut ttl, mut last_err) = (Vec::new(), u32::MAX, None);
        for result in [v4, v6].into_iter().flatten() {
            match result {
                Ok((addresses, time)) => {
                    ips.extend(addresses);
                    ttl = ttl.min(time);
                }
                Err(error) => last_err = Some(error),
            }
        }
        if !ips.is_empty() {
            Ok((ips, if ttl == u32::MAX { 60 } else { ttl }))
        } else {
            Err(last_err
                .unwrap_or_else(|| Error::NotFound(format!("DoH returned no IP for {}", domain))))
        }
    }
}

impl Drop for DohNameServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn read_idle_resets_only_at_frame_boundaries() {
        let mut clock = FrameClock::default();
        // PING split across its header and payload.
        assert!(!clock.observe(&[0, 0, 8, 6]));
        assert!(!clock.observe(&[0; 12]));
        assert!(clock.observe(&[0]));
        // SETTINGS ACK, then a partial DATA header in the same read.
        assert!(clock.observe(&[0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 0, 2]));
        assert!(!clock.observe(&[0, 1, 0, 0, 0, 1, 42]));
        assert!(clock.observe(&[43]));
        assert!(!clock.observe(&[]));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_restarts_after_last_stream_releases_connection() {
        let activity = watch::Sender::new(Activity::default());
        let task = tokio::spawn(idle_timeout(activity.clone()));
        tokio::task::yield_now().await;
        let almost_idle = CONN_IDLE_TIMEOUT - Duration::from_secs(1);
        tokio::time::advance(almost_idle).await;
        activity.send_modify(|state| state.users += 2);
        let first = Lease(activity.clone());
        let second = Lease(activity.clone());
        tokio::task::yield_now().await;
        drop(first);
        tokio::time::advance(CONN_IDLE_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(!activity.borrow().retired);
        drop(second);
        tokio::task::yield_now().await;
        tokio::time::advance(almost_idle).await;
        tokio::task::yield_now().await;
        assert!(!activity.borrow().retired);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(activity.borrow().retired);
        task.await.unwrap();
    }
}
