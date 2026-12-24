use super::template::{HeaderTemplate, canonical_header_name, valid_header_value};
use crate::common::base64::Engine;
use crate::common::base64::engine::general_purpose::STANDARD as BASE64;
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxStream, Destination};
use crate::common::protocol::SessionContext;
use crate::features::outbound::DispatchConnection;
use crate::features::outbound::OutboundHandler;
use async_trait::async_trait;
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio_util::sync::CancellationToken;

pub struct HttpClient {
    tag: String,
    dialer_proxy: Arc<crate::transport::internet::dialer_proxy::DialerProxy>,
    server: Destination,
    auth: Option<String>,
    level: u32,
    headers: Vec<(String, HeaderTemplate)>,
    carrier: Option<std::sync::Arc<dyn crate::transport::internet::ByteStreamCarrier>>,
    finalmask: Option<std::sync::Arc<crate::transport::internet::finalmask::FinalMask>>,
    quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    tls: Option<Arc<crate::transport::internet::TlsClient>>,
    sni: Option<String>,
    /// streamSettings transport (ws/httpupgrade/grpc/kcp/xhttp)
    /// applied below the CONNECT handshake, like trojan/socks.
    upgrade: crate::transport::internet::carrier::ClientUpgrade,
}

impl HttpClient {
    pub fn from_protobuf(
        tag: impl Into<String>,
        settings: crate::core::wire::proxy::http::ClientConfig,
    ) -> Result<Self> {
        use crate::core::wire::common::net::ip_or_domain::Address as WireAddress;

        let tag = tag.into();

        let endpoint = settings
            .server
            .ok_or_else(|| Error::Config("HTTP client server is missing".into()))?;
        let endpoint_address = endpoint
            .address
            .as_ref()
            .and_then(|address| address.address.as_ref())
            .ok_or_else(|| Error::Config("HTTP client server address is missing".into()))?;
        let address = match endpoint_address {
            WireAddress::Ip(bytes) if bytes.len() == 4 => crate::common::net::Address::ip(
                std::net::IpAddr::from(<[u8; 4]>::try_from(bytes.as_slice()).unwrap()),
            ),
            WireAddress::Ip(bytes) if bytes.len() == 16 => crate::common::net::Address::ip(
                std::net::IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).unwrap()),
            ),
            WireAddress::Domain(domain) if !domain.is_empty() => {
                crate::common::net::Address::domain(domain.clone())
            }
            _ => return Err(Error::Config("invalid HTTP client server address".into())),
        };
        let port = u16::try_from(endpoint.port)
            .map_err(|_| Error::Config("HTTP client server port is outside u16".into()))?;
        if port == 0 {
            return Err(Error::Config(
                "HTTP client server port must be nonzero".into(),
            ));
        }
        let destination = Destination::tcp(address, port);
        let level = endpoint.user.as_ref().map_or(0, |user| user.level);
        let mut client = match endpoint.user.and_then(|user| user.account) {
            None => Self::new(&tag, destination),
            Some(account) => {
                if account.type_name() != "xray.proxy.http.Account" {
                    return Err(Error::Config(format!(
                        "unexpected HTTP account type: {}",
                        account.type_name()
                    )));
                }
                let account =
                    crate::core::wire::proxy::http::Account::decode(account.value.as_slice())
                        .map_err(|error| Error::Config(format!("invalid HTTP account: {error}")))?;
                Self::with_auth(&tag, destination, &account.username, &account.password)
            }
        };
        client.level = level;
        client = client.with_headers(
            settings
                .header
                .into_iter()
                .map(|header| (header.key, header.value))
                .collect(),
        )?;
        Ok(client)
    }

    pub fn with_dialer_proxy(mut self, tag: impl Into<String>) -> Self {
        self.dialer_proxy = Arc::new(crate::transport::internet::dialer_proxy::DialerProxy::new(
            tag,
        ));
        self
    }

    pub fn with_upgrade(
        mut self,
        upgrade: crate::transport::internet::carrier::ClientUpgrade,
    ) -> Self {
        self.upgrade = upgrade;
        self
    }

    pub fn has_upgrade(&self) -> bool {
        !matches!(
            self.upgrade,
            crate::transport::internet::carrier::ClientUpgrade::None
        )
    }

    pub fn new(tag: impl Into<String>, server: Destination) -> Self {
        Self {
            tag: tag.into(),
            dialer_proxy: Default::default(),
            server,
            auth: None,
            headers: Vec::new(),
            level: 0,
            carrier: None,
            finalmask: None,
            quic_params: None,
            tls: None,
            sni: None,
            upgrade: Default::default(),
        }
    }
    pub fn with_auth(
        tag: impl Into<String>,
        server: Destination,
        username: &str,
        password: &str,
    ) -> Self {
        let auth_str = format!("{}:{}", username, password);
        let auth_header = format!("Basic {}", BASE64.encode(auth_str.as_bytes()));
        Self {
            tag: tag.into(),
            dialer_proxy: Default::default(),
            server,
            auth: Some(auth_header),
            headers: Vec::new(),
            level: 0,
            carrier: None,
            finalmask: None,
            quic_params: None,
            tls: None,
            sni: None,
            upgrade: Default::default(),
        }
    }

    pub fn with_carrier(
        mut self,
        carrier: std::sync::Arc<dyn crate::transport::internet::ByteStreamCarrier>,
    ) -> Self {
        self.carrier = Some(carrier);
        self
    }
    pub fn with_finalmask(
        mut self,
        finalmask: std::sync::Arc<crate::transport::internet::finalmask::FinalMask>,
    ) -> Self {
        self.finalmask = Some(finalmask);
        self
    }
    pub fn with_quic_params(
        mut self,
        quic_params: Option<crate::transport::internet::config_pb::QuicParams>,
    ) -> Self {
        self.quic_params = quic_params;
        self
    }

    pub fn with_tls(
        mut self,
        tls: Option<crate::transport::internet::TlsClient>,
        sni: Option<String>,
    ) -> Self {
        self.tls = tls.map(Arc::new);
        self.sni = sni;
        self
    }

    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Result<Self> {
        let mut canonical = BTreeMap::new();
        for (name, value) in headers {
            let name = canonical_header_name(&name)
                .map_err(|_| Error::Config("invalid HTTP outbound header name".into()))?;
            let value = HeaderTemplate::parse(&value)
                .map_err(|_| Error::Config("unsupported HTTP outbound header template".into()))?;
            canonical.insert(name, value);
        }
        self.headers = canonical.into_iter().collect();
        Ok(self)
    }

    fn connect_request(&self, session: &SessionContext) -> Result<Vec<u8>> {
        let target = session.destination.to_string();
        let mut headers = HashMap::new();
        if let Some(auth) = &self.auth {
            headers.insert("Proxy-Authorization".to_owned(), auth.clone());
        }
        for (name, value) in &self.headers {
            headers.insert(
                name.clone(),
                value.render(session.source, &session.destination),
            );
        }
        crate::common::utils::browser::try_default_headers_with(&mut headers, "nav");
        headers.insert("Proxy-Connection".to_owned(), "Keep-Alive".to_owned());

        let user_agent = headers.remove("User-Agent").unwrap_or_default();
        let mut fields: Vec<_> = headers
            .into_iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "Host" | "Content-Length" | "Transfer-Encoding" | "Trailer"
                )
            })
            .collect();
        fields.sort_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
        if !valid_header_value(&user_agent)
            || fields.iter().any(|(name, value)| {
                canonical_header_name(name).is_err() || !valid_header_value(value)
            })
        {
            return Err(Error::Config("invalid HTTP outbound header".into()));
        }

        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if !user_agent.is_empty() {
            request.push_str(&format!("User-Agent: {user_agent}\r\n"));
        }
        for (name, value) in fields {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        Ok(request.into_bytes())
    }

    fn connect_h2_request(&self, session: &SessionContext) -> Result<http::Request<()>> {
        let target = session.destination.to_string();
        let mut headers = HashMap::new();
        if let Some(auth) = &self.auth {
            headers.insert("Proxy-Authorization".to_owned(), auth.clone());
        }
        for (name, value) in &self.headers {
            headers.insert(
                name.clone(),
                value.render(session.source, &session.destination),
            );
        }
        crate::common::utils::browser::try_default_headers_with(&mut headers, "nav");
        headers.insert("Proxy-Connection".to_owned(), "Keep-Alive".to_owned());

        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(target.as_str())
            .body(())
            .map_err(|error| Error::Config(format!("invalid HTTP/2 CONNECT target: {error}")))?;
        for (name, value) in headers {
            // Go's net/http HTTP/2 transport removes hop-by-hop fields and
            // uses Request.Host as :authority for CONNECT.
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "host"
                    | "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "trailer"
                    | "content-length"
            ) {
                continue;
            }
            let name = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| Error::Config(format!("invalid HTTP/2 header name: {error}")))?;
            let value = http::header::HeaderValue::from_str(&value)
                .map_err(|error| Error::Config(format!("invalid HTTP/2 header value: {error}")))?;
            request.headers_mut().insert(name, value);
        }
        Ok(request)
    }

    async fn connect_h2(
        &self,
        stream: BoxStream,
        session: &SessionContext,
        first: &[u8],
    ) -> Result<BoxStream> {
        let (sender, connection) = crate::transport::internet::internet::go_http2_client()
            .handshake(stream)
            .await
            .map_err(|error| Error::Protocol(format!("HTTP/2 handshake failed: {error}")))?;
        let stop = CancellationToken::new();
        let driver_stop = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = driver_stop.cancelled() => {},
                _ = connection => driver_stop.cancel(),
            }
        });
        let connection = Arc::new(Http2ClientConnection {
            sender,
            stop,
            cacheable: self.carrier.is_none(),
            active: AtomicUsize::new(1),
        });
        let slot = TunnelSlot(connection.clone());
        match self.connect_h2_on_connection(slot, session, first).await {
            Ok(tunnel) => {
                // Publish the connection only after its first successful CONNECT.
                if connection.cacheable {
                    HTTP2_CONNECTIONS
                        .lock()
                        .await
                        .insert(self.server.clone(), connection);
                }
                Ok(tunnel)
            }
            Err(H2ConnectFailure::Unavailable) => Err(Error::Closed),
            Err(H2ConnectFailure::Failed(error)) => Err(error),
        }
    }

    async fn connect_h2_on_connection(
        &self,
        slot: TunnelSlot,
        session: &SessionContext,
        first: &[u8],
    ) -> std::result::Result<BoxStream, H2ConnectFailure> {
        let connection = &slot.0;
        let request = self
            .connect_h2_request(session)
            .map_err(H2ConnectFailure::Failed)?;
        let mut sender = connection
            .sender
            .clone()
            .ready()
            .await
            .map_err(|_| H2ConnectFailure::Unavailable)?;
        let (response, mut send) = match sender.send_request(request, false) {
            Ok(result) => result,
            Err(error) => {
                discard_h2_connection(&self.server, connection).await;
                return Err(H2ConnectFailure::Failed(Error::Protocol(format!(
                    "HTTP/2 CONNECT request failed: {error}"
                ))));
            }
        };
        // CONNECT may require request data before the peer will respond.
        // Queue only the bounded initial read and let h2 apply flow control.
        if !first.is_empty()
            && let Err(error) = send.send_data(bytes::Bytes::copy_from_slice(first), false)
        {
            discard_h2_connection(&self.server, connection).await;
            return Err(H2ConnectFailure::Failed(Error::Protocol(format!(
                "HTTP/2 initial DATA failed: {error}"
            ))));
        }
        // h2 wakes response and body readers when the driver terminates. Its
        // queues may still contain a complete response after graceful GOAWAY.
        let response = match response.await {
            Ok(response) => response,
            Err(error) => {
                discard_h2_connection(&self.server, connection).await;
                return Err(H2ConnectFailure::Failed(Error::Protocol(format!(
                    "HTTP/2 CONNECT response failed: {error}"
                ))));
            }
        };
        if response.status() != http::StatusCode::OK {
            let status = response.status();
            discard_h2_connection(&self.server, connection).await;
            return Err(H2ConnectFailure::Failed(Error::Protocol(format!(
                "Proxy responded with non 200 code: {status}"
            ))));
        }
        let state = Http2TunnelState {
            send,
            recv: response.into_body(),
            read_buf: bytes::Bytes::new(),
            write_closed: false,
        };
        Ok(Box::pin(Http2Tunnel {
            state: Mutex::new(state),
            slot,
        }))
    }

    async fn connect_h2_if_cached(
        &self,
        session: &SessionContext,
        first: &[u8],
    ) -> Result<Option<BoxStream>> {
        let connection = {
            let mut cache = HTTP2_CONNECTIONS.lock().await;
            match cache.get(&self.server) {
                Some(connection) if !connection.stop.is_cancelled() => Some(connection.clone()),
                Some(_) => {
                    cache.remove(&self.server);
                    None
                }
                None => None,
            }
        };
        let Some(connection) = connection else {
            return Ok(None);
        };
        let Some(slot) = connection.try_reserve() else {
            return Ok(None);
        };
        match self.connect_h2_on_connection(slot, session, first).await {
            Ok(tunnel) => Ok(Some(tunnel)),
            // A draining connection may still have valid tunnels.
            Err(H2ConnectFailure::Unavailable) => Ok(None),
            Err(H2ConnectFailure::Failed(error)) => Err(error),
        }
    }
}

struct Http2ClientConnection {
    sender: h2::client::SendRequest<bytes::Bytes>,
    stop: CancellationToken,
    cacheable: bool,
    active: AtomicUsize,
}

impl Http2ClientConnection {
    fn try_reserve(self: &Arc<Self>) -> Option<TunnelSlot> {
        // Count pending CONNECTs too, before h2 has written their headers.
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.sender.current_max_send_streams()).then(|| active + 1)
            })
            .ok()?;
        Some(TunnelSlot(self.clone()))
    }
}

impl Drop for Http2ClientConnection {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct TunnelSlot(Arc<Http2ClientConnection>);

impl Drop for TunnelSlot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

enum H2ConnectFailure {
    Unavailable,
    Failed(Error),
}

static HTTP2_CONNECTIONS: std::sync::LazyLock<
    tokio::sync::Mutex<HashMap<Destination, Arc<Http2ClientConnection>>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(HashMap::new()));

async fn discard_h2_connection(server: &Destination, connection: &Arc<Http2ClientConnection>) {
    connection.stop.cancel();
    if !connection.cacheable {
        return;
    }
    let mut cache = HTTP2_CONNECTIONS.lock().await;
    if cache
        .get(server)
        .is_some_and(|cached| Arc::ptr_eq(cached, connection))
    {
        cache.remove(server);
    }
}

#[async_trait]
impl OutboundHandler for HttpClient {
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.dialer_proxy.attach(manager);
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn shutdown(&self) {
        if let Some(carrier) = &self.carrier {
            carrier.shutdown();
        }
    }
    async fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        self.establish(session, &[]).await
    }

    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        if session.destination.network == crate::common::net::Network::Tcp && initial.is_empty() {
            initial.reserve(crate::common::buf::buffer::DEFAULT_BUFFER_SIZE);
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                inbound.read_buf(initial),
            )
            .await;
        }
        Ok(DispatchConnection {
            stream: self.establish(session, initial).await?,
            policy_level: Some(self.level),
            splice: false,
        })
    }
}

impl HttpClient {
    async fn establish(&self, session: &SessionContext, first: &[u8]) -> Result<BoxStream> {
        if session.destination.network != crate::common::net::Network::Tcp {
            return Err(Error::Unsupported(
                "UDP is not supported by HTTP outbound".into(),
            ));
        }
        // The primary HTTP outbound retries tunnel establishment five times
        // with the incremental delays 0, 100, 200, 300, and 400 ms. Keep the
        // retry boundary around the complete dial/handshake so a failed HTTP/1
        // response, TLS handshake, or H2 CONNECT can all obtain a fresh path.
        crate::common::retry::exponential_backoff(5, 100)
            .on_async(|| self.connect_once(session, first))
            .await
            .map_err(|err| err.context("proxy/http: failed to find an available destination"))
    }

    async fn connect_once(&self, session: &SessionContext, first: &[u8]) -> Result<BoxStream> {
        // A streamSettings transport owns the dial (finalmask ->
        // TLS -> upgrade, Go internet.Dial) and the CONNECT runs
        // HTTP/1.1 inside it; the h2 CONNECT cache/ALPN branch is
        // only for the raw-TCP shape.
        if self.has_upgrade() {
            let mut transport = crate::transport::internet::carrier::ClientTransport::new(
                self.server.clone(),
                None,
                None,
            )
            .with_security_arc(self.tls.clone(), self.sni.clone())
            .with_proxy_arc(self.dialer_proxy.clone())
            .with_upgrade(self.upgrade.clone());
            if let Some(carrier) = &self.carrier {
                transport = transport.with_carrier(carrier.clone());
            }
            if let Some(finalmask) = &self.finalmask {
                transport = transport.with_finalmask(finalmask.clone());
            }
            transport = transport.with_quic_params(self.quic_params.clone());
            let mut stream = transport.open(&self.tag, session).await?;
            let req = self.connect_request(session)?;
            stream.write_all(&req).await?;
            stream.flush().await?;
            let mut reader = BufReader::with_capacity(4096, stream);
            read_connect_response(&mut reader).await?;
            reader.get_mut().write_all(first).await?;
            return if reader.buffer().is_empty() {
                Ok(reader.into_inner())
            } else {
                Ok(Box::pin(reader))
            };
        }
        if self.carrier.is_none()
            && let Some(tunnel) = self.connect_h2_if_cached(session, first).await?
        {
            return Ok(tunnel);
        }
        let mut stream: BoxStream = match &self.carrier {
            Some(carrier) => carrier.open_stream().await?,
            None => match &self.finalmask {
                Some(finalmask) if finalmask.has_tcp() => {
                    finalmask
                        .dial_tcp(&self.server, session.source, || {
                            self.dialer_proxy.dial(&self.tag, session, &self.server)
                        })
                        .await?
                }
                _ => {
                    self.dialer_proxy
                        .dial(&self.tag, session, &self.server)
                        .await?
                }
            },
        };
        if let Some(tls) = &self.tls {
            let default_sni = self.server.address.to_string();
            let sni = self.sni.as_deref().unwrap_or(&default_sni);
            let (tls_stream, alpn) = tls.connect_with_alpn(sni, stream).await?;
            stream = tls_stream;
            match alpn.as_deref() {
                Some(b"h2") => return self.connect_h2(stream, session, first).await,
                None | Some(b"http/1.1") => {}
                Some(other) => {
                    return Err(Error::Protocol(format!(
                        "negotiated unsupported application layer protocol: {}",
                        String::from_utf8_lossy(other)
                    )));
                }
            }
        }
        let req = self.connect_request(session)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        let mut reader = BufReader::with_capacity(4096, stream);
        read_connect_response(&mut reader).await?;
        reader.get_mut().write_all(first).await?;
        // Like earlyDataConn, return bytes buffered past the empty line first.
        if reader.buffer().is_empty() {
            Ok(reader.into_inner())
        } else {
            Ok(Box::pin(reader))
        }
    }
}

async fn read_http_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> Result<()> {
    line.clear();
    reader.read_until(b'\n', line).await?;
    if line.pop() != Some(b'\n') {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(())
}

// net/http.ReadResponse validates framing before proxy/http/client.go checks
// StatusCode. Keep only the current logical field and the framing metadata.
async fn read_connect_response(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<()> {
    let mut line = Vec::new();
    read_http_line(reader, &mut line).await?;
    let Some(
        [
            major @ b'0'..=b'9',
            b'.',
            minor @ b'0'..=b'9',
            b' ',
            rest @ ..,
        ],
    ) = line.strip_prefix(b"HTTP/")
    else {
        return Err(Error::Protocol("malformed HTTP response".into()));
    };
    let supports_chunked = (*major, *minor) >= (b'1', b'1');
    let status = &rest[rest.iter().take_while(|&&byte| byte == b' ').count()..];
    let code = status
        .split(|&byte| byte == b' ')
        .next()
        .unwrap_or_default();
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return Err(Error::Protocol("malformed HTTP status code".into()));
    }
    let rejection = (code != b"200").then(|| String::from_utf8_lossy(status).into_owned());
    let mut content_length: Option<Vec<u8>> = None;
    let mut chunked = false;
    let mut bad_trailer = false;
    let mut continuation = Vec::new();
    loop {
        read_http_line(reader, &mut line).await?;
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Err(Error::Protocol("malformed MIME header line".into()));
        };
        let name = &line[..colon];
        if name.is_empty()
            || name.starts_with(b" ")
            || !name
                .iter()
                .all(|&byte| byte == b' ' || super::template::is_token_byte(byte))
        {
            return Err(Error::Protocol("malformed MIME header name".into()));
        }
        while matches!(reader.fill_buf().await?.first(), Some(b' ' | b'\t')) {
            read_http_line(reader, &mut continuation).await?;
            while matches!(line.last(), Some(b' ' | b'\t')) {
                line.pop();
            }
            line.push(b' ');
            let skip = continuation
                .iter()
                .take_while(|&&c| matches!(c, b' ' | b'\t'))
                .count();
            line.extend_from_slice(&continuation[skip..]);
        }
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if value
            .iter()
            .any(|&byte| byte != b'\t' && byte.is_ascii_control())
        {
            return Err(Error::Protocol("malformed MIME header value".into()));
        }
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case(b"Content-Length") {
            if let Some(previous) = &content_length {
                if previous != value {
                    return Err(Error::Protocol("conflicting Content-Length headers".into()));
                }
            } else {
                if !value.iter().all(u8::is_ascii_digit)
                    || std::str::from_utf8(value)
                        .ok()
                        .and_then(|s| s.parse::<i64>().ok())
                        .is_none()
                {
                    return Err(Error::Protocol("bad Content-Length".into()));
                }
                content_length = Some(value.to_vec());
            }
        } else if supports_chunked && name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(Error::Protocol("unsupported transfer encoding".into()));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"Trailer") {
            bad_trailer |= value.split(|&byte| byte == b',').any(|field| {
                let field = field.trim_ascii();
                field.eq_ignore_ascii_case(b"Content-Length")
                    || field.eq_ignore_ascii_case(b"Transfer-Encoding")
                    || field.eq_ignore_ascii_case(b"Trailer")
            });
        }
    }
    if chunked && bad_trailer {
        return Err(Error::Protocol("bad trailer key".into()));
    }
    if let Some(status) = rejection {
        return Err(Error::Protocol(format!(
            "Proxy responded with non 200 code: {status}"
        )));
    }
    Ok(())
}

struct Http2TunnelState {
    send: h2::SendStream<bytes::Bytes>,
    recv: h2::RecvStream,
    read_buf: bytes::Bytes,
    write_closed: bool,
}

struct Http2Tunnel {
    state: Mutex<Http2TunnelState>,
    slot: TunnelSlot,
}

impl AsyncRead for Http2Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        // Drain queued DATA before reporting the receive side's EOF or error.
        let mut state = this.state.lock().unwrap();
        loop {
            if !state.read_buf.is_empty() {
                let n = buf.remaining().min(state.read_buf.len());
                let data = state.read_buf.split_to(n);
                buf.put_slice(&data);
                if let Err(error) = state.recv.flow_control().release_capacity(n) {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                return Poll::Ready(Ok(()));
            }
            match state.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(Some(Ok(data))) if data.is_empty() => continue,
                Poll::Ready(Some(Ok(data))) => state.read_buf = data,
            }
        }
    }
}

impl AsyncWrite for Http2Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.slot.0.stop.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "HTTP/2 connection closed",
            )));
        }
        let mut state = this.state.lock().unwrap();
        if state.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 CONNECT request body is closed",
            )));
        }
        state.send.reserve_capacity(buf.len());
        match state.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 CONNECT request body is closed",
            ))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(io::Error::other(error))),
            Poll::Ready(Some(Ok(0))) => Poll::Pending,
            Poll::Ready(Some(Ok(capacity))) => {
                let n = capacity.min(buf.len());
                match state
                    .send
                    .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(error) => Poll::Ready(Err(io::Error::other(error))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = this.state.lock().unwrap();
        if !state.write_closed {
            if let Err(error) = state.send.send_data(bytes::Bytes::new(), true) {
                return Poll::Ready(Err(io::Error::other(error)));
            }
            state.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::SessionContext;
    use crate::transport::internet::{TlsClient, TlsServer};
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn connect_request_matches_go_header_precedence_and_templates() {
        let mut session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        session.source = Some(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 9).into(), 4567));

        let client = HttpClient::with_auth(
            "http",
            Destination::tcp(Address::domain("proxy.example"), 8080),
            "user",
            "pass",
        )
        .with_headers(vec![
            ("User-Agent".into(), "custom-agent".into()),
            ("X-Source".into(), "{{.Source}}".into()),
            ("X-Target".into(), "{{.Target}}".into()),
            ("Proxy-Authorization".into(), "Bearer custom".into()),
            ("Host".into(), "attacker.example".into()),
        ])
        .unwrap();

        let request = String::from_utf8(client.connect_request(&session).unwrap()).unwrap();
        assert!(
            request.starts_with("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n")
        );
        assert!(request.contains("User-Agent: custom-agent\r\n"));
        assert!(request.contains("Proxy-Authorization: Bearer custom\r\n"));
        assert!(!request.contains("Basic dXNlcjpwYXNz"));
        assert!(request.contains("X-Source: tcp:192.0.2.9:4567\r\n"));
        assert!(request.contains("X-Target: tcp:example.com:443\r\n"));
        assert!(!request.contains("Host: attacker.example\r\n"));
        assert!(request.contains("Proxy-Connection: Keep-Alive\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
    }

    #[test]
    fn connect_request_applies_go_default_navigation_headers() {
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let client = HttpClient::new("http", Destination::tcp(Address::domain("proxy"), 8080));
        let request = String::from_utf8(client.connect_request(&session).unwrap()).unwrap();
        assert!(request.contains("User-Agent: Mozilla/5.0"));
        assert!(request.contains("Accept: text/html,application/xhtml+xml"));
        assert!(request.contains("Sec-Fetch-Mode: navigate\r\n"));
        assert!(request.contains("Upgrade-Insecure-Requests: 1\r\n"));
    }

    #[tokio::test]
    async fn connect_response_handles_fragmented_lines_and_leaves_tunnel_data_unread() {
        for head in [
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200\n\n",
            "HTTP/1.1   200 OK\r\nVia: proxy\n\tcontinued\r\nContent-Length:\n 0\n\n",
        ] {
            let response = format!("{head}tail");
            let mut reader = BufReader::with_capacity(1, response.as_bytes());
            read_connect_response(&mut reader).await.unwrap();
            assert_eq!(*reader.get_ref(), b"tail");
        }
    }

    #[tokio::test]
    async fn connect_response_validates_framing_and_preserves_rejection_status() {
        for field in [
            " Missing: previous field",
            "Missing colon",
            "Invalid\tName: value",
            "X-Tab: ok\r\n\tinvalid\x7f",
            "Content-Length:",
            "Content-Length: +1",
            "Content-Length: 9223372036854775808",
            "Content-Length: 00\r\nContent-Length: 0",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Trailer: Extra, Content-Length\r\nTransfer-Encoding: chunked",
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n");
            let mut data = response.as_bytes();
            assert!(
                matches!(
                    read_connect_response(&mut data).await,
                    Err(Error::Protocol(_))
                ),
                "{field:?}"
            );
        }
        let mut incomplete = b"HTTP/1.1 200 OK\r\nX: test\r\n".as_slice();
        assert!(read_connect_response(&mut incomplete).await.is_err());
        let mut denied = b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice();
        assert!(
            matches!(read_connect_response(&mut denied).await, Err(Error::Protocol(message))
            if message == "Proxy responded with non 200 code: 403 Forbidden")
        );
    }

    #[tokio::test]
    async fn connect_establishes_tunnel_and_preserves_early_data() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
                assert!(request.len() < 32 * 1024);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(request.contains("X-Target: tcp:example.com:443\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\nserver-first",
                )
                .await
                .unwrap();
        });

        let client = HttpClient::new("http", Destination::from(proxy))
            .with_headers(vec![("X-Target".into(), "{{.Target}}".into())])
            .unwrap();
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let mut stream = client.connect(&session).await.unwrap();
        let mut early = [0u8; 12];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"server-first");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_over_websocket_upgrade_runs_connect_inside_ws() {
        // streamSettings network=ws: the ws handshake wraps the
        // endpoint connection and CONNECT runs inside it, like
        // trojan/socks (Go internet.Dial below proxy/http).
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream =
                crate::transport::internet::WebSocketStream::server_handshake(Box::pin(stream))
                    .await
                    .unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
                assert!(request.len() < 32 * 1024);
            }
            assert!(
                String::from_utf8(request)
                    .unwrap()
                    .starts_with("CONNECT example.com:443 HTTP/1.1\r\n")
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nserver-first")
                .await
                .unwrap();
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });

        let client = HttpClient::new("http", Destination::from(proxy)).with_upgrade(
            crate::transport::internet::carrier::ClientUpgrade::websocket(
                "/ws",
                Some("example.com".into()),
                Default::default(),
                0,
                None,
            ),
        );
        assert!(client.has_upgrade());
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let mut stream = client.connect(&session).await.unwrap();
        let mut early = [0u8; 12];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"server-first");
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_retries_a_failed_http_handshake() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 32 * 1024);
                }
                assert!(request.starts_with(b"CONNECT example.com:443 HTTP/1.1\r\n"));
                if attempt == 0 {
                    stream
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\nretry-ok",
                        )
                        .await
                        .unwrap();
                    let mut first = [0u8; 5];
                    stream.read_exact(&mut first).await.unwrap();
                    assert_eq!(&first, b"hello");
                }
            }
        });

        let client = HttpClient::new("http", Destination::from(proxy));
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let (mut writer, inbound) = tokio::io::duplex(32);
        writer.write_all(b"hello").await.unwrap();
        let mut inbound: BoxStream = Box::pin(inbound);
        let mut initial = Vec::new();
        let mut stream = client
            .connect_for_dispatch(&session, &mut inbound, &mut initial)
            .await
            .unwrap()
            .stream;
        assert_eq!(initial, b"hello");
        let mut early = [0u8; 8];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"retry-ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tls_alpn_h2_connect_is_a_bidirectional_tunnel() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let tls_server = Arc::new(
            TlsServer::from_pem(
                cert_pem.as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![b"h2".to_vec()],
            )
            .unwrap(),
        );
        let tls_client = TlsClient::new_with_fingerprint_and_roots(
            false,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "",
            &[cert_pem.into_bytes()],
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server_tls = tls_server.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = server_tls.accept(Box::pin(tcp)).await.unwrap();
            let connection = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(tls)
                .await
                .unwrap();
            let (request_tx, mut requests) = tokio::sync::mpsc::channel(1);
            let driver = tokio::spawn(async move {
                let mut connection = connection;
                while let Some(request) = connection.accept().await {
                    if request_tx.send(request.unwrap()).await.is_err() {
                        break;
                    }
                }
            });
            let (request, mut respond) = requests.recv().await.unwrap();
            assert_eq!(request.method(), http::Method::CONNECT);
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                "example.com:443"
            );
            assert_eq!(request.headers()["proxy-authorization"], "Bearer custom");
            assert_eq!(request.headers()["x-target"], "tcp:example.com:443");
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            send.send_data(bytes::Bytes::from_static(b"server-first"), false)
                .unwrap();
            let mut request_body = request.into_body();
            let mut payload = Vec::new();
            while let Some(data) = request_body.data().await {
                payload.extend_from_slice(&data.unwrap());
            }
            assert_eq!(payload, b"client-payload");
            send.send_data(bytes::Bytes::new(), true).unwrap();
            driver.abort();
            let _ = driver.await;
        });

        let client = HttpClient::with_auth("http", Destination::from(address), "user", "pass")
            .with_headers(vec![
                ("Proxy-Authorization".into(), "Bearer custom".into()),
                ("X-Target".into(), "{{.Target}}".into()),
            ])
            .unwrap()
            .with_tls(Some(tls_client), Some("localhost".into()));
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let mut tunnel = client.connect(&session).await.unwrap();
        let mut greeting = [0; 12];
        tunnel.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"server-first");
        tunnel.write_all(b"client-payload").await.unwrap();
        tunnel.shutdown().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn h2_reads_final_data_after_the_connection_driver_exits() {
        let (stream, peer) = tokio::io::duplex(8192);
        let (release, ready) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(peer).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let body = tokio::spawn(async move {
                ready.await.unwrap();
                let mut recv = request.into_body();
                while let Some(chunk) = recv.data().await {
                    chunk.unwrap();
                }
                send.send_data(bytes::Bytes::from_static(b"last reply"), true)
                    .unwrap();
            });
            connection.graceful_shutdown();
            while let Some(request) = connection.accept().await {
                request.unwrap();
            }
            body.await.unwrap();
        });
        let address = Destination::tcp(Address::domain("drain.example"), 443);
        let client = HttpClient::new("http", address.clone());
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut tunnel = client
                .connect_h2(Box::pin(stream), &session, &[])
                .await
                .unwrap();
            let connection = HTTP2_CONNECTIONS.lock().await.remove(&address).unwrap();
            release.send(()).unwrap();
            tunnel.shutdown().await.unwrap();
            connection.stop.cancelled().await;
            let mut data = Vec::new();
            tunnel.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"last reply");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tls_alpn_h2_reuses_cached_connection_for_multiple_connects() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let tls_server = Arc::new(
            TlsServer::from_pem(
                cert_pem.as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![b"h2".to_vec()],
            )
            .unwrap(),
        );
        let tls_client = TlsClient::new_with_fingerprint_and_roots(
            false,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "",
            &[cert_pem.into_bytes()],
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server_tls = tls_server.clone();
        let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = server_tls.accept(Box::pin(tcp)).await.unwrap();
            let connection = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(tls)
                .await
                .unwrap();
            let (request_tx, mut requests) = tokio::sync::mpsc::channel(2);
            let driver = tokio::spawn(async move {
                let mut connection = connection;
                while let Some(request) = connection.accept().await {
                    if request_tx.send(request.unwrap()).await.is_err() {
                        break;
                    }
                }
            });
            for _ in 0..2 {
                let (request, mut respond) = requests.recv().await.unwrap();
                assert_eq!(request.method(), http::Method::CONNECT);
                let response = http::Response::builder().status(200).body(()).unwrap();
                respond.send_response(response, true).unwrap();
            }
            finish_rx.await.unwrap();
            driver.abort();
            let _ = driver.await;
        });

        let client = HttpClient::new("http", Destination::from(address))
            .with_tls(Some(tls_client), Some("localhost".into()));
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        for index in 0..2 {
            let tunnel =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.connect(&session))
                    .await
                    .unwrap_or_else(|_| panic!("HTTP/2 CONNECT {index} timed out"))
                    .unwrap_or_else(|error| panic!("HTTP/2 CONNECT {index} failed: {error}"));
            drop(tunnel);
        }
        finish_tx.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tls_alpn_h2_opens_another_connection_at_the_peer_stream_limit() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let tls_server = Arc::new(
            TlsServer::from_pem(
                cert_pem.as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![b"h2".to_vec()],
            )
            .unwrap(),
        );
        let tls_client = TlsClient::new_with_fingerprint_and_roots(
            false,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "",
            &[cert_pem.into_bytes()],
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server_tls = tls_server.clone();
        let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
        let finish = CancellationToken::new();
        let server_finish = finish.clone();
        let server = tokio::spawn(async move {
            let mut drivers = Vec::new();
            for connection_id in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = server_tls.accept(Box::pin(tcp)).await.unwrap();
                let mut builder = h2::server::Builder::new();
                builder.max_concurrent_streams(1);
                let connection = builder.handshake::<_, bytes::Bytes>(tls).await.unwrap();
                let accepted_tx = accepted_tx.clone();
                let finish = server_finish.clone();
                drivers.push(tokio::spawn(async move {
                    let mut connection = connection;
                    let mut response_streams = Vec::new();
                    loop {
                        tokio::select! {
                            request = connection.accept() => match request {
                                Some(Ok((request, mut respond))) => {
                                    assert_eq!(request.method(), http::Method::CONNECT);
                                    response_streams.push(respond.send_response(
                                        http::Response::builder().status(200).body(()).unwrap(),
                                        false,
                                    ).unwrap());
                                    accepted_tx.send(connection_id).unwrap();
                                }
                                Some(Err(error)) => panic!("HTTP/2 server request failed: {error}"),
                                None => break,
                            },
                            _ = finish.cancelled() => break,
                        }
                    }
                    drop(response_streams);
                }));
            }
            server_finish.cancelled().await;
            for driver in drivers {
                driver.abort();
                let _ = driver.await;
            }
        });

        let client = HttpClient::new("http", Destination::from(address))
            .with_tls(Some(tls_client), Some("localhost".into()));
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::domain("example.com"), 443),
        );
        let first =
            tokio::time::timeout(std::time::Duration::from_secs(3), client.connect(&session))
                .await
                .expect("first HTTP/2 CONNECT timed out")
                .unwrap();
        assert_eq!(accepted_rx.recv().await, Some(0));
        let second =
            tokio::time::timeout(std::time::Duration::from_secs(3), client.connect(&session))
                .await
                .expect("second HTTP/2 CONNECT timed out")
                .unwrap();
        assert_eq!(accepted_rx.recv().await, Some(1));

        drop(first);
        drop(second);
        finish.cancel();
        server.await.unwrap();
    }
}
