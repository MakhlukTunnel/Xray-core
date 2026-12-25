//! HTTP Custom inbound hub: per-connection classification and
//! response layer in front of the SSH server, ported from
//! rust_proxy `src/core/prelude` + `src/core/handshake`
//! (read-only baseline). Only active on `network: "httpcustom"`
//! SSH inbounds; tcp/raw and slowdns never enter this layer.
//! The outbound counterpart is `super::dialer`.
//!
//! Classification: SSH direct, HTTP CONNECT, TLS SNI, legacy
//! HTTP Upgrade, WebSocket RFC 6455, HTTP proxy/rawRequest,
//! SOCKS5, PROXY protocol, other. Bounds: 16 KiB prelude,
//! 30 s handshake timeout, 1 s server-first grace, at most 4
//! rawRequest preludes. Responses are byte-identical to
//! rust_proxy; held prefix bytes replay byte-for-byte into the
//! SSH relay except the consumed WebSocket header, and SSH
//! then runs over the RFC 6455 framed adapter. The peer
//! identity from PROXY protocol (or client-IP headers) is
//! preserved as the session peer.

use crate::common::base64::{Engine as _, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod http {

    pub(crate) struct Request<'a> {
        pub method: &'a str,
        pub path: &'a str,
        pub version: &'a str,
        pub end: usize,
        pub headers: Vec<(&'a str, &'a str)>,
        pub upgrade: bool,
        pub websocket_upgrade: bool,
        pub connection_upgrade: bool,
        pub websocket_key: Option<&'a str>,
        pub websocket_key_count: usize,
        pub websocket_version: Option<&'a str>,
        pub websocket_version_count: usize,
        pub host_count: usize,
        pub has_host: bool,
        pub has_body: bool,
    }
    fn token(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    }
    pub(crate) struct RequestLine<'a> {
        pub method: &'a [u8],
        pub path: &'a [u8],
        version: &'a [u8],
        header_start: usize,
    }
    pub(crate) fn request_line(buffer: &[u8]) -> Option<RequestLine<'_>> {
        let end = buffer.iter().position(|b| *b == b'\n')?;
        let mut parts = buffer[..end]
            .trim_ascii()
            .split(|b| b.is_ascii_whitespace())
            .filter(|p| !p.is_empty());
        let (method, path, version) = (parts.next()?, parts.next()?, parts.next()?);
        (parts.next().is_none()
            && method.iter().copied().all(token)
            && matches!(version, b"HTTP/1.0" | b"HTTP/1.1"))
        .then_some(RequestLine {
            method,
            path,
            version,
            header_start: end + 1,
        })
    }
    pub(crate) fn header_end(buffer: &[u8]) -> Option<usize> {
        for (i, byte) in buffer.iter().enumerate() {
            if *byte == b'\n'
                && ((i >= 1 && buffer[i - 1] == b'\n')
                    || (i >= 3 && &buffer[i - 3..i] == b"\r\n\r"))
            {
                return Some(i + 1);
            }
        }
        None
    }
    pub(crate) fn is_crlf_head(buffer: &[u8], end: usize) -> bool {
        let Some(head) = buffer.get(..end) else {
            return false;
        };
        head.ends_with(b"\r\n\r\n")
            && head
                .split(|byte| *byte == b'\n')
                .all(|line| line.is_empty() || line.ends_with(b"\r"))
    }
    fn contains_token(value: &[u8], expected: &[u8]) -> bool {
        value
            .split(|b| *b == b',')
            .any(|v| v.trim_ascii().eq_ignore_ascii_case(expected))
    }
    pub(crate) fn parse(buffer: &[u8]) -> Result<Request<'_>, &'static str> {
        parse_line(
            buffer,
            request_line(buffer).ok_or("HTTP: invalid request line")?,
        )
    }
    pub(crate) fn parse_line<'a>(
        buffer: &'a [u8],
        line: RequestLine<'a>,
    ) -> Result<Request<'a>, &'static str> {
        let method = std::str::from_utf8(line.method).map_err(|_| "HTTP: invalid method")?;
        let path = std::str::from_utf8(line.path).map_err(|_| "HTTP: invalid path")?;
        let version = std::str::from_utf8(line.version).map_err(|_| "HTTP: invalid version")?;
        let end = header_end(buffer).ok_or("HTTP: incomplete headers")?;
        let mut headers = Vec::new();
        let (mut upgrade_present, mut websocket, mut connection_upgrade, mut has_body) =
            (false, false, false, false);
        let (mut websocket_key, mut websocket_key_count) = (None, 0);
        let (mut websocket_version, mut websocket_version_count) = (None, 0);
        let (mut host_count, mut has_host) = (0, false);
        for line in buffer[line.header_start..end].split(|b| *b == b'\n') {
            let line = line.trim_ascii();
            if line.is_empty() {
                break;
            }
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or("HTTP: invalid header")?;
            let name = line[..colon].trim_ascii();
            let value = line[colon + 1..].trim_ascii();
            if name.is_empty() || !name.iter().copied().all(token) {
                return Err("HTTP: invalid header name");
            }
            let text = std::str::from_utf8(value).map_err(|_| "HTTP: invalid header value")?;
            headers.push((
                std::str::from_utf8(name).map_err(|_| "HTTP: invalid header name")?,
                text,
            ));
            if name.eq_ignore_ascii_case(b"upgrade") {
                upgrade_present = true;
                websocket |= contains_token(value, b"websocket");
            } else if name.eq_ignore_ascii_case(b"connection") {
                connection_upgrade |= contains_token(value, b"upgrade");
            } else if name.eq_ignore_ascii_case(b"sec-websocket-key") {
                websocket_key_count += 1;
                websocket_key = Some(text);
            } else if name.eq_ignore_ascii_case(b"sec-websocket-version") {
                websocket_version_count += 1;
                websocket_version = Some(text);
            } else if name.eq_ignore_ascii_case(b"host") {
                host_count += 1;
                has_host = !value.is_empty();
            } else if name.eq_ignore_ascii_case(b"transfer-encoding")
                || (name.eq_ignore_ascii_case(b"content-length") && value != b"0")
            {
                has_body = true;
            }
        }
        Ok(Request {
            method,
            path,
            version,
            end,
            headers,
            upgrade: websocket || (!upgrade_present && connection_upgrade),
            websocket_upgrade: websocket,
            connection_upgrade,
            websocket_key,
            websocket_key_count,
            websocket_version,
            websocket_version_count,
            host_count,
            has_host,
            has_body,
        })
    }
    pub(crate) fn has_upgrade(_buffer: &[u8], first: &Request<'_>) -> bool {
        // Classify only the current request. The prelude layer answers rawRequest
        // opening requests and parses a following WebSocket request separately.
        first.upgrade
    }
}

mod proxy {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    pub(crate) const V2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    pub(crate) fn parse(buffer: &[u8]) -> Result<(&[u8], Option<SocketAddr>), &'static str> {
        if buffer.starts_with(V2_SIGNATURE) {
            let fixed = buffer.get(..16).ok_or("PROXY: incomplete v2 header")?;
            let end = 16 + u16::from_be_bytes([fixed[14], fixed[15]]) as usize;
            let data = buffer
                .get(16..end)
                .ok_or("PROXY: incomplete v2 addresses")?;
            if fixed[12] >> 4 != 2 {
                return Err("PROXY: invalid version");
            }
            let address = match fixed[12] & 15 {
                0 => None,
                1 => match fixed[13] {
                    0x11 => {
                        let a = data.get(..12).ok_or("PROXY: incomplete IPv4 addresses")?;
                        Some(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
                            u16::from_be_bytes([a[8], a[9]]),
                        ))
                    }
                    0x21 => {
                        let a = data.get(..36).ok_or("PROXY: incomplete IPv6 addresses")?;
                        let ip = Ipv6Addr::from(
                            <[u8; 16]>::try_from(&a[..16]).map_err(|_| "PROXY: invalid IPv6")?,
                        );
                        Some(SocketAddr::new(
                            IpAddr::V6(ip),
                            u16::from_be_bytes([a[32], a[33]]),
                        ))
                    }
                    _ => None,
                },
                _ => return Err("PROXY: invalid command"),
            };
            return Ok((&buffer[end..], address));
        }
        if buffer.starts_with(b"PROXY TCP4 ")
            || buffer.starts_with(b"PROXY TCP6 ")
            || buffer.starts_with(b"PROXY UNKNOWN")
        {
            let end = buffer
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("PROXY: incomplete v1 header")?;
            let text =
                std::str::from_utf8(&buffer[..end]).map_err(|_| "PROXY: invalid v1 header")?;
            let mut parts = text.split_ascii_whitespace();
            parts.next();
            let family = parts.next().ok_or("PROXY: missing family")?;
            if family == "UNKNOWN" {
                return Ok((&buffer[end + 2..], None));
            }
            let ip: IpAddr = parts
                .next()
                .ok_or("PROXY: missing source")?
                .parse()
                .map_err(|_| "PROXY: invalid source")?;
            let destination: IpAddr = parts
                .next()
                .ok_or("PROXY: missing destination")?
                .parse()
                .map_err(|_| "PROXY: invalid destination")?;
            let port = parts
                .next()
                .ok_or("PROXY: missing source port")?
                .parse()
                .map_err(|_| "PROXY: invalid source port")?;
            let _: u16 = parts
                .next()
                .ok_or("PROXY: missing destination port")?
                .parse()
                .map_err(|_| "PROXY: invalid destination port")?;
            if parts.next().is_some()
                || (family == "TCP4") != ip.is_ipv4()
                || ip.is_ipv4() != destination.is_ipv4()
            {
                return Err("PROXY: invalid v1 address family");
            }
            return Ok((&buffer[end + 2..], Some(SocketAddr::new(ip, port))));
        }
        Ok((buffer, None))
    }
}

mod tls {
    struct Cursor<'a>(&'a [u8]);
    impl<'a> Cursor<'a> {
        fn take(&mut self, count: usize) -> Option<&'a [u8]> {
            let (field, remaining) = self.0.split_at_checked(count)?;
            self.0 = remaining;
            Some(field)
        }
        fn byte(&mut self) -> Option<u8> {
            Some(self.take(1)?[0])
        }
        fn u16(&mut self) -> Option<usize> {
            let b = self.take(2)?;
            Some(u16::from_be_bytes([b[0], b[1]]) as usize)
        }
        fn vector8(&mut self) -> Option<&'a [u8]> {
            let n = self.byte()? as usize;
            self.take(n)
        }
        fn vector16(&mut self) -> Option<&'a [u8]> {
            let n = self.u16()?;
            self.take(n)
        }
    }
    pub(crate) fn server_name(buffer: &[u8]) -> Option<&str> {
        if !buffer.starts_with(&[0x16, 0x03]) {
            return None;
        }
        let record_len = u16::from_be_bytes([*buffer.get(3)?, *buffer.get(4)?]) as usize;
        let mut record = Cursor(buffer.get(5..5 + record_len)?);
        if record.byte()? != 1 {
            return None;
        }
        let n = record.take(3)?;
        let length = ((n[0] as usize) << 16) | ((n[1] as usize) << 8) | n[2] as usize;
        let mut hello = Cursor(record.take(length)?);
        hello.take(2 + 32)?; // legacy_version plus random
        hello.vector8()?; // session ID
        hello.vector16()?; // cipher suites
        hello.vector8()?; // compression methods
        let mut extensions = Cursor(hello.vector16()?);
        while !extensions.0.is_empty() {
            let kind = extensions.u16()?;
            let value = extensions.vector16()?;
            if kind != 0 {
                continue;
            }
            let mut names = Cursor(Cursor(value).vector16()?);
            while !names.0.is_empty() {
                let kind = names.byte()?;
                let name = names.vector16()?;
                if kind == 0 && !name.is_empty() {
                    return std::str::from_utf8(name).ok();
                }
            }
        }
        None
    }
}

const DEFAULT_UPGRADE_RESPONSE: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ConnectionType {
    HttpConnect,
    TlsSni,
    /// Legacy HTTP Upgrade tunnel; no RFC 6455 frame decoding.
    HttpUpgrade,
    /// RFC 6455 WebSocket stream carrying SSH bytes.
    WebSocket,
    SshDirect,
    HttpProxy,
    Socks5,
    Other,
}
impl ConnectionType {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::HttpConnect => "http-connect",
            Self::TlsSni => "tls-sni",
            Self::HttpUpgrade => "http-upgrade",
            Self::WebSocket => "websocket",
            Self::SshDirect => "ssh-direct",
            Self::HttpProxy => "http-proxy",
            Self::Socks5 => "socks5",
            Self::Other => "other",
        }
    }
    /// CONNECT/plain HTTP always use their protocol response. Custom applies to Upgrade carriers.
    pub(crate) fn response<'a>(&self, custom: &'a [u8]) -> &'a [u8] {
        match self {
            Self::HttpUpgrade | Self::Other if !custom.is_empty() => custom,
            Self::HttpUpgrade | Self::Other => DEFAULT_UPGRADE_RESPONSE,
            Self::WebSocket => &[],
            Self::HttpConnect => b"HTTP/1.1 200 Connection Established\r\n\r\n",
            Self::HttpProxy => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            _ => &[],
        }
    }
}
#[derive(Debug)]
pub struct ParsedRequest {
    pub method: Option<String>,
    pub path: Option<String>,
    pub addr: SocketAddr,
    pub connection_type: ConnectionType,
    pub websocket: Option<WebSocketHandshake>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketHandshake {
    pub accept: String,
    pub header_end: usize,
}
pub(crate) struct Handshake;
impl Handshake {
    pub(crate) fn parse_request(
        buffer: &[u8],
        peer: SocketAddr,
        trusted: &[String],
    ) -> Result<ParsedRequest, &'static str> {
        if buffer.is_empty() {
            return Err("Empty buffer");
        }
        let (payload, proxy_addr) = proxy::parse(buffer)?;
        let mut parsed = ParsedRequest {
            method: None,
            path: None,
            addr: proxy_addr.unwrap_or(peer),
            connection_type: ConnectionType::Other,
            websocket: None,
        };
        if let Some(line) = http::request_line(payload) {
            let request = http::parse_line(payload, line)?;
            let has_websocket_fields =
                request.websocket_key_count > 0 || request.websocket_version_count > 0;
            if has_websocket_fields {
                if !request.websocket_upgrade {
                    return Err("WebSocket key/version requires Upgrade: websocket");
                }
                if !request.connection_upgrade {
                    return Err("WebSocket handshake is missing Connection: Upgrade");
                }
                if !matches!(request.method, "GET" | "PATCH") {
                    return Err("WebSocket handshake method must be GET or PATCH");
                }
                if request.version != "HTTP/1.1" {
                    return Err("WebSocket handshake requires HTTP/1.1");
                }
                if !http::is_crlf_head(payload, request.end) {
                    return Err("WebSocket handshake requires CRLF line endings");
                }
                if request.host_count != 1 || !request.has_host {
                    return Err("WebSocket handshake requires one non-empty Host header");
                }
                if request.websocket_version_count != 1 || request.websocket_version != Some("13") {
                    return Err("WebSocket handshake requires version 13");
                }
                if request.websocket_key_count != 1 {
                    return Err("WebSocket handshake requires one Sec-WebSocket-Key");
                }
                if request.has_body {
                    return Err("WebSocket handshake must not contain a request body");
                }
                let key = request.websocket_key.ok_or("WebSocket key is missing")?;
                if STANDARD
                    .decode(key)
                    .map_or(true, |decoded| decoded.len() != 16)
                {
                    return Err("Sec-WebSocket-Key must encode 16 bytes");
                }
                let mut digest_input = String::with_capacity(key.len() + 36);
                digest_input.push_str(key);
                digest_input.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let accept = STANDARD.encode(Sha1::digest(digest_input.as_bytes()));
                let payload_offset = buffer.len() - payload.len();
                parsed.websocket = Some(WebSocketHandshake {
                    accept,
                    header_end: payload_offset + request.end,
                });
                parsed.connection_type = ConnectionType::WebSocket;
            } else {
                parsed.connection_type = if http::has_upgrade(payload, &request) {
                    ConnectionType::HttpUpgrade
                } else if request.method.eq_ignore_ascii_case("CONNECT") {
                    ConnectionType::HttpConnect
                } else {
                    ConnectionType::HttpProxy
                };
            }
            parsed.method = Some(request.method.to_owned());
            parsed.path = Some(request.path.to_owned());
            // Accurate client IP from X-Forwarded-For alone,
            // believed only from a loopback peer or with a
            // trustedXForwardedFor marker (shared
            // parse_x_forwarded_for). A global listen gets it
            // from PROXY protocol, which already won above.
            if proxy_addr.is_none() {
                parsed.addr = crate::common::protocol::http::headers::parse_x_forwarded_for(
                    &request.headers,
                    trusted,
                    peer,
                );
            }
        } else if payload.starts_with(b"SSH-") {
            parsed.method = Some("SSH".into());
            parsed.connection_type = ConnectionType::SshDirect;
        } else if payload.first() == Some(&0x05) {
            parsed.method = Some("SOCKS5".into());
            parsed.connection_type = ConnectionType::Socks5;
        } else if payload.starts_with(&[0x16, 0x03]) {
            parsed.method = Some("SNI".into());
            parsed.path = Self::parse_sni(payload);
            parsed.connection_type = ConnectionType::TlsSni;
        }
        Ok(parsed)
    }
    pub(crate) fn request_line(buffer: &[u8]) -> Option<(&[u8], &[u8])> {
        http::request_line(buffer).map(|line| (line.method, line.path))
    }
    pub(crate) fn header_end(buffer: &[u8]) -> Option<usize> {
        http::header_end(buffer)
    }
    pub(crate) fn http_request_end(buffer: &[u8]) -> Option<usize> {
        let (payload, _) = proxy::parse(buffer).ok()?;
        let offset = buffer.len().checked_sub(payload.len())?;
        http::header_end(payload).map(|end| offset + end)
    }
    pub(crate) fn proxy_address(buffer: &[u8]) -> Option<SocketAddr> {
        proxy::parse(buffer).ok()?.1
    }
    pub(crate) fn is_raw_request_prelude(buffer: &[u8]) -> bool {
        let Ok((payload, _)) = proxy::parse(buffer) else {
            return false;
        };
        http::parse(payload).is_ok_and(|request| !request.has_body && !request.websocket_upgrade)
    }
    pub(crate) fn parse_sni(buffer: &[u8]) -> Option<String> {
        tls::server_name(buffer).map(str::to_owned)
    }
}

pub enum ClientStream<S> {
    Raw(ReplayStream<S>),
    WebSocket(Rfc6455Stream),
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ClientStream<S> {
    pub(crate) fn new(stream: S, prefix: Vec<u8>, kind: ConnectionType) -> Self {
        let replay = ReplayStream::new(stream, prefix);
        if kind == ConnectionType::WebSocket {
            Self::WebSocket(Rfc6455Stream::new(replay))
        } else {
            Self::Raw(replay)
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::WebSocket(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::WebSocket(stream) => Pin::new(stream).poll_write(cx, bytes),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_flush(cx),
            Self::WebSocket(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::WebSocket(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub const MAX_PRELUDE_BYTES: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const SERVER_FIRST_GRACE: Duration = Duration::from_secs(1);
const MAX_RAW_REQUEST_PRELUDES: usize = 4;
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub struct Accepted {
    pub request: ParsedRequest,
    pub prefix: Vec<u8>,
}

/// Inbound HTTP Custom hub: holds the custom prelude response
/// (empty = default upgrade response) and classifies each
/// accepted connection before it enters the SSH server.
#[derive(Clone, Default)]
pub struct Hub {
    custom_response: std::sync::Arc<[u8]>,
    /// Strip the prelude before handing the stream to the
    /// protocol. SSH keeps the legacy replay (russh tolerates
    /// pre-banner lines); every other protocol needs the
    /// prelude removed or its first bytes are the prelude.
    strip_prelude: bool,
    trusted_x_forwarded_for: Vec<String>,
}

impl Hub {
    pub fn new(custom_response: Vec<u8>) -> Self {
        Self {
            custom_response: custom_response.into(),
            strip_prelude: false,
            trusted_x_forwarded_for: Vec::new(),
        }
    }
    pub fn with_strip_prelude(mut self, strip: bool) -> Self {
        self.strip_prelude = strip;
        self
    }
    pub fn with_trusted_x_forwarded_for(mut self, trusted: Vec<String>) -> Self {
        self.trusted_x_forwarded_for = trusted;
        self
    }

    /// Classify one connection and answer its prelude; the
    /// returned prefix replays into the SSH relay through
    /// [`ClientStream`].
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        peer: SocketAddr,
    ) -> io::Result<Accepted> {
        accept(
            stream,
            peer,
            &self.custom_response,
            self.strip_prelude,
            &self.trusted_x_forwarded_for,
        )
        .await
    }
}

/// Detect each connection independently on the shared TCP listener.
async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    custom: &[u8],
    strip_prelude: bool,
    trusted: &[String],
) -> io::Result<Accepted> {
    let result = accept_inner(stream, peer, custom, strip_prelude, trusted).await;
    if result
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::InvalidData)
    {
        let _ = stream.write_all(BAD_REQUEST).await;
        let _ = stream.flush().await;
    }
    result
}

async fn accept_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    custom: &[u8],
    strip_prelude: bool,
    trusted: &[String],
) -> io::Result<Accepted> {
    let (mut request, mut prefix) = read(stream, peer, trusted).await?;
    let proxied_peer = Handshake::proxy_address(&prefix);
    let mut previous = Vec::new();
    let mut preludes = 0;
    loop {
        if request.websocket.is_some() {
            return accept_websocket(stream, request, prefix).await;
        }
        // Plain HTTP may be a rawRequest opening before an upgraded stream.
        // Keep its normal 200 response; CONNECT and legacy Upgrade hand off immediately.
        let opening = request.connection_type == ConnectionType::HttpProxy
            && Handshake::is_raw_request_prelude(&prefix);
        if opening && preludes == MAX_RAW_REQUEST_PRELUDES {
            return Err(invalid("too many rawRequest prelude requests"));
        }
        let response = request.connection_type.response(custom);
        if !response.is_empty() {
            stream.write_all(response).await?;
            stream.flush().await?;
        }
        crate::common::errors::log_debug(format!(
            "Handshake {} response: {} bytes, custom={}",
            request.connection_type.as_str(),
            response.len(),
            !custom.is_empty()
                && matches!(
                    request.connection_type,
                    ConnectionType::HttpUpgrade | ConnectionType::Other
                )
        ));
        if !opening {
            if strip_prelude
                && (preludes > 0
                    || matches!(
                        request.connection_type,
                        ConnectionType::HttpProxy | ConnectionType::HttpUpgrade
                    ))
            {
                // Drop every prelude request; keep only bytes
                // after the final request header (protocol
                // bytes already read into the buffer).
                let rest = Handshake::http_request_end(&prefix)
                    .map(|end| prefix[end..].to_vec())
                    .unwrap_or_default();
                return Ok(Accepted {
                    request,
                    prefix: rest,
                });
            }
            previous.extend_from_slice(&prefix);
            return Ok(Accepted {
                request,
                prefix: previous,
            });
        }
        let end = Handshake::http_request_end(&prefix)
            .ok_or_else(|| invalid("rawRequest prelude has no complete HTTP header"))?;
        let pending = prefix.split_off(end);
        if previous.len() + prefix.len() + pending.len() > MAX_PRELUDE_BYTES {
            return Err(invalid("rawRequest preludes exceed 16 KiB"));
        }
        previous.extend_from_slice(&prefix);
        preludes += 1;
        let (mut next_request, next_prefix) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, read_next(stream, pending, peer, trusted))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "rawRequest handshake timeout")
                })??;
        // read_next retains the SSH server-first grace, including after a plain HTTP probe.
        if next_prefix.is_empty() {
            return Ok(Accepted {
                request,
                prefix: previous,
            });
        }
        if let Some(proxied_peer) = proxied_peer {
            next_request.addr = proxied_peer;
        }
        request = next_request;
        prefix = next_prefix;
    }
}

/// Finish RFC 6455 before selecting the framed stream adapter for this connection.
async fn accept_websocket<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: ParsedRequest,
    mut prefix: Vec<u8>,
) -> io::Result<Accepted> {
    let handshake = request
        .websocket
        .as_ref()
        .expect("detected WebSocket handshake");
    if handshake.header_end > prefix.len() {
        return Err(invalid("WebSocket handshake boundary exceeds prelude"));
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        handshake.accept
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    prefix.drain(..handshake.header_end);
    crate::common::errors::log_debug(format!(
        "Handshake websocket response: {} bytes",
        response.len()
    ));
    Ok(Accepted { request, prefix })
}

async fn read_next<S: AsyncRead + Unpin>(
    stream: &mut S,
    pending: Vec<u8>,
    peer: SocketAddr,
    trusted: &[String],
) -> io::Result<(ParsedRequest, Vec<u8>)> {
    if pending.is_empty() {
        read_inner(stream, peer, true, trusted).await
    } else {
        let mut buffered = ReplayStream::new(stream, pending);
        read_inner(&mut buffered, peer, true, trusted).await
    }
}

pub(crate) async fn read<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    trusted: &[String],
) -> io::Result<(ParsedRequest, Vec<u8>)> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, read_inner(stream, peer, true, trusted))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Handshake timeout"))?
}

async fn read_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    allow_server_first: bool,
    trusted: &[String],
) -> io::Result<(ParsedRequest, Vec<u8>)> {
    let mut chunk = [0; 512];
    let first = if allow_server_first {
        match tokio::time::timeout(SERVER_FIRST_GRACE, stream.read(&mut chunk)).await {
            Ok(result) => result?,
            // A server-first SSH client sends no preface until it receives the banner.
            Err(_) => {
                return Ok((
                    ParsedRequest {
                        method: Some("SSH".into()),
                        path: None,
                        addr: peer,
                        connection_type: ConnectionType::SshDirect,
                        websocket: None,
                    },
                    Vec::new(),
                ));
            }
        }
    } else {
        stream.read(&mut chunk).await?
    };
    if first == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Closed before handshake",
        ));
    }
    let mut prefix = Vec::from(&chunk[..first]);
    let mut payload = 0;
    // PROXY metadata precedes the protocol preface; do not mistake its CRLF for HTTP.
    if prefix[0] == b'\r' {
        while prefix.len() < proxy::V2_SIGNATURE.len() && proxy::V2_SIGNATURE.starts_with(&prefix) {
            append(stream, &mut prefix, &mut chunk).await?;
        }
        if prefix.starts_with(proxy::V2_SIGNATURE) {
            while prefix.len() < 16 {
                append(stream, &mut prefix, &mut chunk).await?;
            }
            payload = 16 + u16::from_be_bytes([prefix[14], prefix[15]]) as usize;
            if payload >= MAX_PRELUDE_BYTES {
                return Err(invalid("PROXY prelude exceeds 16 KiB"));
            }
            while prefix.len() < payload {
                append(stream, &mut prefix, &mut chunk).await?;
            }
        }
    }
    let mut line_end = None;
    let mut scan = payload;
    loop {
        if prefix.len() == payload {
            match tokio::time::timeout(SERVER_FIRST_GRACE, append(stream, &mut prefix, &mut chunk))
                .await
            {
                Ok(result) => result?,
                Err(_) => {
                    let mut parsed =
                        Handshake::parse_request(&prefix, peer, trusted).map_err(invalid)?;
                    parsed.method = Some("SSH".into());
                    parsed.connection_type = ConnectionType::SshDirect;
                    return Ok((parsed, prefix));
                }
            }
        }
        let bytes = &prefix[payload..];
        if bytes.first() == Some(&0x05) {
            break;
        }
        if bytes.first() == Some(&0x16) {
            if bytes.len() < 2 {
                append(stream, &mut prefix, &mut chunk).await?;
                continue;
            }
            if bytes[1] == 0x03 {
                while prefix.len() < payload + 5 {
                    append(stream, &mut prefix, &mut chunk).await?;
                }
                let end = payload
                    + 5
                    + u16::from_be_bytes([prefix[payload + 3], prefix[payload + 4]]) as usize;
                if end > MAX_PRELUDE_BYTES {
                    return Err(invalid("TLS prelude exceeds 16 KiB"));
                }
                while prefix.len() < end {
                    append(stream, &mut prefix, &mut chunk).await?;
                }
            }
            break;
        }
        if line_end.is_none() {
            if let Some(index) = prefix[scan..].iter().position(|b| *b == b'\n') {
                let end = scan + index + 1;
                let line = &prefix[payload..end];
                if line.starts_with(b"PROXY TCP4 ")
                    || line.starts_with(b"PROXY TCP6 ")
                    || line.starts_with(b"PROXY UNKNOWN")
                {
                    payload = end;
                    scan = end;
                    continue;
                }
                line_end = Some(end);
                if Handshake::request_line(line).is_none() {
                    break;
                }
                // Search the header from its request line, then only the new suffix.
                scan = end.saturating_sub(3).max(payload);
            } else {
                // Binary/opaque transports should not wait for an HTTP newline.
                if bytes
                    .iter()
                    .any(|b| !b.is_ascii_graphic() && !matches!(b, b' ' | b'\t' | b'\r'))
                {
                    break;
                }
                scan = prefix.len();
                append(stream, &mut prefix, &mut chunk).await?;
                continue;
            }
        }
        if Handshake::header_end(&prefix[scan..]).is_some() {
            break;
        }
        scan = prefix.len().saturating_sub(3).max(payload);
        append(stream, &mut prefix, &mut chunk).await?;
    }
    let parsed = Handshake::parse_request(&prefix, peer, trusted).map_err(invalid)?;
    Ok((parsed, prefix))
}

async fn append<S: AsyncRead + Unpin>(
    stream: &mut S,
    prefix: &mut Vec<u8>,
    chunk: &mut [u8; 512],
) -> io::Result<()> {
    let available = MAX_PRELUDE_BYTES
        .checked_sub(prefix.len())
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("TCP prelude exceeds 16 KiB"))?;
    let n = stream.read(&mut chunk[..available.min(512)]).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Truncated handshake",
        ));
    }
    prefix.extend_from_slice(&chunk[..n]);
    Ok(())
}
fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub struct ReplayStream<S> {
    inner: S,
    prefix: Vec<u8>,
    consumed: usize,
}
impl<S> ReplayStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            consumed: 0,
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ReplayStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.consumed < self.prefix.len() {
            let n = (self.prefix.len() - self.consumed).min(buf.remaining());
            buf.put_slice(&self.prefix[self.consumed..self.consumed + n]);
            self.consumed += n;
            if self.consumed == self.prefix.len() {
                self.prefix = Vec::new();
                self.consumed = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ReplayStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const APP_BUFFER: usize = 16 * 1024;
const FRAME_CHUNK: usize = 4 * 1024;
const MAX_CONTROL_PAYLOAD: usize = 125;
const MAX_FRAME: u64 = 1024 * 1024;
const CLOSE_MARKER: &[u8] = b"HTTP/ 200 OK\r\n\r\n";
const CONTROL_QUEUE: usize = 2;
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// Converts masked client frames and unmasked server frames to a bounded byte stream.
pub struct Rfc6455Stream {
    app: DuplexStream,
    cancel: CancellationToken,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl Rfc6455Stream {
    pub(crate) fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (app, bridge) = tokio::io::duplex(APP_BUFFER);
        let (bridge_read, bridge_write) = tokio::io::split(bridge);
        let (network_read, network_write) = tokio::io::split(stream);
        let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let cancel = CancellationToken::new();

        let read_cancel = cancel.clone();
        let reader = tokio::spawn(async move {
            if let Err(error) =
                decode_frames(network_read, bridge_write, control_tx, read_cancel.clone()).await
            {
                crate::common::errors::log_debug(format!("WebSocket frame reader closed: {error}"));
                read_cancel.cancel();
            }
        });

        let write_cancel = cancel.clone();
        let writer = tokio::spawn(async move {
            if let Err(error) =
                encode_frames(network_write, bridge_read, control_rx, write_cancel.clone()).await
            {
                crate::common::errors::log_debug(format!("WebSocket frame writer closed: {error}"));
                write_cancel.cancel();
            }
        });

        Self {
            app,
            cancel,
            reader,
            writer,
        }
    }
}

impl Drop for Rfc6455Stream {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.reader.abort();
        self.writer.abort();
    }
}

impl AsyncRead for Rfc6455Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.app).poll_read(cx, buf)
    }
}

impl AsyncWrite for Rfc6455Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.app).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.app).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.app).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
struct FrameHeader {
    fin: bool,
    opcode: u8,
    length: u64,
    mask: [u8; 4],
}

struct ControlFrame {
    opcode: u8,
    length: u8,
    payload: [u8; MAX_CONTROL_PAYLOAD],
    written: Option<oneshot::Sender<()>>,
}

impl ControlFrame {
    fn new(opcode: u8, payload: &[u8], written: Option<oneshot::Sender<()>>) -> Self {
        debug_assert!(payload.len() <= MAX_CONTROL_PAYLOAD);
        let mut fixed_payload = [0; MAX_CONTROL_PAYLOAD];
        fixed_payload[..payload.len()].copy_from_slice(payload);
        Self {
            opcode,
            length: payload.len() as u8,
            payload: fixed_payload,
            written,
        }
    }
}

enum FrameFailure {
    Io(io::Error),
    Protocol(u16, &'static str),
}

impl From<io::Error> for FrameFailure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

async fn decode_frames<R, W>(
    mut reader: R,
    mut app: W,
    controls: mpsc::Sender<ControlFrame>,
    cancel: CancellationToken,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut prefetched = first_frame_byte(&mut reader, &cancel).await?;
    let mut fragmented = false;
    loop {
        let header = match read_header(&mut reader, &cancel, &mut prefetched).await {
            Ok(header) => header,
            Err(FrameFailure::Io(error)) => return Err(error),
            Err(FrameFailure::Protocol(code, reason)) => {
                queue_close(&controls, code).await?;
                return Err(invalid_data(reason));
            }
        };

        match header.opcode {
            0 => {
                if !fragmented {
                    queue_close(&controls, 1002).await?;
                    return Err(invalid_data("unexpected WebSocket continuation frame"));
                }
                if header.fin {
                    fragmented = false;
                }
            }
            1 => {
                queue_close(&controls, 1003).await?;
                return Err(invalid_data(
                    "text WebSocket messages are not accepted for SSH",
                ));
            }
            2 => {
                if fragmented {
                    queue_close(&controls, 1002).await?;
                    return Err(invalid_data(
                        "new WebSocket data frame before fragmented message ended",
                    ));
                }
                fragmented = !header.fin;
            }
            8 => {
                let (payload, length) = read_control_payload(&mut reader, header, &cancel).await?;
                if let Err((code, reason)) = validate_close(&payload[..length]) {
                    queue_close(&controls, code).await?;
                    return Err(invalid_data(reason));
                }
                queue_control(&controls, 8, &payload[..length]).await?;
                return Ok(());
            }
            9 => {
                let (payload, length) = read_control_payload(&mut reader, header, &cancel).await?;
                queue_control(&controls, 10, &payload[..length]).await?;
                continue;
            }
            10 => {
                discard_payload(&mut reader, header, &cancel).await?;
                continue;
            }
            _ => {
                queue_close(&controls, 1002).await?;
                return Err(invalid_data("unsupported WebSocket opcode"));
            }
        }

        let mut remaining = header.length;
        let mut mask_offset = 0usize;
        let mut chunk = [0u8; FRAME_CHUNK];
        while remaining > 0 {
            let count = remaining.min(chunk.len() as u64) as usize;
            read_exact_cancellable(&mut reader, &mut chunk[..count], &cancel).await?;
            for (index, byte) in chunk[..count].iter_mut().enumerate() {
                *byte ^= header.mask[(mask_offset + index) & 3];
            }
            write_all_cancellable(&mut app, &chunk[..count], &cancel).await?;
            mask_offset = (mask_offset + count) & 3;
            remaining -= count as u64;
        }
    }
}

async fn encode_frames<R, W>(
    mut writer: W,
    mut app: R,
    mut controls: mpsc::Receiver<ControlFrame>,
    cancel: CancellationToken,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0u8; FRAME_CHUNK];
    let mut controls_open = true;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            control = controls.recv(), if controls_open => match control {
                Some(frame) => {
                    let close = frame.opcode == 8;
                    let header = [0x80 | frame.opcode, frame.length];
                    write_all_cancellable(&mut writer, &header, &cancel).await?;
                    write_all_cancellable(&mut writer, &frame.payload[..frame.length as usize], &cancel).await?;
                    writer.flush().await?;
                    if let Some(written) = frame.written { let _ = written.send(()); }
                    if close { cancel.cancel(); return Ok(()); }
                }
                None => controls_open = false,
            },
            read = app.read(&mut buffer) => {
                let count = read?;
                if count == 0 {
                    let code = 1000u16.to_be_bytes();
                    write_all_cancellable(&mut writer, &[0x88, code.len() as u8], &cancel).await?;
                    write_all_cancellable(&mut writer, &code, &cancel).await?;
                    writer.flush().await?;
                    cancel.cancel();
                    return Ok(());
                }
                let (header, header_len) = data_frame_header(count);
                write_all_cancellable(&mut writer, &header[..header_len], &cancel).await?;
                write_all_cancellable(&mut writer, &buffer[..count], &cancel).await?;
                writer.flush().await?;
            }
        }
    }
}

async fn first_frame_byte<R: AsyncRead + Unpin>(
    reader: &mut R,
    cancel: &CancellationToken,
) -> io::Result<Option<u8>> {
    let mut first = [0u8; 1];
    read_exact_cancellable(reader, &mut first, cancel).await?;
    if first[0] != CLOSE_MARKER[0] {
        return Ok(Some(first[0]));
    }
    let mut tail = [0u8; CLOSE_MARKER.len() - 1];
    tokio::time::timeout(
        Duration::from_secs(4),
        read_exact_cancellable(reader, &mut tail, cancel),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket marker timeout"))??;
    if tail == CLOSE_MARKER[1..] {
        Ok(None)
    } else {
        Err(invalid_data("invalid bytes before first WebSocket frame"))
    }
}

async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    cancel: &CancellationToken,
    prefetched: &mut Option<u8>,
) -> Result<FrameHeader, FrameFailure> {
    let mut first = [0u8; 2];
    if let Some(byte) = prefetched.take() {
        first[0] = byte;
    } else {
        read_exact_cancellable(reader, &mut first[..1], cancel).await?;
    }
    read_exact_cancellable(reader, &mut first[1..], cancel).await?;
    let fin = first[0] & 0x80 != 0;
    if first[0] & 0x70 != 0 {
        return Err(FrameFailure::Protocol(
            1002,
            "WebSocket RSV bits require an unnegotiated extension",
        ));
    }
    let opcode = first[0] & 0x0f;
    if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
        return Err(FrameFailure::Protocol(1002, "invalid WebSocket opcode"));
    }
    if first[1] & 0x80 == 0 {
        return Err(FrameFailure::Protocol(
            1002,
            "client WebSocket frame is not masked",
        ));
    }
    let control = opcode & 0x08 != 0;
    if control && !fin {
        return Err(FrameFailure::Protocol(
            1002,
            "fragmented WebSocket control frame",
        ));
    }
    let short = (first[1] & 0x7f) as u64;
    let length = match short {
        126 => {
            let mut extended = [0u8; 2];
            read_exact_cancellable(reader, &mut extended, cancel).await?;
            let length = u16::from_be_bytes(extended) as u64;
            if length < 126 {
                return Err(FrameFailure::Protocol(
                    1002,
                    "non-canonical WebSocket length",
                ));
            }
            length
        }
        127 => {
            let mut extended = [0u8; 8];
            read_exact_cancellable(reader, &mut extended, cancel).await?;
            if extended[0] & 0x80 != 0 {
                return Err(FrameFailure::Protocol(
                    1002,
                    "invalid WebSocket 64-bit length",
                ));
            }
            let length = u64::from_be_bytes(extended);
            if length < 65536 {
                return Err(FrameFailure::Protocol(
                    1002,
                    "non-canonical WebSocket length",
                ));
            }
            length
        }
        value => value,
    };
    if control && length > 125 {
        return Err(FrameFailure::Protocol(
            1002,
            "oversized WebSocket control frame",
        ));
    }
    if length > MAX_FRAME {
        return Err(FrameFailure::Protocol(
            1009,
            "WebSocket frame exceeds 1 MiB",
        ));
    }
    let mut mask = [0u8; 4];
    read_exact_cancellable(reader, &mut mask, cancel).await?;
    Ok(FrameHeader {
        fin,
        opcode,
        length,
        mask,
    })
}

async fn read_control_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: FrameHeader,
    cancel: &CancellationToken,
) -> io::Result<([u8; MAX_CONTROL_PAYLOAD], usize)> {
    let length = header.length as usize;
    debug_assert!(length <= MAX_CONTROL_PAYLOAD);
    let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
    read_exact_cancellable(reader, &mut payload[..length], cancel).await?;
    for (index, byte) in payload[..length].iter_mut().enumerate() {
        *byte ^= header.mask[index & 3];
    }
    Ok((payload, length))
}

async fn discard_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: FrameHeader,
    cancel: &CancellationToken,
) -> io::Result<()> {
    let mut remaining = header.length;
    let mut offset = 0usize;
    let mut chunk = [0u8; FRAME_CHUNK];
    while remaining > 0 {
        let count = remaining.min(chunk.len() as u64) as usize;
        read_exact_cancellable(reader, &mut chunk[..count], cancel).await?;
        for (index, byte) in chunk[..count].iter_mut().enumerate() {
            *byte ^= header.mask[(offset + index) & 3];
        }
        offset = (offset + count) & 3;
        remaining -= count as u64;
    }
    Ok(())
}

fn validate_close(payload: &[u8]) -> Result<(), (u16, &'static str)> {
    if payload.len() == 1 {
        return Err((1002, "invalid WebSocket close payload"));
    }
    if payload.len() < 2 {
        return Ok(());
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let valid = (1000..=1014).contains(&code) && !matches!(code, 1004..=1006)
        || (3000..=4999).contains(&code);
    if !valid {
        return Err((1002, "invalid WebSocket close code"));
    }
    if std::str::from_utf8(&payload[2..]).is_err() {
        return Err((1007, "invalid UTF-8 in WebSocket close reason"));
    }
    Ok(())
}

async fn queue_close(sender: &mpsc::Sender<ControlFrame>, code: u16) -> io::Result<()> {
    let (written, flushed) = oneshot::channel();
    sender
        .send(ControlFrame::new(8, &code.to_be_bytes(), Some(written)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WebSocket writer closed"))?;
    tokio::time::timeout(CLOSE_FLUSH_TIMEOUT, flushed)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket close response timeout"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WebSocket writer closed"))
}

async fn queue_control(
    sender: &mpsc::Sender<ControlFrame>,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_CONTROL_PAYLOAD {
        return Err(invalid_data("oversized WebSocket control frame"));
    }
    sender
        .send(ControlFrame::new(opcode, payload, None))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WebSocket writer closed"))
}

fn data_frame_header(payload_len: usize) -> ([u8; 10], usize) {
    let mut header = [0; 10];
    header[0] = 0x82;
    let length = match payload_len {
        0..=125 => {
            header[1] = payload_len as u8;
            2
        }
        126..=65535 => {
            header[1] = 126;
            header[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
            4
        }
        _ => {
            header[1] = 127;
            header[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
            10
        }
    };
    (header, length)
}

async fn read_exact_cancellable<R: AsyncRead + Unpin>(
    reader: &mut R,
    bytes: &mut [u8],
    cancel: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "WebSocket connection cancelled")),
        result = reader.read_exact(bytes) => result.map(|_| ()),
    }
}

async fn write_all_cancellable<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    cancel: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "WebSocket connection cancelled")),
        result = writer.write_all(bytes) => result,
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn peer() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    #[tokio::test]
    async fn connect_prelude_answers_and_replays_prefix() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\nSSH-2.0-x\r\n",
            )
            .await
            .unwrap();
        let accepted = accept(&mut server, peer(), &[], false, &[]).await.unwrap();
        assert_eq!(
            accepted.request.connection_type,
            ConnectionType::HttpConnect
        );
        assert!(accepted.prefix.ends_with(b"SSH-2.0-x\r\n"));
        let mut response = [0u8; 39];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    }

    #[tokio::test]
    async fn raw_request_preludes_chain_and_limit() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        for _ in 0..4 {
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
        }
        client.write_all(b"SSH-2.0-x\r\n").await.unwrap();
        let accepted = accept(&mut server, peer(), &[], false, &[]).await.unwrap();
        assert_eq!(accepted.request.connection_type, ConnectionType::SshDirect);
        let mut responses = vec![0u8; 4 * 38];
        client.read_exact(&mut responses).await.unwrap();
        assert_eq!(
            responses,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".repeat(4)
        );
    }

    #[tokio::test]
    async fn invalid_websocket_gets_400() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Key: aGVsbG8=\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(accept(&mut server, peer(), &[], false, &[]).await.is_err());
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn classification_matches_rust_proxy() {
        for (input, expected) in [
            // (bytes, type)
            (&b"SSH-2.0-client\r\n"[..], ConnectionType::SshDirect),
            (
                b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n",
                ConnectionType::HttpConnect,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                ConnectionType::HttpProxy,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                ConnectionType::HttpUpgrade,
            ),
            (b"\x05\x01\x00", ConnectionType::Socks5),
            (b"\x16\x03\x01\x00\x00", ConnectionType::TlsSni),
            (b"hello\r\n", ConnectionType::Other),
        ] {
            let parsed = Handshake::parse_request(input, peer(), &[]).unwrap();
            assert_eq!(parsed.connection_type, expected, "{input:?}");
        }
        let proxied = Handshake::parse_request(
            b"PROXY TCP4 203.0.113.7 127.0.0.1 12345 2222\r\nSSH-2.0-x\r\n",
            peer(),
            &[],
        )
        .unwrap();
        assert_eq!(
            proxied.addr,
            "203.0.113.7:12345".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn x_forwarded_for_trust_model() {
        let req = b"GET / HTTP/1.1\r\nHost: a\r\nCF-Connecting-IP: 198.51.100.3\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n";
        // Loopback peer: X-Forwarded-For alone, cf-connecting-ip ignored.
        let parsed = Handshake::parse_request(req, peer(), &[]).unwrap();
        assert_eq!(parsed.addr.ip().to_string(), "198.51.100.1");
        // Remote peer without marker: ignored (spoofable).
        let remote: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let parsed = Handshake::parse_request(req, remote, &[]).unwrap();
        assert_eq!(parsed.addr, remote);
        // Remote peer with trusted marker present: believed.
        let parsed =
            Handshake::parse_request(req, remote, &["CF-Connecting-IP".to_string()]).unwrap();
        assert_eq!(parsed.addr.ip().to_string(), "198.51.100.1");
    }
}
