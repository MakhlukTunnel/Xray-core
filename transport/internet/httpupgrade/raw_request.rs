use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use base64::Engine;
use rand::RngCore;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 32 * 1024;
#[cfg(test)]
const MARKER_SUFFIX: &str = "HTTP/ 200 OK\r\n\r\n";

#[derive(Debug, Clone)]
pub struct RawRequest {
    pub template: String,
    pub response_timeout_ms: u32,
}

impl RawRequest {
    pub fn validate(&self) -> Result<()> {
        if self.template.is_empty()
            || self.template.len() > 16 * 1024
            || self.template.contains('\0')
        {
            return Err(Error::Config(
                "invalid rawRequest template length or NUL".into(),
            ));
        }
        if !(100..=30_000).contains(&self.response_timeout_ms) {
            return Err(Error::Config("invalid rawRequest timing limits".into()));
        }
        split_parts(&self.template).map(|_| ())
    }
}

pub async fn client_handshake(
    host: &str,
    path: &str,
    mut stream: BoxStream,
    headers: &std::collections::HashMap<String, String>,
    config: &RawRequest,
) -> Result<BoxStream> {
    config.validate()?;
    let mut key = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    let path = go_escaped_path(path);
    let mut phase = "request preparation";
    let result = tokio::time::timeout(
        Duration::from_millis(u64::from(config.response_timeout_ms)),
        exchange(&mut stream, host, &path, headers, config, &key, &mut phase),
    )
    .await;
    let pending = match result {
        Err(_) => {
            return Err(Error::Protocol(format!(
                "rawRequest {phase}: timed out after {} ms",
                config.response_timeout_ms
            )));
        }
        Ok(Err(error)) => return Err(Error::Protocol(format!("rawRequest {phase}: {error}"))),
        Ok(Ok(pending)) => pending,
    };
    Ok(Box::pin(super::httpupgrade::UpgradedStream::new(
        stream, pending,
    )))
}

async fn exchange(
    stream: &mut BoxStream,
    host: &str,
    path: &str,
    headers: &std::collections::HashMap<String, String>,
    config: &RawRequest,
    key: &str,
    phase: &mut &'static str,
) -> Result<Vec<u8>> {
    let rendered = render(&config.template, host, path, key);
    if let Some((opening, rest)) = rendered.split_once("\r\n\r\n")
        && let Some(patch_and_suffix) = rest.strip_prefix("PATCH ")
    {
        let (patch_body, suffix) = patch_and_suffix
            .split_once("\r\n\r\n")
            .ok_or_else(|| Error::Protocol("unterminated enhanced PATCH".into()))?;
        let mut patch = normalize_patch(&format!("PATCH {patch_body}"), key);
        patch.push_str(&suffix.replace("[split]", ""));
        *phase = "enhanced camouflage request write";
        write_parts(stream, &format!("{opening}\r\n\r\n")).await?;
        *phase = "enhanced camouflage response read";
        let mut pending = Vec::new();
        read_prelude_response(stream, &mut pending).await?;
        *phase = "enhanced PATCH and suffix write";
        write_parts(stream, &patch).await?;
        *phase = "enhanced PATCH response read";
        return read_upgrade_response(stream, pending).await;
    }

    *phase = "raw request write";
    write_parts(stream, &rendered).await?;
    *phase = "raw response read";
    let mut pending = Vec::new();
    read_prelude_response(stream, &mut pending).await?;

    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in headers {
        if !matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "connection" | "upgrade"
        ) {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    request.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    *phase = "upgrade GET write";
    stream.write_all(request.as_bytes()).await?;
    *phase = "upgrade response read";
    read_upgrade_response(stream, pending).await
}

pub(crate) fn render(template: &str, host: &str, path: &str, key: &str) -> String {
    let mut rendered = template.to_owned();
    for (marker, value) in [
        ("[path]", path),
        ("[ws_host]", host),
        ("[host]", host),
        ("[sni]", host),
        ("[ws_key]", key),
        ("[protocol]", "HTTP/1.1"),
        ("[ua]", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
        ("[crlf][crlf]", "\r\n\r\n"),
        ("[crlf]", "\r\n"),
        ("[cr]", "\r"),
        ("[lf]", "\n"),
        ("\\r\\n", "\r\n"),
        ("\\n", "\n"),
    ] {
        rendered = rendered.replace(marker, value);
    }
    rendered
}

fn normalize_patch(patch: &str, key: &str) -> String {
    let mut request = String::new();
    for (index, line) in patch.split("\r\n").enumerate() {
        let name = line.split_once(':').map(|(name, _)| name).unwrap_or("");
        if index != 0
            && ["connection", "sec-websocket-key", "sec-websocket-version"]
                .iter()
                .any(|owned| name.eq_ignore_ascii_case(owned))
        {
            continue;
        }
        request.push_str(line);
        request.push_str("\r\n");
    }
    request.push_str(&format!(
        "Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ));
    request
}

// Match the client Rust baseline: case-insensitive inline markers only.
fn split_parts(text: &str) -> Result<Vec<(&str, u32)>> {
    let invalid = || Error::Config("use [split_delay=N], integer N in 0..2000 milliseconds".into());
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, _) in text.match_indices('[') {
        let rest = &text[at + 1..];
        let Some(end) = rest.find(']') else {
            if ["split_delay", "delay_split"].iter().any(|name| {
                rest.eq_ignore_ascii_case(name)
                    || rest.to_ascii_lowercase().starts_with(&format!("{name}="))
            }) {
                return Err(invalid());
            }
            continue;
        };
        let token = &rest[..end];
        let delay = if token.eq_ignore_ascii_case("split") {
            0
        } else {
            if token.eq_ignore_ascii_case("split_delay")
                || token.eq_ignore_ascii_case("delay_split")
            {
                return Err(invalid());
            }
            let Some((name, value)) = token.split_once('=') else {
                continue;
            };
            if name.eq_ignore_ascii_case("delay_split") {
                return Err(invalid());
            }
            if !name.eq_ignore_ascii_case("split_delay") {
                continue;
            }
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            value
                .parse::<u32>()
                .ok()
                .filter(|delay| *delay <= 2000)
                .ok_or_else(invalid)?
        };
        parts.push((&text[start..at], delay));
        start = at + end + 2;
    }
    parts.push((&text[start..], 0));
    Ok(parts)
}

pub(crate) async fn write_parts(stream: &mut BoxStream, text: &str) -> Result<()> {
    // Parse every marker before sending bytes, including markers in expanded fields.
    for (part, delay) in split_parts(text)? {
        if !part.is_empty() {
            stream.write_all(part.as_bytes()).await?;
            stream.flush().await?;
        }
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
        }
    }
    Ok(())
}

async fn read_prelude_response(stream: &mut BoxStream, pending: &mut Vec<u8>) -> Result<()> {
    read_camouflage_response(stream, pending, true).await
}

pub(crate) async fn read_camouflage_response(
    stream: &mut BoxStream,
    pending: &mut Vec<u8>,
    bodyless_statuses: bool,
) -> Result<()> {
    let (head, end) = read_head(stream, pending).await?;
    let (code, headers) = parse_response(&head)?;
    if !(100..=599).contains(&code) {
        return Err(Error::Protocol("invalid prelude HTTP response".into()));
    }
    pending.drain(..end);
    let mut length = None;
    let mut chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(Error::Protocol("duplicate prelude Content-Length".into()));
            }
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|_| Error::Protocol("invalid prelude Content-Length".into()))?;
            if parsed > MAX_BODY {
                return Err(Error::Protocol(
                    "prelude response body exceeded 32 KiB".into(),
                ));
            }
            length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(Error::Protocol("invalid prelude Transfer-Encoding".into()));
            }
            chunked = true;
        }
    }
    if chunked && length.is_some() {
        return Err(Error::Protocol("ambiguous prelude body framing".into()));
    }
    if code == 101 || (bodyless_statuses && (code == 204 || code == 304 || code < 200)) {
        return Ok(());
    }
    if chunked {
        discard_chunked_body(stream, pending).await
    } else {
        ensure_pending(stream, pending, length.unwrap_or(0)).await?;
        pending.drain(..length.unwrap_or(0));
        Ok(())
    }
}

async fn read_upgrade_response(stream: &mut BoxStream, mut pending: Vec<u8>) -> Result<Vec<u8>> {
    let (head, end) = read_head(stream, &mut pending).await?;
    let (code, headers) = parse_response(&head)?;
    let status = head.lines().next().unwrap_or_default();
    if code != 101 || status != "HTTP/1.1 101 Switching Protocols" {
        return Err(Error::Protocol(format!(
            "unrecognized upgrade reply ({status})"
        )));
    }
    let connection = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .map(|(_, value)| value.to_ascii_lowercase());
    let upgrade = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
        .map(|(_, value)| value.to_ascii_lowercase());
    if connection.as_deref() != Some("upgrade") || upgrade.as_deref() != Some("websocket") {
        return Err(Error::Protocol("unrecognized upgrade reply headers".into()));
    }
    pending.drain(..end);
    Ok(pending)
}

pub(crate) async fn read_head(
    stream: &mut BoxStream,
    pending: &mut Vec<u8>,
) -> Result<(String, usize)> {
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(at) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = at + 4;
            if end <= MAX_HEAD {
                return Ok((String::from_utf8_lossy(&pending[..end]).into_owned(), end));
            }
        }
        if pending.len() >= MAX_HEAD {
            return Err(Error::Protocol(
                "HTTP response headers exceeded 64 KiB".into(),
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(Error::Protocol(
                "connection closed before HTTP response".into(),
            ));
        }
        pending.extend_from_slice(&chunk[..count]);
    }
}

pub(crate) fn parse_response(head: &str) -> Result<(u16, Vec<(String, String)>)> {
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut fields = status.split_whitespace();
    let version = fields.next().unwrap_or_default();
    let code = fields
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| Error::Protocol("invalid HTTP response status".into()))?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || !(100..=599).contains(&code) {
        return Err(Error::Protocol("invalid HTTP response status".into()));
    }
    let mut headers = Vec::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::Protocol("invalid HTTP response header".into()))?;
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Ok((code, headers))
}

async fn ensure_pending(
    stream: &mut BoxStream,
    pending: &mut Vec<u8>,
    length: usize,
) -> Result<()> {
    let mut chunk = [0_u8; 512];
    while pending.len() < length {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(Error::Protocol(
                "connection closed in prelude response body".into(),
            ));
        }
        pending.extend_from_slice(&chunk[..count]);
    }
    Ok(())
}

async fn read_line(stream: &mut BoxStream, pending: &mut Vec<u8>) -> Result<Vec<u8>> {
    loop {
        if let Some(at) = pending.windows(2).position(|window| window == b"\r\n") {
            if at + 2 > 8 * 1024 {
                return Err(Error::Protocol("prelude chunk line exceeded 8 KiB".into()));
            }
            let line = pending[..at].to_vec();
            pending.drain(..at + 2);
            return Ok(line);
        }
        if pending.len() > 8 * 1024 {
            return Err(Error::Protocol("prelude chunk line exceeded 8 KiB".into()));
        }
        let mut chunk = [0_u8; 512];
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(Error::Protocol(
                "connection closed in chunked prelude body".into(),
            ));
        }
        pending.extend_from_slice(&chunk[..count]);
    }
}

async fn discard_chunked_body(stream: &mut BoxStream, pending: &mut Vec<u8>) -> Result<()> {
    let mut total = 0usize;
    loop {
        let line = read_line(stream, pending).await?;
        let size_text = std::str::from_utf8(&line)
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error::Protocol("invalid prelude chunk size".into()))?;
        if size == 0 {
            let mut trailer_bytes = 0;
            loop {
                let trailer = read_line(stream, pending).await?;
                trailer_bytes += trailer.len() + 2;
                if trailer_bytes > MAX_HEAD {
                    return Err(Error::Protocol(
                        "prelude chunk trailers exceeded 64 KiB".into(),
                    ));
                }
                if trailer.is_empty() {
                    return Ok(());
                }
                if !trailer.contains(&b':') {
                    return Err(Error::Protocol("invalid chunk trailer".into()));
                }
            }
        }
        total = total
            .checked_add(size)
            .filter(|total| *total <= MAX_BODY)
            .ok_or_else(|| Error::Protocol("prelude response body exceeded 32 KiB".into()))?;
        ensure_pending(stream, pending, size + 2).await?;
        if pending[size..size + 2] != *b"\r\n" {
            return Err(Error::Protocol("invalid prelude chunk terminator".into()));
        }
        pending.drain(..size + 2);
    }
}

fn go_escaped_path(path: &str) -> String {
    let mut escaped = String::new();
    if !path.starts_with('/') {
        escaped.push('/');
    }
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/$&+,;=:@-_.~".contains(&byte) {
            escaped.push(byte as char);
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OPENING: &[u8] = b"HTTP/1.1 301 Redirect\r\nContent-Length: 0\r\n\r\n";
    const UPGRADE: &[u8] =
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    const TEMPLATE: &str = "GET / HTTP/1.1[crlf]Host: front.example[crlf][crlf]PATCH [path] HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 200 OK[crlf][crlf]";

    fn config(template: &str) -> RawRequest {
        RawRequest {
            template: template.into(),
            response_timeout_ms: 500,
        }
    }

    async fn head(peer: &mut tokio::io::DuplexStream) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(peer.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn enhanced_exchange_preserves_early_application_bytes() {
        let (client, mut peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            assert_eq!(
                head(&mut peer).await,
                "GET / HTTP/1.1\r\nHost: front.example\r\n\r\n"
            );
            peer.write_all(OPENING).await.unwrap();
            let patch = head(&mut peer).await;
            assert!(patch.starts_with("PATCH /tunnel%3Fx=1 HTTP/1.1\r\nHost: server.example\r\n"));
            assert_eq!(patch.matches("Connection: Upgrade").count(), 1);
            assert_eq!(patch.matches("Sec-WebSocket-Version: 13").count(), 1);
            assert!(!patch.contains("[split]"));
            assert_eq!(head(&mut peer).await, MARKER_SUFFIX);
            peer.write_all(UPGRADE).await.unwrap();
            peer.write_all(b"hello").await.unwrap();
            let mut ping = [0; 4];
            peer.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            peer.write_all(&ping).await.unwrap();
        });
        let mut upgraded = client_handshake(
            "server.example",
            "/tunnel?x=1",
            Box::pin(client),
            &Default::default(),
            &config(TEMPLATE),
        )
        .await
        .unwrap();
        let mut hello = [0; 5];
        upgraded.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        upgraded.write_all(b"ping").await.unwrap();
        let mut ping = [0; 4];
        upgraded.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_prelude_drains_chunked_body_and_preserves_coalesced_data() {
        let (client, mut peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            assert_eq!(
                head(&mut peer).await,
                "GET / HTTP/1.1\r\nHost: front.example\r\n\r\n"
            );
            peer.write_all(
                b"HTTP/1.1 301 Redirect\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            peer.write_all(UPGRADE).await.unwrap();
            peer.write_all(b"raw").await.unwrap();
            assert!(
                head(&mut peer)
                    .await
                    .starts_with("GET /tunnel%3Fx=1 HTTP/1.1\r\n")
            );
        });
        let mut upgraded = client_handshake(
            "server.example",
            "/tunnel?x=1",
            Box::pin(client),
            &Default::default(),
            &config("GET / HTTP/1.1[crlf]Host: front.example[crlf][crlf]"),
        )
        .await
        .unwrap();
        let mut raw = [0; 3];
        upgraded.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn validates_raw_templates_and_upgrade_responses() {
        for template in ["", "x\0y", &"x".repeat(16 * 1024 + 1)] {
            assert!(config(template).validate().is_err());
        }
        for response in [
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Other\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, keep-alive\r\nUpgrade: websocket\r\n\r\n",
        ] {
            let (client, mut peer) = tokio::io::duplex(8192);
            let server = tokio::spawn(async move {
                head(&mut peer).await;
                peer.write_all(OPENING).await.unwrap();
                head(&mut peer).await;
                head(&mut peer).await;
                peer.write_all(response).await.unwrap();
            });
            assert!(client_handshake(
                "server.example",
                "/tunnel",
                Box::pin(client),
                &Default::default(),
                &config(TEMPLATE),
            )
            .await
            .is_err());
            server.await.unwrap();
        }
    }

    #[test]
    fn path_escaping_matches_go_url_path_rules_for_query_and_fragment() {
        assert_eq!(go_escaped_path("/ws?x=1#frag a"), "/ws%3Fx=1%23frag%20a");
        assert_eq!(go_escaped_path("ws!*\'()"), "/ws%21%2A%27%28%29");
        assert_eq!(go_escaped_path(""), "/");
    }

    #[tokio::test(start_paused = true)]
    async fn inline_delays_match_client_rust_boundaries() {
        for (template, expected) in [
            (
                "A[split_delay=60]B[split]C[split_delay=10]D",
                vec![0, 60, 60, 70],
            ),
            ("A[SPLIT_DELAY=0]B[SpLiT_DeLaY=2000]C", vec![0, 0, 2000]),
        ] {
            let (client, mut peer) = tokio::io::duplex(1);
            let start = tokio::time::Instant::now();
            let count = expected.len();
            let reader = tokio::spawn(async move {
                let mut times = Vec::new();
                for _ in 0..count {
                    peer.read_u8().await.unwrap();
                    times.push(start.elapsed().as_millis());
                }
                times
            });
            write_parts(&mut (Box::pin(client) as BoxStream), template)
                .await
                .unwrap();
            assert_eq!(reader.await.unwrap(), expected);
        }
        assert_eq!(
            split_parts("[instant_split]").unwrap(),
            vec![("[instant_split]", 0)]
        );
    }

    #[tokio::test]
    async fn invalid_inline_delays_never_write_prefix() {
        for marker in [
            "[split_delay]",
            "[delay_split]",
            "[delay_split=5]",
            "[split_delay=2001]",
            "[split_delay=-1]",
            "[split_delay=]",
            "[split_delay=1.5]",
            "[split_delay=9",
            "[split_delay=42949672960]",
        ] {
            let (client, mut peer) = tokio::io::duplex(100);
            let mut stream: BoxStream = Box::pin(client);
            assert!(
                write_parts(&mut stream, &format!("prefix{marker}suffix"))
                    .await
                    .is_err(),
                "{marker}"
            );
            drop(stream);
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[tokio::test]
    async fn rejects_oversized_and_ambiguous_prelude_bodies() {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 32769\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8001\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxXX",
        ] {
            let (client, mut peer) = tokio::io::duplex(8192);
            peer.write_all(response).await.unwrap();
            drop(peer);
            let mut stream: BoxStream = Box::pin(client);
            assert!(
                read_prelude_response(&mut stream, &mut Vec::new())
                    .await
                    .is_err()
            );
        }
        let (client, _peer) = tokio::io::duplex(1);
        assert!(
            read_head(
                &mut (Box::pin(client) as BoxStream),
                &mut vec![b'x'; MAX_HEAD]
            )
            .await
            .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn raw_timeout_reports_phase_and_closes_connection() {
        let (client, mut peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            head(&mut peer).await;
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        let error = match client_handshake(
            "server.example",
            "/",
            Box::pin(client),
            &Default::default(),
            &config(TEMPLATE),
        )
        .await
        {
            Ok(_) => panic!("unexpected success"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("enhanced camouflage response read: timed out after 500 ms"),
            "{error}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Go and the read-only supplemental Xray baseline"]
    async fn independent_go_httpupgrade_raw_request_protocol_clients() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        use crate::{
            common::{net::Destination, protocol::SessionContext},
            features::outbound::OutboundHandler,
        };
        use tokio::io::{AsyncBufReadExt, BufReader};

        async fn start(
            executable: &std::path::Path,
            path: &std::path::Path,
            config: &serde_json::Value,
        ) -> tokio::process::Child {
            std::fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
            let mut child = tokio::process::Command::new(executable)
                .arg("instance")
                .arg(path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            loop {
                match lines.next_line().await.unwrap() {
                    Some(line) if line == "ready" => break,
                    Some(_) => continue,
                    None => {
                        let output = child.wait_with_output().await.unwrap();
                        panic!("Go startup: {}", String::from_utf8_lossy(&output.stderr));
                    }
                }
            }
            child.stdout = Some(lines.into_inner().into_inner());
            child
        }

        tokio::time::timeout(Duration::from_secs(180), async {
            let dir = std::env::temp_dir().join(format!("xray-httpupgrade-raw-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let executable = dir.join("peer");
            let output = tokio::process::Command::new("go").args(["build", "-mod=readonly", "-o"])
                .arg(&executable).arg(concat!(env!("CARGO_MANIFEST_DIR"), "/transport/internet/httpupgrade/testdata/raw_peer.go"))
                .current_dir("/root/proyek/Xray-core").kill_on_drop(true).output().await.unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let certificate = dir.join("cert.pem");
            let key = dir.join("key.pem");
            std::fs::write(&certificate, cert.cert.pem()).unwrap();
            std::fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
            let id = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
            for rust_server in [false, true] {
            for protocol in ["vmess", "vless", "trojan", "shadowsocks", "socks"] {
                for tls in [false, true] {
                    let server_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                    let settings = match protocol {
                        "vmess" => serde_json::json!({"clients":[{"id":id}]}),
                        "vless" => serde_json::json!({"clients":[{"id":id}],"decryption":"none"}),
                        "socks" => serde_json::json!({"auth":"password","accounts":[{"user":"tester","pass":"secret"}]}),
                        "shadowsocks" => serde_json::json!({"method":"aes-128-gcm","password":"secret","network":"tcp"}),
                        _ => serde_json::json!({"clients":[{"password":"secret"}]}),
                    };
                    let mut server_config = serde_json::json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":server_port,"protocol":protocol,"settings":settings,"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"host":"localhost","path":"/tunnel?x=1"}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]});
                    if tls {
                        server_config["inbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");
                        server_config["inbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"certificates":[{"certificateFile":certificate,"keyFile":key}]});
                    }
                    let mut server = None;
                    let mut server_instance = None;
                    if rust_server {
                        let runtime = crate::core::Instance::from_config(serde_json::from_value(server_config).unwrap()).unwrap();
                        runtime.start().await.unwrap(); server_instance = Some(runtime);
                    } else { server = Some(start(&executable, &dir.join("server.json"), &server_config).await); }
                    for enhanced in [false, true] {
                        for go in [true, false] {
                            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                            let settings = if protocol == "socks" { serde_json::json!({"address":"127.0.0.1","port":server_port,"user":"tester","pass":"secret"}) } else if protocol == "shadowsocks" {
                                serde_json::json!({"servers":[{"address":"127.0.0.1","port":server_port,"method":"aes-128-gcm","password":"secret"}]})
                            } else if protocol == "trojan" {
                                serde_json::json!({"servers":[{"address":"127.0.0.1","port":server_port,"password":"secret"}]})
                            } else {
                                serde_json::json!({"vnext":[{"address":"127.0.0.1","port":server_port,"users":[{"id":id,"encryption":"none","security":"auto"}]}]})
                            };
                            let mut config = serde_json::json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":protocol,"settings":settings,"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"host":"localhost","path":"/tunnel?x=1","rawRequest":{"template":if enhanced {TEMPLATE} else {"GET / HTTP/1.1[crlf]Host: front.example[crlf][crlf]"},"responseTimeoutMs":2000}}}}]});
                            if tls {
                                config["outbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");
                                config["outbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"serverName":"localhost","certificates":[{"certificateFile":certificate,"usage":"verify"}]});
                            }
                            let mut process = None;
                            let mut instance = None;
                            if go { process = Some(start(&executable, &dir.join("client.json"), &config).await); }
                            else {
                                let runtime = crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();
                                runtime.start().await.unwrap(); instance = Some(runtime);
                            }
                            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let address = target.local_addr().unwrap();
                            let client = crate::proxy::socks::Client::new("probe", Destination::tcp("127.0.0.1".parse().unwrap(), port));
                            let mut stream = client.connect(&SessionContext::new("test", Destination::tcp(address.ip().into(), address.port()))).await.unwrap();
                            stream.write_all(b"request").await.unwrap(); stream.flush().await.unwrap();
                            let (mut endpoint, _) = tokio::time::timeout(Duration::from_secs(3), target.accept()).await.unwrap_or_else(|_| panic!("target connection: protocol={protocol} TLS={tls} enhanced={enhanced} client_go={go} server_rust={rust_server}")).unwrap();
                            let mut request = [0; 7]; endpoint.read_exact(&mut request).await.unwrap();
                            assert_eq!(&request, b"request", "{protocol} TLS={tls} enhanced={enhanced} Go={go} RustServer={rust_server}");
                            endpoint.write_all(b"response").await.unwrap(); endpoint.flush().await.unwrap();
                            let mut response = [0; 8]; stream.read_exact(&mut response).await.unwrap(); assert_eq!(&response, b"response");
                            drop(stream); drop(endpoint);
                            if let Some(runtime) = instance { runtime.close().unwrap(); }
                            if let Some(mut child) = process { drop(child.stdin.take()); assert!(child.wait().await.unwrap().success()); }
                        }
                    }
                    if let Some(runtime) = server_instance { runtime.close().unwrap(); }
                    if let Some(mut server) = server { drop(server.stdin.take()); assert!(server.wait().await.unwrap().success()); }
                }
            }
            }
            std::fs::remove_dir_all(dir).unwrap();
        }).await.expect("rawRequest Go interoperability timeout");
    }
}
