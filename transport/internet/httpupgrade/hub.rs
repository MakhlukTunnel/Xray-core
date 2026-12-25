use super::config::HttpUpgradeConfig;
use super::connection::HttpUpgradeConnection;
use super::httpupgrade::HttpUpgradeStream;
use crate::common::errors::Result;
use crate::transport::internet::tcp::TcpHub;
use std::net::SocketAddr;

pub struct HttpUpgradeHub {
    tcp_hub: TcpHub,
    config: HttpUpgradeConfig,
}

impl HttpUpgradeHub {
    pub async fn listen(addr: SocketAddr, config: HttpUpgradeConfig) -> Result<Self> {
        let tcp_hub = TcpHub::listen_quiet(addr).await?;
        crate::common::errors::log_info(format!(
            "listening tcp(for HttpUpgrade) on {}:{}",
            addr.ip(),
            addr.port()
        ));
        if config.accept_proxy_protocol {
            crate::common::errors::log_warning("accepting PROXY protocol");
        }
        Ok(Self { tcp_hub, config })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.tcp_hub.local_addr()
    }
    pub async fn accept(&self) -> Result<HttpUpgradeConnection> {
        let (raw, addr) = self.tcp_hub.accept().await?;
        let host = (!self.config.host.is_empty()).then_some(self.config.host.as_str());
        let path = self.config.get_normalized_path();
        let (s, remote) = match HttpUpgradeStream::server_handshake_with_remote(
            raw,
            host,
            Some(path.as_str()),
            addr,
            &[],
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                crate::common::errors::log_info_inner(&e, "failed to handle request");
                return Err(e);
            }
        };
        Ok(HttpUpgradeConnection::new(s, remote.to_string()))
    }
}

// Supplemental baseline's camouflage/GET/PATCH handshake, shared by standalone
// hubs and the inbound worker. The ordinary upgrade also retains the primary
// baseline's RFC6455 accept header.
pub(super) async fn accept_stream(
    stream: crate::common::net::BoxStream,
    host: Option<&str>,
    path: Option<&str>,
) -> Result<crate::common::net::BoxStream> {
    Ok(
        accept_stream_with_remote(stream, host, path, SocketAddr::from(([0, 0, 0, 0], 0)), &[])
            .await?
            .0,
    )
}

/// Like `accept_stream`, also resolving the real client address
/// from X-Forwarded-For when the peer is loopback or a
/// `trustedXForwardedFor` marker header is present (see
/// `common::protocol::http::parse_x_forwarded_for`). A global
/// listen gets the accurate address from PROXY protocol.
pub(super) async fn accept_stream_with_remote(
    stream: crate::common::net::BoxStream,
    host: Option<&str>,
    path: Option<&str>,
    remote_addr: SocketAddr,
    trusted_x_forwarded_for: &[String],
) -> Result<(crate::common::net::BoxStream, SocketAddr)> {
    use crate::common::errors::Error;
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        accept_inner(stream, host, path, remote_addr, trusted_x_forwarded_for),
    )
    .await
    .map_err(|_| Error::Protocol("HTTPUpgrade handshake timed out".into()))?
}

async fn accept_inner(
    mut stream: crate::common::net::BoxStream,
    host: Option<&str>,
    path: Option<&str>,
    remote_addr: SocketAddr,
    trusted_x_forwarded_for: &[String],
) -> Result<(crate::common::net::BoxStream, SocketAddr)> {
    use crate::common::errors::Error;
    use tokio::io::AsyncWriteExt;
    let path =
        super::config::HttpUpgradeConfig::new("", path.unwrap_or_default()).get_normalized_path();
    let mut pending = Vec::new();
    for _ in 0..8 {
        let (head, end) = super::raw_request::read_head(&mut stream, &mut pending).await?;
        let mut headers = vec![crate::common::http_parse::EMPTY_HEADER; head.len() / 2 + 1];
        let mut request = crate::common::http_parse::Request::new(&mut headers);
        if !request
            .parse(head.as_bytes())
            .map_err(|_| Error::Protocol("invalid HTTPUpgrade request".into()))?
            .is_complete()
        {
            return Err(Error::Protocol("incomplete HTTPUpgrade request".into()));
        }
        let first = |name: &str| {
            request
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| h.value)
                .unwrap_or_default()
        };
        let mut seen_length = false;
        for h in request.headers.iter() {
            if h.name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(Error::Protocol(
                    "upgrade request cannot carry a body".into(),
                ));
            }
            if h.name.eq_ignore_ascii_case("content-length") {
                if seen_length || h.value != b"0" {
                    return Err(Error::Protocol(
                        "upgrade request cannot carry a body".into(),
                    ));
                }
                seen_length = true;
            }
        }
        if request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"))
            .count()
            > 1
        {
            return Err(Error::Protocol("duplicate HTTPUpgrade Host".into()));
        }
        let target = request.path.unwrap_or_default();
        let decoded = decode_path(target)?;
        let actual_host = std::str::from_utf8(first("host")).unwrap_or_default();
        let real = decoded == path.as_bytes()
            && host
                .filter(|h| !h.is_empty())
                .is_none_or(|h| valid_host(actual_host, h));
        let upgrade = first("connection").eq_ignore_ascii_case(b"upgrade")
            && first("upgrade").eq_ignore_ascii_case(b"websocket");
        pending.drain(..end);
        if !real || !upgrade {
            if request.method != Some("GET") {
                return Err(Error::Protocol("unrecognized upgrade request".into()));
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            stream.flush().await?;
            continue;
        }
        let mut response =
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                .to_vec();
        // Primary Xray responds to Sec-WebSocket-Key for ordinary upgrades.
        if request.method != Some("PATCH") && !first("sec-websocket-key").is_empty() {
            use crate::common::base64::Engine;
            use sha1::{Digest, Sha1};
            let mut digest = Sha1::new();
            digest.update(first("sec-websocket-key"));
            digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            response.extend_from_slice(
                format!(
                    "Sec-WebSocket-Accept: {}\r\n",
                    crate::common::base64::engine::general_purpose::STANDARD
                        .encode(digest.finalize())
                )
                .as_bytes(),
            );
        }
        response.extend_from_slice(b"\r\n");
        if request.method == Some("PATCH") {
            // Read while writing: PATCH+marker may fill a small socket buffer.
            let (mut reader, mut writer) = tokio::io::split(stream);
            tokio::try_join!(drain_marker(&mut reader, &mut pending), async {
                writer.write_all(&response).await?;
                writer.flush().await?;
                Ok::<_, Error>(())
            })?;
            stream = reader.unsplit(writer);
        } else {
            stream.write_all(&response).await?;
            stream.flush().await?;
        }
        let header_refs: Vec<(&str, &str)> = request
            .headers
            .iter()
            .filter_map(|h| {
                std::str::from_utf8(h.value)
                    .ok()
                    .map(|value| (h.name, value.trim()))
            })
            .collect();
        let remote_addr = crate::common::protocol::http::parse_x_forwarded_for(
            &header_refs,
            trusted_x_forwarded_for,
            remote_addr,
        );
        return Ok((
            Box::pin(super::httpupgrade::UpgradedStream::new(stream, pending)),
            remote_addr,
        ));
    }
    Err(Error::Protocol("too many camouflage requests".into()))
}

fn valid_host(actual: &str, expected: &str) -> bool {
    let actual = if actual.contains(':') {
        if let Some(bracketed) = actual.strip_prefix('[') {
            bracketed
                .split_once("]:")
                .map(|(host, _)| host)
                .unwrap_or_default()
        } else {
            actual
                .split_once(':')
                .filter(|(_, port)| !port.contains(':'))
                .map(|(host, _)| host)
                .unwrap_or_default()
        }
    } else {
        actual
    };
    actual.eq_ignore_ascii_case(expected)
}

fn decode_path(target: &str) -> Result<Vec<u8>> {
    use crate::common::errors::Error;
    // Request URI query is separate from URL.Path; escaped '?' remains in Path.
    let path = target.split('?').next().unwrap_or_default();
    let mut decoded = Vec::new();
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes.next().and_then(|b| (b as char).to_digit(16));
            let lo = bytes.next().and_then(|b| (b as char).to_digit(16));
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(Error::Protocol("invalid HTTPUpgrade path escape".into()));
            };
            decoded.push((hi * 16 + lo) as u8);
        } else {
            decoded.push(byte);
        }
    }
    Ok(decoded)
}

async fn drain_marker<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> Result<()> {
    use crate::common::errors::Error;
    use tokio::io::AsyncReadExt;
    const MARKER: &[u8] = b"HTTP/ 200 OK\r\n\r\n";
    let result = tokio::time::timeout(std::time::Duration::from_millis(200), async {
        while pending.len() < MARKER.len() {
            let mut bytes = [0; 16];
            let count = reader
                .read(&mut bytes[..MARKER.len() - pending.len()])
                .await?;
            if count == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            pending.extend_from_slice(&bytes[..count]);
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    if pending.starts_with(MARKER) {
        pending.drain(..MARKER.len());
        return Ok(());
    }
    if !matches!(result, Ok(Ok(()))) && pending.len() >= 6 && MARKER.starts_with(pending) {
        return Err(Error::Protocol("incomplete enhanced marker".into()));
    }
    if let Ok(Err(error)) = result
        && (error.kind() != std::io::ErrorKind::UnexpectedEof || pending.is_empty())
    {
        return Err(error.into());
    }
    Ok(())
}
