use crate::common::base64::Engine;
use http::header::{HeaderName, HeaderValue};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::connection::bridge_ws_stream;
pub use super::connection::{CombinedStream, PrefixedStream};
use super::protocol::{Role, client_request, derive_accept_key};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;

pub const PROTOCOL_NAME: &str = "websocket";

pub struct WebSocketStream;

impl WebSocketStream {
    pub async fn client_handshake(
        url: &str,
        host_header: Option<&str>,
        stream: BoxStream,
    ) -> Result<BoxStream> {
        Self::client_handshake_with_options(url, host_header, stream, 0, None).await
    }
    pub async fn client_handshake_with_options(
        url: &str,
        host_header: Option<&str>,
        stream: BoxStream,
        heartbeat_period: u32,
        early_data: Option<&[u8]>,
    ) -> Result<BoxStream> {
        Self::client_handshake_with_headers(
            url,
            host_header,
            None,
            stream,
            heartbeat_period,
            early_data,
        )
        .await
    }
    pub async fn client_handshake_with_headers(
        url: &str,
        host_header: Option<&str>,
        extra_headers: Option<&HashMap<String, String>>,
        stream: BoxStream,
        heartbeat_period: u32,
        early_data: Option<&[u8]>,
    ) -> Result<BoxStream> {
        let mut req = client_request(url)
            .map_err(|e| Error::Protocol(format!("Invalid WebSocket URL '{}': {}", url, e)))?;
        if let Some(host) = host_header
            && let Ok(val) = host.parse()
        {
            req.headers.insert(http::header::HOST, val);
        }
        // Go Config.GetRequestHeader: TryDefaultHeadersWith "ws".
        let mut merged = extra_headers.cloned().unwrap_or_default();
        crate::common::utils::browser::try_default_headers_with(&mut merged, "ws");
        {
            for (k, v) in &merged {
                if !is_reserved_ws_header(k)
                    && let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(v),
                    )
                {
                    req.headers.insert(name, val);
                }
            }
        }
        if let Some(ed) = early_data.filter(|ed| !ed.is_empty()) {
            let encoded =
                crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed);
            req.headers.insert(
                "sec-websocket-protocol",
                HeaderValue::from_str(&encoded).unwrap(),
            );
        }
        // The baseline Go and Rust clients validate the same response with or
        // without ED, and accept token lists / arbitrary 101 reason phrases.
        let exchange = async {
            let path = req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let key = req.headers["sec-websocket-key"].to_str().unwrap();
            let mut head = format!("GET {path} HTTP/1.1\r\n");
            for (name, value) in &req.headers {
                head.push_str(&format!(
                    "{name}: {}\r\n",
                    value
                        .to_str()
                        .map_err(|_| Error::Config("invalid WebSocket header".into()))?
                ));
            }
            head.push_str("\r\n");
            let mut stream = stream;
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            let (response, end) = read_http_header(&mut stream, 16384, "WebSocket client").await?;
            let (code, headers) =
                crate::transport::internet::httpupgrade::raw_request::parse_response(
                    std::str::from_utf8(&response[..end])
                        .map_err(|_| Error::Protocol("invalid HTTP response encoding".into()))?,
                )?;
            validate_response(code, &headers, key)?;
            let raw = with_prefix(response[end..].to_vec(), stream);
            Ok(bridge_ws_stream(raw, Role::Client, heartbeat_period))
        };
        tokio::time::timeout(std::time::Duration::from_secs(8), exchange)
            .await
            .map_err(|_| Error::Protocol("WebSocket client handshake timeout".into()))?
    }
    pub async fn server_handshake_with_metadata(
        stream: BoxStream,
        remote_addr: std::net::SocketAddr,
        heartbeat_period: u32,
    ) -> Result<(BoxStream, std::net::SocketAddr)> {
        Self::server_handshake_with_trusted(stream, remote_addr, heartbeat_period, &[]).await
    }
    /// Like `server_handshake_with_metadata`, with the
    /// `sockopt.trustedXForwardedFor` marker list: the returned
    /// remote address is the real client IP from
    /// X-Forwarded-For alone when the peer is loopback
    /// (localhost listen behind a proxy) or a configured CDN
    /// marker header is present. A global listen gets the
    /// accurate address from PROXY protocol instead.
    pub async fn server_handshake_with_trusted(
        stream: BoxStream,
        remote_addr: std::net::SocketAddr,
        heartbeat_period: u32,
        trusted_x_forwarded_for: &[String],
    ) -> Result<(BoxStream, std::net::SocketAddr)> {
        let accepted = super::server::handshake(
            stream,
            heartbeat_period,
            remote_addr,
            trusted_x_forwarded_for,
        )
        .await?;
        Ok((accepted.stream, accepted.remote_addr))
    }
    pub async fn server_handshake(stream: BoxStream) -> Result<BoxStream> {
        Ok(super::server::handshake(
            stream,
            0,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            &[],
        )
        .await?
        .stream)
    }
    pub async fn server_handshake_with_config(
        stream: BoxStream,
        _expected_path: Option<&str>,
        _expected_host: Option<&str>,
    ) -> Result<BoxStream> {
        // The supplemental Go hub deliberately disables host/path filtering.
        // Keep the public signature while applying that same server contract.
        Ok(super::server::handshake(
            stream,
            0,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            &[],
        )
        .await?
        .stream)
    }
}

pub(super) fn validate_response(code: u16, headers: &[(String, String)], key: &str) -> Result<()> {
    let token = |name: &str, value: &str| {
        headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .any(|(_, v)| v.split(',').any(|v| v.trim().eq_ignore_ascii_case(value)))
    };
    let accept = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("sec-websocket-accept"))
        .map(|(_, v)| v.as_str());
    let expected = derive_accept_key(key.as_bytes());
    if code != 101
        || !token("upgrade", "websocket")
        || !token("connection", "upgrade")
        || accept != Some(expected.as_str())
    {
        return Err(Error::Protocol("invalid RFC6455 WebSocket response".into()));
    }
    Ok(())
}

fn is_reserved_ws_header(k: &str) -> bool {
    k.eq_ignore_ascii_case("host")
        || k.eq_ignore_ascii_case("upgrade")
        || k.eq_ignore_ascii_case("connection")
        || k.eq_ignore_ascii_case("sec-websocket-key")
        || k.eq_ignore_ascii_case("sec-websocket-version")
        || k.eq_ignore_ascii_case("sec-websocket-protocol")
}

async fn read_http_header(
    stream: &mut BoxStream,
    max_len: usize,
    ctx: &str,
) -> Result<(Vec<u8>, usize)> {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| Error::Protocol(format!("{} read failed: {}", ctx, e)))?;
            if n == 0 {
                return Err(Error::Protocol(format!("{} EOF before header end", ctx)));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos + 4 > max_len {
                    return Err(Error::Protocol(format!("{} header too large", ctx)));
                }
                return Ok((buf, pos + 4));
            }
            if buf.len() > max_len {
                return Err(Error::Protocol(format!("{} header too large", ctx)));
            }
        }
    })
    .await
    .map_err(|_| Error::Protocol(format!("{} header read timeout", ctx)))?
}

fn with_prefix(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    if prefix.is_empty() {
        inner
    } else {
        Box::pin(PrefixedStream {
            prefix,
            offset: 0,
            inner,
        })
    }
}
