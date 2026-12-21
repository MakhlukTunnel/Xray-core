//! Supplemental Go WebSocket inbound: bounded HTTP camouflage followed by
//! the PATCH-capable dharak36 upgrade and its lazy enhanced marker reader.
use base64::Engine;
use sha1::{Digest, Sha1};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};

use super::connection::{PrefixedStream, bridge_ws_stream};
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};

const MARKER: &[u8] = b"HTTP/ 200 OK\r\n\r\n";
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";
const REDIRECT: &[u8] = b"HTTP/1.1 301 Moved Permanently\r\nLocation: /\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

struct Upgrade {
    key: String,
    early: Option<(String, Vec<u8>)>,
    forwarded_ip: Option<std::net::IpAddr>,
}

async fn read_head(stream: &mut BufReader<BoxStream>) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let bytes = stream.fill_buf().await?;
        if bytes.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let size = bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |p| p + 1);
        // prelude.go rejects head.Len() >= 8192, even if the head terminates.
        if head.len() + size >= 8192 {
            return Err(Error::Protocol("WebSocket header too large".into()));
        }
        head.extend_from_slice(&bytes[..size]);
        stream.consume(size);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn parse_upgrade(head: &[u8]) -> Result<Option<Upgrade>> {
    let mut headers = [httparse::EMPTY_HEADER; 1024];
    let mut request = httparse::Request::new(&mut headers);
    if !matches!(request.parse(head), Ok(httparse::Status::Complete(_))) {
        return Err(Error::Protocol("Invalid WebSocket HTTP request".into()));
    }
    let first = |name: &str| -> Option<&str> {
        request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::trim)
    };
    let token = |name: &str, value: &str| {
        request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .filter_map(|h| std::str::from_utf8(h.value).ok())
            .flat_map(|s| s.split(','))
            .any(|s| s.trim().eq_ignore_ascii_case(value))
    };
    // The Go HTTP server requires a single Host for HTTP/1.1. The configured
    // host/path checks and the Upgrader's GET restriction are disabled there.
    let hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"))
        .count();
    if hosts > 1 || (request.version == Some(1) && first("host").is_none_or(str::is_empty)) {
        return Err(Error::Protocol("Invalid WebSocket HTTP Host".into()));
    }
    let key = first("sec-websocket-key").unwrap_or("");
    if key.is_empty()
        || !token("connection", "upgrade")
        || !token("upgrade", "websocket")
        || !token("sec-websocket-version", "13")
    {
        return Ok(None);
    }
    let early = first("sec-websocket-protocol").and_then(|raw| {
        let normalized = raw.replace('+', "-").replace('/', "_").replace('=', "");
        // encoding/base64 ignores CR/LF inside its input, including ED.
        let normalized = normalized.replace(['\r', '\n'], "");
        let decoder = base64::engine::GeneralPurpose::new(
            &base64::alphabet::URL_SAFE,
            base64::engine::general_purpose::NO_PAD.with_decode_allow_trailing_bits(true),
        );
        decoder
            .decode(normalized)
            .ok()
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| (raw.to_owned(), bytes))
    });
    let forwarded_ip = first("x-forwarded-for")
        .and_then(|value| value.split(',').next())
        .and_then(|value| {
            // net.ParseAddress strips brackets before TrimSpace, then maps
            // IPv4-mapped IPv6 back to IPv4. Do not skip a non-IP first hop.
            let bare = value
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .unwrap_or(value);
            bare.trim().parse::<std::net::IpAddr>().ok()
        })
        .map(|ip| match ip {
            std::net::IpAddr::V6(ip) => ip
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(ip.into()),
            ip => ip,
        });
    Ok(Some(Upgrade {
        key: key.to_owned(),
        early,
        forwarded_ip,
    }))
}

pub(super) struct Accepted {
    pub stream: BoxStream,
    pub forwarded_ip: Option<std::net::IpAddr>,
}

pub(super) async fn handshake(stream: BoxStream, heartbeat: u32) -> Result<Accepted> {
    let mut stream = BufReader::new(stream);
    let result = pingora_timeout::timeout(Duration::from_secs(4), async {
        for _ in 0..4 {
            let head = read_head(&mut stream).await?;
            if head == MARKER {
                continue;
            }
            if let Some(upgrade) = parse_upgrade(&head)? {
                return Ok(upgrade);
            }
            stream.write_all(REDIRECT).await?;
            stream.flush().await?;
        }
        Err(Error::Protocol(
            "WebSocket prelude attempt limit exceeded".into(),
        ))
    })
    .await;
    let upgrade = match result {
        Ok(Ok(upgrade)) => upgrade,
        Ok(Err(error)) => {
            if matches!(error, Error::Protocol(_)) {
                // Go net/http emits this response for a prelude parse error,
                // oversized head or exhausted attempts; EOF/timeouts are quiet.
                let _ = pingora_timeout::timeout(Duration::from_secs(4), async {
                    stream.write_all(BAD_REQUEST).await?;
                    stream.flush().await?;
                    // Lingering close like Go net/http: half-close and
                    // drain pipelined bytes so Windows does not RST the
                    // response away before the client reads it.
                    let _ = stream.shutdown().await;
                    let mut sink = [0u8; 4096];
                    let _ = pingora_timeout::timeout(Duration::from_millis(250), async {
                        loop {
                            match stream.read(&mut sink).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                    })
                    .await;
                    Ok::<(), io::Error>(())
                })
                .await;
            }
            return Err(error);
        }
        Err(_) => return Err(Error::Protocol("WebSocket header read timeout".into())),
    };
    let accept = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(
        [
            upgrade.key.as_bytes(),
            b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
        ]
        .concat(),
    ));
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    if let Some((raw, _)) = &upgrade.early {
        response.push_str(&format!("Sec-WebSocket-Protocol: {raw}\r\n"));
    }
    response.push_str("\r\n");
    pingora_timeout::timeout(Duration::from_secs(4), async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| Error::Protocol("WebSocket 101 write timeout".into()))??;
    // Keep the BufReader after the head; it may already contain the marker and
    // first frame. Never wait for them before returning the 101 response.
    let raw: BoxStream = Box::pin(EnhancedMarkerStream::new(Box::pin(stream)));
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        raw,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let bridged = bridge_ws_stream(ws, heartbeat);
    let stream: BoxStream = match upgrade.early {
        Some((_, prefix)) => Box::pin(PrefixedStream {
            prefix,
            offset: 0,
            inner: bridged,
        }),
        None => bridged,
    };
    Ok(Accepted {
        stream,
        forwarded_ip: upgrade.forwarded_ip,
    })
}

struct EnhancedMarkerStream {
    inner: BoxStream,
    prefix: [u8; 16],
    filled: usize,
    checked: bool,
}
impl EnhancedMarkerStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            prefix: [0; 16],
            filled: 0,
            checked: false,
        }
    }
}
impl AsyncRead for EnhancedMarkerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while !this.checked {
            let target = if this.filled == 0 { 1 } else { MARKER.len() };
            let mut read = ReadBuf::new(&mut this.prefix[this.filled..target]);
            match this.inner.as_mut().poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let size = read.filled().len();
            if size == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebSocket EOF before first frame/marker",
                )));
            }
            this.filled += size;
            if this.prefix[0] != b'H' {
                this.checked = true;
                buf.put_slice(&this.prefix[..1]);
                return Poll::Ready(Ok(()));
            }
            if this.filled == MARKER.len() {
                if this.prefix != MARKER {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket invalid enhanced marker",
                    )));
                }
                this.checked = true;
            }
        }
        this.inner.as_mut().poll_read(cx, buf)
    }
}
impl AsyncWrite for EnhancedMarkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}
