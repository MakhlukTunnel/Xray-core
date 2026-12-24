use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use std::collections::HashMap;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_NAME: &str = "httpupgrade";

pub struct UpgradedStream {
    inner: BoxStream,
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl UpgradedStream {
    pub fn new(inner: BoxStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_pos: 0,
        }
    }
}

impl AsyncRead for UpgradedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let n = (self.prefix.len() - self.prefix_pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
            self.prefix_pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for UpgradedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct HttpUpgradeStream;

impl HttpUpgradeStream {
    pub async fn client_handshake_with_raw_request(
        host: &str,
        path: &str,
        stream: BoxStream,
        headers: &HashMap<String, String>,
        raw_request: &super::raw_request::RawRequest,
    ) -> Result<BoxStream> {
        super::raw_request::client_handshake(host, path, stream, headers, raw_request).await
    }

    pub async fn client_handshake(
        host: &str,
        path: &str,
        mut stream: BoxStream,
        headers: &HashMap<String, String>,
    ) -> Result<BoxStream> {
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            path, host
        );
        // Go dialer: TryDefaultHeadersWith "ws".
        let mut merged = headers.clone();
        crate::common::utils::browser::try_default_headers_with(&mut merged, "ws");
        for (k, v) in &merged {
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let (buf, header_end) = read_upgrade_header(&mut stream, "HTTPUpgrade response").await?;
        let header_str = String::from_utf8_lossy(&buf[..header_end]);
        let header_lower = header_str.to_ascii_lowercase();
        if !header_str.starts_with("HTTP/1.1 101") && !header_str.starts_with("HTTP/1.0 101") {
            return Err(Error::Protocol(format!(
                "HTTPUpgrade server rejected: {}",
                header_str.lines().next().unwrap_or("")
            )));
        }
        if !header_lower.contains("upgrade: websocket")
            || !header_lower.contains("connection: upgrade")
        {
            return Err(Error::Protocol(
                "HTTPUpgrade response missing valid Upgrade/Connection headers".into(),
            ));
        }
        Ok(Box::pin(UpgradedStream::new(
            stream,
            buf[header_end..].to_vec(),
        )))
    }
    pub async fn server_handshake(
        stream: BoxStream,
        expected_host: Option<&str>,
        expected_path: Option<&str>,
    ) -> Result<BoxStream> {
        super::hub::accept_stream(stream, expected_host, expected_path).await
    }
    /// Like `server_handshake`, also returning the resolved
    /// client address (forwarded headers believed only from a
    /// loopback peer or with a trusted CDN marker).
    pub async fn server_handshake_with_remote(
        stream: BoxStream,
        expected_host: Option<&str>,
        expected_path: Option<&str>,
        remote_addr: std::net::SocketAddr,
        trusted_x_forwarded_for: &[String],
    ) -> Result<(BoxStream, std::net::SocketAddr)> {
        super::hub::accept_stream_with_remote(
            stream,
            expected_host,
            expected_path,
            remote_addr,
            trusted_x_forwarded_for,
        )
        .await
    }
}

async fn read_upgrade_header(stream: &mut BoxStream, ctx: &str) -> Result<(Vec<u8>, usize)> {
    let (mut buf, mut temp) = (Vec::new(), [0u8; 1024]);
    loop {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            return Err(Error::Protocol(format!("Unexpected EOF reading {}", ctx)));
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            return Ok((buf, pos));
        }
        if buf.len() > 16 * 1024 {
            return Err(Error::Protocol(format!("{} header too large", ctx)));
        }
    }
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    for i in 0..data.len() {
        if i + 4 <= data.len() && &data[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= data.len() && &data[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
    }
    None
}
