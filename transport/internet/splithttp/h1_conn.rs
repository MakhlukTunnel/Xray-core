use crate::common::net::BoxStream;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};

/// Fixed packet requests use Go Request.Write's origin form and framing. They
/// bypass an HTTP client driver: responses remain unread in the upstream pool.
pub(super) async fn encode_request(
    request: hyper::Request<super::http::Body>,
    body_present: bool,
) -> crate::common::errors::Result<Vec<u8>> {
    use crate::common::http_body::BodyExt;
    let (parts, body) = request.into_parts();
    let body = body.collect().await?.to_bytes();
    let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let host = parts.uri.authority().map_or("", |a| a.as_str());
    let mut bytes = format!("{} {target} HTTP/1.1\r\nHost: {host}\r\n", parts.method).into_bytes();
    let user_agent = parts
        .headers
        .get("user-agent")
        .map_or(b"Go-http-client/1.1".as_slice(), |v| v.as_bytes());
    if !user_agent.is_empty() {
        bytes.extend_from_slice(b"User-Agent: ");
        bytes.extend_from_slice(user_agent);
        bytes.extend_from_slice(b"\r\n");
    }
    let chunked = body_present
        && body.is_empty()
        && !matches!(
            parts.method.as_str(),
            "GET" | "HEAD" | "DELETE" | "OPTIONS" | "PROPFIND" | "SEARCH" | "CONNECT"
        );
    if chunked {
        bytes.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if !body.is_empty() || matches!(parts.method.as_str(), "POST" | "PUT" | "PATCH") {
        bytes.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    let mut headers = std::collections::BTreeMap::<String, Vec<&http::HeaderValue>>::new();
    for (name, value) in &parts.headers {
        if matches!(
            name.as_str(),
            "host" | "user-agent" | "content-length" | "transfer-encoding" | "trailer"
        ) {
            continue;
        }
        // MIME canonicalization and sorted keys match net/http.Request.Write.
        let canonical = name
            .as_str()
            .split('-')
            .map(|word| {
                let mut value = word.to_owned();
                if let Some(first) = value.get_mut(..1) {
                    first.make_ascii_uppercase();
                }
                value
            })
            .collect::<Vec<_>>()
            .join("-");
        headers.entry(canonical).or_default().push(value);
    }
    for (name, values) in headers {
        for value in values {
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(b": ");
            // Go trims header-value edge whitespace when writing.
            let value = value.as_bytes();
            let start = value
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .unwrap_or(value.len());
            let end = value
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t'))
                .map_or(start, |n| n + 1);
            bytes.extend_from_slice(&value[start..end]);
            bytes.extend_from_slice(b"\r\n");
        }
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(if chunked { b"0\r\n\r\n" } else { &body });
    Ok(bytes)
}

pub struct H1Conn {
    pub unread_responses_count: usize,
    pub stream: BufReader<BoxStream>,
}

impl H1Conn {
    pub fn new(stream: BoxStream) -> Self {
        Self {
            unread_responses_count: 0,
            stream: BufReader::new(stream),
        }
    }
    pub fn inc_unread(&mut self) {
        self.unread_responses_count += 1;
    }
    pub fn dec_unread(&mut self) {
        if self.unread_responses_count > 0 {
            self.unread_responses_count -= 1;
        }
    }
    pub async fn write_all(&mut self, src: &[u8]) -> io::Result<()> {
        self.stream.get_mut().write_all(src).await
    }
    pub(super) async fn write_packet(&mut self, src: &[u8]) -> io::Result<()> {
        // The primary calls net.Conn.Write once and only inspects its error.
        let _ = self.stream.get_mut().write(src).await?;
        self.stream.get_mut().flush().await
    }
    pub async fn flush(&mut self) -> io::Result<()> {
        self.stream.get_mut().flush().await
    }
    pub async fn read_response_status(&mut self) -> io::Result<u16> {
        let (mut line, mut byte) = (String::new(), [0u8; 1]);
        loop {
            if self.stream.read(&mut byte).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading HTTP status",
                ));
            }
            line.push(byte[0] as char);
            if line.ends_with("\r\n") {
                break;
            }
            if line.len() > 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP status line too long",
                ));
            }
        }
        if let Some(Ok(code)) = line.split_whitespace().nth(1).map(str::parse::<u16>) {
            self.dec_unread();
            return Ok(code);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid HTTP status line",
        ))
    }
}

impl AsyncRead for H1Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for H1Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}
