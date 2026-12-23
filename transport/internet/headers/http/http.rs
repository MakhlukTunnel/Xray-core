use super::config_pb::Config;
use super::linked_read_request::read_request;
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::transport::internet::header::ConnectionAuthenticator;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const CRLF: &str = "\r\n";
pub const ENDING: &str = "\r\n\r\n";
pub const MAX_HEADER_LENGTH: usize = 8192;

pub struct HeaderWriter {
    pub header: Option<Vec<u8>>,
}

impl HeaderWriter {
    pub fn new(header: Vec<u8>) -> Self {
        Self {
            header: Some(header),
        }
    }
    pub fn write_to_vec(&mut self, target: &mut Vec<u8>) {
        if let Some(h) = self.header.take() {
            target.extend_from_slice(&h);
        }
    }
}

pub struct HeaderReader {
    pub expected_uri: Vec<String>,
}

impl HeaderReader {
    pub fn new(expected_uri: Vec<String>) -> Self {
        Self { expected_uri }
    }
    pub fn parse_and_validate(&self, raw_header: &[u8]) -> Result<()> {
        let req = read_request(raw_header)?;
        // Go checks req.URL.Path against the expected URI list.
        let path = req.uri.split('?').next().unwrap_or_default();
        if !self.expected_uri.iter().any(|u| u == path) {
            return Err(Error::Protocol("Header Mismatch.".into()));
        }
        Ok(())
    }
}

pub struct HttpStream<S> {
    inner: S,
    header_to_write: Option<Vec<u8>>,
    written_header: bool,
    read_header: bool,
    header_buf: Vec<u8>,
    prefix_buf: Vec<u8>,
    prefix_pos: usize,
    expected_uris: Vec<String>,
    validate_uri: bool,
    // Go server Conn error writers, chosen by read failure kind
    // and sent on Close when the response header never went out.
    error_responses: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    pending_error: Option<(Vec<u8>, io::ErrorKind, String)>,
}

impl<S> HttpStream<S> {
    pub fn new_client(inner: S, request_header: Vec<u8>) -> Self {
        Self::new(inner, Some(request_header), true, Vec::new(), false, None)
    }
    pub fn new_server(inner: S, response_header: Vec<u8>, expected_uris: Vec<String>) -> Self {
        Self::new(
            inner,
            Some(response_header),
            true,
            expected_uris,
            true,
            None,
        )
    }
    fn new(
        inner: S,
        header_to_write: Option<Vec<u8>>,
        read_header_first: bool,
        expected_uris: Vec<String>,
        validate_uri: bool,
        error_responses: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    ) -> Self {
        Self {
            inner,
            written_header: header_to_write.is_none(),
            header_to_write,
            read_header: !read_header_first,
            header_buf: Vec::new(),
            prefix_buf: Vec::new(),
            prefix_pos: 0,
            expected_uris,
            validate_uri,
            error_responses,
            pending_error: None,
        }
    }
}

impl<S: AsyncWrite + Unpin> HttpStream<S> {
    /// Go Conn.Close error writer: when the header read fails
    /// before the response header was written, the matching
    /// error response (400/404/400) goes out before close.
    fn fail_header(
        &mut self,
        cx: &mut Context<'_>,
        kind: io::ErrorKind,
        message: String,
        which: usize,
    ) -> Poll<io::Result<()>> {
        if !self.written_header
            && let Some(responses) = &self.error_responses
        {
            let bytes = match which {
                1 => responses.1.clone(),
                2 => responses.2.clone(),
                _ => responses.0.clone(),
            };
            self.pending_error = Some((bytes, kind, message));
            // Re-enter through poll_read's pending-error flush.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Err(io::Error::new(kind, message)))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for HttpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some((bytes, kind, message)) = self.pending_error.take() {
            match Pin::new(&mut self.inner).poll_write(cx, &bytes) {
                Poll::Ready(Ok(n)) if n < bytes.len() => {
                    self.pending_error = Some((bytes[n..].to_vec(), kind, message));
                    return Poll::Pending;
                }
                Poll::Ready(_) => {
                    return Poll::Ready(Err(io::Error::new(kind, message)));
                }
                Poll::Pending => {
                    self.pending_error = Some((bytes, kind, message));
                    return Poll::Pending;
                }
            }
        }
        if self.prefix_pos < self.prefix_buf.len() {
            let rem = &self.prefix_buf[self.prefix_pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.prefix_pos += n;
            return Poll::Ready(Ok(()));
        }
        if !self.read_header {
            let mut chunk = [0u8; 1024];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return self.fail_header(
                            cx,
                            io::ErrorKind::UnexpectedEof,
                            "EOF".to_owned(),
                            0,
                        );
                    }
                    self.header_buf.extend_from_slice(filled);
                    if let Some(pos) = self.header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_end = pos + 4;
                        if self.validate_uri
                            && let Err(e) = HeaderReader::new(self.expected_uris.clone())
                                .parse_and_validate(&self.header_buf[..header_end])
                        {
                            let message = e.to_string();
                            let which = if message.contains("Header Mismatch") {
                                1
                            } else {
                                0
                            };
                            return self.fail_header(
                                cx,
                                io::ErrorKind::InvalidData,
                                message,
                                which,
                            );
                        }
                        if header_end < self.header_buf.len() {
                            self.prefix_buf = self.header_buf[header_end..].to_vec();
                            self.prefix_pos = 0;
                        }
                        self.read_header = true;
                        self.header_buf.clear();
                        if self.prefix_pos < self.prefix_buf.len() {
                            let rem = &self.prefix_buf[self.prefix_pos..];
                            let n = rem.len().min(buf.remaining());
                            buf.put_slice(&rem[..n]);
                            self.prefix_pos += n;
                            return Poll::Ready(Ok(()));
                        }
                        // The header arrived alone (e.g. one TLS
                        // record) with no payload behind it yet.
                        // Returning Ready with an empty buffer
                        // reads as EOF to the layer above (russh
                        // disconnects), so re-poll for payload.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if self.header_buf.len() >= MAX_HEADER_LENGTH {
                        return self.fail_header(
                            cx,
                            io::ErrorKind::InvalidData,
                            "Header too long.".to_owned(),
                            2,
                        );
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                other => return other,
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.written_header {
            if let Some(header) = self.header_to_write.take() {
                match Pin::new(&mut self.inner).poll_write(cx, &header) {
                    Poll::Ready(Ok(n)) if n < header.len() => {
                        self.header_to_write = Some(header[n..].to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(_)) => self.written_header = true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        self.header_to_write = Some(header);
                        return Poll::Pending;
                    }
                }
            } else {
                self.written_header = true;
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Go `time.Now().Format(http.TimeFormat)` (IMF-fixdate, GMT).
fn http_date_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[days.rem_euclid(7) as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

pub struct Authenticator {
    config: Config,
}

impl Authenticator {
    pub fn new(config: Config) -> Self {
        Self { config }
    }
    pub fn format_request(&self) -> Vec<u8> {
        let Some(r) = &self.config.request else {
            return b"GET / HTTP/1.1\r\n\r\n".to_vec();
        };
        let mut s = format!(
            "{} {} {}\r\n",
            r.get_method_value(),
            r.pick_uri(),
            r.get_full_version()
        );
        for h in r.pick_headers() {
            s.push_str(&h);
            s.push_str(CRLF);
        }
        s.push_str(CRLF);
        s.into_bytes()
    }
    pub fn format_response(&self) -> Vec<u8> {
        Self::form_response_header(self.config.response.as_ref())
    }
    /// Go `formResponseHeader`: status line, picked headers, and
    /// a Date header when the config does not carry one.
    fn form_response_header(config: Option<&super::config_pb::ResponseConfig>) -> Vec<u8> {
        let default = super::config_pb::ResponseConfig::default();
        let r = config.unwrap_or(&default);
        let mut s = format!(
            "{} {} {}\r\n",
            r.get_full_version(),
            r.get_status_code(),
            r.get_status_reason()
        );
        for h in r.pick_headers() {
            s.push_str(&h);
            s.push_str(CRLF);
        }
        if !r.has_header("Date") {
            s.push_str(&format!("Date: {}{CRLF}", http_date_now()));
        }
        s.push_str(CRLF);
        s.into_bytes()
    }
    pub fn client_stream<S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static>(
        &self,
        stream: S,
    ) -> BoxStream {
        // Go Authenticator.Client: reader iff request configured,
        // request writer iff response configured; both absent is
        // a plain passthrough.
        if self.config.request.is_none() && self.config.response.is_none() {
            return Box::pin(stream);
        }
        Box::pin(HttpStream::new(
            stream,
            self.config.response.as_ref().map(|_| self.format_request()),
            self.config.request.is_some(),
            Vec::new(),
            false,
            None,
        ))
    }
    pub fn server_stream<S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static>(
        &self,
        stream: S,
    ) -> BoxStream {
        // Go Authenticator.Server: always reads the request
        // header (validating the URI when request is configured)
        // and writes the response header on first write; a read
        // failure before that sends 400/404/400 on close.
        if self.config.request.is_none() && self.config.response.is_none() {
            return Box::pin(stream);
        }
        let expected_uris = self
            .config
            .request
            .as_ref()
            .map(|r| r.uri.clone())
            .unwrap_or_default();
        Box::pin(HttpStream::new(
            stream,
            Some(self.format_response()),
            true,
            expected_uris,
            self.config.request.is_some(),
            Some((
                Self::form_response_header(Some(&super::resp::resp400())),
                Self::form_response_header(Some(&super::resp::resp404())),
                Self::form_response_header(Some(&super::resp::resp400())),
            )),
        ))
    }
}

impl ConnectionAuthenticator for Authenticator {
    fn client(&self, stream: BoxStream) -> BoxStream {
        self.client_stream(stream)
    }
    fn server(&self, stream: BoxStream) -> BoxStream {
        self.server_stream(stream)
    }
}

pub fn new_authenticator(config: Config) -> Authenticator {
    Authenticator::new(config)
}

pub struct HttpHeaderObfuscator;

impl HttpHeaderObfuscator {
    pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        req_cfg: &super::config_pb::RequestConfig,
        host: &str,
    ) -> Result<()> {
        let req = req_cfg.format_request(host);
        stream.write_all(req.as_bytes()).await.map_err(Error::Io)?;
        Ok(())
    }
    pub async fn server_read_request<R: AsyncRead + Unpin>(
        reader: &mut R,
    ) -> Result<(String, Vec<u8>)> {
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 1]);
        while buf.len() < MAX_HEADER_LENGTH {
            if reader.read(&mut chunk).await.map_err(Error::Io)? == 0 {
                return Err(Error::Closed);
            }
            buf.push(chunk[0]);
            if buf.ends_with(b"\r\n\r\n") {
                let header = String::from_utf8(buf)
                    .map_err(|_| Error::Protocol("invalid utf8 header".into()))?;
                let (mut trailing, mut rest) = (Vec::new(), [0u8; 1024]);
                while let Ok(n) = reader.read(&mut rest).await
                    && n > 0
                {
                    trailing.extend_from_slice(&rest[..n]);
                }
                return Ok((header, trailing));
            }
        }
        Err(Error::Protocol("header too long".into()))
    }
}
