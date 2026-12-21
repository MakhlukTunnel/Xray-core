pub use super::Server;

/// Plain-HTTP message handling mirroring Go `proxy/http/server.go`
/// plus the `net/http` behavior it relies on (`http.ReadRequest`,
/// `http.ReadResponse`, `Request.Write`, `Response.Write`,
/// `readTransfer`/`fixLength`): header canonicalization and
/// sorting, hop-by-hop removal, synthetic
/// Connection/Content-Length/Transfer-Encoding/Trailer lines and
/// their positions, body framing for Content-Length, chunked
/// (dechunk/rechunk with declared trailers), close-delimited,
/// HEAD/204/304/1xx no-body rules, the 1xx forwarding quirk, and
/// Go's exact parse error strings.
pub(crate) mod plain {
    use std::io;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Go `http.Header`: canonical keys, values in arrival order.
    pub type HeaderMap = Vec<(String, Vec<String>)>;

    pub fn header_get<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .and_then(|(_, values)| values.first())
            .map(String::as_str)
    }

    pub fn header_values<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a [String]> {
        headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, values)| values.as_slice())
    }

    pub fn header_set(headers: &mut HeaderMap, key: &str, value: &str) {
        let key = canonical_header_key(key);
        if let Some((_, values)) = headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&key))
        {
            *values = vec![value.to_owned()];
        } else {
            headers.push((key, vec![value.to_owned()]));
        }
    }

    pub fn header_del(headers: &mut HeaderMap, key: &str) {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case(key));
    }

    fn header_add(headers: &mut HeaderMap, key: String, value: String) {
        if let Some((_, values)) = headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&key))
        {
            values.push(value);
        } else {
            headers.push((key, vec![value]));
        }
    }

    fn valid_header_field_byte(b: u8) -> bool {
        matches!(b, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9'
            | b'A'..=b'Z' | b'^'..=b'`' | b'a'..=b'z' | b'|' | b'~')
    }

    /// Go `textproto.CanonicalMIMEHeaderKey`.
    pub fn canonical_header_key(key: &str) -> String {
        if !key.bytes().all(valid_header_field_byte) {
            return key.to_owned();
        }
        let mut out = String::with_capacity(key.len());
        let mut upper = true;
        for b in key.bytes() {
            if upper && b.is_ascii_lowercase() {
                out.push(b.to_ascii_uppercase() as char);
            } else if !upper && b.is_ascii_uppercase() {
                out.push(b.to_ascii_lowercase() as char);
            } else {
                out.push(b as char);
            }
            upper = b == b'-';
        }
        out
    }

    /// Go `common/protocol/http.RemoveHopByHopHeaders`. The
    /// Connection tokens come from the first Connection value
    /// only (`header.Get`), and named extension fields are
    /// deleted.
    pub fn remove_hop_by_hop_headers(headers: &mut HeaderMap) {
        for key in [
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "TE",
            "Trailers",
            "Transfer-Encoding",
            "Upgrade",
        ] {
            header_del(headers, key);
        }
        let connections = header_get(headers, "Connection").unwrap_or("").to_owned();
        header_del(headers, "Connection");
        if connections.is_empty() {
            return;
        }
        for token in connections.split(',') {
            header_del(headers, token.trim());
        }
    }

    /// Buffered reader over one stream half, like Go's
    /// `bufio.Reader` (buf.Size = 8192) in front of the conn/link.
    pub struct BufferedReader<R> {
        inner: R,
        buf: Vec<u8>,
        pos: usize,
        pub eof: bool,
    }

    impl<R: AsyncRead + Unpin> BufferedReader<R> {
        pub fn new(inner: R) -> Self {
            Self {
                inner,
                buf: Vec::new(),
                pos: 0,
                eof: false,
            }
        }

        pub fn buffered(&self) -> &[u8] {
            &self.buf[self.pos..]
        }

        fn compact(&mut self) {
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
        }

        pub async fn peek(&mut self, want: usize) -> io::Result<&[u8]> {
            while self.buffered().len() < want && !self.eof {
                self.fill_more().await?;
            }
            Ok(self.buffered())
        }

        pub async fn fill_more(&mut self) -> io::Result<usize> {
            if self.eof {
                return Ok(0);
            }
            self.compact();
            let start = self.buf.len();
            self.buf.resize(start + 8192, 0);
            match self.inner.read(&mut self.buf[start..]).await {
                Ok(0) => {
                    self.buf.truncate(start);
                    self.eof = true;
                    Ok(0)
                }
                Ok(n) => {
                    self.buf.truncate(start + n);
                    Ok(n)
                }
                Err(error) => {
                    self.buf.truncate(start);
                    Err(error)
                }
            }
        }

        /// Go `textproto.Reader.ReadLine`: line without trailing
        /// \r\n or \n. `Err("EOF")` when no byte was read before
        /// EOF; a partial line at EOF returns with the flag set.
        pub async fn read_line(&mut self) -> Result<(Vec<u8>, bool), String> {
            loop {
                if let Some(idx) = self.buffered().iter().position(|b| *b == b'\n') {
                    let mut line = self.buffered()[..idx].to_vec();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    self.pos += idx + 1;
                    return Ok((line, false));
                }
                if self.eof {
                    if self.buffered().is_empty() {
                        return Err("EOF".to_owned());
                    }
                    let mut line = self.buffered().to_vec();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    self.pos = self.buf.len();
                    return Ok((line, true));
                }
                self.fill_more()
                    .await
                    .map_err(|error| io_error_string(&error))?;
            }
        }

        pub async fn read_some(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.buffered().is_empty() {
                let n = out.len().min(self.buffered().len());
                out[..n].copy_from_slice(&self.buffered()[..n]);
                self.pos += n;
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            let n = self.inner.read(out).await?;
            if n == 0 {
                self.eof = true;
            }
            Ok(n)
        }

        pub fn consume(&mut self, n: usize) {
            self.pos = (self.pos + n).min(self.buf.len());
        }

        pub fn into_inner(self) -> (Vec<u8>, R) {
            (self.buffered().to_vec(), self.inner)
        }
    }

    impl<R: AsyncRead + Unpin> AsyncRead for BufferedReader<R> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if !self.buffered().is_empty() {
                let n = buffer.remaining().min(self.buffered().len());
                let bytes = self.buffered()[..n].to_vec();
                buffer.put_slice(&bytes);
                self.pos += n;
                return std::task::Poll::Ready(Ok(()));
            }
            if self.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buffer)
        }
    }

    /// Go errno text without Rust's ` (os error N)` suffix.
    pub fn io_error_string(error: &io::Error) -> String {
        if let Some(code) = error.raw_os_error() {
            let text = match code {
                32 => "broken pipe",
                104 => "connection reset by peer",
                110 => "connection timed out",
                111 => "connection refused",
                103 => "software caused connection abort",
                101 => "network is unreachable",
                113 => "no route to host",
                107 => "transport endpoint is not connected",
                _ => "",
            };
            if !text.is_empty() {
                return text.to_owned();
            }
        }
        let text = error.to_string();
        let text = match text.rfind(" (os error ") {
            Some(idx) => &text[..idx],
            None => &text,
        };
        let mut chars = text.chars();
        match chars.next() {
            Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
            None => text.to_owned(),
        }
    }

    /// Go `write tcp local->remote: write: <errno>`.
    pub fn write_error_string(
        error: &io::Error,
        local: Option<std::net::SocketAddr>,
        remote: std::net::SocketAddr,
    ) -> String {
        match local {
            Some(local) => format!(
                "write tcp {local}->{remote}: write: {}",
                io_error_string(error)
            ),
            None => format!("write: {}", io_error_string(error)),
        }
    }

    fn go_quote(text: &str) -> String {
        let mut out = String::with_capacity(text.len() + 2);
        out.push('"');
        for ch in text.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                ch if (ch as u32) < 0x20 || (ch as u32) == 0x7f => {
                    out.push_str(&format!("\\x{:02x}", ch as u32));
                }
                ch => out.push(ch),
            }
        }
        out.push('"');
        out
    }

    fn lossy(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// Go `net/http.ParseHTTPVersion`.
    fn parse_http_version(proto: &str) -> Option<(u8, u8)> {
        let rest = proto.strip_prefix("HTTP/")?;
        let (major, minor) = rest.split_once('.')?;
        if major.len() != 1 || minor.len() != 1 {
            return None;
        }
        let (major, minor) = (major.as_bytes()[0], minor.as_bytes()[0]);
        if !major.is_ascii_digit() || !minor.is_ascii_digit() {
            return None;
        }
        Some((major - b'0', minor - b'0'))
    }

    fn valid_method(method: &str) -> bool {
        !method.is_empty() && method.bytes().all(valid_header_field_byte)
    }

    fn trim_space(bytes: &[u8]) -> &[u8] {
        let mut start = 0;
        let mut end = bytes.len();
        while start < end && matches!(bytes[start], b' ' | b'\t') {
            start += 1;
        }
        while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
            end -= 1;
        }
        &bytes[start..end]
    }

    /// Go `readMIMEHeader`.
    async fn read_mime_header<R: AsyncRead + Unpin>(
        reader: &mut BufferedReader<R>,
    ) -> Result<HeaderMap, String> {
        let mut headers: HeaderMap = Vec::new();
        let mut last_key: Option<String> = None;
        loop {
            let (line, eof) = match reader.read_line().await {
                Ok(pair) => pair,
                Err(error) if error == "EOF" => return Err("unexpected EOF".to_owned()),
                Err(error) => return Err(error),
            };
            if line.is_empty() {
                if eof {
                    return Err("unexpected EOF".to_owned());
                }
                return Ok(headers);
            }
            if line[0] == b' ' || line[0] == b'\t' {
                let Some(key) = &last_key else {
                    return Err(format!(
                        "malformed MIME header initial line: {}",
                        go_quote(&lossy(&line))
                    ));
                };
                let value = lossy(trim_space(&line));
                if let Some((_, values)) = headers.iter_mut().find(|(name, _)| name == key)
                    && let Some(last) = values.last_mut()
                {
                    if !last.is_empty() && !value.is_empty() {
                        last.push(' ');
                    }
                    last.push_str(&value);
                }
                if eof {
                    return Err("unexpected EOF".to_owned());
                }
                continue;
            }
            let Some(colon) = line.iter().position(|b| *b == b':') else {
                return Err(format!(
                    "malformed MIME header: missing colon: {}",
                    go_quote(&lossy(&line))
                ));
            };
            let key_bytes = &line[..colon];
            if key_bytes.is_empty() || key_bytes.iter().any(|b| !valid_header_field_byte(*b)) {
                return Err(format!(
                    "malformed MIME header line: {}",
                    go_quote(&lossy(&line))
                ));
            }
            let key = canonical_header_key(&lossy(key_bytes));
            let value = lossy(trim_space(&line[colon + 1..]));
            header_add(&mut headers, key.clone(), value);
            last_key = Some(key);
            if eof {
                return Err("unexpected EOF".to_owned());
            }
        }
    }

    /// Go `readTransfer` outcome for one message.
    #[derive(Debug, Clone)]
    pub struct Transfer {
        /// -1 when unknown (chunked, close-delimited, HEAD w/o CL).
        pub content_length: i64,
        pub chunked: bool,
        pub trailer_keys: Vec<String>,
    }

    fn should_close(major: u8, minor: u8, headers: &HeaderMap) -> bool {
        let has_token = |want: &str| {
            header_values(headers, "Connection").is_some_and(|values| {
                values.iter().any(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case(want))
                })
            })
        };
        if major < 1 {
            return true;
        }
        if major == 1 && minor == 0 {
            return has_token("close") || !has_token("keep-alive");
        }
        has_token("close")
    }

    fn fix_pragma_cache_control(headers: &mut HeaderMap) {
        if header_get(headers, "Pragma") == Some("no-cache")
            && header_get(headers, "Cache-Control").is_none()
        {
            header_set(headers, "Cache-Control", "no-cache");
        }
    }

    fn parse_content_length(values: &[String]) -> Result<i64, String> {
        let Some(first) = values.first() else {
            return Ok(-1);
        };
        let cl = first.trim();
        if cl.is_empty() {
            return Err(format!("invalid empty Content-Length {}", go_quote(cl)));
        }
        if !cl.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("bad Content-Length {}", go_quote(cl)));
        }
        cl.parse::<i64>()
            .map_err(|_| format!("bad Content-Length {}", go_quote(cl)))
    }

    /// Go `readTransfer` + `fixLength` + `fixTrailer`.
    fn read_transfer(
        headers: &mut HeaderMap,
        major: u8,
        minor: u8,
        is_response: bool,
        method: &str,
        status: u16,
    ) -> Result<Transfer, String> {
        // parseTransferEncoding: strict single "chunked",
        // ignored below HTTP/1.1.
        let mut chunked = false;
        if let Some(values) = header_values(headers, "Transfer-Encoding").map(|v| v.to_vec()) {
            header_del(headers, "Transfer-Encoding");
            if major > 1 || (major == 1 && minor >= 1) {
                if values.len() != 1 {
                    let shown: Vec<String> = values.iter().map(|v| go_quote(v)).collect();
                    return Err(format!(
                        "too many transfer encodings: [{}]",
                        shown.join(" ")
                    ));
                }
                if !values[0].eq_ignore_ascii_case("chunked") {
                    return Err(format!(
                        "unsupported transfer encoding: {}",
                        go_quote(&values[0])
                    ));
                }
                chunked = true;
            }
        }

        // fixLength.
        let mut content_lens: Vec<String> = header_values(headers, "Content-Length")
            .unwrap_or(&[])
            .to_vec();
        if content_lens.len() > 1 {
            let first = content_lens[0].trim().to_owned();
            if content_lens[1..].iter().any(|ct| ct.trim() != first) {
                let shown: Vec<String> = content_lens.iter().map(|v| go_quote(v)).collect();
                return Err(format!(
                    "http: message cannot contain multiple Content-Length headers; got [{}]",
                    shown.join(" ")
                ));
            }
            header_del(headers, "Content-Length");
            header_add(headers, "Content-Length".to_owned(), first.clone());
            content_lens = vec![first];
        }
        let mut parsed_length = -1i64;
        if !content_lens.is_empty() {
            parsed_length = parse_content_length(&content_lens)?;
        }
        let no_body_expected = is_response && method.eq_ignore_ascii_case("HEAD");
        let real_length = if no_body_expected || status / 100 == 1 || matches!(status, 204 | 304) {
            0
        } else if chunked {
            header_del(headers, "Content-Length");
            -1
        } else if !content_lens.is_empty() {
            parsed_length
        } else {
            header_del(headers, "Content-Length");
            if is_response { -1 } else { 0 }
        };
        let content_length = if no_body_expected {
            parse_content_length(&content_lens)?
        } else {
            real_length
        };

        // fixTrailer.
        let mut trailer_keys = Vec::new();
        if chunked && let Some(values) = header_values(headers, "Trailer").map(|v| v.to_vec()) {
            header_del(headers, "Trailer");
            for value in &values {
                for key in value.split(',') {
                    let key = canonical_header_key(key.trim());
                    if key.is_empty() {
                        continue;
                    }
                    if matches!(
                        key.as_str(),
                        "Transfer-Encoding" | "Trailer" | "Content-Length"
                    ) {
                        return Err(format!("bad trailer key {}", go_quote(&key)));
                    }
                    if !trailer_keys.contains(&key) {
                        trailer_keys.push(key);
                    }
                }
            }
        }

        // Go shouldClose(removeCloseHeader=true) for responses:
        // a Connection: close header is deleted during
        // readTransfer, so RemoveHopByHopHeaders later sees no
        // Connection tokens and named fields survive.
        if is_response && (major > 1 || (major == 1 && minor >= 1)) {
            let has_close = header_values(headers, "Connection").is_some_and(|values| {
                values.iter().any(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"))
                })
            });
            if has_close {
                header_del(headers, "Connection");
            }
        }
        let _ = should_close(major, minor, headers);
        Ok(Transfer {
            content_length,
            chunked,
            trailer_keys,
        })
    }

    fn body_allowed_for_status(status: u16) -> bool {
        !(100..200).contains(&status) && status != 204 && status != 304
    }

    /// Go `transferWriter.shouldSendContentLength` (identity TE
    /// cannot occur here: readTransfer rejects it).
    fn should_send_content_length(method: &str, content_length: i64, chunked: bool) -> bool {
        if chunked {
            return false;
        }
        if content_length > 0 {
            return true;
        }
        if content_length < 0 {
            return false;
        }
        matches!(method, "POST" | "PUT" | "PATCH")
    }

    fn sorted_header_lines(headers: &HeaderMap, exclude: &[&str]) -> Vec<Vec<u8>> {
        let mut entries: Vec<(&String, &Vec<String>)> = headers
            .iter()
            .filter(|(name, _)| !exclude.iter().any(|key| name.eq_ignore_ascii_case(key)))
            .map(|(name, values)| (name, values))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut lines = Vec::new();
        for (name, values) in entries {
            for value in values {
                lines.push(format!("{name}: {value}\r\n").into_bytes());
            }
        }
        lines
    }

    fn synthetic_lines(
        headers: &HeaderMap,
        transfer: &Transfer,
        method: &str,
        close: bool,
    ) -> (Vec<Vec<u8>>, bool) {
        let mut lines = Vec::new();
        let has_close_token = header_values(headers, "Connection").is_some_and(|values| {
            values.iter().any(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            })
        });
        if close && !has_close_token {
            lines.push(b"Connection: close\r\n".to_vec());
        }
        let sent_cl = should_send_content_length(method, transfer.content_length, transfer.chunked);
        if sent_cl {
            lines.push(format!("Content-Length: {}\r\n", transfer.content_length).into_bytes());
        } else if transfer.chunked {
            lines.push(b"Transfer-Encoding: chunked\r\n".to_vec());
        }
        if !transfer.trailer_keys.is_empty() {
            let mut keys = transfer.trailer_keys.clone();
            keys.sort();
            lines.push(format!("Trailer: {}\r\n", keys.join(",")).into_bytes());
        }
        (lines, sent_cl)
    }

    /// Go `Response.Write` header lines. `status` is Go's
    /// `Response.Status` (e.g. "200 OK", "200", or the synthetic
    /// "Service Unavailable"); the doubled code for a bare
    /// numeric status is Go's own behavior.
    pub fn response_header_lines(
        major: u8,
        minor: u8,
        status_code: u16,
        status: &str,
        headers: &HeaderMap,
        transfer: &Transfer,
        method: &str,
        close: bool,
    ) -> Vec<Vec<u8>> {
        let text = if status.is_empty() {
            let known = status_text(status_code);
            if known.is_empty() {
                format!("status code {status_code}")
            } else {
                known.to_owned()
            }
        } else {
            status
                .strip_prefix(&format!("{status_code} "))
                .unwrap_or(status)
                .to_owned()
        };
        let mut lines =
            vec![format!("HTTP/{major}.{minor} {status_code:03} {text}\r\n").into_bytes()];
        let (synthetic, sent_cl) = synthetic_lines(headers, transfer, method, close);
        lines.extend(synthetic);
        lines.extend(sorted_header_lines(
            headers,
            &["Content-Length", "Transfer-Encoding", "Trailer"],
        ));
        if transfer.content_length == 0
            && !transfer.chunked
            && !sent_cl
            && body_allowed_for_status(status_code)
        {
            lines.push(b"Content-Length: 0\r\n".to_vec());
        }
        lines.push(b"\r\n".to_vec());
        lines
    }

    /// Go `Request.Write` header lines: request line (always
    /// HTTP/1.1), Host, User-Agent when non-empty, synthetic
    /// lines, then sorted headers.
    pub fn request_header_lines(
        method: &str,
        request_uri: &str,
        host: &str,
        headers: &HeaderMap,
        transfer: &Transfer,
    ) -> Vec<Vec<u8>> {
        let mut lines = vec![format!("{method} {request_uri} HTTP/1.1\r\n").into_bytes()];
        if !host.is_empty() {
            lines.push(format!("Host: {host}\r\n").into_bytes());
        }
        if let Some(user_agent) = header_get(headers, "User-Agent")
            && !user_agent.is_empty()
        {
            lines.push(format!("User-Agent: {user_agent}\r\n").into_bytes());
        }
        let (synthetic, sent_cl) = synthetic_lines(headers, transfer, method, false);
        lines.extend(synthetic);
        lines.extend(sorted_header_lines(
            headers,
            &[
                "Host",
                "User-Agent",
                "Content-Length",
                "Transfer-Encoding",
                "Trailer",
            ],
        ));
        if transfer.content_length == 0
            && !transfer.chunked
            && !sent_cl
            && matches!(method, "POST" | "PUT" | "PATCH")
        {
            lines.push(b"Content-Length: 0\r\n".to_vec());
        }
        lines.push(b"\r\n".to_vec());
        lines
    }

    pub async fn write_lines<W: AsyncWrite + Unpin>(
        writer: &mut W,
        lines: &[Vec<u8>],
    ) -> io::Result<()> {
        for line in lines {
            writer.write_all(line).await?;
        }
        writer.flush().await
    }

    /// Parsed client request (Go `http.Request` subset).
    #[derive(Debug, Clone)]
    pub struct Request {
        pub method: String,
        pub scheme: String,
        pub url_host: String,
        pub url_path: String,
        pub url_string: String,
        pub request_uri: String,
        /// Go `Request.Host`: URL host, else Host header.
        pub host: String,
        pub headers: HeaderMap,
        pub transfer: Transfer,
    }

    fn parse_request_target(
        method: &str,
        target: &str,
    ) -> Result<(String, String, String, String, String), String> {
        let bytes = target.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = target.get(i + 1..i + 3).unwrap_or("");
                if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "parse {}: invalid URL escape {}",
                        go_quote(target),
                        go_quote(&target[i..(i + 3).min(target.len())])
                    ));
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        if method == "CONNECT" && !target.starts_with('/') {
            return Ok((
                String::new(),
                target.to_owned(),
                String::new(),
                format!("//{target}"),
                target.to_owned(),
            ));
        }
        if let Some(scheme_end) = target.find("://") {
            let scheme = &target[..scheme_end];
            let valid_scheme = !scheme.is_empty()
                && scheme.as_bytes()[0].is_ascii_alphabetic()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
            if valid_scheme {
                let rest = &target[scheme_end + 3..];
                let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let authority = &rest[..authority_end];
                let host = match authority.rfind('@') {
                    Some(at) => &authority[at + 1..],
                    None => authority,
                };
                let tail = &rest[authority_end..];
                let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
                let request_uri = if tail.is_empty() {
                    "/".to_owned()
                } else if tail.starts_with('?') || tail.starts_with('#') {
                    format!("/{tail}")
                } else {
                    tail.to_owned()
                };
                return Ok((
                    scheme.to_lowercase(),
                    host.to_owned(),
                    tail[..path_end].to_owned(),
                    target.to_owned(),
                    request_uri,
                ));
            }
        }
        if target == "*" {
            return Ok((
                String::new(),
                String::new(),
                "*".to_owned(),
                "*".to_owned(),
                "*".to_owned(),
            ));
        }
        if target.starts_with('/') {
            let path_end = target.find(['?', '#']).unwrap_or(target.len());
            return Ok((
                String::new(),
                String::new(),
                target[..path_end].to_owned(),
                target.to_owned(),
                target.to_owned(),
            ));
        }
        Err(format!(
            "parse {}: invalid URI for request",
            go_quote(target)
        ))
    }

    /// Go `http.ReadRequest`. A clean EOF before any byte is
    /// `"EOF"` (the health-check case).
    pub async fn read_request<R: AsyncRead + Unpin>(
        reader: &mut BufferedReader<R>,
    ) -> Result<Request, String> {
        let (line, eof) = reader.read_line().await?;
        if eof {
            return Err("unexpected EOF".to_owned());
        }
        let line = lossy(&line);
        let mut parts = line.splitn(3, ' ');
        let (Some(method), Some(target), Some(proto)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("malformed HTTP request {}", go_quote(&line)));
        };
        if method.is_empty() || target.is_empty() || proto.is_empty() || proto.contains(' ') {
            return Err(format!("malformed HTTP request {}", go_quote(&line)));
        }
        if !valid_method(method) {
            return Err(format!("invalid method {}", go_quote(method)));
        }
        let Some((proto_major, proto_minor)) = parse_http_version(proto) else {
            return Err(format!("malformed HTTP version {}", go_quote(proto)));
        };
        let (scheme, url_host, url_path, url_string, request_uri) =
            parse_request_target(method, target)?;
        let mut headers = read_mime_header(reader).await?;
        if header_values(&headers, "Host").is_some_and(|values| values.len() > 1) {
            return Err("too many Host headers".to_owned());
        }
        let host = if !url_host.is_empty() {
            url_host.clone()
        } else {
            header_get(&headers, "Host").unwrap_or("").to_owned()
        };
        header_del(&mut headers, "Host");
        fix_pragma_cache_control(&mut headers);
        let transfer = read_transfer(&mut headers, proto_major, proto_minor, false, method, 200)?;
        Ok(Request {
            method: method.to_owned(),
            scheme,
            url_host,
            url_path,
            url_string,
            request_uri,
            host,
            headers,
            transfer,
        })
    }

    /// Parsed origin response (Go `http.Response` subset).
    #[derive(Debug, Clone)]
    pub struct Response {
        pub proto_major: u8,
        pub proto_minor: u8,
        pub status_code: u16,
        /// Go `Response.Status`, e.g. "200 OK".
        pub status: String,
        pub headers: HeaderMap,
        pub transfer: Transfer,
    }

    pub fn status_text(code: u16) -> &'static str {
        match code {
            100 => "Continue",
            101 => "Switching Protocols",
            102 => "Processing",
            103 => "Early Hints",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            203 => "Non-Authoritative Information",
            204 => "No Content",
            205 => "Reset Content",
            206 => "Partial Content",
            207 => "Multi-Status",
            208 => "Already Reported",
            226 => "IM Used",
            300 => "Multiple Choices",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            305 => "Use Proxy",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            402 => "Payment Required",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            407 => "Proxy Authentication Required",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            412 => "Precondition Failed",
            413 => "Request Entity Too Large",
            414 => "Request URI Too Long",
            415 => "Unsupported Media Type",
            416 => "Requested Range Not Satisfiable",
            417 => "Expectation Failed",
            418 => "I'm a teapot",
            421 => "Misdirected Request",
            422 => "Unprocessable Entity",
            423 => "Locked",
            424 => "Failed Dependency",
            425 => "Too Early",
            426 => "Upgrade Required",
            428 => "Precondition Required",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            451 => "Unavailable For Legal Reasons",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            505 => "HTTP Version Not Supported",
            507 => "Insufficient Storage",
            511 => "Network Authentication Required",
            _ => "",
        }
    }

    /// Go `readResponseAndHandle100Continue` + `http.ReadResponse`:
    /// a leading 1xx header block (detected by peeking the status
    /// token) is forwarded raw to the client, capped at 1024
    /// bytes; only the first 1xx gets this treatment.
    pub async fn read_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        reader: &mut BufferedReader<R>,
        method: &str,
        client: &mut W,
        local: Option<std::net::SocketAddr>,
        remote: std::net::SocketAddr,
    ) -> Result<Response, String> {
        // Go: Peek(12) waits for the status prefix, then
        // Peek(min(56, Buffered)) never blocks for more.
        let _ = reader.peek(12).await;
        let peeked = reader.buffered()[..reader.buffered().len().min(56)].to_vec();
        if !peeked.is_empty() {
            let text = lossy(&peeked);
            let first_line = text.split("\r\n").next().unwrap_or("");
            let status = first_line
                .split_once(' ')
                .map(|(_, rest)| rest)
                .unwrap_or("");
            if status.starts_with('1') {
                let mut raw: Vec<u8> = Vec::new();
                loop {
                    let mut chunk = Vec::new();
                    loop {
                        if let Some(idx) = reader.buffered().iter().position(|b| *b == b'\n') {
                            chunk.extend_from_slice(&reader.buffered()[..=idx]);
                            reader.consume(idx + 1);
                            break;
                        }
                        if reader.eof {
                            return Err(
                                "proxy/http: failed to read http 1xx response > EOF".to_owned()
                            );
                        }
                        reader.fill_more().await.map_err(|error| {
                            format!(
                                "proxy/http: failed to read http 1xx response > {}",
                                io_error_string(&error)
                            )
                        })?;
                    }
                    raw.extend_from_slice(&chunk);
                    if raw.len() >= 4 && &raw[raw.len() - 4..] == b"\r\n\r\n" {
                        break;
                    }
                    if raw.len() > 1024 {
                        return Err("proxy/http: too big http 1xx response".to_owned());
                    }
                }
                client
                    .write_all(&raw)
                    .await
                    .map_err(|error| write_error_string(&error, local, remote))?;
                client
                    .flush()
                    .await
                    .map_err(|error| write_error_string(&error, local, remote))?;
            }
        }

        let (line, eof) = match reader.read_line().await {
            Ok(pair) => pair,
            Err(error) if error == "EOF" => return Err("unexpected EOF".to_owned()),
            Err(error) => return Err(error),
        };
        if eof {
            return Err("unexpected EOF".to_owned());
        }
        let line = lossy(&line);
        let Some((proto, status)) = line.split_once(' ') else {
            return Err(format!("malformed HTTP response {}", go_quote(&line)));
        };
        let status = status.trim_start_matches(' ');
        let code_text = status.split(' ').next().unwrap_or("");
        let code: i64 = if code_text.len() == 3 {
            code_text.parse().unwrap_or(-1)
        } else {
            -1
        };
        if code < 0 {
            return Err(format!(
                "malformed HTTP status code {}",
                go_quote(code_text)
            ));
        }
        let Some((proto_major, proto_minor)) = parse_http_version(proto) else {
            return Err(format!("malformed HTTP version {}", go_quote(proto)));
        };
        let status_code = code as u16;
        let mut headers = read_mime_header(reader).await?;
        fix_pragma_cache_control(&mut headers);
        let transfer = read_transfer(
            &mut headers,
            proto_major,
            proto_minor,
            true,
            method,
            status_code,
        )?;
        Ok(Response {
            proto_major,
            proto_minor,
            status_code,
            status: status.to_owned(),
            headers,
            transfer,
        })
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BodyKind {
        None,
        Length(i64),
        Chunked,
        /// 204/304/1xx with chunked TE: only the final 0 chunk.
        ChunkedEmpty,
        CloseDelimited,
    }

    pub fn response_body_kind(method: &str, response: &Response) -> BodyKind {
        if method.eq_ignore_ascii_case("HEAD") {
            return BodyKind::None;
        }
        if (100..200).contains(&response.status_code)
            || response.status_code == 204
            || response.status_code == 304
        {
            return if response.transfer.chunked {
                BodyKind::ChunkedEmpty
            } else {
                BodyKind::None
            };
        }
        if response.transfer.chunked {
            BodyKind::Chunked
        } else if response.transfer.content_length >= 0 {
            BodyKind::Length(response.transfer.content_length)
        } else {
            BodyKind::CloseDelimited
        }
    }

    pub fn request_body_kind(transfer: &Transfer) -> BodyKind {
        if transfer.chunked {
            BodyKind::Chunked
        } else if transfer.content_length > 0 {
            BodyKind::Length(transfer.content_length)
        } else {
            BodyKind::None
        }
    }

    #[derive(Debug)]
    pub enum BodyError {
        Read(String),
        Write(io::Error),
    }

    /// Copy a message body with Go framing. Read errors are Go's
    /// strings (`unexpected EOF`, `invalid byte in chunk
    /// length`, trailer MIME errors); write errors carry the raw
    /// io error for the caller to frame.
    pub async fn copy_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        reader: &mut BufferedReader<R>,
        writer: &mut W,
        kind: BodyKind,
        trailer_keys: &[String],
    ) -> Result<(), BodyError> {
        match kind {
            BodyKind::None => Ok(()),
            BodyKind::ChunkedEmpty => {
                writer
                    .write_all(b"0\r\n\r\n")
                    .await
                    .map_err(BodyError::Write)?;
                writer.flush().await.map_err(BodyError::Write)
            }
            BodyKind::Length(total) => {
                let mut remaining = total.max(0) as u64;
                let mut buffer = vec![0u8; 32 * 1024];
                while remaining > 0 {
                    let want = (buffer.len() as u64).min(remaining) as usize;
                    let n = reader
                        .read_some(&mut buffer[..want])
                        .await
                        .map_err(|error| BodyError::Read(io_error_string(&error)))?;
                    if n == 0 {
                        return Err(BodyError::Read("unexpected EOF".to_owned()));
                    }
                    writer
                        .write_all(&buffer[..n])
                        .await
                        .map_err(BodyError::Write)?;
                    remaining -= n as u64;
                }
                writer.flush().await.map_err(BodyError::Write)
            }
            BodyKind::CloseDelimited => {
                let mut buffer = vec![0u8; 32 * 1024];
                loop {
                    let n = reader
                        .read_some(&mut buffer)
                        .await
                        .map_err(|error| BodyError::Read(io_error_string(&error)))?;
                    if n == 0 {
                        break;
                    }
                    writer
                        .write_all(&buffer[..n])
                        .await
                        .map_err(BodyError::Write)?;
                }
                writer.flush().await.map_err(BodyError::Write)
            }
            BodyKind::Chunked => copy_chunked(reader, writer, trailer_keys).await,
        }
    }

    async fn copy_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        reader: &mut BufferedReader<R>,
        writer: &mut W,
        trailer_keys: &[String],
    ) -> Result<(), BodyError> {
        // Go copies through a 32 KiB buffer over the dechunking
        // reader, so already-available decoded bytes coalesce
        // into one output chunk; a trickling origin still gets
        // its available bytes flushed at each chunk boundary.
        let mut pending: Vec<u8> = Vec::new();
        async fn flush_pending<W: AsyncWrite + Unpin>(
            writer: &mut W,
            pending: &mut Vec<u8>,
        ) -> Result<(), BodyError> {
            if pending.is_empty() {
                return Ok(());
            }
            writer
                .write_all(format!("{:x}\r\n", pending.len()).as_bytes())
                .await
                .map_err(BodyError::Write)?;
            writer.write_all(pending).await.map_err(BodyError::Write)?;
            writer.write_all(b"\r\n").await.map_err(BodyError::Write)?;
            pending.clear();
            Ok(())
        }
        loop {
            let (line, eof) = match reader.read_line().await {
                Ok(pair) => pair,
                Err(error) if error == "EOF" => {
                    return Err(BodyError::Read("unexpected EOF".to_owned()));
                }
                Err(error) => return Err(BodyError::Read(error)),
            };
            if eof {
                return Err(BodyError::Read("unexpected EOF".to_owned()));
            }
            let line = lossy(&line);
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| BodyError::Read("invalid byte in chunk length".to_owned()))?;
            if size == 0 {
                let trailers = read_mime_header(reader).await.map_err(BodyError::Read)?;
                flush_pending(writer, &mut pending).await?;
                writer.write_all(b"0\r\n").await.map_err(BodyError::Write)?;
                // Go merges every received trailer into the
                // Trailer map, declared or not.
                let _ = trailer_keys;
                let mut entries: Vec<(&String, &Vec<String>)> = trailers
                    .iter()
                    .map(|(name, values)| (name, values))
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                for (name, values) in entries {
                    for value in values {
                        writer
                            .write_all(format!("{name}: {value}\r\n").as_bytes())
                            .await
                            .map_err(BodyError::Write)?;
                    }
                }
                writer.write_all(b"\r\n").await.map_err(BodyError::Write)?;
                return writer.flush().await.map_err(BodyError::Write);
            }
            let mut remaining = size;
            let mut buffer = vec![0u8; 32 * 1024];
            while remaining > 0 {
                let want = (buffer.len() as u64).min(remaining) as usize;
                let n = match reader.read_some(&mut buffer[..want]).await {
                    Ok(0) => {
                        // Go flushes the partial chunk before failing.
                        let _ = flush_pending(writer, &mut pending).await;
                        let _ = writer.flush().await;
                        return Err(BodyError::Read("unexpected EOF".to_owned()));
                    }
                    Ok(n) => n,
                    Err(error) => {
                        return Err(BodyError::Read(io_error_string(&error)));
                    }
                };
                pending.extend_from_slice(&buffer[..n]);
                remaining -= n as u64;
                if pending.len() >= 32 * 1024 {
                    flush_pending(writer, &mut pending).await?;
                }
            }
            let (line, eof) = match reader.read_line().await {
                Ok(pair) => pair,
                Err(error) if error == "EOF" => {
                    return Err(BodyError::Read("unexpected EOF".to_owned()));
                }
                Err(error) => return Err(BodyError::Read(error)),
            };
            if eof || !line.is_empty() {
                return Err(BodyError::Read(
                    "http: chunk data not followed by CRLF".to_owned(),
                ));
            }
            if reader.buffered().is_empty() {
                flush_pending(writer, &mut pending).await?;
                writer.flush().await.map_err(BodyError::Write)?;
            }
        }
    }

    /// Synthetic 503/400 exactly as Go writes it.
    pub fn synthetic_response_lines(status_code: u16) -> Vec<Vec<u8>> {
        let mut headers: HeaderMap = Vec::new();
        header_set(&mut headers, "Connection", "close");
        header_set(&mut headers, "Proxy-Connection", "close");
        let transfer = Transfer {
            content_length: 0,
            chunked: false,
            trailer_keys: Vec::new(),
        };
        response_header_lines(
            1,
            1,
            status_code,
            status_text(status_code),
            &headers,
            &transfer,
            "",
            true,
        )
    }
}
