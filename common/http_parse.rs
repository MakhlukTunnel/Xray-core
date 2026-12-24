//! Direct HTTP/1 request/response head parser replacing `httparse`,
//! with the same surface and strictness the call sites rely on:
//! token method/path, HTTP/1.0 or 1.1 only, header names as tokens,
//! values trimmed of surrounding spaces/tabs, obs-text allowed,
//! leading empty lines skipped, Partial for incomplete input.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<T> {
    Complete(T),
    Partial,
}

impl<T> Status<T> {
    pub fn is_complete(&self) -> bool {
        matches!(self, Status::Complete(_))
    }

    pub fn is_partial(&self) -> bool {
        matches!(self, Status::Partial)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    HeaderName,
    HeaderValue,
    NewLine,
    Status,
    Token,
    TooManyHeaders,
    Version,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::HeaderName => "invalid header name",
            Error::HeaderValue => "invalid header value",
            Error::NewLine => "invalid new line",
            Error::Status => "invalid response status",
            Error::Token => "invalid token",
            Error::TooManyHeaders => "too many headers",
            Error::Version => "invalid HTTP version",
        };
        write!(f, "{text}")
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

pub const EMPTY_HEADER: Header<'static> = Header {
    name: "",
    value: b"",
};

#[derive(Debug)]
pub struct Request<'a, 'b> {
    pub method: Option<&'a str>,
    pub path: Option<&'a str>,
    pub version: Option<u8>,
    pub headers: &'b mut [Header<'a>],
}

#[derive(Debug)]
pub struct Response<'a, 'b> {
    pub version: Option<u8>,
    pub code: Option<u16>,
    pub reason: Option<&'a str>,
    pub headers: &'b mut [Header<'a>],
}

type ParseResult = Result<Status<usize>, Error>;

fn is_token_byte(byte: u8) -> bool {
    matches!(byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}

/// Cursor over the input; `None` from a read means the input ended
/// where more bytes could still make it valid (Partial), unless the
/// bytes present are already definitively invalid.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_empty_lines(&mut self) {
        loop {
            match self.data[self.pos..] {
                [b'\r', b'\n', ..] => self.pos += 2,
                [b'\n', ..] => self.pos += 1,
                _ => return,
            }
        }
    }

    /// Read until `byte`; returns the slice before it, consuming it.
    /// Err(Partial) is signalled by Ok(None).
    fn read_until(&mut self, byte: u8) -> Option<&'a [u8]> {
        let start = self.pos;
        while let Some(current) = self.peek() {
            if current == byte {
                let slice = &self.data[start..self.pos];
                self.pos += 1;
                return Some(slice);
            }
            self.pos += 1;
        }
        self.pos = start;
        None
    }

    /// Consume one line ending: CRLF or bare LF. A bare CR followed by
    /// anything else is invalid; CR at end of input is Partial.
    fn read_newline(&mut self) -> Result<Option<()>, Error> {
        match self.peek() {
            None => Ok(None),
            Some(b'\n') => {
                self.pos += 1;
                Ok(Some(()))
            }
            Some(b'\r') => match self.data.get(self.pos + 1) {
                None => Ok(None),
                Some(b'\n') => {
                    self.pos += 2;
                    Ok(Some(()))
                }
                Some(_) => Err(Error::NewLine),
            },
            Some(_) => Err(Error::NewLine),
        }
    }

    fn read_version(&mut self) -> Result<Option<u8>, Error> {
        // "HTTP/1.0" or "HTTP/1.1" only, as in httparse.
        let rest = &self.data[self.pos..];
        for (text, version) in [(b"HTTP/1.0".as_slice(), 0u8), (b"HTTP/1.1".as_slice(), 1u8)] {
            if rest.starts_with(text) {
                self.pos += text.len();
                return Ok(Some(version));
            }
            if text.starts_with(rest) {
                return Ok(None);
            }
        }
        Err(Error::Version)
    }

    fn read_headers(&mut self, headers: &mut [Header<'a>]) -> Result<Option<usize>, Error> {
        let mut count = 0;
        loop {
            match self.peek() {
                None => return Ok(None),
                Some(b'\r' | b'\n') => {
                    if self.read_newline()?.is_none() {
                        return Ok(None);
                    }
                    return Ok(Some(count));
                }
                Some(_) => {}
            }
            if count >= headers.len() {
                return Err(Error::TooManyHeaders);
            }
            // Header name: token bytes up to ':'.
            let name_start = self.pos;
            loop {
                match self.peek() {
                    None => return Ok(None),
                    Some(b':') => break,
                    Some(byte) if is_token_byte(byte) => self.pos += 1,
                    Some(_) => return Err(Error::HeaderName),
                }
            }
            if self.pos == name_start {
                return Err(Error::HeaderName);
            }
            let name = std::str::from_utf8(&self.data[name_start..self.pos])
                .map_err(|_| Error::HeaderName)?;
            self.pos += 1; // ':'
            // Value: skip leading spaces/tabs, then read to end of
            // line; trailing spaces/tabs are trimmed.
            while matches!(self.peek(), Some(b' ' | b'\t')) {
                self.pos += 1;
            }
            let value_start = self.pos;
            let value_end;
            loop {
                match self.peek() {
                    None => return Ok(None),
                    Some(b'\n') => {
                        value_end = self.pos;
                        self.pos += 1;
                        break;
                    }
                    Some(b'\r') => match self.data.get(self.pos + 1) {
                        None => return Ok(None),
                        Some(b'\n') => {
                            value_end = self.pos;
                            self.pos += 2;
                            break;
                        }
                        Some(_) => return Err(Error::HeaderValue),
                    },
                    Some(byte)
                        if byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80 =>
                    {
                        self.pos += 1;
                    }
                    Some(_) => return Err(Error::HeaderValue),
                }
            }
            let mut value = &self.data[value_start..value_end];
            while matches!(value.last(), Some(b' ' | b'\t')) {
                value = &value[..value.len() - 1];
            }
            headers[count] = Header { name, value };
            count += 1;
        }
    }
}

impl<'a, 'b> Request<'a, 'b> {
    pub fn new(headers: &'b mut [Header<'a>]) -> Self {
        Self {
            method: None,
            path: None,
            version: None,
            headers,
        }
    }

    pub fn parse(&mut self, data: &'a [u8]) -> ParseResult {
        let mut cursor = Cursor { data, pos: 0 };
        cursor.skip_empty_lines();
        // Method: token up to the single separating space.
        let Some(method) = cursor.read_until(b' ') else {
            // An invalid byte before any space is a token error even
            // when the input is also incomplete.
            if data[cursor.pos..].iter().any(|&byte| !is_token_byte(byte)) {
                return Err(Error::Token);
            }
            return Ok(Status::Partial);
        };
        if method.is_empty() || !method.iter().all(|&byte| is_token_byte(byte)) {
            return Err(Error::Token);
        }
        self.method = Some(std::str::from_utf8(method).map_err(|_| Error::Token)?);
        // Path: non-space, non-control bytes up to the next space.
        let Some(path) = cursor.read_until(b' ') else {
            if data[cursor.pos..]
                .iter()
                .any(|&byte| byte <= b' ' || byte == 0x7f)
            {
                return Err(Error::Token);
            }
            return Ok(Status::Partial);
        };
        if path.is_empty() || path.iter().any(|&byte| byte <= b' ' || byte == 0x7f) {
            return Err(Error::Token);
        }
        self.path = Some(std::str::from_utf8(path).map_err(|_| Error::Token)?);
        let Some(version) = cursor.read_version()? else {
            return Ok(Status::Partial);
        };
        self.version = Some(version);
        if cursor.read_newline()?.is_none() {
            return Ok(Status::Partial);
        }
        let Some(count) = cursor.read_headers(self.headers)? else {
            return Ok(Status::Partial);
        };
        // Shrink to the parsed headers by splitting the slice.
        let headers = std::mem::take(&mut self.headers);
        self.headers = &mut headers[..count];
        Ok(Status::Complete(cursor.pos))
    }
}

impl<'a, 'b> Response<'a, 'b> {
    pub fn new(headers: &'b mut [Header<'a>]) -> Self {
        Self {
            version: None,
            code: None,
            reason: None,
            headers,
        }
    }

    pub fn parse(&mut self, data: &'a [u8]) -> ParseResult {
        let mut cursor = Cursor { data, pos: 0 };
        cursor.skip_empty_lines();
        let Some(version) = cursor.read_version()? else {
            return Ok(Status::Partial);
        };
        self.version = Some(version);
        // Single space, then exactly three digits.
        match cursor.peek() {
            None => return Ok(Status::Partial),
            Some(b' ') => cursor.pos += 1,
            Some(_) => return Err(Error::Status),
        }
        let digits = &data[cursor.pos..];
        if digits.len() < 3 {
            if digits.iter().all(|byte| byte.is_ascii_digit()) {
                return Ok(Status::Partial);
            }
            return Err(Error::Status);
        }
        if !digits[..3].iter().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Status);
        }
        self.code = Some(
            digits[..3]
                .iter()
                .fold(0u16, |acc, &byte| acc * 10 + u16::from(byte - b'0')),
        );
        cursor.pos += 3;
        // Reason: either end of line directly, or a space and text.
        match cursor.peek() {
            None => return Ok(Status::Partial),
            Some(b'\r' | b'\n') => {
                self.reason = Some("");
            }
            Some(b' ') => {
                cursor.pos += 1;
                let start = cursor.pos;
                loop {
                    match cursor.peek() {
                        None => return Ok(Status::Partial),
                        Some(b'\n') => break,
                        Some(b'\r') => match data.get(cursor.pos + 1) {
                            None => return Ok(Status::Partial),
                            Some(b'\n') => break,
                            Some(_) => return Err(Error::Status),
                        },
                        Some(byte)
                            if byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80 =>
                        {
                            cursor.pos += 1;
                        }
                        Some(_) => return Err(Error::Status),
                    }
                }
                self.reason =
                    Some(std::str::from_utf8(&data[start..cursor.pos]).map_err(|_| Error::Status)?);
            }
            Some(_) => return Err(Error::Status),
        }
        if cursor.read_newline()?.is_none() {
            return Ok(Status::Partial);
        }
        let Some(count) = cursor.read_headers(self.headers)? else {
            return Ok(Status::Partial);
        };
        let headers = std::mem::take(&mut self.headers);
        self.headers = &mut headers[..count];
        Ok(Status::Complete(cursor.pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response() {
        let mut headers = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut headers);
        let data = b"GET /x HTTP/1.1\r\nHost: a\r\nX:  v  \r\n\r\nBODY";
        assert_eq!(req.parse(data).unwrap(), Status::Complete(37));
        assert_eq!(req.method, Some("GET"));
        assert_eq!(req.path, Some("/x"));
        assert_eq!(req.version, Some(1));
        assert_eq!(req.headers.len(), 2);
        assert_eq!(req.headers[1].value, b"v");

        let mut headers = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut headers);
        assert_eq!(
            req.parse(b"GET / HTTP/1.1\nHost: a\n\n").unwrap(),
            Status::Complete(24)
        );

        let mut headers = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut headers);
        assert_eq!(
            req.parse(b"GET / HTTP/1.1\r\nHost: a").unwrap(),
            Status::Partial
        );
        let mut headers = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut headers);
        assert!(req.parse(b"GET / HTTP/2.0\r\n\r\n").is_err());
        let mut headers = [EMPTY_HEADER; 1];
        let mut req = Request::new(&mut headers);
        assert_eq!(
            req.parse(b"GET / HTTP/1.1\r\nX: 1\r\nY: 2\r\n\r\n"),
            Err(Error::TooManyHeaders)
        );

        let mut headers = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut headers);
        assert_eq!(
            resp.parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                .unwrap(),
            Status::Complete(38)
        );
        assert_eq!(resp.code, Some(200));
        assert_eq!(resp.reason, Some("OK"));
        let mut headers = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut headers);
        assert!(resp.parse(b"HTTP/1.1 20X OK\r\n\r\n").is_err());
    }
}
