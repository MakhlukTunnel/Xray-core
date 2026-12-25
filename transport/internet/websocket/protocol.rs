//! RFC 6455 framing and client handshake construction, implemented in-tree.
//!
//! The observable contract matches the tungstenite configuration this
//! replaces (`WebSocketConfig::default()`): a 16 MiB frame limit, a 64 MiB
//! reassembled-message limit, fragmented text/binary messages delivered only
//! when complete (text validated as UTF-8 across fragment boundaries),
//! control frames interleaved inside a fragmented message, client frames
//! masked with a fresh random mask, server frames unmasked, and the peer's
//! masking rule enforced per role. Non-minimal length encodings are accepted
//! on receipt, as tungstenite accepted them; frames we send always use the
//! minimal encoding.

use crate::common::base64::Engine;
use crate::common::crypto::hash::Sha1;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const MAX_FRAME_SIZE: u64 = 16 << 20;
pub(crate) const MAX_MESSAGE_SIZE: usize = 64 << 20;
const MAX_CONTROL_PAYLOAD: u64 = 125;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CloseFrame {
    pub code: u16,
    pub reason: String,
}

impl CloseFrame {
    /// Tungstenite `CloseCode::is_allowed`: codes that may be echoed back in
    /// a close reply. Anything else is answered with 1002 instead.
    pub(crate) fn code_is_allowed(code: u16) -> bool {
        matches!(code, 1000..=1014 if !matches!(code, 1004..=1006)) || (3000..=4999).contains(&code)
    }

    pub(crate) fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(2 + self.reason.len());
        payload.extend_from_slice(&self.code.to_be_bytes());
        payload.extend_from_slice(self.reason.as_bytes());
        payload
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<CloseFrame>),
}

impl Message {
    #[cfg(test)]
    pub(crate) fn opcode(&self) -> u8 {
        match self {
            Message::Text(_) => 1,
            Message::Binary(_) => 2,
            Message::Close(_) => 8,
            Message::Ping(_) => 9,
            Message::Pong(_) => 10,
        }
    }

    #[cfg(test)]
    pub(crate) fn payload(&self) -> Vec<u8> {
        match self {
            Message::Text(text) => text.as_bytes().to_vec(),
            Message::Binary(data) | Message::Ping(data) | Message::Pong(data) => data.clone(),
            Message::Close(frame) => frame.as_ref().map_or_else(Vec::new, CloseFrame::payload),
        }
    }

    #[cfg(test)]
    pub(crate) fn into_data(self) -> Vec<u8> {
        match self {
            Message::Text(text) => text.into_bytes(),
            Message::Binary(data) | Message::Ping(data) | Message::Pong(data) => data,
            Message::Close(frame) => frame.map_or_else(Vec::new, |f| f.reason.into_bytes()),
        }
    }
}

/// Encode into a caller-owned buffer (cleared first) so the writer
/// task reuses one allocation per connection.
pub(crate) fn encode_frame_into(role: Role, opcode: u8, payload: &[u8], frame: &mut Vec<u8>) {
    let mask = match role {
        Role::Client => Some(rand::random::<[u8; 4]>()),
        Role::Server => None,
    };
    encode_frame_with_mask_into(opcode, payload, mask, frame);
}

fn encode_frame_with_mask_into(
    opcode: u8,
    payload: &[u8],
    mask: Option<[u8; 4]>,
    frame: &mut Vec<u8>,
) {
    frame.clear();
    frame.reserve(payload.len() + 14);
    frame.push(0x80 | opcode);
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        len @ 0..=125 => frame.push(mask_bit | len as u8),
        len @ 126..=65535 => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    match mask {
        Some(mask) => {
            frame.extend_from_slice(&mask);
            let start = frame.len();
            frame.extend_from_slice(payload);
            apply_mask(&mut frame[start..], mask);
        }
        None => frame.extend_from_slice(payload),
    }
}

#[derive(Debug)]
pub(crate) enum ReadError {
    Io(io::Error),
    Protocol(&'static str),
    /// Frame or message exceeded the size limit (tungstenite CapacityError).
    TooLong {
        size: u64,
        max_size: u64,
    },
    Utf8,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(error) => write!(f, "IO error: {error}"),
            ReadError::Protocol(reason) => write!(f, "WebSocket protocol error: {reason}"),
            ReadError::TooLong { size, max_size } => {
                write!(
                    f,
                    "Space limit exceeded: Message too long: {size} > {max_size}"
                )
            }
            ReadError::Utf8 => write!(f, "UTF-8 encoding error"),
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        ReadError::Io(error)
    }
}

struct Incomplete {
    text: bool,
    data: Vec<u8>,
    /// Bytes of `data` already validated as UTF-8 (text only); the tail past
    /// this offset is a truncated multi-byte sequence awaiting continuation.
    validated: usize,
}

impl Incomplete {
    fn extend(&mut self, payload: &[u8]) -> Result<(), ReadError> {
        if payload.len() > MAX_MESSAGE_SIZE - self.data.len() {
            return Err(ReadError::TooLong {
                size: (self.data.len() + payload.len()) as u64,
                max_size: MAX_MESSAGE_SIZE as u64,
            });
        }
        self.data.extend_from_slice(payload);
        if self.text {
            match std::str::from_utf8(&self.data[self.validated..]) {
                Ok(_) => self.validated = self.data.len(),
                Err(error) if error.error_len().is_none() => {
                    self.validated += error.valid_up_to();
                }
                Err(_) => return Err(ReadError::Utf8),
            }
        }
        Ok(())
    }

    fn complete(self) -> Result<Message, ReadError> {
        if self.text {
            if self.validated != self.data.len() {
                return Err(ReadError::Utf8);
            }
            // Validated incrementally above.
            Ok(Message::Text(
                String::from_utf8(self.data).map_err(|_| ReadError::Utf8)?,
            ))
        } else {
            Ok(Message::Binary(self.data))
        }
    }
}

/// Stateful message decoder for one connection.
pub(crate) struct Decoder {
    role: Role,
    incomplete: Option<Incomplete>,
}

impl Decoder {
    pub(crate) fn new(role: Role) -> Self {
        Self {
            role,
            incomplete: None,
        }
    }

    /// Read the next complete message. `Ok(None)` is a clean or truncated
    /// EOF: tungstenite reported both as connection-closed rather than a
    /// framing error, and the bridge ends the byte stream either way.
    /// Ping/pong/close are returned to the caller, which owns the close
    /// state machine and the pong/close replies.
    pub(crate) async fn next_message<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Message>, ReadError> {
        loop {
            let Some(frame) = self.read_frame(reader).await? else {
                return Ok(None);
            };
            if let Some(message) = self.process(frame)? {
                return Ok(Some(message));
            }
        }
    }

    async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<RawFrame>, ReadError> {
        let mut head = [0u8; 2];
        if !read_exact_or_eof(reader, &mut head).await? {
            return Ok(None);
        }
        let fin = head[0] & 0x80 != 0;
        let rsv = head[0] & 0x70;
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let length = match head[1] & 0x7f {
            126 => {
                let mut extended = [0u8; 2];
                if !read_exact_or_eof(reader, &mut extended).await? {
                    return Ok(None);
                }
                u16::from_be_bytes(extended) as u64
            }
            127 => {
                let mut extended = [0u8; 8];
                if !read_exact_or_eof(reader, &mut extended).await? {
                    return Ok(None);
                }
                u64::from_be_bytes(extended)
            }
            short => short as u64,
        };
        let mask = if masked {
            let mut mask = [0u8; 4];
            if !read_exact_or_eof(reader, &mut mask).await? {
                return Ok(None);
            }
            Some(mask)
        } else {
            None
        };
        // Tungstenite rejects reserved opcodes at header parse, before the
        // payload is consumed, and enforces the frame limit before reading
        // the payload. Both orderings are preserved here.
        if matches!(opcode, 3..=7 | 11..=15) {
            return Err(ReadError::Protocol("Encountered invalid opcode"));
        }
        if length > MAX_FRAME_SIZE {
            return Err(ReadError::TooLong {
                size: length,
                max_size: MAX_FRAME_SIZE,
            });
        }
        let mut payload = vec![0u8; length as usize];
        if !read_exact_or_eof(reader, &mut payload).await? {
            return Ok(None);
        }
        Ok(Some(RawFrame {
            fin,
            rsv,
            opcode,
            mask,
            payload,
        }))
    }

    fn process(&mut self, frame: RawFrame) -> Result<Option<Message>, ReadError> {
        // RSV and masking are checked only after the whole frame arrived,
        // in this order, matching tungstenite.
        if frame.rsv != 0 {
            return Err(ReadError::Protocol("Reserved bits are non-zero"));
        }
        let mut payload = frame.payload;
        match self.role {
            Role::Server => match frame.mask {
                Some(mask) => apply_mask(&mut payload, mask),
                None => {
                    return Err(ReadError::Protocol(
                        "Received an unmasked frame from client",
                    ));
                }
            },
            Role::Client => {
                if frame.mask.is_some() {
                    return Err(ReadError::Protocol("Received a masked frame from server"));
                }
            }
        }
        match frame.opcode {
            8..=10 => {
                if !frame.fin {
                    return Err(ReadError::Protocol("Fragmented control frame"));
                }
                if payload.len() as u64 > MAX_CONTROL_PAYLOAD {
                    return Err(ReadError::Protocol(
                        "Control frame too big (payload must be 125 bytes or less)",
                    ));
                }
                match frame.opcode {
                    8 => Ok(Some(Message::Close(parse_close(payload)?))),
                    9 => Ok(Some(Message::Ping(payload))),
                    _ => Ok(Some(Message::Pong(payload))),
                }
            }
            0 => {
                let Some(incomplete) = &mut self.incomplete else {
                    return Err(ReadError::Protocol(
                        "Continue frame but nothing to continue",
                    ));
                };
                incomplete.extend(&payload)?;
                if frame.fin {
                    Ok(Some(self.incomplete.take().unwrap().complete()?))
                } else {
                    Ok(None)
                }
            }
            1 | 2 => {
                if self.incomplete.is_some() {
                    return Err(ReadError::Protocol(
                        "While waiting for more fragments received a data frame",
                    ));
                }
                if frame.fin {
                    // Fast path: move the payload, no Incomplete copy.
                    if payload.len() > MAX_MESSAGE_SIZE {
                        return Err(ReadError::TooLong {
                            size: payload.len() as u64,
                            max_size: MAX_MESSAGE_SIZE as u64,
                        });
                    }
                    return Ok(Some(if frame.opcode == 1 {
                        Message::Text(String::from_utf8(payload).map_err(|_| ReadError::Utf8)?)
                    } else {
                        Message::Binary(payload)
                    }));
                }
                let mut incomplete = Incomplete {
                    text: frame.opcode == 1,
                    data: Vec::new(),
                    validated: 0,
                };
                incomplete.extend(&payload)?;
                self.incomplete = Some(incomplete);
                Ok(None)
            }
            _ => unreachable!("reserved opcodes rejected at header parse"),
        }
    }
}

struct RawFrame {
    fin: bool,
    rsv: u8,
    opcode: u8,
    mask: Option<[u8; 4]>,
    payload: Vec<u8>,
}

fn apply_mask(payload: &mut [u8], mask: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = payload.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let value = u64::from_ne_bytes(chunk.try_into().unwrap()) ^ wide;
        chunk.copy_from_slice(&value.to_ne_bytes());
    }
    for (index, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= mask[index & 3];
    }
}

fn parse_close(payload: Vec<u8>) -> Result<Option<CloseFrame>, ReadError> {
    match payload.len() {
        0 => Ok(None),
        1 => Err(ReadError::Protocol("Invalid close sequence")),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| ReadError::Utf8)?;
            Ok(Some(CloseFrame { code, reason }))
        }
    }
}

/// Fill `buf` completely. Returns `false` on EOF anywhere before it is full.
async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]).await {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// `Sec-WebSocket-Accept` value for a client key (RFC 6455 section 1.3).
pub(crate) fn derive_accept_key(key: &[u8]) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(key);
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    crate::common::base64::engine::general_purpose::STANDARD.encode(sha1.finalize())
}

fn generate_key() -> String {
    crate::common::base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 16]>())
}

/// The client handshake request tungstenite's `IntoClientRequest` built from
/// a URL: same header set, same insertion order, same host derivation
/// (authority minus any userinfo), same error strings. Callers insert their
/// overrides into `headers` afterwards, exactly as they did on the
/// tungstenite request, so wire order is unchanged.
pub(crate) struct ClientRequest {
    pub uri: http::Uri,
    pub headers: http::HeaderMap,
}

pub(crate) fn client_request(url: &str) -> Result<ClientRequest, String> {
    let uri: http::Uri = url.parse().map_err(|error: http::uri::InvalidUri| {
        format!("HTTP format error: {}", http::Error::from(error))
    })?;
    let authority = uri
        .authority()
        .ok_or_else(|| "URL error: No host name in the URL".to_string())?
        .as_str();
    let host = authority
        .find('@')
        .map(|index| &authority[index + 1..])
        .unwrap_or(authority);
    if host.is_empty() {
        return Err("URL error: URL contains empty host name".into());
    }
    let mut headers = http::HeaderMap::new();
    let host_value = http::HeaderValue::from_str(host)
        .map_err(|error| format!("HTTP format error: {}", http::Error::from(error)))?;
    headers.insert(http::header::HOST, host_value);
    headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        http::header::UPGRADE,
        http::HeaderValue::from_static("websocket"),
    );
    headers.insert(
        "sec-websocket-version",
        http::HeaderValue::from_static("13"),
    );
    headers.insert(
        "sec-websocket-key",
        http::HeaderValue::from_str(&generate_key()).unwrap(),
    );
    Ok(ClientRequest { uri, headers })
}

/// Test peer speaking the same framing, standing in for the tungstenite
/// client/server the tests used to drive the production code from outside.
#[cfg(test)]
pub(crate) struct TestPeer<S> {
    read: tokio::io::ReadHalf<S>,
    write: tokio::io::WriteHalf<S>,
    role: Role,
    decoder: Decoder,
}

#[cfg(test)]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> TestPeer<S> {
    pub(crate) fn from_raw_socket(stream: S, role: Role) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read,
            write,
            role,
            decoder: Decoder::new(role),
        }
    }

    /// Accept a client handshake on a raw stream, returning the peer plus the
    /// request headers (lowercased names) for assertions.
    pub(crate) async fn accept(mut stream: S) -> (Self, Vec<(String, String)>) {
        use tokio::io::AsyncWriteExt;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 16384, "handshake head too large");
        }
        let head = String::from_utf8(head).unwrap();
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
            .collect();
        let key = headers
            .iter()
            .find(|(name, _)| name == "sec-websocket-key")
            .map(|(_, value)| value.as_str())
            .expect("client handshake key");
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            derive_accept_key(key.as_bytes())
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        (Self::from_raw_socket(stream, Role::Server), headers)
    }

    pub(crate) async fn next(&mut self) -> Option<Result<Message, ReadError>> {
        match self.decoder.next_message(&mut self.read).await {
            Ok(message) => message.map(Ok),
            Err(error) => Some(Err(error)),
        }
    }

    pub(crate) async fn send(&mut self, message: Message) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut frame = Vec::with_capacity(message.payload().len() + 14);
        encode_frame_into(self.role, message.opcode(), &message.payload(), &mut frame);
        self.write.write_all(&frame).await?;
        self.write.flush().await
    }
}
