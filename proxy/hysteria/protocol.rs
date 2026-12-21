//! Port of Go `proxy/hysteria/protocol.go` TCP request/response
//! framing. UDPMessage lives in [`super::frag`] (Go keeps it in
//! protocol.go; the Rust tree split frag/defrag out earlier).

use crate::common::errors::{Error, Result};
use crate::transport::internet::hysteria::padding::Padding;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const MAX_ADDRESS_LENGTH: usize = 2048;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;

/// Go `hysteria.TcpRequestPadding` (transport config.go).
pub const TCP_REQUEST_PADDING: Padding = Padding { min: 64, max: 512 };
/// Go `hysteria.TcpResponsePadding`.
pub const TCP_RESPONSE_PADDING: Padding = Padding {
    min: 128,
    max: 1024,
};

pub struct QuicVarint;

impl QuicVarint {
    pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
        let first = reader.read_u8().await?;
        let len = 1usize << (first >> 6);
        let mut val = (first & 0x3f) as u64;
        for _ in 1..len {
            let next = reader.read_u8().await?;
            val = (val << 8) | next as u64;
        }
        Ok(val)
    }
    /// Go `varintPut`: panics above 62 bits there; here values are
    /// lengths, always in range.
    pub fn write(val: u64, buf: &mut Vec<u8>) {
        if val <= 63 {
            buf.push(val as u8);
        } else if val <= 16383 {
            buf.extend_from_slice(&(0x4000 | val as u16).to_be_bytes());
        } else if val <= 1073741823 {
            buf.extend_from_slice(&(0x8000_0000 | val as u32).to_be_bytes());
        } else {
            buf.extend_from_slice(&(0xc000_0000_0000_0000 | val).to_be_bytes());
        }
    }
    pub fn len(val: u64) -> usize {
        match val {
            0..=63 => 1,
            64..=16383 => 2,
            16384..=1073741823 => 4,
            _ => 8,
        }
    }
    /// Parse from a slice like `quicvarint.Parse`; returns value and
    /// bytes consumed.
    pub fn parse(buf: &[u8]) -> Result<(u64, usize)> {
        let Some(&first) = buf.first() else {
            return Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::UnexpectedEof,
            )));
        };
        let len = 1usize << (first >> 6);
        if buf.len() < len {
            return Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::UnexpectedEof,
            )));
        }
        let mut val = (first & 0x3f) as u64;
        for &b in &buf[1..len] {
            val = (val << 8) | b as u64;
        }
        Ok((val, len))
    }
}

#[derive(Debug, Clone)]
pub struct TcpRequest {
    pub address: String,
    pub padding_len: usize,
}

impl TcpRequest {
    pub fn new(address: impl Into<String>, padding_len: usize) -> Self {
        Self {
            address: address.into(),
            padding_len,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        QuicVarint::write(self.address.len() as u64, &mut buf);
        buf.extend_from_slice(self.address.as_bytes());
        QuicVarint::write(self.padding_len as u64, &mut buf);
        buf.extend(std::iter::repeat_n(0u8, self.padding_len));
        buf
    }
    pub async fn decode<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let address = read_tcp_request(reader).await?;
        Ok(Self {
            address,
            padding_len: 0,
        })
    }
}

/// Go `WriteTCPRequest`: random padding 64..512 chars.
pub fn write_tcp_request(addr: &str) -> Vec<u8> {
    let padding = TCP_REQUEST_PADDING.generate_string();
    let mut buf =
        Vec::with_capacity(QuicVarint::len(addr.len() as u64) + addr.len() + 2 + padding.len());
    QuicVarint::write(addr.len() as u64, &mut buf);
    buf.extend_from_slice(addr.as_bytes());
    QuicVarint::write(padding.len() as u64, &mut buf);
    buf.extend_from_slice(padding.as_bytes());
    buf
}

/// Go `ReadTCPRequest`.
pub async fn read_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let addr_len = QuicVarint::read(reader).await? as usize;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(Error::Message("invalid address length".into()));
    }
    let mut addr_buf = vec![0u8; addr_len];
    reader.read_exact(&mut addr_buf).await?;
    let padding_len = QuicVarint::read(reader).await? as usize;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(Error::Message("invalid padding length".into()));
    }
    if padding_len > 0 {
        let mut sink = tokio::io::sink();
        tokio::io::copy(&mut reader.take(padding_len as u64), &mut sink).await?;
    }
    Ok(String::from_utf8_lossy(&addr_buf).into_owned())
}

/// Go `WriteTCPResponse`: status byte, message, random padding
/// 128..1024 chars.
pub fn write_tcp_response(ok: bool, msg: &str) -> Vec<u8> {
    let padding = TCP_RESPONSE_PADDING.generate_string();
    let mut buf = Vec::with_capacity(1 + 2 + msg.len() + padding.len());
    buf.push(u8::from(!ok));
    QuicVarint::write(msg.len() as u64, &mut buf);
    buf.extend_from_slice(msg.as_bytes());
    QuicVarint::write(padding.len() as u64, &mut buf);
    buf.extend_from_slice(padding.as_bytes());
    buf
}

/// Go `ReadTCPResponse`.
pub async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(bool, String)> {
    let status = reader.read_u8().await?;
    let msg_len = QuicVarint::read(reader).await? as usize;
    if msg_len > MAX_MESSAGE_LENGTH {
        return Err(Error::Message("invalid message length".into()));
    }
    let mut msg_buf = vec![0u8; msg_len];
    if msg_len > 0 {
        reader.read_exact(&mut msg_buf).await?;
    }
    let padding_len = QuicVarint::read(reader).await? as usize;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(Error::Message("invalid padding length".into()));
    }
    if padding_len > 0 {
        let mut sink = tokio::io::sink();
        tokio::io::copy(&mut reader.take(padding_len as u64), &mut sink).await?;
    }
    Ok((status == 0, String::from_utf8_lossy(&msg_buf).into_owned()))
}
