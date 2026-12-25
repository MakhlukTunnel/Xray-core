use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const KEEPALIVE: u8 = 1;
pub const REBIND: u8 = 2;
pub const DNS: u8 = 4;
pub const IPV6: u8 = 8;
pub const MAX_FRAME: usize = u16::MAX as usize;

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub flags: u8,
    pub id: u16,
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}

pub fn max_payload(remote: SocketAddr) -> usize {
    MAX_FRAME - if remote.is_ipv6() { 21 } else { 9 }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Frame {
    /// Encode straight from a payload slice: one copy total.
    pub fn encode_parts(
        flags: u8,
        id: u16,
        remote: SocketAddr,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        Frame {
            flags,
            id,
            remote,
            payload: Vec::new(),
        }
        .encode_with_payload(payload)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        self.encode_with_payload(&self.payload)
    }

    fn encode_with_payload(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let keepalive = self.flags & KEEPALIVE != 0;
        if !keepalive && (self.flags & IPV6 != 0) != self.remote.is_ipv6() {
            return Err(invalid("UDPGW address family does not match flags"));
        }
        let header = if keepalive {
            3
        } else if self.remote.is_ipv6() {
            21
        } else {
            9
        };
        let length = payload
            .len()
            .checked_add(header)
            .filter(|n| *n <= MAX_FRAME)
            .ok_or_else(|| invalid("UDPGW frame exceeds 16-bit length"))?;
        let mut bytes = Vec::with_capacity(length + 2);
        bytes.extend_from_slice(&(length as u16).to_le_bytes());
        bytes.push(self.flags);
        bytes.extend_from_slice(&self.id.to_le_bytes());
        if !keepalive {
            match self.remote.ip() {
                IpAddr::V4(ip) => bytes.extend_from_slice(&ip.octets()),
                IpAddr::V6(ip) => bytes.extend_from_slice(&ip.octets()),
            }
            bytes.extend_from_slice(&self.remote.port().to_be_bytes());
        }
        bytes.extend_from_slice(payload);
        Ok(bytes)
    }

    // Decode a frame body; the two-byte length prefix has already been consumed.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 3 || bytes.len() > MAX_FRAME {
            return Err(invalid("Invalid UDPGW frame length"));
        }
        let flags = bytes[0];
        let id = u16::from_le_bytes([bytes[1], bytes[2]]);
        if flags & KEEPALIVE != 0 {
            return Ok(Self {
                flags,
                id,
                remote: SocketAddr::from(([0, 0, 0, 0], 0)),
                payload: Vec::new(),
            });
        }
        let (ip, offset) = if flags & IPV6 != 0 {
            if bytes.len() < 21 {
                return Err(invalid("Truncated UDPGW IPv6 address"));
            }
            (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[3..19]).unwrap())),
                19,
            )
        } else {
            if bytes.len() < 9 {
                return Err(invalid("Truncated UDPGW IPv4 address"));
            }
            (
                IpAddr::V4(Ipv4Addr::new(bytes[3], bytes[4], bytes[5], bytes[6])),
                7,
            )
        };
        let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        Ok(Self {
            flags,
            id,
            remote: SocketAddr::new(ip, port),
            payload: bytes[offset + 2..].to_vec(),
        })
    }

    /// Decode an owned frame body, reusing its allocation for the
    /// payload via `split_off` (no payload copy).
    pub fn decode_owned(mut bytes: Vec<u8>) -> io::Result<Self> {
        if bytes.len() < 3 || bytes.len() > MAX_FRAME {
            return Err(invalid("Invalid UDPGW frame length"));
        }
        let flags = bytes[0];
        let id = u16::from_le_bytes([bytes[1], bytes[2]]);
        if flags & KEEPALIVE != 0 {
            return Ok(Self {
                flags,
                id,
                remote: SocketAddr::from(([0, 0, 0, 0], 0)),
                payload: Vec::new(),
            });
        }
        let (ip, offset) = if flags & IPV6 != 0 {
            if bytes.len() < 21 {
                return Err(invalid("Truncated UDPGW IPv6 address"));
            }
            (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[3..19]).unwrap())),
                19,
            )
        } else {
            if bytes.len() < 9 {
                return Err(invalid("Truncated UDPGW IPv4 address"));
            }
            (
                IpAddr::V4(Ipv4Addr::new(bytes[3], bytes[4], bytes[5], bytes[6])),
                7,
            )
        };
        let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let payload = bytes.split_off(offset + 2);
        Ok(Self {
            flags,
            id,
            remote: SocketAddr::new(ip, port),
            payload,
        })
    }

    pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let length = usize::from(reader.read_u16_le().await?);
        if length < 3 {
            return Err(invalid("Invalid UDPGW frame length"));
        }
        let mut bytes = Vec::with_capacity(length);
        reader.take(length as u64).read_to_end(&mut bytes).await?;
        if bytes.len() != length {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Self::decode_owned(bytes)
    }
}
