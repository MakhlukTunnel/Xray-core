//! CONNECT-IP (RFC 9484) protocol layer, mirroring
//! `transport/internet/masque/connectip` in Xray-core (adapted there from
//! quic-go/connect-ip-go; see LICENSE in this directory).
//!
//! Increment 168 implements the transport-independent parts: capsule
//! codecs, address assignment/request handling, IP range helpers, ICMP
//! packet-too-big composition, and CONNECT request validation.
//! Increment 170 adds the runtime bindings: `conn` (capsule stream
//! tasks, datagrams, address/route state), `client` (HTTP/3 Dial),
//! `proxy` (server accept) and `http2` (HTTP/2 client, DATAGRAM
//! capsules, StreamBuffer).

pub mod address;
pub mod capsule;
pub mod checksum;
pub mod client;
pub mod conn;
pub mod http2;
pub mod icmp;
pub mod iprange;
pub mod proxy;
pub mod request;

#[cfg(test)]
mod address_test;
#[cfg(test)]
mod capsule_test;
#[cfg(test)]
pub(crate) mod cert_test;
#[cfg(test)]
mod checksum_test;
#[cfg(test)]
mod client_test;
#[cfg(test)]
mod conn_test;
#[cfg(test)]
mod http2_test;
#[cfg(test)]
mod icmp_test;
#[cfg(test)]
mod iprange_test;
#[cfg(test)]
mod proxy_test;
#[cfg(test)]
mod request_test;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Mirror of Go `netip.Prefix`: an address plus a prefix length. Unlike
/// `crate::common::ipnet::IpNet`, the address is kept as given so unmasked prefixes can
/// be detected exactly like Go's `Prefix.Masked()` comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, bits: u8) -> Self {
        Self { addr, bits }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// Go `netip.Prefix.IsValid`: bits within the address length.
    pub fn is_valid(&self) -> bool {
        (self.bits as u32) <= self.addr_bit_len()
    }

    pub fn addr_bit_len(&self) -> u32 {
        match self.addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    /// Go `netip.Prefix.Masked`.
    pub fn masked(&self) -> Self {
        let bits = self.bits.min(self.addr_bit_len() as u8);
        let addr = match self.addr {
            IpAddr::V4(v4) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits as u32)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits as u32)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Self { addr, bits }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        if addr.is_ipv4() != self.is_ipv4() || !self.is_valid() {
            return false;
        }
        Self::new(addr, self.bits).masked().addr == self.masked().addr
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl std::str::FromStr for Prefix {
    type Err = String;

    /// Go `netip.ParsePrefix`: requires an explicit `/bits`, rejects
    /// leading zeros in the address (via `IpAddr` parsing) and bits
    /// beyond the address length. Host bits may be set, like Go.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, bits) = s
            .split_once('/')
            .ok_or_else(|| format!("netip.ParsePrefix({s:?}): no '/'"))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("netip.ParsePrefix({s:?}): invalid IP address"))?;
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("netip.ParsePrefix({s:?}): invalid prefix length"));
        }
        let bits: u32 = bits
            .parse()
            .map_err(|_| format!("netip.ParsePrefix({s:?}): invalid prefix length"))?;
        let prefix = Self {
            addr,
            bits: u8::try_from(bits).unwrap_or(u8::MAX),
        };
        if bits > prefix.addr_bit_len() {
            return Err(format!(
                "netip.ParsePrefix({s:?}): prefix length out of range"
            ));
        }
        Ok(prefix)
    }
}

/// QUIC variable-length integer (RFC 9000 §16), as in quic-go/quicvarint.
pub fn append_quic_varint(buf: &mut Vec<u8>, value: u64) {
    if value < 64 {
        buf.push(value as u8);
    } else if value < 16_384 {
        buf.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        buf.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub fn quic_varint_len(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16_384 {
        2
    } else if value < 1_073_741_824 {
        4
    } else {
        8
    }
}

/// Parse a QUIC varint from the front of `data`; returns value and bytes
/// consumed, or `None` when the input is truncated.
pub fn parse_quic_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &data[1..len] {
        value = (value << 8) | b as u64;
    }
    Some((value, len))
}
