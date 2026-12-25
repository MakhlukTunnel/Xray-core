/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/capsule.go in Xray-core.
 */

//! Capsule protocol (RFC 9297) codecs for CONNECT-IP (RFC 9484):
//! ADDRESS_ASSIGN, ADDRESS_REQUEST and ROUTE_ADVERTISEMENT capsules,
//! plus the DATAGRAM capsule type used on HTTP/2.

use super::iprange::range_to_prefixes;
use super::{Prefix, append_quic_varint, parse_quic_varint, quic_varint_len};
use crate::common::errors::{Error, Result};
use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CAPSULE_TYPE_DATAGRAM: u64 = 0;
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 1;
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 2;
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 3;

pub const MAX_ADDRESSES_PER_CAPSULE: usize = 8192;
pub const MAX_ROUTES_PER_CAPSULE: usize = 8192;

/// Go `errCapsuleLimit`; callers map it to H3_EXCESSIVE_LOAD.
pub fn capsule_limit_error(message: String) -> Error {
    Error::Message(format!("connect-ip: capsule limit exceeded: {message}"))
}

pub fn is_capsule_limit_error(err: &Error) -> bool {
    matches!(err, Error::Message(m) if m.starts_with("connect-ip: capsule limit exceeded"))
}

fn unexpected_eof() -> Error {
    Error::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AddressRequestId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: AddressRequestId,
    pub ip_prefix: Prefix,
}

impl AssignedAddress {
    pub fn rejected(&self) -> bool {
        self.ip_prefix == super::address::rejected_ipv4_prefix()
            || self.ip_prefix == super::address::rejected_ipv6_prefix()
    }

    fn len(&self) -> usize {
        quic_varint_len(self.request_id.0) + 1 + (self.ip_prefix.addr_bit_len() / 8) as usize + 1
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressAssignCapsule {
    pub assigned_addresses: Vec<AssignedAddress>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRequestCapsule {
    pub request_ids: Vec<AddressRequestId>,
    pub prefixes: Vec<Prefix>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRoute {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    pub ip_protocol: u8,
}

impl IpRoute {
    fn len(&self) -> usize {
        1 + (addr_bit_len(self.start_ip) / 8) as usize
            + (addr_bit_len(self.end_ip) / 8) as usize
            + 1
    }

    pub fn prefixes(&self) -> Vec<Prefix> {
        range_to_prefixes(self.start_ip, self.end_ip)
    }

    pub fn validate(&self) -> Result<()> {
        if self.start_ip.is_ipv4() != self.end_ip.is_ipv4() {
            return Err(Error::Message(format!(
                "IP address range {}-{} mixes IP versions",
                self.start_ip, self.end_ip
            )));
        }
        if compare_addr(self.start_ip, self.end_ip) == Ordering::Greater {
            return Err(Error::Message(format!(
                "start IP {} is greater than end IP {}",
                self.start_ip, self.end_ip
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteAdvertisementCapsule {
    pub ip_address_ranges: Vec<IpRoute>,
}

pub fn addr_bit_len(addr: IpAddr) -> u32 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Go `netip.Addr.Compare`: IPv4 sorts before IPv6.
pub fn compare_addr(a: IpAddr, b: IpAddr) -> Ordering {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.cmp(&y),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.cmp(&y),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

fn append_address(buf: &mut Vec<u8>, request_id: u64, prefix: Prefix) {
    append_quic_varint(buf, request_id);
    match prefix.addr() {
        IpAddr::V4(v4) => {
            buf.push(4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.push(prefix.bits());
}

/// Parse one address entry; returns request ID, prefix and bytes consumed.
fn parse_address(data: &[u8]) -> Result<(u64, Prefix, usize)> {
    let (request_id, mut pos) = parse_quic_varint(data).ok_or_else(unexpected_eof)?;
    let ip_version = *data.get(pos).ok_or_else(unexpected_eof)?;
    pos += 1;
    let ip: IpAddr = match ip_version {
        4 => {
            let bytes: [u8; 4] = data
                .get(pos..pos + 4)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            pos += 4;
            IpAddr::V4(Ipv4Addr::from(bytes))
        }
        6 => {
            let bytes: [u8; 16] = data
                .get(pos..pos + 16)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            pos += 16;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        other => {
            return Err(Error::Message(format!("invalid IP version: {other}")));
        }
    };
    let prefix_len = *data.get(pos).ok_or_else(unexpected_eof)?;
    pos += 1;
    let bit_len = addr_bit_len(ip);
    if prefix_len as u32 > bit_len {
        return Err(Error::Message(format!(
            "prefix length {prefix_len} exceeds IP address length ({bit_len})"
        )));
    }
    let prefix = Prefix::new(ip, prefix_len);
    if prefix != prefix.masked() {
        return Err(Error::Message(
            "lower bits not covered by prefix length are not all zero".into(),
        ));
    }
    Ok((request_id, prefix, pos))
}

impl AddressAssignCapsule {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut assigned_addresses = Vec::new();
        let mut pos = 0;
        while pos < payload.len() {
            if assigned_addresses.len() >= MAX_ADDRESSES_PER_CAPSULE {
                return Err(capsule_limit_error(format!(
                    "ADDRESS_ASSIGN capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
                )));
            }
            let (request_id, prefix, consumed) = parse_address(&payload[pos..])?;
            pos += consumed;
            assigned_addresses.push(AssignedAddress {
                request_id: AddressRequestId(request_id),
                ip_prefix: prefix,
            });
        }
        Ok(Self { assigned_addresses })
    }

    pub fn append(&self, buf: &mut Vec<u8>) {
        let total_len: usize = self.assigned_addresses.iter().map(|a| a.len()).sum();
        append_quic_varint(buf, CAPSULE_TYPE_ADDRESS_ASSIGN);
        append_quic_varint(buf, total_len as u64);
        for addr in &self.assigned_addresses {
            append_address(buf, addr.request_id.0, addr.ip_prefix);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.append(&mut buf);
        buf
    }
}

impl AddressRequestCapsule {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() {
            return Err(Error::Message(
                "ADDRESS_REQUEST capsule contains no addresses".into(),
            ));
        }
        let mut capsule = Self::default();
        let mut pos = 0;
        while pos < payload.len() {
            if capsule.prefixes.len() >= MAX_ADDRESSES_PER_CAPSULE {
                return Err(capsule_limit_error(format!(
                    "ADDRESS_REQUEST capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
                )));
            }
            let (request_id, prefix, consumed) = parse_address(&payload[pos..])?;
            pos += consumed;
            if request_id == 0 {
                return Err(Error::Message(
                    "ADDRESS_REQUEST capsule contains a zero request ID".into(),
                ));
            }
            capsule.request_ids.push(AddressRequestId(request_id));
            capsule.prefixes.push(prefix);
        }
        Ok(capsule)
    }

    pub fn append(&self, buf: &mut Vec<u8>) {
        let total_len: usize = self
            .prefixes
            .iter()
            .enumerate()
            .map(|(i, p)| {
                quic_varint_len(self.request_ids[i].0) + 1 + (p.addr_bit_len() / 8) as usize + 1
            })
            .sum();
        append_quic_varint(buf, CAPSULE_TYPE_ADDRESS_REQUEST);
        append_quic_varint(buf, total_len as u64);
        for (i, prefix) in self.prefixes.iter().enumerate() {
            append_address(buf, self.request_ids[i].0, *prefix);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.append(&mut buf);
        buf
    }
}

pub(crate) fn check_route_order(a: &IpRoute, b: &IpRoute) -> Result<()> {
    let order = addr_bit_len(a.start_ip)
        .cmp(&addr_bit_len(b.start_ip))
        .then_with(|| a.ip_protocol.cmp(&b.ip_protocol));
    match order {
        Ordering::Greater => Err(Error::Message(format!(
            "routes are not ordered by IP version and IP protocol: {}-{} (protocol {}) precedes {}-{} (protocol {})",
            a.start_ip, a.end_ip, a.ip_protocol, b.start_ip, b.end_ip, b.ip_protocol
        ))),
        Ordering::Equal => {
            if compare_addr(a.end_ip, b.start_ip) != Ordering::Less {
                return Err(Error::Message(format!(
                    "IP address ranges {}-{} and {}-{} (protocol {}) overlap or are not in ascending order",
                    a.start_ip, a.end_ip, b.start_ip, b.end_ip, b.ip_protocol
                )));
            }
            Ok(())
        }
        Ordering::Less => Ok(()),
    }
}

fn parse_ip_address_range(data: &[u8]) -> Result<(IpRoute, usize)> {
    let ip_version = *data.first().ok_or_else(unexpected_eof)?;
    let mut pos = 1;
    let (start_ip, end_ip): (IpAddr, IpAddr) = match ip_version {
        4 => {
            let start: [u8; 4] = data
                .get(pos..pos + 4)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            let end: [u8; 4] = data
                .get(pos + 4..pos + 8)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            pos += 8;
            (
                IpAddr::V4(Ipv4Addr::from(start)),
                IpAddr::V4(Ipv4Addr::from(end)),
            )
        }
        6 => {
            let start: [u8; 16] = data
                .get(pos..pos + 16)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            let end: [u8; 16] = data
                .get(pos + 16..pos + 32)
                .ok_or_else(unexpected_eof)?
                .try_into()
                .unwrap();
            pos += 32;
            (
                IpAddr::V6(Ipv6Addr::from(start)),
                IpAddr::V6(Ipv6Addr::from(end)),
            )
        }
        other => {
            return Err(Error::Message(format!("invalid IP version: {other}")));
        }
    };
    if compare_addr(start_ip, end_ip) == Ordering::Greater {
        return Err(Error::Message("start IP is greater than end IP".into()));
    }
    let ip_protocol = *data.get(pos).ok_or_else(unexpected_eof)?;
    pos += 1;
    Ok((
        IpRoute {
            start_ip,
            end_ip,
            ip_protocol,
        },
        pos,
    ))
}

impl RouteAdvertisementCapsule {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut ranges: Vec<IpRoute> = Vec::new();
        let mut pos = 0;
        while pos < payload.len() {
            if ranges.len() >= MAX_ROUTES_PER_CAPSULE {
                return Err(capsule_limit_error(format!(
                    "ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {MAX_ROUTES_PER_CAPSULE})"
                )));
            }
            let (range, consumed) = parse_ip_address_range(&payload[pos..])?;
            pos += consumed;
            if let Some(prev) = ranges.last() {
                check_route_order(prev, &range)?;
            }
            ranges.push(range);
        }
        Ok(Self {
            ip_address_ranges: ranges,
        })
    }

    pub fn append(&self, buf: &mut Vec<u8>) {
        let total_len: usize = self.ip_address_ranges.iter().map(|r| r.len()).sum();
        append_quic_varint(buf, CAPSULE_TYPE_ROUTE_ADVERTISEMENT);
        append_quic_varint(buf, total_len as u64);
        for range in &self.ip_address_ranges {
            match (range.start_ip, range.end_ip) {
                (IpAddr::V4(start), IpAddr::V4(end)) => {
                    buf.push(4);
                    buf.extend_from_slice(&start.octets());
                    buf.extend_from_slice(&end.octets());
                }
                (IpAddr::V6(start), IpAddr::V6(end)) => {
                    buf.push(6);
                    buf.extend_from_slice(&start.octets());
                    buf.extend_from_slice(&end.octets());
                }
                // Go writes version 6 for anything not IPv4; validated
                // routes never mix versions.
                (start, end) => {
                    buf.push(6);
                    buf.extend_from_slice(&ipv6_octets(start));
                    buf.extend_from_slice(&ipv6_octets(end));
                }
            }
            buf.push(range.ip_protocol);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.append(&mut buf);
        buf
    }
}

fn ipv6_octets(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    }
}

/// One capsule frame from a stream: type + payload, with the number of
/// stream bytes consumed. Mirrors http3.CapsuleParser.Next framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleFrame {
    pub capsule_type: u64,
    pub payload: Vec<u8>,
    pub consumed: usize,
}

/// Parse the next capsule frame. `Ok(None)` means more bytes are needed
/// (truncated varint or payload); the stream reader decides between
/// waiting and EOF errors, like Go's parser.
pub fn parse_capsule_frame(data: &[u8]) -> Option<CapsuleFrame> {
    let (capsule_type, n) = parse_quic_varint(data)?;
    let (length, m) = parse_quic_varint(&data[n..])?;
    let start = n + m;
    let end = start.checked_add(length as usize)?;
    if data.len() < end {
        return None;
    }
    Some(CapsuleFrame {
        capsule_type,
        payload: data[start..end].to_vec(),
        consumed: end,
    })
}

/// Parse a capsule header (type + length varints); returns the type,
/// payload length and header size, or `None` when more bytes are
/// needed. The stream reader uses this to discard unknown or
/// oversized capsules without buffering them whole.
pub fn parse_capsule_header(data: &[u8]) -> Option<(u64, u64, usize)> {
    let (capsule_type, n) = parse_quic_varint(data)?;
    let (length, m) = parse_quic_varint(&data[n..])?;
    Some((capsule_type, length, n + m))
}

pub fn append_capsule(buf: &mut Vec<u8>, capsule_type: u64, payload: &[u8]) {
    buf.reserve(
        quic_varint_len(capsule_type) + quic_varint_len(payload.len() as u64) + payload.len(),
    );
    append_quic_varint(buf, capsule_type);
    append_quic_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

/// DATAGRAM capsule (type 0) carrying a context ID varint + payload,
/// used when datagrams travel on the request stream (HTTP/2).
pub fn append_datagram_capsule(buf: &mut Vec<u8>, context_id: u64, payload: &[u8]) {
    // One allocation: header, context ID and payload written
    // straight into the caller's buffer.
    let body_len = quic_varint_len(context_id) + payload.len();
    buf.reserve(
        quic_varint_len(CAPSULE_TYPE_DATAGRAM) + quic_varint_len(body_len as u64) + body_len,
    );
    append_quic_varint(buf, CAPSULE_TYPE_DATAGRAM);
    append_quic_varint(buf, body_len as u64);
    append_quic_varint(buf, context_id);
    buf.extend_from_slice(payload);
}

pub fn parse_datagram_capsule(payload: &[u8]) -> Result<(u64, &[u8])> {
    let (context_id, consumed) = parse_quic_varint(payload).ok_or_else(unexpected_eof)?;
    Ok((context_id, &payload[consumed..]))
}
