//! IP packet parsing, checksums, fragmentation and reassembly,
//! following `proxy/tun/packet.go` in official Xray-core.

use crate::common::errors::{Error, Result};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const IPV4_HEADER_SIZE: usize = 20;
pub const IPV6_HEADER_SIZE: usize = 40;
pub const TCP_HEADER_SIZE: usize = 20;
pub const UDP_HEADER_SIZE: usize = 8;
pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
pub const IPV4_SMALLEST_MTU: usize = 576;
pub const IPV6_SMALLEST_MTU: usize = 1280;
const FRAGMENT_HEADER_SIZE: usize = 8;
const PROTO_FRAGMENT: u8 = 44;
const FRAGMENTS_MOST: usize = 64;
const FRAGMENTS_TIME: Duration = Duration::from_secs(30);

/// An IP packet with its header read. `payload` is what follows the
/// IP header, without the last `rest` bytes when they are elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub payload: Vec<u8>,
    pub rest: usize,
    pub fragment: bool,
    pub more: bool,
    pub offset: usize,
    pub id: u32,
}

/// Reads the IP header of a packet that is `b` and `rest` bytes after it.
pub fn parse_packet(b: &[u8], rest: usize) -> Option<Packet> {
    if b.len() < IPV4_HEADER_SIZE {
        return None;
    }
    let mut p = Packet {
        proto: 0,
        src: IpAddr::from([0u8; 4]),
        dst: IpAddr::from([0u8; 4]),
        payload: Vec::new(),
        rest: 0,
        fragment: false,
        more: false,
        offset: 0,
        id: 0,
    };
    match b[0] >> 4 {
        4 => {
            let size = (b[0] & 0xf) as usize * 4;
            let total = u16::from_be_bytes([b[2], b[3]]) as usize;
            if size < IPV4_HEADER_SIZE || total < size || total > b.len() + rest {
                return None;
            }
            let f = u16::from_be_bytes([b[6], b[7]]);
            if f & 0x3fff != 0 {
                p.fragment = true;
                p.more = f & 0x2000 != 0;
                p.offset = (f & 0x1fff) as usize * 8;
                p.id = u16::from_be_bytes([b[4], b[5]]) as u32;
            }
            p.proto = b[9];
            p.src = IpAddr::from(<[u8; 4]>::try_from(&b[12..16]).unwrap());
            p.dst = IpAddr::from(<[u8; 4]>::try_from(&b[16..20]).unwrap());
            p.payload = b[size..total.min(b.len())].to_vec();
            p.rest = total.saturating_sub(b.len());
        }
        6 => {
            if b.len() < IPV6_HEADER_SIZE {
                return None;
            }
            let total = IPV6_HEADER_SIZE + u16::from_be_bytes([b[4], b[5]]) as usize;
            if total > b.len() + rest {
                return None;
            }
            p.proto = b[6];
            p.src = IpAddr::from(<[u8; 16]>::try_from(&b[8..24]).unwrap());
            p.dst = IpAddr::from(<[u8; 16]>::try_from(&b[24..40]).unwrap());
            p.payload = b[IPV6_HEADER_SIZE..total.min(b.len())].to_vec();
            p.rest = total.saturating_sub(b.len());
            // hop-by-hop options, routing, destination options
            while matches!(p.proto, 0 | 43 | 60) {
                if p.payload.len() < 8 {
                    return None;
                }
                let size = p.payload[1] as usize * 8 + 8;
                if size > p.payload.len() {
                    return None;
                }
                p.proto = p.payload[0];
                p.payload = p.payload[size..].to_vec();
            }
            if p.proto == PROTO_FRAGMENT {
                let f = p.payload.clone();
                if f.len() < FRAGMENT_HEADER_SIZE {
                    return None;
                }
                p.fragment = true;
                p.more = f[3] & 1 != 0;
                p.offset = (u16::from_be_bytes([f[2], f[3]]) & !7) as usize;
                p.id = u32::from_be_bytes([f[4], f[5], f[6], f[7]]);
                p.proto = f[0];
                p.payload = f[FRAGMENT_HEADER_SIZE..].to_vec();
            }
        }
        _ => return None,
    }
    Some(p)
}

impl Packet {
    /// Whether the checksum of what the packet carries is right.
    pub fn verified(&self) -> bool {
        let mut data: &[u8] = &self.payload;
        match self.proto {
            PROTO_ICMPV4 => return checksum(sum(data, 0)) == 0,
            PROTO_UDP => {
                if data.len() < UDP_HEADER_SIZE {
                    return false;
                }
                let size = u16::from_be_bytes([data[4], data[5]]) as usize;
                if size < UDP_HEADER_SIZE || size > data.len() {
                    return false;
                }
                if self.src.is_ipv4() && data[6] | data[7] == 0 {
                    return true; // zero stands for no checksum
                }
                data = &data[..size];
            }
            PROTO_TCP | PROTO_ICMPV6 => {}
            _ => return true,
        }
        let mut pseudo = self.proto as u64 + data.len() as u64;
        match (self.src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                pseudo = sum(&d.octets(), sum(&s.octets(), pseudo));
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                pseudo = sum(&d.octets(), sum(&s.octets(), pseudo));
            }
            _ => return false,
        }
        checksum(sum(data, pseudo)) == 0
    }
}

/// Writes the header of a packet from src to dst into `b`, without
/// its length, and returns the size of the header.
pub fn put_ip_header(b: &mut [u8], proto: u8, src: IpAddr, dst: IpAddr) -> usize {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            b[..IPV4_HEADER_SIZE].fill(0);
            b[0] = 0x45;
            if proto == PROTO_TCP {
                b[6] = 0x40; // don't fragment
            }
            b[8] = 64;
            b[9] = proto;
            b[12..16].copy_from_slice(&s.octets());
            b[16..20].copy_from_slice(&d.octets());
            IPV4_HEADER_SIZE
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            b[..IPV6_HEADER_SIZE].fill(0);
            b[0] = 0x60;
            b[6] = proto;
            b[7] = 64;
            b[8..24].copy_from_slice(&s.octets());
            b[24..40].copy_from_slice(&d.octets());
            IPV6_HEADER_SIZE
        }
        _ => 0,
    }
}

/// Completes the header `ip` of a packet that is `size` bytes long.
pub fn set_ip_length(ip: &mut [u8], size: usize) {
    if ip.len() == IPV4_HEADER_SIZE {
        ip[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        ip[10] = 0;
        ip[11] = 0;
        let c = checksum(sum(ip, 0));
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        return;
    }
    ip[4..6].copy_from_slice(&((size - IPV6_HEADER_SIZE) as u16).to_be_bytes());
}

/// Checksum of a TCP or UDP segment of a packet with header `ip`;
/// the checksum field of `header` is zero.
pub fn transport_checksum(ip: &[u8], proto: u8, header: &[u8], payload: &[u8]) -> u16 {
    checksum(sum(
        payload,
        sum(header, pseudo_sum(ip, proto, header.len() + payload.len())),
    ))
}

pub fn pseudo_sum(ip: &[u8], proto: u8, size: usize) -> u64 {
    let addresses = if ip.len() == IPV6_HEADER_SIZE {
        &ip[8..]
    } else {
        &ip[12..IPV4_HEADER_SIZE]
    };
    sum(addresses, proto as u64 + size as u64)
}

/// Adds the 16-bit words of `b` to `s`, carry added back (Go `sum`).
pub fn sum(b: &[u8], mut s: u64) -> u64 {
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        s = s.wrapping_add(u64::from_be_bytes(c.try_into().unwrap()));
        // fold carry periodically to avoid overflow on long buffers
        s = (s & 0xffff_ffff) + (s >> 32);
    }
    let rem = chunks.remainder();
    let mut tail = [0u8; 8];
    tail[..rem.len()].copy_from_slice(rem);
    if !rem.is_empty() {
        s = s.wrapping_add(u64::from_be_bytes(tail));
    }
    s
}

/// Folds `s` into the 16 bits that go into a header.
pub fn checksum(mut s: u64) -> u16 {
    s = (s >> 32) + (s & 0xffff_ffff);
    s = (s >> 16) + (s & 0xffff);
    s = (s >> 16) + (s & 0xffff);
    s = (s >> 16) + (s & 0xffff);
    !(s as u16)
}

/// Writes a packet larger than `mtu` in fragments that are not.
/// `header` is its IP header with what follows up to `payload`.
pub fn write_fragments(
    write: &mut dyn FnMut(&[u8], &[u8]) -> Result<()>,
    mtu: usize,
    id: u32,
    header: &[u8],
    payload: &[u8],
) -> Result<()> {
    let mut b = [0u8; IPV6_HEADER_SIZE + FRAGMENT_HEADER_SIZE + UDP_HEADER_SIZE];
    let size = if header[0] >> 4 == 6 {
        IPV6_HEADER_SIZE
    } else {
        IPV4_HEADER_SIZE
    };
    let mut n = size;
    b[..size].copy_from_slice(&header[..size]);
    if size == IPV6_HEADER_SIZE {
        b[6] = PROTO_FRAGMENT;
        b[n] = header[6];
        b[n + 4..n + 8].copy_from_slice(&id.to_be_bytes());
        n += FRAGMENT_HEADER_SIZE;
    }
    let first = &header[size..];
    if n + first.len() > b.len() {
        return Err(Error::Protocol(format!(
            "no room for a header of {} bytes in a fragment",
            first.len()
        )));
    }
    let room = mtu.saturating_sub(n) & !7;
    let total = first.len() + payload.len();
    if room < 8 {
        return Err(Error::Protocol(format!(
            "no room for a fragment in an MTU of {mtu}"
        )));
    }
    let mut offset = 0;
    while offset < total {
        let part = room.min(total - offset);
        let last = offset + part == total;
        if size == IPV6_HEADER_SIZE {
            let mut f = offset as u16;
            if !last {
                f |= 1;
            }
            b[size + 2..size + 4].copy_from_slice(&f.to_be_bytes());
        } else {
            let mut f = (offset / 8) as u16;
            if !last {
                f |= 0x2000;
            }
            b[6..8].copy_from_slice(&f.to_be_bytes());
        }
        set_ip_length(&mut b[..size], n + part);
        let data = &payload
            [offset.saturating_sub(first.len())..(offset + part - first.len()).min(payload.len())];
        let h_len = if offset == 0 {
            b[n..n + first.len()].copy_from_slice(first);
            n + first.len()
        } else {
            n
        };
        write(&b[..h_len], data)?;
        offset += part;
    }
    Ok(())
}

struct Fragmented {
    data: Vec<u8>,
    parts: Vec<(usize, usize)>,
    size: usize,
    known: bool,
    since: Instant,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy)]
struct Fragments {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    id: u32,
}

/// Puts packets that come in fragments together (`reassembly` in Go).
#[derive(Default)]
pub struct Reassembly {
    packets: Mutex<HashMap<Fragments, Fragmented>>,
}

impl Reassembly {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a fragment; with the last missing one returns the packet.
    pub fn add(&self, p: Packet) -> Option<Packet> {
        let (offset, end) = (p.offset, p.offset + p.payload.len());
        let most = if p.src.is_ipv4() {
            u16::MAX as usize - IPV4_HEADER_SIZE
        } else {
            u16::MAX as usize
        };
        if p.payload.is_empty() || end > most || (p.more && p.payload.len() % 8 != 0) {
            return None;
        }
        let key = Fragments {
            src: p.src,
            dst: p.dst,
            proto: p.proto,
            id: p.id,
        };
        let now = Instant::now();
        let mut packets = self.packets.lock().unwrap();
        if packets
            .get(&key)
            .is_some_and(|f| now.duration_since(f.since) > FRAGMENTS_TIME)
        {
            packets.remove(&key);
        }
        if !packets.contains_key(&key) {
            if packets.len() >= FRAGMENTS_MOST {
                if let Some(longest) = packets.iter().min_by_key(|(_, f)| f.since).map(|(k, _)| *k)
                {
                    packets.remove(&longest);
                }
            }
            packets.insert(
                key,
                Fragmented {
                    data: Vec::new(),
                    parts: Vec::new(),
                    size: 0,
                    known: false,
                    since: now,
                },
            );
        }
        let f = packets.get_mut(&key).unwrap();
        for &(a, b) in &f.parts {
            if offset >= a && end <= b {
                return None; // came already
            }
            if offset < b && a < end {
                packets.remove(&key); // overlapping fragments
                return None;
            }
        }
        if (f.known && end > f.size) || (!p.more && f.data.len() > end) {
            packets.remove(&key);
            return None;
        }
        if !p.more {
            f.size = end;
            f.known = true;
        }
        if f.data.len() < end {
            f.data.resize(end, 0);
        }
        f.data[offset..end].copy_from_slice(&p.payload);
        let mut i = 0;
        while i < f.parts.len() && f.parts[i].1 < offset {
            i += 1;
        }
        let (mut lo, mut hi) = (offset, end);
        let mut j = i;
        while j < f.parts.len() && f.parts[j].0 <= end {
            lo = lo.min(f.parts[j].0);
            hi = hi.max(f.parts[j].1);
            j += 1;
        }
        f.parts.splice(i..j, [(lo, hi)]);
        if !f.known || f.parts[0] != (0, f.size) {
            return None;
        }
        let f = packets.remove(&key).unwrap();
        let mut p = p;
        p.payload = f.data[..f.size].to_vec();
        p.fragment = false;
        Some(p)
    }
}
