//! Port of Go `realm/stun.go`: STUN server resolution, binding
//! response parsing (RFC 5389, as pion/stun does), punch candidate
//! filtering and symmetric-NAT port expansion.

use super::config_pb::Family;
use crate::common::errors::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PUNCH_INTERVAL: Duration = Duration::from_millis(100);

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const TRANSACTION_ID_SIZE: usize = 12;

/// Build a STUN Binding request like pion/stun `Build(TransactionID,
/// BindingRequest)`: type 0x0001, length 0, magic cookie, random ID.
pub fn build_binding_request() -> ([u8; TRANSACTION_ID_SIZE], Vec<u8>) {
    use rand::RngCore;
    let mut id = [0u8; TRANSACTION_ID_SIZE];
    rand::thread_rng().fill_bytes(&mut id);
    let mut raw = Vec::with_capacity(20);
    raw.extend_from_slice(&0x0001u16.to_be_bytes());
    raw.extend_from_slice(&0u16.to_be_bytes());
    raw.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    raw.extend_from_slice(&id);
    (id, raw)
}

/// pion/stun `IsMessage`: length multiple of 4 and magic cookie.
pub fn is_stun_message(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[0] & 0xC0 == 0
        && u16::from_be_bytes([packet[2], packet[3]]) as usize + 20 == packet.len()
        && u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) == STUN_MAGIC_COOKIE
}

/// Parse a Binding success response; returns (transaction ID,
/// mapped address). XOR-MAPPED-ADDRESS preferred, then
/// MAPPED-ADDRESS, like Go `parseSTUNBindingResponse`.
pub fn parse_stun_binding_response(
    packet: &[u8],
) -> Result<([u8; TRANSACTION_ID_SIZE], SocketAddr)> {
    if !is_stun_message(packet) {
        return Err(Error::Message("not a STUN message".into()));
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != 0x0101 {
        return Err(Error::Message("not a STUN binding success response".into()));
    }
    let mut id = [0u8; TRANSACTION_ID_SIZE];
    id.copy_from_slice(&packet[8..20]);
    let mut mapped: Option<SocketAddr> = None;
    let mut off = 20;
    while off + 4 <= packet.len() {
        let attr_type = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let attr_len = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
        let value_start = off + 4;
        if value_start + attr_len > packet.len() {
            break;
        }
        let value = &packet[value_start..value_start + attr_len];
        match attr_type {
            0x0020 => {
                // XOR-MAPPED-ADDRESS
                if let Some(addr) = parse_mapped_address(value, true, &id) {
                    return Ok((id, addr));
                }
            }
            0x0001 => {
                if mapped.is_none() {
                    mapped = parse_mapped_address(value, false, &id);
                }
            }
            _ => {}
        }
        off = value_start + attr_len.div_ceil(4) * 4;
    }
    match mapped {
        Some(addr) => Ok((id, addr)),
        None => Err(Error::Message("STUN mapped address not found".into())),
    }
}

fn parse_mapped_address(
    value: &[u8],
    xor: bool,
    transaction_id: &[u8; TRANSACTION_ID_SIZE],
) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
    }
    if port == 0 {
        return None;
    }
    match family {
        0x01 => {
            if value.len() < 8 {
                return None;
            }
            let mut ip = [value[4], value[5], value[6], value[7]];
            if xor {
                let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
            }
            Some(SocketAddr::from((ip, port)))
        }
        0x02 => {
            if value.len() < 20 {
                return None;
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&value[4..20]);
            if xor {
                let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
                for i in 0..12 {
                    ip[4 + i] ^= transaction_id[i];
                }
            }
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// Go `resolveSTUNServers`: first resolved IP per server, family
/// filtered by local address / configured family.
pub async fn resolve_stun_servers(
    local: IpAddr,
    servers: &[String],
    family: Family,
) -> Vec<SocketAddr> {
    let want_v4 = match family {
        Family::V4 => Some(true),
        Family::V6 => Some(false),
        Family::Dual => {
            if local.is_unspecified() {
                None
            } else {
                Some(local.is_ipv4())
            }
        }
    };
    let mut seen = HashSet::new();
    let mut addrs = Vec::new();
    for server in servers {
        let Some((host, port)) = split_host_port(server) else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let Ok(mut ips) = tokio::net::lookup_host((host.as_str(), port)).await else {
            continue;
        };
        for addr in ips.by_ref() {
            if let Some(v4) = want_v4 {
                if addr.is_ipv4() != v4 {
                    continue;
                }
            }
            if seen.insert(addr) {
                addrs.push(addr);
                break;
            }
        }
    }
    addrs
}

pub fn split_host_port(s: &str) -> Option<(String, String)> {
    if let Some(stripped) = s.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']')?;
        let port = rest.strip_prefix(':')?;
        if port.is_empty() {
            return None;
        }
        Some((host.to_string(), port.to_string()))
    } else {
        let (host, port) = s.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() || host.contains(':') {
            return None;
        }
        Some((host.to_string(), port.to_string()))
    }
}

pub fn candidate_punch_addrs(
    locals: &[SocketAddr],
    peers: &[SocketAddr],
    family: Family,
) -> (Vec<SocketAddr>, HashSet<SocketAddr>) {
    let mut allow4 = false;
    let mut allow6 = false;
    for local in locals {
        if local.is_ipv4() {
            allow4 = true;
        } else {
            allow6 = true;
        }
        if allow4 && allow6 {
            break;
        }
    }
    if family == Family::V4 {
        allow6 = false;
    }
    if family == Family::V6 {
        allow4 = false;
    }
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for peer in peers {
        if seen.contains(peer) {
            continue;
        }
        let allowed = if peer.is_ipv4() { allow4 } else { allow6 };
        if allowed {
            seen.insert(*peer);
            candidates.push(*peer);
        }
    }
    (candidates, seen)
}

pub fn expand_symmetric_nat_candidates(
    mut candidates: Vec<SocketAddr>,
    seen: &mut HashSet<SocketAddr>,
) -> Vec<SocketAddr> {
    let mut ports_by_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();
    for addr in &candidates {
        if addr.is_ipv4() {
            ports_by_ip.entry(addr.ip()).or_default().push(addr.port());
        }
    }
    for (ip, ports) in ports_by_ip {
        let ports = unique_sorted_ports(ports);
        if !predictable_port_group(&ports) {
            continue;
        }
        let start = ports[0] as u32;
        let end = (*ports.last().unwrap() as u32 + SYMMETRIC_NAT_EXTRA_PORTS as u32).min(65535);
        let mut added = 0;
        for port in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            let addr = SocketAddr::new(ip, port as u16);
            if !seen.insert(addr) {
                continue;
            }
            candidates.push(addr);
            added += 1;
        }
    }
    candidates.sort_by_key(|a| a.to_string());
    candidates
}

fn unique_sorted_ports(mut ports: Vec<u16>) -> Vec<u16> {
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn predictable_port_group(ports: &[u16]) -> bool {
    if ports.len() < 2 {
        return false;
    }
    ports
        .windows(2)
        .all(|w| w[1] - w[0] <= SYMMETRIC_NAT_PORT_GAP)
}

pub fn addr_port_strings(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(|a| a.to_string()).collect()
}

pub fn parse_addr_ports(addrs: &[String]) -> Result<Vec<SocketAddr>> {
    addrs
        .iter()
        .map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|e| Error::Message(e.to_string()))
        })
        .collect()
}

/// Go `insertAddr`: sorted insert, dedup (string ordering).
pub fn insert_addr(mut addrs: Vec<SocketAddr>, addr: SocketAddr) -> Vec<SocketAddr> {
    if addrs.contains(&addr) {
        return addrs;
    }
    addrs.push(addr);
    addrs.sort_by_key(|a| a.to_string());
    addrs
}

pub fn sort_addr_strings(addrs: &mut [SocketAddr]) {
    addrs.sort_by_key(|a| a.to_string());
}
