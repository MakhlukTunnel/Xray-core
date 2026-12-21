/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/icmp.go in Xray-core.
 */

//! ICMP Packet Too Big composition for oversized tunnel packets
//! (RFC 9484 §7), mirroring Go's use of golang.org/x/net/icmp.

use super::checksum::calculate_ipv4_checksum;
use crate::common::errors::{Error, Result};

pub const IPV4_MIN_MTU: usize = 68;
pub const IPV6_MIN_MTU: usize = 1280;

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;

pub fn ip_version(packet: &[u8]) -> u8 {
    packet.first().map(|b| b >> 4).unwrap_or(0)
}

/// Go `ErrMTUTooSmall`, wrapped with the MTU.
pub fn mtu_too_small_error(mtu: usize) -> Error {
    Error::Message(format!(
        "connect-ip: tunnel MTU below the minimum link MTU: {mtu} bytes"
    ))
}

pub fn is_mtu_too_small(err: &Error) -> bool {
    matches!(err, Error::Message(m) if m.starts_with("connect-ip: tunnel MTU below the minimum link MTU"))
}

fn internet_checksum(data: &[u8], pseudo_header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in pseudo_header.chunks(2).chain(data.chunks(2)) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            (chunk[0] as u16) << 8
        };
        sum += word as u32;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compose the ICMP error packet answering an oversized IP packet `b`
/// for a tunnel MTU of `mtu` bytes, exactly like Go
/// `composeICMPTooLargePacket`.
pub fn compose_icmp_too_large_packet(b: &[u8], mtu: usize) -> Result<Vec<u8>> {
    if b.is_empty() {
        return Err(Error::Message("connect-ip: empty packet".into()));
    }
    match ip_version(b) {
        4 => {
            if b.len() < IPV4_HEADER_LEN {
                return Err(Error::Message("connect-ip: IPv4 packet too short".into()));
            }
            if mtu < IPV4_MIN_MTU {
                return Err(mtu_too_small_error(mtu));
            }
            // Destination Unreachable / Fragmentation Needed.
            let data_len = b
                .len()
                .min(IPV4_HEADER_LEN.max(((b[0] & 0x0f) as usize) << 2) + 8);
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.push(3);
            icmp.push(4);
            icmp.extend_from_slice(&[0, 0]); // checksum placeholder
            icmp.extend_from_slice(&[0, 0]); // unused
            icmp.extend_from_slice(&(mtu as u16).to_be_bytes());
            icmp.extend_from_slice(&b[..data_len]);
            let checksum = internet_checksum(&icmp, &[]);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

            let mut packet = vec![0u8; IPV4_HEADER_LEN];
            packet[0] = 4 << 4 | (IPV4_HEADER_LEN as u8 >> 2);
            let ip_len = (IPV4_HEADER_LEN + icmp.len()) as u16;
            packet[2..4].copy_from_slice(&ip_len.to_be_bytes());
            packet[8] = 64;
            packet[9] = 1;
            packet[12..16].copy_from_slice(&b[16..20]);
            packet[16..20].copy_from_slice(&b[12..16]);
            let header_checksum = calculate_ipv4_checksum(&packet);
            packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
            packet.extend_from_slice(&icmp);
            Ok(packet)
        }
        6 => {
            if b.len() < IPV6_HEADER_LEN {
                return Err(Error::Message("connect-ip: IPv6 packet too short".into()));
            }
            if mtu < IPV6_MIN_MTU {
                return Err(mtu_too_small_error(mtu));
            }
            // Packet Too Big; MTU is a 32-bit field.
            let data_len = b.len().min(1232);
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.push(2);
            icmp.push(0);
            icmp.extend_from_slice(&[0, 0]);
            icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
            icmp.extend_from_slice(&b[..data_len]);
            // Pseudo-header: src = original dst, dst = original src,
            // upper-layer length, next header 58.
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&b[24..40]);
            pseudo.extend_from_slice(&b[8..24]);
            pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            let checksum = internet_checksum(&icmp, &pseudo);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

            let mut packet = vec![0u8; IPV6_HEADER_LEN];
            packet[0] = 6 << 4;
            packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
            packet[6] = 58;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&b[24..40]);
            packet[24..40].copy_from_slice(&b[8..24]);
            packet.extend_from_slice(&icmp);
            Ok(packet)
        }
        version => Err(Error::Message(format!(
            "connect-ip: unknown IP version: {version}"
        ))),
    }
}
