/* SPDX-License-Identifier: MIT
 *
 * Copyright 2024 Marten Seemann
 * Adapted from github.com/quic-go/connect-ip-go (commit a0c35fa),
 * via transport/internet/masque/connectip/iprange.go in Xray-core.
 */

use super::Prefix;
use super::capsule::compare_addr;
use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn range_to_prefixes(start: IpAddr, end: IpAddr) -> Vec<Prefix> {
    let mut prefixes = Vec::new();
    let mut current = start;
    while compare_addr(current, end) != Ordering::Greater {
        let prefix = find_largest_prefix(current, end);
        prefixes.push(prefix);
        let last = last_ip_in_prefix(prefix);
        if compare_addr(last, end) != Ordering::Less {
            break;
        }
        match next_addr(last) {
            Some(next) => current = next,
            None => break,
        }
    }
    prefixes
}

fn find_largest_prefix(start: IpAddr, end: IpAddr) -> Prefix {
    if start == end {
        return Prefix::new(start, bit_len(start) as u8);
    }
    let mut prefix_len = bit_len(start);
    while prefix_len > 0 {
        let candidate = Prefix::new(start, (prefix_len - 1) as u8);
        if compare_addr(last_ip_in_prefix(candidate), end) == Ordering::Greater
            || !is_aligned(start, prefix_len - 1)
        {
            break;
        }
        prefix_len -= 1;
    }
    Prefix::new(start, prefix_len as u8)
}

fn bit_len(addr: IpAddr) -> u32 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn last_ip_in_prefix(prefix: Prefix) -> IpAddr {
    let host_bits = prefix.addr_bit_len() - prefix.bits() as u32;
    match prefix.addr() {
        IpAddr::V4(v4) => {
            let host_mask = if host_bits >= 32 {
                u32::MAX
            } else {
                (1u32 << host_bits) - 1
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) | host_mask))
        }
        IpAddr::V6(v6) => {
            let host_mask = if host_bits >= 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) | host_mask))
        }
    }
}

fn is_aligned(addr: IpAddr, prefix_len: u32) -> bool {
    let host_bits = bit_len(addr) - prefix_len;
    match addr {
        IpAddr::V4(v4) => {
            let mask = if host_bits >= 32 {
                u32::MAX
            } else {
                (1u32 << host_bits) - 1
            };
            u32::from(v4) & mask == 0
        }
        IpAddr::V6(v6) => {
            let mask = if host_bits >= 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            u128::from(v6) & mask == 0
        }
    }
}

fn next_addr(addr: IpAddr) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(v4) => u32::from(v4)
            .checked_add(1)
            .map(|n| IpAddr::V4(Ipv4Addr::from(n))),
        IpAddr::V6(v6) => u128::from(v6)
            .checked_add(1)
            .map(|n| IpAddr::V6(Ipv6Addr::from(n))),
    }
}
