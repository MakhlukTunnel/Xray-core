//! macOS TUN support, following `proxy/tun/tun_darwin.go` in official
//! Xray-core.
//!
//! The platform-independent decisions (gateway selection, system route
//! building, route-message family matching, prefix masks) are ported
//! and tested on every platform. The utun device itself (control
//! socket, kqueue wait, route socket writes) is not yet ported: the
//! device type remains the shared runner, and no macOS parity is
//! claimed for it.
#![allow(dead_code)]

use crate::common::errors::{Error, Result};
use crate::common::ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr};

pub use super::tun_windows::WindowsTunDevice as DarwinTunDevice;

pub(crate) const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
pub(crate) const SYSPROTO_CONTROL: u32 = 2;
pub(crate) const DEFAULT_DARWIN_GATEWAY: &str = "169.254.10.1/30";
pub(crate) const UTUN_HEADER_SIZE: usize = 4;
pub(crate) const UTUN_OPT_IFNAME: u32 = 2;

pub(crate) const SIOCAIFADDR6: u32 = 2155899162; // netinet6/in6_var.h
pub(crate) const IN6_IFF_NODAD: u32 = 0x0020; // netinet6/in6_var.h
pub(crate) const IN6_IFF_SECURED: u32 = 0x0400; // netinet6/in6_var.h
pub(crate) const ND6_INFINITE_LIFETIME: u32 = 0xFFFF_FFFF; // netinet6/nd6.h

/// Picks the gateway prefix: the first configured IPv4 prefix, which
/// must contain a usable local address after the gateway address, or
/// the default when nothing is configured (Go `selectDarwinGateway`).
pub(crate) fn select_darwin_gateway(configured: &[String]) -> Result<IpNet> {
    if configured.is_empty() {
        return Ok(DEFAULT_DARWIN_GATEWAY.parse().unwrap());
    }
    for value in configured {
        let prefix: IpNet = value
            .parse()
            .map_err(|e| Error::Config(format!("invalid macOS gateway {value}: {e}")))?;
        if !matches!(prefix, IpNet::V4(_)) {
            continue;
        }
        let local = next_darwin_local_ipv4(prefix);
        if local.is_none_or(|local| !prefix.contains(&IpAddr::V4(local))) {
            return Err(Error::Config(format!(
                "macOS gateway {value} must contain at least one usable local IPv4 address after the gateway address"
            )));
        }
        return Ok(prefix);
    }
    Err(Error::Config(
        "macOS gateway requires at least one IPv4 prefix".into(),
    ))
}

/// The address after the gateway address (Go `nextDarwinLocalIPv4`).
pub(crate) fn next_darwin_local_ipv4(gateway: IpNet) -> Option<Ipv4Addr> {
    let IpNet::V4(net) = gateway else {
        return None;
    };
    let mut octets = net.addr().octets();
    for i in (0..4).rev() {
        octets[i] = octets[i].wrapping_add(1);
        if octets[i] != 0 {
            return Some(Ipv4Addr::from(octets));
        }
    }
    None
}

/// Builds the system routes: configured prefixes masked and
/// deduplicated, a default route split into the protected prefixes
/// (Go `buildDarwinSystemRoutes`).
pub(crate) fn build_darwin_system_routes(configured: &[String]) -> Result<Vec<IpNet>> {
    fn append(prefix: IpNet, routes: &mut Vec<IpNet>) {
        let prefix = prefix.trunc();
        if !routes.contains(&prefix) {
            routes.push(prefix);
        }
    }
    let mut routes: Vec<IpNet> = Vec::new();
    for value in configured {
        let prefix: IpNet = value
            .parse()
            .map_err(|e| Error::Config(format!("invalid system route {value}: {e}")))?;
        let prefix = prefix.trunc();
        if prefix.prefix_len() == 0 {
            for protected in darwin_protected_default_routes(matches!(prefix, IpNet::V4(_))) {
                append(protected, &mut routes);
            }
            continue;
        }
        append(prefix, &mut routes);
    }
    Ok(routes)
}

/// Splits a full default route into eight more-specific prefixes
/// covering everything but the zero /8, so the system's real default
/// route stays in place for outbound interface discovery
/// (Go `darwinProtectedDefaultRoutes`).
pub(crate) fn darwin_protected_default_routes(ipv4: bool) -> Vec<IpNet> {
    (0..8)
        .map(|i| {
            if ipv4 {
                IpNet::new(IpAddr::from([1u8 << i, 0, 0, 0]), 8 - i).unwrap()
            } else {
                let mut octets = [0u8; 16];
                octets[0] = 1 << i;
                IpNet::new(IpAddr::from(octets), 8 - i).unwrap()
            }
        })
        .collect()
}

/// The address family of a route message that is a default route:
/// destination and netmask both present and all zero
/// (Go `defaultRouteFamily`, with the message reduced to its
/// destination and netmask addresses).
pub(crate) fn default_route_family(dst: Option<IpAddr>, mask: Option<IpAddr>) -> Option<u8> {
    match (dst, mask) {
        (Some(IpAddr::V4(d)), Some(IpAddr::V4(m))) if d.is_unspecified() && m.is_unspecified() => {
            Some(2) // AF_INET
        }
        (Some(IpAddr::V6(d)), Some(IpAddr::V6(m))) if d.is_unspecified() && m.is_unspecified() => {
            Some(30) // AF_INET6 on darwin
        }
        _ => None,
    }
}

pub(crate) fn prefix_mask4(bits: u8) -> [u8; 4] {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits.min(32))
    };
    mask.to_be_bytes()
}

pub(crate) fn prefix_mask6(bits: u8) -> [u8; 16] {
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits.min(128))
    };
    mask.to_be_bytes()
}
