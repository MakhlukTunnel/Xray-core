//! FreeBSD TUN support, following `proxy/tun/tun_freebsd.go` in
//! official Xray-core.
//!
//! The platform-independent decisions (gateway selection, system route
//! building, resolvconf takeover checks, route-message family
//! matching) are ported and tested on every platform. The device
//! itself (wireguard tun, escape FIB, resolvconf invocation, route
//! socket writes) is not yet ported: the device type remains the
//! shared runner, and no FreeBSD parity is claimed for it.
#![allow(dead_code)]

use crate::common::errors::{Error, Result};
use crate::common::ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr};

pub use super::tun_windows::WindowsTunDevice as FreebsdTunDevice;

pub(crate) const TUN_HEADER_SIZE: usize = 4;
pub(crate) const DEFAULT_FREEBSD_GATEWAY: &str = "169.254.10.1/30";
/// The routing table outbound sockets are switched to so their traffic
/// bypasses the TUN routes in the default FIB. Requires the boot
/// tunable net.fibs >= 2.
pub(crate) const ESCAPE_FIB: i32 = 1;

/// Picks the gateway prefix and the local address after it: the first
/// configured IPv4 prefix, or the default when nothing is configured
/// (Go `selectFreeBSDGateway`).
pub(crate) fn select_freebsd_gateway(configured: &[String]) -> Result<(IpNet, Ipv4Addr)> {
    let mut gateway: IpNet = DEFAULT_FREEBSD_GATEWAY.parse().unwrap();
    if !configured.is_empty() {
        let mut found = false;
        for value in configured {
            let prefix: IpNet = value
                .parse()
                .map_err(|e| Error::Config(format!("invalid FreeBSD gateway {value}: {e}")))?;
            if matches!(prefix, IpNet::V4(_)) {
                gateway = prefix;
                found = true;
                break;
            }
        }
        if !found {
            return Err(Error::Config(
                "FreeBSD gateway requires at least one IPv4 prefix".into(),
            ));
        }
    }
    let local = next_local_ipv4(gateway);
    match local {
        Some(local) if gateway.contains(&IpAddr::V4(local)) => Ok((gateway, local)),
        _ => Err(Error::Config(format!(
            "FreeBSD gateway {gateway} must contain at least one usable local IPv4 address after the gateway address"
        ))),
    }
}

/// The address after the gateway address (Go `nextLocalIPv4`).
pub(crate) fn next_local_ipv4(gateway: IpNet) -> Option<Ipv4Addr> {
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

/// Whether resolv.conf lists `addr` as a nameserver and no other one
/// except on loopback (Go `exclusiveNameserver`). With
/// inclusive_interfaces in resolvconf.conf the exclusive marking is
/// ignored and the DHCP nameservers stay listed, and the system falls
/// back to them: that leak does not count as applied. A loopback
/// nameserver alongside is a local resolver that resolvconf feeds.
pub(crate) fn exclusive_nameserver(resolv_conf: &str, addr: IpAddr) -> bool {
    let mut found = false;
    for line in resolv_conf.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 || fields[0] != "nameserver" {
            continue;
        }
        if fields[1] == addr.to_string() {
            found = true;
            continue;
        }
        match fields[1].parse::<IpAddr>() {
            Ok(other) if other.is_loopback() => {}
            _ => return false,
        }
    }
    found
}

/// Whether a line of `content` is the keyword followed by the address,
/// as in `forward-addr: 10.0.0.1` (Go `hasDirective`).
pub(crate) fn has_directive(content: &str, keyword: &str, addr: IpAddr) -> bool {
    content.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() == 2 && fields[0] == keyword && fields[1] == addr.to_string()
    })
}

/// The value of `name=value` in a sh-style config such as
/// resolvconf.conf, without surrounding quotes, or empty when it is
/// not set (Go `shellAssignment`).
pub(crate) fn shell_assignment(content: &str, name: &str) -> String {
    for line in content.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix(&format!("{name}=")) {
            return value.trim_matches(|c| c == '"' || c == '\'').to_owned();
        }
    }
    String::new()
}

/// Whether the resolvconf takeover is in effect, from the contents of
/// /etc/resolv.conf, /etc/resolvconf.conf and the unbound config it
/// names (Go `resolvconfApplied`, with file reading left to the
/// caller).
pub(crate) fn resolvconf_applied(
    resolv_conf: &str,
    resolvconf_conf: Option<&str>,
    unbound_conf: Option<&str>,
    addr: IpAddr,
) -> bool {
    if exclusive_nameserver(resolv_conf, addr) {
        return true;
    }
    let Some(resolvconf_conf) = resolvconf_conf else {
        return false;
    };
    if !shell_assignment(resolvconf_conf, "unbound_conf").is_empty()
        && let Some(forwarders) = unbound_conf
    {
        return has_directive(forwarders, "forward-addr:", addr);
    }
    false
}

/// Builds the system routes: configured prefixes masked and
/// deduplicated, a default route split into the protected prefixes
/// (Go `buildSystemRoutes`).
pub(crate) fn build_system_routes(configured: &[String]) -> Result<Vec<IpNet>> {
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
        if prefix.prefix_len() == 0 {
            for protected in protected_default_routes(matches!(prefix, IpNet::V4(_))) {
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
/// (Go `protectedDefaultRoutes`).
pub(crate) fn protected_default_routes(ipv4: bool) -> Vec<IpNet> {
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

/// The address family of a route message that is a default route
/// (Go `defaultRouteFamily`, reduced to destination and netmask).
pub(crate) fn default_route_family(dst: Option<IpAddr>, mask: Option<IpAddr>) -> Option<u8> {
    match (dst, mask) {
        (Some(IpAddr::V4(d)), Some(IpAddr::V4(m))) if d.is_unspecified() && m.is_unspecified() => {
            Some(2) // AF_INET
        }
        (Some(IpAddr::V6(d)), Some(IpAddr::V6(m))) if d.is_unspecified() && m.is_unspecified() => {
            Some(28) // AF_INET6 on freebsd
        }
        _ => None,
    }
}

/// The default prefix of an address family (Go `defaultPrefix`).
pub(crate) fn default_prefix(ipv6: bool) -> IpNet {
    if ipv6 {
        "::/0".parse().unwrap()
    } else {
        "0.0.0.0/0".parse().unwrap()
    }
}

pub(crate) fn prefix_mask4(bits: u8) -> [u8; 4] {
    super::tun_darwin::prefix_mask4(bits)
}

pub(crate) fn prefix_mask6(bits: u8) -> [u8; 16] {
    super::tun_darwin::prefix_mask6(bits)
}
