//! Destination selection used by Go's net.Resolver (net/addrselect.go).
use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr, UdpSocket};

// Precedence and label of the longest matching RFC 6724 policy prefix.
fn policy(ip: IpAddr) -> (u8, u8) {
    let IpAddr::V6(ip) = ip.to_canonical() else {
        return (35, 4);
    };
    let bits = ip.to_bits();
    match bits {
        1 => (50, 0),
        _ if bits >> 32 == 0 => (1, 3),
        _ if bits >> 96 == 0x20010000 => (5, 5),
        _ if bits >> 112 == 0x2002 => (30, 2),
        _ if bits >> 112 == 0x3ffe => (1, 12),
        _ if bits >> 118 == 0xfec0 >> 6 => (1, 11),
        _ if bits >> 121 == 0xfc >> 1 => (3, 13),
        _ => (40, 1),
    }
}

fn scope(ip: IpAddr) -> u8 {
    match ip.to_canonical() {
        ip if ip.is_loopback() => 2,
        IpAddr::V4(v4) if v4.is_link_local() => 2,
        IpAddr::V6(v6) if v6.is_unicast_link_local() => 2,
        IpAddr::V6(v6) if v6.is_multicast() => v6.octets()[1] & 15,
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0 => 5,
        _ => 14,
    }
}

fn source(ip: IpAddr) -> Option<IpAddr> {
    // UDP connect consults the routing table without sending a datagram.
    let bind = if ip.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 16], 0))
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(SocketAddr::new(ip, 53)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

pub(super) fn order(ips: &mut [IpAddr]) {
    order_with(ips, source)
}

pub(super) fn order_with(ips: &mut [IpAddr], source: impl Fn(IpAddr) -> Option<IpAddr>) {
    if ips.len() < 2 {
        return;
    }
    // Stable sort with one route lookup per address. No IPv4 prefix ranking.
    ips.sort_by_cached_key(|&dest| {
        Reverse(source(dest).map(|src| {
            let (precedence, label) = policy(dest);
            let prefix = match (src, dest) {
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    (a.to_bits() ^ b.to_bits()).leading_zeros().min(64)
                }
                _ => 0,
            };
            (
                scope(dest) == scope(src),
                label == policy(src).1,
                precedence,
                Reverse(scope(dest)),
                prefix,
            )
        }))
    });
}
