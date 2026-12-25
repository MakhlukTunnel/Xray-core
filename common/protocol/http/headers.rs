use crate::common::errors::Result;
use crate::common::net::{Address, Destination};
use std::collections::HashMap;
use std::str::FromStr;

pub fn remove_hop_by_hop_headers(headers: &mut HashMap<String, String>) {
    let hop_by_hop = [
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "connection",
    ];
    for h in hop_by_hop {
        headers.retain(|k, _| !k.eq_ignore_ascii_case(h));
    }
}

pub fn parse_host(raw_host: &str, default_port: u16) -> Result<Destination> {
    let raw = raw_host.trim();
    if let Some((h, p)) = raw.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        let addr = Address::from_str(h)?;
        return Ok(Destination::tcp(addr, port));
    }
    let addr = Address::from_str(raw)?;
    Ok(Destination::tcp(addr, default_port))
}

/// Resolve the real client address behind an HTTP reverse
/// proxy, shared by the ws/httpupgrade/xhttp/grpc/httpcustom
/// inbound transports. A global/public listen normally gets
/// the accurate address from the PROXY protocol header at the
/// listener layer (`acceptProxyProtocol`, e.g. HAProxy
/// `send-proxy`); the headers below cover the proxy cases
/// PROXY protocol cannot:
///
/// * `CF-Connecting-IP`, believed **only** when the peer is in
///   Cloudflare's published ranges (cloudflare.com/ips) — the
///   origin listen behind the Cloudflare CDN. It wins over
///   X-Forwarded-For, whose first hop a client can spoof
///   through the CDN.
/// * `X-Forwarded-For`, believed only from a loopback peer,
///   i.e. the inbound listens on localhost behind a same-host
///   proxy (nginx/Caddy/cloudflared).
///
/// Any other peer sending either header is ignored and logged;
/// there is no marker-header opt-in. The resolved address
/// keeps port 0: the proxy's ephemeral port is not the
/// client's. An unparsable candidate keeps `remote` (never
/// skip to a later X-Forwarded-For hop, which the client
/// controls).
pub fn parse_x_forwarded_for(
    headers: &[(&str, &str)],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
            .filter(|value| !value.trim().is_empty())
    };
    if let Some(value) = header("cf-connecting-ip") {
        if is_cloudflare_ip(remote.ip()) {
            return match parse_client_ip(value) {
                Some(ip) => std::net::SocketAddr::new(ip, 0),
                None => remote,
            };
        }
        if header("x-forwarded-for").is_none() || !remote.ip().is_loopback() {
            crate::common::errors::log_warning_fmt(format_args!(
                "received \"cf-connecting-ip\" from {remote} but the peer is not \
                 in a Cloudflare range; ignoring it"
            ));
        }
    }
    let Some(value) = header("x-forwarded-for") else {
        return remote;
    };
    if !remote.ip().is_loopback() {
        crate::common::errors::log_warning_fmt(format_args!(
            "received \"x-forwarded-for\" from {remote} but the peer is not \
             loopback; ignoring it and using the real remote address"
        ));
        return remote;
    }
    let first_hop = value.split(',').next().unwrap_or_default();
    match parse_client_ip(first_hop) {
        Some(ip) => std::net::SocketAddr::new(ip, 0),
        None => remote,
    }
}

/// Cloudflare's published proxy ranges (cloudflare.com/ips,
/// checked 2026-12-25; last change 2023-09-28). Only peers in
/// these ranges may assert `CF-Connecting-IP`.
fn is_cloudflare_ip(ip: std::net::IpAddr) -> bool {
    // (network, prefix length)
    const V4: &[(u32, u32)] = &[
        (0x6715_f400, 22), // 103.21.244.0/22
        (0x6716_c800, 22), // 103.22.200.0/22
        (0x671f_0400, 22), // 103.31.4.0/22
        (0x6810_0000, 13), // 104.16.0.0/13
        (0x6818_0000, 14), // 104.24.0.0/14
        (0x6ca2_c000, 18), // 108.162.192.0/18
        (0x8300_4800, 22), // 131.0.72.0/22
        (0x8d65_4000, 18), // 141.101.64.0/18
        (0xa29e_0000, 15), // 162.158.0.0/15
        (0xac40_0000, 13), // 172.64.0.0/13
        (0xadf5_3000, 20), // 173.245.48.0/20
        (0xbc72_6000, 20), // 188.114.96.0/20
        (0xbe5d_f000, 20), // 190.93.240.0/20
        (0xc5ea_f000, 22), // 197.234.240.0/22
        (0xc629_8000, 17), // 198.41.128.0/17
    ];
    const V6: &[(u128, u32)] = &[
        (0x2400_cb00 << 96, 32), // 2400:cb00::/32
        (0x2606_4700 << 96, 32), // 2606:4700::/32
        (0x2803_f800 << 96, 32), // 2803:f800::/32
        (0x2405_b500 << 96, 32), // 2405:b500::/32
        (0x2405_8100 << 96, 32), // 2405:8100::/32
        (0x2a06_98c0 << 96, 29), // 2a06:98c0::/29
        (0x2c0f_f248 << 96, 32), // 2c0f:f248::/32
    ];
    match normalize_ip(ip) {
        std::net::IpAddr::V4(ip) => {
            let ip = u32::from(ip);
            V4.iter()
                .any(|&(net, prefix)| ip >> (32 - prefix) == net >> (32 - prefix))
        }
        std::net::IpAddr::V6(ip) => {
            let ip = u128::from(ip);
            V6.iter()
                .any(|&(net, prefix)| ip >> (128 - prefix) == net >> (128 - prefix))
        }
    }
}

/// Parse one forwarded hop: bare IPv4/IPv6, `[IPv6]` with an
/// optional `:port`, or `IPv4:port` (some proxies append the
/// client port). IPv4-mapped IPv6 becomes IPv4, like Go
/// `net.ParseAddress`.
fn parse_client_ip(raw: &str) -> Option<std::net::IpAddr> {
    let raw = raw.trim();
    let bare = if let Some(rest) = raw.strip_prefix('[') {
        let (inside, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        inside
    } else if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Some(normalize_ip(ip));
    } else {
        // IPv4:port — a bare IPv6 address already parsed above,
        // so a remaining colon can only separate a port.
        raw.rsplit_once(':').map(|(host, _)| host).unwrap_or(raw)
    };
    bare.trim()
        .parse::<std::net::IpAddr>()
        .ok()
        .map(normalize_ip)
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(ip)),
        ip => ip,
    }
}

#[cfg(test)]
mod parse_x_forwarded_for_tests {
    use super::parse_x_forwarded_for;
    use std::net::SocketAddr;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_peer_trusted_without_config_xff_only() {
        let remote = addr("127.0.0.1:51000");
        let headers = [
            ("x-forwarded-for", "198.51.100.1, 10.0.0.1"),
            ("x-real-ip", "198.51.100.2"),
            ("cf-connecting-ip", "198.51.100.3"),
        ];
        // Only X-Forwarded-For is consulted; cf-connecting-ip
        // and x-real-ip never override it.
        assert_eq!(
            parse_x_forwarded_for(&headers, remote),
            addr("198.51.100.1:0")
        );
        assert_eq!(parse_x_forwarded_for(&headers[1..], remote), remote);
        // IPv6 loopback peer, bracketed IPv6 client with port.
        assert_eq!(
            parse_x_forwarded_for(
                &[("x-forwarded-for", "[2001:db8::8]:443, 10.0.0.1")],
                addr("[::1]:51000")
            ),
            addr("[2001:db8::8]:0")
        );
        // IPv4:port hop and IPv4-mapped IPv6 normalize.
        assert_eq!(
            parse_x_forwarded_for(&[("x-forwarded-for", "198.51.100.4:12345")], remote),
            addr("198.51.100.4:0")
        );
        assert_eq!(
            parse_x_forwarded_for(&[("x-forwarded-for", "::ffff:198.51.100.5")], remote),
            addr("198.51.100.5:0")
        );
    }

    #[test]
    fn remote_peer_ignored_even_with_marker_headers() {
        let remote = addr("203.0.113.9:51000");
        for headers in [
            vec![("cf-connecting-ip", "198.51.100.3")],
            vec![("x-real-ip", "198.51.100.2")],
            vec![("x-forwarded-for", "198.51.100.1")],
            // Marker headers do not opt in: no trusted-marker list.
            vec![
                ("x-forwarded-for", "198.51.100.1"),
                ("x-trusted-cdn", "1"),
                ("cf-connecting-ip", "198.51.100.3"),
            ],
        ] {
            assert_eq!(parse_x_forwarded_for(&headers, remote), remote);
        }
        // Private (container/LAN) peer is not loopback: also ignored.
        let lan = addr("172.17.0.1:51000");
        assert_eq!(
            parse_x_forwarded_for(&[("x-forwarded-for", "198.51.100.2")], lan),
            lan
        );
    }

    #[test]
    fn cf_connecting_ip_only_from_cloudflare_peer() {
        let headers = [
            ("cf-connecting-ip", "198.51.100.3"),
            ("x-forwarded-for", "203.0.113.66, 198.51.100.3"),
        ];
        // Cloudflare IPv4 + IPv6 peers: CF-Connecting-IP wins
        // over the spoofable first X-Forwarded-For hop.
        for peer in [
            "104.16.1.2:443",
            "172.71.9.9:443",
            "[2606:4700::6810:1]:443",
        ] {
            assert_eq!(
                parse_x_forwarded_for(&headers, addr(peer)),
                addr("198.51.100.3:0"),
                "{peer}"
            );
        }
        // Just outside a Cloudflare range, and loopback: the
        // header is not believed (loopback still gets XFF).
        let outside = addr("104.32.0.1:443");
        assert_eq!(parse_x_forwarded_for(&headers, outside), outside);
        assert_eq!(
            parse_x_forwarded_for(&headers, addr("127.0.0.1:51000")),
            addr("203.0.113.66:0")
        );
        // Invalid CF-Connecting-IP from a Cloudflare peer keeps
        // the peer address.
        let cf = addr("104.16.1.2:443");
        assert_eq!(
            parse_x_forwarded_for(&[("cf-connecting-ip", "not-an-ip")], cf),
            cf
        );
    }

    #[test]
    fn invalid_or_empty_candidate_keeps_remote() {
        let remote = addr("127.0.0.1:51000");
        for headers in [
            vec![("x-forwarded-for", "domain.example, 198.51.100.1")],
            vec![("x-forwarded-for", "not-an-ip")],
            vec![("x-forwarded-for", "")],
            vec![],
        ] {
            assert_eq!(parse_x_forwarded_for(&headers, remote), remote);
        }
    }
}
