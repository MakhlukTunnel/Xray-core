use crate::common::errors::Result;
use crate::common::net::{Address, Destination};
use std::collections::HashMap;
use std::str::FromStr;

pub fn parse_x_forwarded_for(headers: &HashMap<String, String>) -> Vec<Address> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-forwarded-for") {
            return v
                .split(',')
                .filter_map(|s| Address::from_str(s.trim()).ok())
                .collect();
        }
    }
    Vec::new()
}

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

/// Client-IP headers in accuracy order: Cloudflare sets
/// `CF-Connecting-IP` to the single real client (and strips any
/// client-supplied copy), nginx-style proxies set `X-Real-IP`,
/// and `X-Forwarded-For` is a chain whose first hop is the
/// original client but is trivially prepended to by the client
/// itself when the first proxy appends instead of overwriting.
pub const CLIENT_IP_HEADERS: [&str; 3] = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"];

/// Resolve the real client address behind an HTTP reverse proxy
/// or CDN for the ws/httpupgrade/xhttp/grpc inbound transports.
///
/// Trust model — forwarded headers are only believed when the
/// immediate peer cannot be the end client spoofing them:
///
/// * `trusted` (`sockopt.trustedXForwardedFor`) configured: Go
///   semantics, a configured marker header must be present in
///   the request (the marker may be `CF-Connecting-IP` itself
///   behind Cloudflare). This is the CDN case: the peer is the
///   CDN edge, so also firewall the origin or listen on
///   localhost, otherwise a direct client can send the marker.
/// * `trusted` empty: only a loopback peer is believed, i.e.
///   the inbound listens on localhost behind a same-host proxy
///   (nginx/Caddy/cloudflared). A direct remote client sending
///   these headers is ignored and logged.
///
/// The resolved address keeps port 0 like Go
/// `ApplyTrustedXForwardedFor`: the proxy's ephemeral port is
/// not the client's. An unparsable first hop keeps `remote`
/// (never skip to a later hop, which the client controls).
pub fn resolve_client_addr(
    headers: &[(&str, &str)],
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr {
    let first_value = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
            .filter(|value| !value.trim().is_empty())
    };
    let Some((name, value)) = CLIENT_IP_HEADERS
        .iter()
        .find_map(|name| first_value(name).map(|value| (*name, value)))
    else {
        return remote;
    };
    let believed = if trusted.is_empty() {
        remote.ip().is_loopback()
    } else {
        trusted.iter().any(|marker| {
            headers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(marker))
        })
    };
    if !believed {
        if trusted.is_empty() {
            crate::common::errors::log_warning(format!(
                "received \"{name}\" from {remote} but the peer is not \
                 loopback and \"sockopt.trustedXForwardedFor\" is not \
                 configured; ignoring it and using the real remote address"
            ));
        } else {
            crate::common::errors::log_error(format!(
                "ignored potentially forged \"{name}\" from {remote}: {value}"
            ));
        }
        return remote;
    }
    let first_hop = value.split(',').next().unwrap_or_default();
    match parse_client_ip(first_hop) {
        Some(ip) => std::net::SocketAddr::new(ip, 0),
        None => remote,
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
mod resolve_client_addr_tests {
    use super::resolve_client_addr;
    use std::net::SocketAddr;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_peer_trusted_without_config_priority_cf_real_xff() {
        let remote = addr("127.0.0.1:51000");
        let headers = [
            ("x-forwarded-for", "198.51.100.1, 10.0.0.1"),
            ("x-real-ip", "198.51.100.2"),
            ("cf-connecting-ip", "198.51.100.3"),
        ];
        assert_eq!(
            resolve_client_addr(&headers, &[], remote),
            addr("198.51.100.3:0")
        );
        assert_eq!(
            resolve_client_addr(&headers[..2], &[], remote),
            addr("198.51.100.2:0")
        );
        assert_eq!(
            resolve_client_addr(&headers[..1], &[], remote),
            addr("198.51.100.1:0")
        );
        // IPv6 loopback peer, bracketed IPv6 client with port.
        assert_eq!(
            resolve_client_addr(
                &[("x-forwarded-for", "[2001:db8::8]:443, 10.0.0.1")],
                &[],
                addr("[::1]:51000")
            ),
            addr("[2001:db8::8]:0")
        );
        // IPv4:port hop and IPv4-mapped IPv6 normalize.
        assert_eq!(
            resolve_client_addr(&[("x-real-ip", "198.51.100.4:12345")], &[], remote),
            addr("198.51.100.4:0")
        );
        assert_eq!(
            resolve_client_addr(&[("cf-connecting-ip", "::ffff:198.51.100.5")], &[], remote),
            addr("198.51.100.5:0")
        );
    }

    #[test]
    fn remote_peer_ignored_without_marker() {
        let remote = addr("203.0.113.9:51000");
        for headers in [
            vec![("cf-connecting-ip", "198.51.100.3")],
            vec![("x-real-ip", "198.51.100.2")],
            vec![("x-forwarded-for", "198.51.100.1")],
        ] {
            assert_eq!(resolve_client_addr(&headers, &[], remote), remote);
        }
        // Private (container/LAN) peer is not loopback: also ignored.
        let lan = addr("172.17.0.1:51000");
        assert_eq!(
            resolve_client_addr(&[("x-real-ip", "198.51.100.2")], &[], lan),
            lan
        );
    }

    #[test]
    fn configured_marker_required_and_sufficient_for_cdn_peer() {
        let cdn = addr("203.0.113.9:51000");
        let trusted = vec!["CF-Connecting-IP".to_string()];
        assert_eq!(
            resolve_client_addr(&[("cf-connecting-ip", "198.51.100.3")], &trusted, cdn),
            addr("198.51.100.3:0")
        );
        // Marker configured but absent: even a loopback peer is
        // not believed (request did not come through the CDN).
        let loopback = addr("127.0.0.1:51000");
        assert_eq!(
            resolve_client_addr(&[("x-forwarded-for", "198.51.100.1")], &trusted, loopback),
            loopback
        );
        // Separate marker header, Go semantics.
        let trusted = vec!["X-Trusted-CDN".to_string()];
        assert_eq!(
            resolve_client_addr(
                &[
                    ("x-forwarded-for", "198.51.100.1, 203.0.113.9"),
                    ("x-trusted-cdn", "1"),
                ],
                &trusted,
                cdn
            ),
            addr("198.51.100.1:0")
        );
    }

    #[test]
    fn invalid_or_empty_candidate_keeps_remote() {
        let remote = addr("127.0.0.1:51000");
        for headers in [
            vec![("x-forwarded-for", "domain.example, 198.51.100.1")],
            vec![("cf-connecting-ip", "not-an-ip")],
            vec![("x-real-ip", "")],
            vec![],
        ] {
            assert_eq!(resolve_client_addr(&headers, &[], remote), remote);
        }
    }
}
