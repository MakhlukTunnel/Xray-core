use super::remoteaddr::{
    GrpcPeerContext, local_addr_from_context, parse_address_go, remote_addr_from_context,
};
use crate::common::net::Address;
use std::net::SocketAddr;

fn peer(metadata: Vec<(&str, &str)>) -> GrpcPeerContext {
    GrpcPeerContext::new(
        Some("127.0.0.1:12345".parse().unwrap()),
        Some("127.0.0.1:443".parse().unwrap()),
        metadata
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

#[test]
fn remote_addr_from_context_matrix() {
    let peer_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    // No metadata at all: peer address.
    assert_eq!(remote_addr_from_context(&peer(vec![])), peer_addr);
    // Loopback peer (localhost listen behind a proxy):
    // X-Forwarded-For believed, first hop, port 0.
    assert_eq!(
        remote_addr_from_context(&peer(vec![("X-Forwarded-For", "2.2.2.2, 3.3.3.3")])).to_string(),
        "2.2.2.2:0"
    );
    // Non-loopback peer: ignored even with a marker header
    // present (spoofable; no marker opt-in).
    let direct = GrpcPeerContext::new(
        Some("203.0.113.9:12345".parse().unwrap()),
        None,
        vec![
            ("X-Forwarded-For".into(), "5.5.5.5".into()),
            ("X-Trusted-CDN".into(), "1".into()),
        ],
    );
    assert_eq!(
        remote_addr_from_context(&direct).to_string(),
        "203.0.113.9:12345"
    );
    // Only X-Forwarded-For is consulted; other client-IP
    // headers never override it.
    assert_eq!(
        remote_addr_from_context(&peer(vec![
            ("X-Forwarded-For", "5.5.5.5"),
            ("X-Real-IP", "6.6.6.6"),
            ("CF-Connecting-IP", "7.7.7.7"),
        ]))
        .to_string(),
        "5.5.5.5:0"
    );
    // Empty first value is treated as absent.
    assert_eq!(
        remote_addr_from_context(&peer(vec![("X-Forwarded-For", "")])),
        peer_addr
    );
    // Only the first X-Forwarded-For value is considered.
    assert_eq!(
        remote_addr_from_context(&peer(vec![
            ("X-Forwarded-For", "6.6.6.6"),
            ("X-Forwarded-For", "7.7.7.7"),
        ]))
        .to_string(),
        "6.6.6.6:0"
    );
    // Metadata keys match case-insensitively (grpc-go lowercases).
    assert_eq!(
        remote_addr_from_context(&peer(vec![("x-forwarded-for", "8.8.8.8")])).to_string(),
        "8.8.8.8:0"
    );
    // First hop is a domain: peer address kept.
    assert_eq!(
        remote_addr_from_context(&peer(vec![("X-Forwarded-For", "domain.example, 10.0.0.1")])),
        peer_addr
    );
    // IPv6 first hop, bracketed and bare; IPv4-mapped becomes IPv4.
    for (value, expected) in [
        ("[2001:db8::8], 10.0.0.1", "[2001:db8::8]:0"),
        ("2001:db8::9", "[2001:db8::9]:0"),
        ("::ffff:198.51.100.9", "198.51.100.9:0"),
        (" 198.51.100.10 , 10.0.0.1", "198.51.100.10:0"),
    ] {
        assert_eq!(
            remote_addr_from_context(&peer(vec![("X-Forwarded-For", value)])).to_string(),
            expected,
            "{value}"
        );
    }
    // No peer in context: 0.0.0.0:0, and X-Forwarded-For does
    // not override it (the peer is not loopback).
    assert_eq!(
        remote_addr_from_context(&GrpcPeerContext::default()).to_string(),
        "0.0.0.0:0"
    );
    let no_peer_forwarded = GrpcPeerContext::new(
        None,
        None,
        vec![("x-forwarded-for".into(), "2.2.2.2".into())],
    );
    assert_eq!(
        remote_addr_from_context(&no_peer_forwarded).to_string(),
        "0.0.0.0:0"
    );
}

#[test]
fn local_addr_from_context_cases() {
    assert_eq!(
        local_addr_from_context(&peer(vec![])).to_string(),
        "127.0.0.1:443"
    );
    assert_eq!(
        local_addr_from_context(&GrpcPeerContext::default()).to_string(),
        "0.0.0.0:0"
    );
}

#[test]
fn parse_address_go_matrix() {
    for (input, expected) in [
        ("2.2.2.2", Address::Ipv4("2.2.2.2".parse().unwrap())),
        (
            "[2001:db8::1]",
            Address::Ipv6("2001:db8::1".parse().unwrap()),
        ),
        (
            "::ffff:198.51.100.9",
            Address::Ipv4("198.51.100.9".parse().unwrap()),
        ),
        (
            " 198.51.100.10 ",
            Address::Ipv4("198.51.100.10".parse().unwrap()),
        ),
        // Brackets not wrapping the whole string stay a domain.
        (" [2001:db8::1] ", Address::Domain("[2001:db8::1]".into())),
        ("domain.example", Address::Domain("domain.example".into())),
        ("", Address::Domain(String::new())),
        ("[]", Address::Domain(String::new())),
        // Leading-zero IPv4 is rejected by Go net.ParseIP too.
        ("02.2.2.2", Address::Domain("02.2.2.2".into())),
        ("198.51.100.8:80", Address::Domain("198.51.100.8:80".into())),
    ] {
        assert_eq!(parse_address_go(input), expected, "{input:?}");
    }
}

/// Interop: run testing/interop/grpc/remoteaddr.go built from the
/// Go baseline; it prints family + String() for the same input
/// matrix through common/net.ParseAddress, compared here against
/// parse_address_go.
#[test]
#[ignore = "needs Go interop driver via XRAY_GRPC189_GO"]
fn parse_address_interop_go() {
    let driver = std::env::var("XRAY_GRPC189_GO").unwrap();
    let output = std::process::Command::new(driver).output().unwrap();
    assert!(output.status.success(), "driver failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut checked = 0;
    for line in stdout.lines() {
        let mut parts = line.splitn(3, ' ');
        let idx: usize = parts.next().unwrap().parse().unwrap();
        let family = parts.next().unwrap();
        let text = parts.next().unwrap_or("");
        let addr = parse_address_go(INTEROP_INPUTS[idx]);
        let (want_family, want_text) = match &addr {
            Address::Ipv4(ip) => ("ipv4", ip.to_string()),
            Address::Ipv6(ip) => ("ipv6", format!("[{ip}]")),
            Address::Domain(domain) => ("domain", domain.clone()),
        };
        assert_eq!(
            (family, text),
            (want_family, want_text.as_str()),
            "input {:?}",
            INTEROP_INPUTS[idx]
        );
        checked += 1;
    }
    assert_eq!(checked, INTEROP_INPUTS.len());
}

// Shared with testing/interop/grpc/remoteaddr.go; keep both in sync.
const INTEROP_INPUTS: &[&str] = &[
    "2.2.2.2",
    "[2001:db8::1]",
    "2001:db8::9",
    "::ffff:198.51.100.9",
    " 198.51.100.10 ",
    " [2001:db8::1] ",
    "domain.example",
    "",
    "[]",
    "02.2.2.2",
    "198.51.100.8:80",
    "localhost",
    "0.0.0.0",
    "::",
    "[::1]",
    "fe80::1%eth0",
];
