//! OneRing TCP TLS client mode, ported from the mt-box baseline
//! (`crates/xray-config/src/contract/one_ring.rs` +
//! `crates/xray-transport/src/utls_tls.rs`).
//!
//! Config surface: `tlsSettings.serverName` carries the marker
//! `onering:REAL:BUG`. `REAL` becomes the TLS server name (SNI and
//! the name a peer would see), `BUG` is carried in a private
//! ClientHello extension (type `0xff00`, server-name-list wire
//! shape) placed first in the extension order. The outbound
//! address stays independent and controls the socket destination.
//! OneRing forces ALPN `http/1.1` (a configured list of exactly
//! `["h2"]` stays `h2`, matching the baseline customizer) and
//! disables certificate verification, so it cannot be combined
//! with certificate pins or name constraints. It is a TCP TLS
//! ClientHello shape only: QUIC carriers and gRPC reject it at
//! config build (see infra/conf), as does REALITY.
//!
//! Internally the resolved bug name rides in the fingerprint
//! field as `onering:BUG`, exactly like the baseline, so the
//! protobuf/API path carries it without a schema change. A user
//! writing that fingerprint directly in JSON is still rejected
//! as an unknown fingerprint; only the serverName marker sets it.

use rustls::client::{UtlsExtension, UtlsHelloProfile};

use super::fingerprint::FingerprintProfile;

pub(crate) const ONE_RING_FINGERPRINT_PREFIX: &str = "onering:";
pub(crate) const ONE_RING_EXTENSION_TYPE: u16 = 0xff00;

/// Parses OneRing's `onering:REAL:BUG` marker into the real TLS
/// name and the name carried by its private ClientHello
/// extension. `Ok(None)` for ordinary names.
pub fn parse_one_ring_server_name(input: &str) -> Result<Option<(String, String)>, String> {
    if !input
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("onering:"))
    {
        return Ok(None);
    }
    let parts = input.splitn(3, ':').collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err("OneRing must use onering:REAL:BUG".into());
    }
    let real = parts[1].trim();
    let bug = parts[2].trim();
    let domain = |name: &str| -> Option<String> {
        let ascii = name.trim_end_matches('.').to_ascii_lowercase();
        if ascii.is_empty()
            || ascii.len() > 253
            || !ascii.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        Some(ascii)
    };
    let real = domain(real).ok_or_else(|| "OneRing REAL must be a valid TLS domain".to_owned())?;
    let bug = domain(bug).or_else(|| {
        bug.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|address| address.to_string())
    });
    let bug = bug.ok_or_else(|| "OneRing BUG must be a domain or IP address".to_owned())?;
    Ok(Some((real, bug)))
}

/// The bug name of an internal `onering:BUG` fingerprint, if any.
/// The fingerprint is lowercased by callers before lookup, which
/// is safe: bug names are domains or IP literals.
pub(crate) fn one_ring_bug_domain(fingerprint: &str) -> Option<&str> {
    fingerprint
        .trim()
        .strip_prefix(ONE_RING_FINGERPRINT_PREFIX)
        .filter(|bug| !bug.is_empty())
}

/// Encodes the private OneRing extension using the
/// server-name-list wire shape expected by its peer: list length,
/// host_name type, name length, name.
fn one_ring_extension_payload(bug_domain: &str) -> Vec<u8> {
    let name = bug_domain.as_bytes();
    let mut payload = Vec::with_capacity(name.len() + 5);
    payload.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    payload.push(0);
    payload.extend_from_slice(&(name.len() as u16).to_be_bytes());
    payload.extend_from_slice(name);
    payload
}

/// The fixed OneRing ClientHello shape: the baseline's
/// `one_ring_client_hello_plan` wire result (fixed TLS 1.2/1.3
/// versions and ciphers, private extension first, no extra
/// browser-profile extensions), expressed as a fingerprint
/// profile for the vendored rustls.
pub(crate) fn one_ring_profile(bug_domain: &str, config_alpn: &[Vec<u8>]) -> FingerprintProfile {
    let alpn = if config_alpn == [b"h2".to_vec()] {
        vec![b"h2".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    FingerprintProfile {
        hello: UtlsHelloProfile {
            ciphers: vec![0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8],
            extensions: vec![
                UtlsExtension::Raw(
                    ONE_RING_EXTENSION_TYPE,
                    one_ring_extension_payload(bug_domain),
                ),
                UtlsExtension::ServerName,
                UtlsExtension::Groups(vec![0x001d, 0x0017, 0x0018]),
                UtlsExtension::Raw(0x000b, vec![1, 0]),
                UtlsExtension::SigAlgs(vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501]),
                UtlsExtension::Versions(vec![0x0304, 0x0303]),
                UtlsExtension::KeyShares(vec![0x001d]),
                UtlsExtension::Alpn,
                UtlsExtension::Raw(0x0017, Vec::new()),
                UtlsExtension::SessionTicket,
            ],
            shuffle_extensions: false,
            alpn,
            ech_inner_psk_modes: false,
            quic: false,
        },
        tls13: true,
        cert_compression: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn one_ring_parse_selects_real_sni_and_preserves_normal_names() {
        assert_eq!(
            parse_one_ring_server_name("OneRing: real.example : bug.example ").unwrap(),
            Some(("real.example".into(), "bug.example".into()))
        );
        assert_eq!(
            parse_one_ring_server_name("onering:REAL.example:[2001:db8::1]").unwrap(),
            Some(("real.example".into(), "2001:db8::1".into()))
        );
        assert_eq!(
            parse_one_ring_server_name("onering:real.example:104.16.0.1").unwrap(),
            Some(("real.example".into(), "104.16.0.1".into()))
        );
        assert_eq!(parse_one_ring_server_name("plain.example").unwrap(), None);
        for input in [
            "onering:real",
            "onering::bug.example",
            "onering:real.example:",
            "onering:bad/name:bug.example",
            "onering:real.example:bad\nname",
        ] {
            assert!(parse_one_ring_server_name(input).is_err(), "{input:?}");
        }
    }

    /// Wire shape, mirroring the baseline shaping test: private
    /// extension first carrying the bug name, real SNI second,
    /// fixed ciphers, forced http/1.1 ALPN.
    #[test]
    fn one_ring_client_hello_starts_with_bug_extension_and_real_sni() {
        let profile = one_ring_profile("bug.example", &[b"h2".to_vec(), b"http/1.1".to_vec()]);
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(super::super::NoCertificateVerification::new()))
        .with_no_client_auth();
        config.alpn_protocols = profile.hello.alpn.clone();
        config.utls_hello = Some(Arc::new(profile.hello));
        let server_name = rustls::pki_types::ServerName::try_from("real.example").unwrap();
        let mut connection = rustls::client::ClientConnection::new(Arc::new(config), server_name)
            .expect("OneRing ClientConnection");
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).expect("write ClientHello");

        // Record header (5) + handshake header (4) + version (2)
        // + random (32) + session id (1 + len) + ciphers
        // (2 + len) + compression (1 + len) + extensions (2 + ..).
        let mut at = 5 + 4 + 2 + 32;
        let session_id_len = usize::from(hello[at]);
        at += 1 + session_id_len;
        let ciphers_len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        let ciphers: Vec<u16> = hello[at + 2..at + 2 + ciphers_len]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        assert_eq!(
            ciphers,
            vec![0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8]
        );
        at += 2 + ciphers_len;
        let compression_len = usize::from(hello[at]);
        at += 1 + compression_len;
        let extensions_len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        at += 2;
        let end = at + extensions_len;
        let mut types = Vec::new();
        let mut payloads: Vec<(u16, &[u8])> = Vec::new();
        while at < end {
            let typ = u16::from_be_bytes([hello[at], hello[at + 1]]);
            let len = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
            types.push(typ);
            payloads.push((typ, &hello[at + 4..at + 4 + len]));
            at += 4 + len;
        }
        assert_eq!(
            types,
            vec![
                ONE_RING_EXTENSION_TYPE,
                0x0000,
                0x000a,
                0x000b,
                0x000d,
                0x002b,
                0x0033,
                0x0010,
                0x0017,
                0x0023,
            ]
        );
        let payload = |typ: u16| payloads.iter().find(|(t, _)| *t == typ).map(|(_, p)| *p);
        let mut bug_name = Vec::new();
        bug_name.extend_from_slice(&14_u16.to_be_bytes());
        bug_name.push(0);
        bug_name.extend_from_slice(&11_u16.to_be_bytes());
        bug_name.extend_from_slice(b"bug.example");
        assert_eq!(payload(ONE_RING_EXTENSION_TYPE), Some(bug_name.as_slice()));
        let mut real_sni = Vec::new();
        real_sni.extend_from_slice(&15_u16.to_be_bytes());
        real_sni.push(0);
        real_sni.extend_from_slice(&12_u16.to_be_bytes());
        real_sni.extend_from_slice(b"real.example");
        assert_eq!(payload(0x0000), Some(real_sni.as_slice()));
        // ALPN: list length, then length-prefixed http/1.1.
        assert_eq!(
            payload(0x0010),
            Some([0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'].as_slice())
        );
    }

    #[test]
    fn one_ring_alpn_h2_only_stays_h2() {
        let profile = one_ring_profile("bug.example", &[b"h2".to_vec()]);
        assert_eq!(profile.hello.alpn, vec![b"h2".to_vec()]);
        let profile = one_ring_profile("bug.example", &[]);
        assert_eq!(profile.hello.alpn, vec![b"http/1.1".to_vec()]);
    }
}
