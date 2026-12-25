use super::config::{LimitFallbackConfig, RealityConfig};
use crate::common::base64::Engine;
use crate::common::crypto::hash::hkdf_sha256;
use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use crate::transport::internet::tls::TlsServer;
use crate::transport::internet::websocket::ws::PrefixedStream;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn decode_reality_key32(raw: &str) -> Result<[u8; 32]> {
    let t = raw.trim();
    let bytes = if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        crate::common::hex::decode(t)
            .map_err(|e| Error::Config(format!("Invalid REALITY hex key: {}", e)))?
    } else {
        crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(t.trim_end_matches('='))
            .or_else(|_| crate::common::base64::engine::general_purpose::STANDARD.decode(t))
            .map_err(|e| Error::Config(format!("Invalid REALITY key (base64url/hex): {}", e)))?
    };
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| Error::Config(format!("REALITY key must be 32 bytes, got {}", len)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityAuthSession {
    pub version: (u8, u8, u8),
    pub timestamp: u32,
    pub short_id: Vec<u8>,
}

pub fn derive_auth_key(shared_secret: &[u8; 32], random_salt_20: &[u8]) -> [u8; 32] {
    let mut auth_key = [0u8; 32];
    hkdf_sha256(
        Some(random_salt_20),
        shared_secret,
        b"REALITY",
        &mut auth_key,
    )
    .expect("32 bytes is valid length for HKDF-SHA256");
    auth_key
}

pub fn seal_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8],
    version: (u8, u8, u8),
    timestamp: u32,
    short_id: &[u8],
    client_hello_raw: &[u8],
) -> Result<[u8; 32]> {
    let mut pt = [0u8; 16];
    pt[0..3].copy_from_slice(&[version.0, version.1, version.2]);
    pt[4..8].copy_from_slice(&timestamp.to_be_bytes());
    let sid_len = short_id.len().min(8);
    pt[8..8 + sid_len].copy_from_slice(&short_id[..sid_len]);
    let cipher = Aes256Gcm::new_from_slice(auth_key)
        .map_err(|e| Error::Protocol(format!("Invalid AES-GCM key: {:?}", e)))?;
    let ct = cipher
        .encrypt(
            &Nonce::try_from(nonce_12).expect("12-byte nonce"),
            Payload {
                msg: &pt,
                aad: client_hello_raw,
            },
        )
        .map_err(|e| Error::Protocol(format!("REALITY SessionId seal error: {:?}", e)))?;
    ct.try_into()
        .map_err(|_| Error::Protocol("Sealed session ID must be 32 bytes".into()))
}

pub fn open_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8],
    sealed_session_id: &[u8; 32],
    client_hello_raw: &[u8],
) -> Result<RealityAuthSession> {
    let cipher = Aes256Gcm::new_from_slice(auth_key)
        .map_err(|e| Error::Protocol(format!("Invalid AES-GCM key: {:?}", e)))?;
    let pt = cipher
        .decrypt(
            &Nonce::try_from(nonce_12).expect("12-byte nonce"),
            Payload {
                msg: sealed_session_id,
                aad: client_hello_raw,
            },
        )
        .map_err(|e| Error::Protocol(format!("REALITY SessionId open auth error: {:?}", e)))?;
    if pt.len() != 16 {
        return Err(Error::Protocol(
            "Decrypted session plaintext must be 16 bytes".into(),
        ));
    }
    Ok(RealityAuthSession {
        version: (pt[0], pt[1], pt[2]),
        timestamp: u32::from_be_bytes([pt[4], pt[5], pt[6], pt[7]]),
        short_id: pt[8..16].to_vec(),
    })
}

fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    hmac_sha512_parts(key, &[message])
}

fn hmac_sha512_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    use sha2::Digest;
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        key_block[..64].copy_from_slice(&sha2::Sha512::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha2::Sha512::new();
    inner.update(key_block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = sha2::Sha512::new();
    outer.update(key_block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().into()
}

/// ML-DSA-65 signature size (FIPS 204), the value of the REALITY
/// temp certificate's extra extension (OID 0.0 in Go).
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-65 public key (`mldsa65Verify`) size.
pub const MLDSA65_VERIFY_LEN: usize = 1952;

fn mldsa65_sign(seed: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    use ml_dsa::{MlDsa65, Seed, Signer, SigningKey};
    let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    // Go `Mldsa65Key.SignDeterministic(h.Sum(nil), nil)`: empty
    // context string.
    let sig = key.try_sign(message).ok()?;
    Some(sig.encode().to_vec())
}

fn mldsa65_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&enc).verify_with_context(message, &[], &sig)
}

/// Decode a Go REALITY base64.RawURLEncoding value of an exact
/// length; the error text matches infra/conf/transport_security.go.
pub fn decode_reality_b64_exact(raw: &str, len: usize, field: &str) -> Result<Vec<u8>> {
    let bytes = crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| Error::Config(format!("invalid \"{field}\": {raw}")))?;
    if bytes.len() != len {
        return Err(Error::Config(format!("invalid \"{field}\": {raw}")));
    }
    Ok(bytes)
}

/// Go `common/crypto.RandBetween`: swap when inverted, `d` 0 or
/// 1 returns `from`, otherwise `from + rand[0, d)` (upper bound
/// exclusive).
pub fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    use rand::RngExt;
    from + rand::rng().random_range(0..d)
}

fn query_escape(value: &str) -> String {
    // Go url.QueryEscape.
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn query_unescape(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go infra/conf REALITY client `spiderX` build: default `/`,
/// must start with `/`; query params p/c/t/i/r become SpiderY
/// [padding, concurrency, times, interval, return] ranges and
/// are stripped from the path, remaining query re-encoded
/// sorted (url.Values.Encode).
pub fn parse_spider_x(raw: Option<&str>) -> Result<(String, [i64; 10])> {
    let raw = raw.filter(|s| !s.is_empty()).unwrap_or("/");
    if !raw.starts_with('/') {
        return Err(Error::Config(format!("invalid \"spiderX\": {raw}")));
    }
    let (before_fragment, fragment) = match raw.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (raw, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, query),
        None => (before_fragment, ""),
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((query_unescape(key), query_unescape(value)));
    }
    let mut spider_y = [0i64; 10];
    for (param, index) in [("p", 0), ("c", 2), ("t", 4), ("i", 6), ("r", 8)] {
        if let Some((_, value)) = params.iter().find(|(key, _)| key == param)
            && !value.is_empty()
        {
            let parts: Vec<&str> = value.split('-').collect();
            let parse = |part: &str| part.parse::<i64>().unwrap_or(0);
            spider_y[index] = parse(parts[0]);
            spider_y[index + 1] = if parts.len() == 1 {
                parse(parts[0])
            } else {
                parse(parts[1])
            };
        }
        params.retain(|(key, _)| key != param);
    }
    params.sort();
    let mut spider_x = path.to_string();
    if !params.is_empty() {
        let encoded: Vec<String> = params
            .iter()
            .map(|(key, value)| format!("{}={}", query_escape(key), query_escape(value)))
            .collect();
        spider_x.push('?');
        spider_x.push_str(&encoded.join("&"));
    }
    if let Some(fragment) = fragment {
        spider_x.push('#');
        spider_x.push_str(fragment);
    }
    Ok((spider_x, spider_y))
}

/// Go REALITY server fallback destination after infra/conf
/// `target`/`dest` + `type` inference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDest {
    pub dest: String,
    pub kind: String,
    pub xver: u64,
}

fn split_host_port(value: &str) -> bool {
    // Go net.SplitHostPort acceptance, simplified to the shapes
    // dest takes: host:port or [ipv6]:port with a numeric port.
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if host.starts_with('[') {
        host.ends_with(']') && host.len() > 2
    } else {
        !host.contains(':')
    }
}

pub fn resolve_reality_dest(config: &RealityConfig) -> Result<Option<ResolvedDest>> {
    let Some(raw) = config.target.clone().or_else(|| config.dest.clone()) else {
        return Ok(None);
    };
    let mut dest = raw;
    let mut kind = config.dest_type.clone().unwrap_or_default();
    if kind.is_empty() && !dest.is_empty() {
        match dest.as_bytes()[0] {
            b'@' | b'/' => {
                kind = "unix".into();
                if dest.starts_with("@@") && cfg!(any(target_os = "linux", target_os = "android")) {
                    // Go: copy s[1:] into a 108-byte zero array
                    // (may need padding to work with haproxy).
                    let mut padded = dest[1..].to_string();
                    while padded.len() < 108 {
                        padded.push('\0');
                    }
                    dest = padded;
                }
            }
            _ => {
                if dest.parse::<i64>().is_ok() {
                    dest = format!("localhost:{dest}");
                }
                if split_host_port(&dest) {
                    kind = "tcp".into();
                }
            }
        }
    }
    if kind.is_empty() {
        return Err(Error::Config(
            "please fill in a valid value for \"target\"".into(),
        ));
    }
    if config.xver > 2 {
        return Err(Error::Config(
            "invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2".into(),
        ));
    }
    Ok(Some(ResolvedDest {
        dest,
        kind,
        xver: config.xver,
    }))
}

/// PROXY protocol header Go's REALITY server writes to the
/// fallback dest when `xver` is 1 or 2 (go-proxyproto Header
/// from the client connection addrs to the dest addr).
pub fn proxy_protocol_header(
    dest: &ResolvedDest,
    remote: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
) -> Vec<u8> {
    match dest.xver {
        1 => match (remote, local) {
            (Some(remote), Some(local))
                if dest.kind == "tcp" && remote.is_ipv4() == local.is_ipv4() =>
            {
                let family = if remote.is_ipv4() { "TCP4" } else { "TCP6" };
                format!(
                    "PROXY {family} {} {} {} {}\r\n",
                    remote.ip(),
                    local.ip(),
                    remote.port(),
                    local.port()
                )
                .into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => {
            let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            header.push(0x21); // version 2, PROXY command
            if dest.kind == "unix" {
                header.push(0x31); // AF_UNIX, stream
                header.extend_from_slice(&216u16.to_be_bytes());
                header.extend_from_slice(&[0u8; 108]); // source path
                let mut path = dest.dest.clone().into_bytes();
                path.resize(108, 0);
                header.extend_from_slice(&path[..108]);
            } else if let (Some(remote), Some(local)) = (remote, local) {
                match (remote.ip(), local.ip()) {
                    (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                        header.push(0x11);
                        header.extend_from_slice(&12u16.to_be_bytes());
                        header.extend_from_slice(&src.octets());
                        header.extend_from_slice(&dst.octets());
                    }
                    (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                        header.push(0x21);
                        header.extend_from_slice(&36u16.to_be_bytes());
                        header.extend_from_slice(&src.octets());
                        header.extend_from_slice(&dst.octets());
                    }
                    _ => {
                        header.push(0x00);
                        header.extend_from_slice(&0u16.to_be_bytes());
                        return header;
                    }
                }
                header.extend_from_slice(&remote.port().to_be_bytes());
                header.extend_from_slice(&local.port().to_be_bytes());
            } else {
                header.push(0x00);
                header.extend_from_slice(&0u16.to_be_bytes());
            }
            header
        }
        _ => Vec::new(),
    }
}

/// Go spider `href="([/h].*?)"` extraction: trim the
/// `https://<serverName>` prefix, keep paths without a dot.
pub fn spider_href_paths(body: &[u8], prefix: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut paths = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("href=\"") {
        rest = &rest[start + 6..];
        let Some(end) = rest.find('"') else { break };
        let href = &rest[..end];
        rest = &rest[end + 1..];
        if !(href.starts_with('/') || href.starts_with('h')) {
            continue;
        }
        let path = href.strip_prefix(prefix).unwrap_or(href);
        if !path.contains('.') {
            paths.push(path.to_string());
        }
    }
    paths
}

// Minimal DER walk of the REALITY temp certificate: Ed25519 SPKI
// public key, certificate signature, and first extension value.
struct DerCert<'a> {
    public_key: &'a [u8],
    signature: &'a [u8],
    first_extension: Option<&'a [u8]>,
    first_extension_range: Option<std::ops::Range<usize>>,
}

fn der_read<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8], usize)> {
    let start = *pos;
    let tag = *buf.get(*pos)?;
    *pos += 1;
    let first_len = *buf.get(*pos)?;
    *pos += 1;
    let len = if first_len < 0x80 {
        first_len as usize
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | *buf.get(*pos)? as usize;
            *pos += 1;
        }
        len
    };
    let value_start = *pos;
    let value = buf.get(value_start..value_start + len)?;
    *pos = value_start + len;
    Some((tag, value, start))
}

/// Go xtls/reality temp certificate DER: x509.CreateCertificate
/// with a template carrying only SerialNumber 0 (plus, for
/// ML-DSA-65, ExtraExtensions OID 0.0 with a 3309-byte zero
/// value), self-signed Ed25519, with the signature replaced by
/// HMAC-SHA512(AuthKey, public key). Empty issuer/subject, zero
/// validity times, no SAN: 178 bytes, or 3509 with the ML-DSA-65
/// extension whose value starts at the fixed offset 126 Go
/// copies the signature into.
pub(crate) fn go_reality_temp_cert(
    public_key: &[u8],
    signature: &[u8; 64],
    mldsa65: bool,
) -> Vec<u8> {
    fn der_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
    }
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        der_len(&mut out, value.len());
        out.extend_from_slice(value);
        out
    }
    // AlgorithmIdentifier for Ed25519 (OID 1.3.101.112).
    let alg = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let zero_time = tlv(0x18, b"00010101000000Z");
    let mut spki_value = alg.clone();
    let mut pub_bits = vec![0u8];
    pub_bits.extend_from_slice(public_key);
    spki_value.extend_from_slice(&tlv(0x03, &pub_bits));
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&tlv(0xa0, &[0x02, 0x01, 0x02])); // [0] version v3
    tbs.extend_from_slice(&[0x02, 0x01, 0x00]); // serial 0
    tbs.extend_from_slice(&alg);
    tbs.extend_from_slice(&[0x30, 0x00]); // issuer: empty
    let mut validity = zero_time.clone();
    validity.extend_from_slice(&zero_time);
    tbs.extend_from_slice(&tlv(0x30, &validity));
    tbs.extend_from_slice(&[0x30, 0x00]); // subject: empty
    tbs.extend_from_slice(&tlv(0x30, &spki_value));
    if mldsa65 {
        // [3] { SEQUENCE { SEQUENCE { OID 0.0, OCTET STRING
        // 3309 zero bytes } } }; the cert hook replaces the
        // value with the ML-DSA-65 signature.
        let mut ext = vec![0x06, 0x01, 0x00];
        ext.extend_from_slice(&tlv(0x04, &vec![0u8; MLDSA65_SIGNATURE_LEN]));
        let extensions = tlv(0x30, &tlv(0x30, &ext));
        tbs.extend_from_slice(&tlv(0xa3, &extensions));
    }
    let mut cert = tlv(0x30, &tbs);
    cert.extend_from_slice(&alg);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature);
    cert.extend_from_slice(&tlv(0x03, &sig_bits));
    tlv(0x30, &cert)
}

fn parse_der_cert(der: &[u8]) -> Option<DerCert<'_>> {
    let mut pos = 0;
    let (tag, cert, _) = der_read(der, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = 0;
    let (tag, tbs, _) = der_read(cert, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    // signatureAlgorithm, then signatureValue BIT STRING.
    let _ = der_read(cert, &mut pos)?;
    let (tag, sig_bits, _) = der_read(cert, &mut pos)?;
    if tag != 0x03 || sig_bits.first() != Some(&0) {
        return None;
    }
    let signature = &sig_bits[1..];
    // TBSCertificate: [0] version?, serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo, ... [3] extensions?
    let mut pos = 0;
    let field = der_read(tbs, &mut pos)?;
    if field.0 != 0xa0 {
        // No explicit version: `field` was the serial number, so
        // rewind is impossible; count it as the first skip below.
        for _ in 0..4 {
            der_read(tbs, &mut pos)?;
        }
    } else {
        // serial, signature, issuer, validity, subject.
        for _ in 0..5 {
            der_read(tbs, &mut pos)?;
        }
    }
    let (tag, spki, _) = der_read(tbs, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    let mut spki_pos = 0;
    let _ = der_read(spki, &mut spki_pos)?; // algorithm
    let (tag, pub_bits, _) = der_read(spki, &mut spki_pos)?;
    if tag != 0x03 || pub_bits.first() != Some(&0) {
        return None;
    }
    let public_key = &pub_bits[1..];
    let mut first_extension = None;
    let mut first_extension_range = None;
    while pos < tbs.len() {
        let (tag, value, _) = der_read(tbs, &mut pos)?;
        if tag != 0xa3 {
            continue;
        }
        let mut ext_pos = 0;
        let (tag, extensions, _) = der_read(value, &mut ext_pos)?;
        if tag != 0x30 {
            break;
        }
        let mut one_pos = 0;
        if let Some((tag, ext, _)) = der_read(extensions, &mut one_pos)
            && tag == 0x30
        {
            let mut fields = 0;
            let mut value = None;
            while fields < ext.len() {
                let (ftag, fvalue, fstart) = der_read(ext, &mut fields)?;
                if ftag == 0x04 {
                    let _ = fstart;
                    // Absolute range of the OCTET STRING content.
                    let start = fvalue.as_ptr() as usize - der.as_ptr() as usize;
                    first_extension_range = Some(start..start + fvalue.len());
                    value = Some(fvalue);
                }
            }
            first_extension = value;
        }
        break;
    }
    Some(DerCert {
        public_key,
        signature,
        first_extension,
        first_extension_range,
    })
}

/// Go client `VerifyPeerCertificate`: the temp cert signature must
/// be HMAC-SHA512(AuthKey, Ed25519 public key); with
/// `mldsa65Verify` set, the first cert extension must additionally
/// be a valid ML-DSA-65 signature over
/// HMAC-SHA512(AuthKey, pub || ClientHello || ServerHello).
/// Anything else falls through to Go's x509 verification, which
/// the temp cert cannot pass (real cert = MITM/redirect), so it
/// is rejected here.
pub fn verify_reality_cert(
    auth_key: &[u8; 32],
    mldsa65_verify_key: Option<&[u8]>,
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    cert_der: &[u8],
) -> bool {
    let Some(cert) = parse_der_cert(cert_der) else {
        return false;
    };
    if cert.public_key.len() != 32 {
        return false;
    }
    if hmac_sha512(auth_key, cert.public_key).as_slice() != cert.signature {
        return false;
    }
    match mldsa65_verify_key {
        None => true,
        Some(verify_key) => {
            let Some(signature) = cert.first_extension else {
                return false;
            };
            let message = hmac_sha512_parts(
                auth_key,
                &[cert.public_key, client_hello_raw, server_hello_raw],
            );
            mldsa65_verify(verify_key, &message, signature)
        }
    }
}

/// Go `RatelimitedConn` + juju/ratelimit bucket: the first
/// `afterBytes` pass free (whole reads), then each read waits for
/// bucket tokens refilling at `bytesPerSec` up to
/// `burstBytesPerSec` (at least `bytesPerSec`); debt is allowed.
struct FallbackLimiter {
    after: i64,
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: std::time::Instant,
}

impl FallbackLimiter {
    fn new(limit: LimitFallbackConfig) -> Self {
        let burst = limit.burst_bytes_per_sec.max(limit.bytes_per_sec);
        Self {
            after: limit.after_bytes as i64,
            rate: limit.bytes_per_sec as f64,
            capacity: burst as f64,
            tokens: burst as f64,
            last: std::time::Instant::now(),
        }
    }
    async fn wait(&mut self, n: usize) {
        if self.rate == 0.0 || n == 0 {
            return;
        }
        if self.after > 0 {
            self.after -= n as i64;
            return;
        }
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        self.tokens -= n as f64;
        if self.tokens < 0.0 {
            let wait = std::time::Duration::from_secs_f64(-self.tokens / self.rate);
            tokio::time::sleep(wait).await;
            self.last = std::time::Instant::now();
            self.tokens = 0.0;
        }
    }
}

async fn copy_limited<R, W>(reader: &mut R, writer: &mut W, limiter: &mut FallbackLimiter)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                // Go RatelimitedConn waits inside Read, before the
                // copy writes the chunk onward.
                limiter.wait(n).await;
                if writer.write_all(&buf[..n]).await.is_err() {
                    return;
                }
                let _ = writer.flush().await;
            }
        }
    }
}

/// Go xtls/reality Server() dest flight validation: the
/// authenticated ClientHello is mirrored to the dest and the
/// dest flight is read back as 7 record slots (ServerHello,
/// ChangeCipherSpec, EncryptedExtensions, Certificate,
/// CertificateVerify, Finished, NewSessionTicket), total
/// buffered cap 17 KiB. The recorded lengths drive flight
/// mimicry (handshakeLen/handshakeBuf in Go's conn.go).
pub(crate) const DEST_FLIGHT_SIZE: usize = 17 * 1024;
const DEST_FLIGHT_TYPES: [&str; 7] = [
    "Server Hello",
    "Change Cipher Spec",
    "Encrypted Extensions",
    "Certificate",
    "Certificate Verify",
    "Finished",
    "New Session Ticket",
];

#[derive(Debug, PartialEq)]
pub(crate) enum DestFlightStep {
    NeedMore,
    Valid([usize; 7]),
    /// Flight invalid before a valid ServerHello: Go falls
    /// back to bidirectional forwarding, starting with the
    /// buffered dest bytes.
    Forward(Vec<u8>),
    /// Flight invalid after a valid ServerHello (or dest
    /// read error): Go closes the client connection without
    /// forwarding.
    Close,
}

pub(crate) struct DestFlightParser {
    buf: Vec<u8>,
    lens: [usize; 7],
    slot: usize,
    cur_len: usize,
    show: bool,
    remote_text: String,
}

impl DestFlightParser {
    pub(crate) fn new(show: bool, remote_text: String) -> Self {
        Self {
            buf: Vec::new(),
            lens: [0; 7],
            slot: 0,
            cur_len: 0,
            show,
            remote_text,
        }
    }

    fn invalid(&mut self) -> DestFlightStep {
        if self.lens[0] == 0 {
            DestFlightStep::Forward(std::mem::take(&mut self.buf))
        } else {
            DestFlightStep::Close
        }
    }

    /// Feed one read chunk from the dest, mirroring Go's
    /// per-read slot processing (the NewSessionTicket slot
    /// only records a length already buffered; Go never
    /// waits for it).
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> DestFlightStep {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > DEST_FLIGHT_SIZE {
            return self.invalid();
        }
        loop {
            if self.slot >= 7 {
                return DestFlightStep::Valid(self.lens);
            }
            if self.slot == 6 && self.buf.is_empty() {
                return DestFlightStep::Valid(self.lens);
            }
            if self.cur_len == 0 {
                if self.buf.len() <= 5 {
                    return DestFlightStep::NeedMore;
                }
                let header_ok = self.buf[1] == 3
                    && self.buf[2] == 3
                    && match self.slot {
                        0 => self.buf[0] == 22 && self.buf[5] == 2,
                        1 => self.buf[0] == 20 && self.buf[5] == 1,
                        _ => self.buf[0] == 23,
                    };
                if !header_ok {
                    return self.invalid();
                }
                self.cur_len = 5 + u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                if self.show {
                    println!(
                        "REALITY remoteAddr: {}\tlen(s2cSaved): {}\t{}: {}",
                        self.remote_text,
                        self.buf.len(),
                        DEST_FLIGHT_TYPES[self.slot],
                        self.cur_len
                    );
                }
                if self.cur_len > DEST_FLIGHT_SIZE {
                    return self.invalid();
                }
                if self.slot == 1 && self.cur_len != 6 {
                    return self.invalid();
                }
                if self.slot == 2 && self.cur_len > 512 {
                    // Go handshakeBuf coalescing: record the
                    // EE length and stop reading the flight.
                    self.lens[2] = self.cur_len;
                    return DestFlightStep::Valid(self.lens);
                }
                if self.slot == 6 {
                    self.lens[6] = self.cur_len;
                    return DestFlightStep::Valid(self.lens);
                }
            }
            if self.buf.len() < self.cur_len {
                return DestFlightStep::NeedMore;
            }
            if self.slot == 0 && !validate_dest_server_hello(&self.buf[..self.cur_len]) {
                return self.invalid();
            }
            self.lens[self.slot] = self.cur_len;
            self.buf.drain(..self.cur_len);
            self.cur_len = 0;
            self.slot += 1;
        }
    }
}

/// Go serverHelloMsg.unmarshal + the Server() checks:
/// legacy version TLS 1.2, supported_versions TLS 1.3,
/// TLS 1.3 cipher suite, serverShare X25519 (32 bytes) or
/// X25519MLKEM768 (1088-byte ciphertext + 32).
pub(crate) fn validate_dest_server_hello(record: &[u8]) -> bool {
    let hs = &record[5..];
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let out = hs.get(*pos..*pos + n)?;
        *pos += n;
        Some(out)
    };
    let u16_at = |pos: &mut usize| -> Option<u16> {
        let b = take(pos, 2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    };
    // Message type and uint24 length (Go skips both without
    // checking the length against the record).
    if take(&mut pos, 4).is_none() {
        return false;
    }
    let Some(vers) = u16_at(&mut pos) else {
        return false;
    };
    if take(&mut pos, 32).is_none() {
        return false;
    }
    let Some(&sid_len) = hs.get(pos) else {
        return false;
    };
    pos += 1;
    if take(&mut pos, sid_len as usize).is_none() {
        return false;
    }
    let Some(cipher) = u16_at(&mut pos) else {
        return false;
    };
    if take(&mut pos, 1).is_none() {
        return false;
    }
    let (mut supported_version, mut share_group, mut share_len) = (0u16, 0u16, 0usize);
    if pos < hs.len() {
        let Some(ext_total) = u16_at(&mut pos).map(|v| v as usize) else {
            return false;
        };
        if pos + ext_total != hs.len() {
            return false;
        }
        let ext_end = hs.len();
        let mut seen: Vec<u16> = Vec::new();
        while pos < ext_end {
            let (Some(ext_type), Some(ext_len)) =
                (u16_at(&mut pos), u16_at(&mut pos).map(|v| v as usize))
            else {
                return false;
            };
            if seen.contains(&ext_type) {
                return false;
            }
            seen.push(ext_type);
            let Some(ext) = take(&mut pos, ext_len) else {
                return false;
            };
            // Mirror Go's per-extension consumption checks;
            // unknown extensions are ignored wholesale.
            let consumed_ok = match ext_type {
                5 | 35 | 23 => ext.is_empty(),
                65281 => !ext.is_empty() && ext.len() == 1 + ext[0] as usize,
                16 => {
                    ext.len() >= 3
                        && u16::from_be_bytes([ext[0], ext[1]]) as usize == ext.len() - 2
                        && ext[2] != 0
                        && ext.len() == 3 + ext[2] as usize
                }
                18 => {
                    if ext.len() < 2
                        || u16::from_be_bytes([ext[0], ext[1]]) as usize != ext.len() - 2
                    {
                        false
                    } else {
                        let (mut p, mut any) = (2usize, false);
                        let mut ok = true;
                        while p < ext.len() {
                            if p + 2 > ext.len() {
                                ok = false;
                                break;
                            }
                            let n = u16::from_be_bytes([ext[p], ext[p + 1]]) as usize;
                            p += 2;
                            if n == 0 || p + n > ext.len() {
                                ok = false;
                                break;
                            }
                            p += n;
                            any = true;
                        }
                        ok && any && p == ext.len()
                    }
                }
                43 => {
                    if ext.len() == 2 {
                        supported_version = u16::from_be_bytes([ext[0], ext[1]]);
                        true
                    } else {
                        false
                    }
                }
                44 => {
                    ext.len() >= 2
                        && u16::from_be_bytes([ext[0], ext[1]]) as usize == ext.len() - 2
                        && ext.len() > 2
                }
                51 => {
                    if ext.len() == 2 {
                        // HelloRetryRequest selected_group:
                        // serverShare stays empty, check below
                        // rejects like Go.
                        true
                    } else if ext.len() >= 4
                        && u16::from_be_bytes([ext[2], ext[3]]) as usize == ext.len() - 4
                    {
                        share_group = u16::from_be_bytes([ext[0], ext[1]]);
                        share_len = ext.len() - 4;
                        true
                    } else {
                        false
                    }
                }
                41 => ext.len() == 2,
                11 => !ext.is_empty() && ext.len() == 1 + ext[0] as usize && ext[0] != 0,
                65037 => true,
                0 => ext.is_empty(),
                _ => true,
            };
            if !consumed_ok {
                return false;
            }
        }
    }
    vers == 0x0303
        && supported_version == 0x0304
        && matches!(cipher, 0x1301..=0x1303)
        && ((share_group == 0x001d && share_len == 32)
            || (share_group == 0x11ec && share_len == 1088 + 32))
}

pub struct RealityServer {
    pub server_names: HashSet<String>,
    pub short_ids: HashSet<Vec<u8>>,
    pub private_key: Option<StaticSecret>,
    pub dest: Option<ResolvedDest>,
    pub max_time_diff_sec: u32,
    pub mldsa65_seed: Option<[u8; 32]>,
    pub limit_fallback_upload: LimitFallbackConfig,
    pub limit_fallback_download: LimitFallbackConfig,
    pub master_key_log: Option<String>,
    pub show: bool,
    /// Test-only kx restriction (forces HelloRetryRequest).
    pub(crate) server_provider: Option<rustls::crypto::CryptoProvider>,
}

struct ParsedClientHello {
    client_random: [u8; 32],
    session_id: [u8; 32],
    client_pub: [u8; 32],
    sni: String,
    first_alpn: Vec<u8>,
    aad_zeroed_handshake: Vec<u8>,
}

fn parse_tls_client_hello(record: &[u8]) -> Option<ParsedClientHello> {
    let u16_be = |s: &[u8], i: usize| u16::from_be_bytes([s[i], s[i + 1]]) as usize;
    if record.len() < 44 || record[0] != 0x16 {
        return None;
    }
    let hs = &record[5..];
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs[0] != 0x01 || hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    if body.len() < 67 || body[34] != 32 {
        return None;
    }
    let client_random: [u8; 32] = body[2..34].try_into().ok()?;
    let session_id: [u8; 32] = body[35..67].try_into().ok()?;
    let mut aad_zeroed_handshake = hs[..4 + hs_len].to_vec();
    aad_zeroed_handshake[39..71].fill(0);
    let mut pos = 67;
    if pos + 2 > body.len() {
        return None;
    }
    pos += 2 + u16_be(body, pos);
    if pos + 1 > body.len() {
        return None;
    }
    pos += 1 + body[pos] as usize;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_end = (pos + 2 + u16_be(body, pos)).min(body.len());
    pos += 2;
    let (mut sni, mut client_pub, mut first_alpn) = (String::new(), None, Vec::new());
    while pos + 4 <= ext_end {
        let (ext_type, ext_len) = (u16_be(body, pos), u16_be(body, pos + 2));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext = &body[pos..pos + ext_len];
        pos += ext_len;
        if ext_type == 0x0000 && ext.len() >= 5 {
            let nlen = u16_be(ext, 3);
            if ext.len() >= 5 + nlen {
                sni = String::from_utf8_lossy(&ext[5..5 + nlen]).to_string();
            }
        } else if ext_type == 0x0010 && ext.len() >= 3 {
            let nlen = ext[2] as usize;
            if ext.len() >= 3 + nlen {
                first_alpn = ext[3..3 + nlen].to_vec();
            }
        } else if ext_type == 0x0033 && ext.len() >= 2 {
            // Go REALITY server: reject ClientHellos without an
            // X25519MLKEM768 share before the optional X25519 share;
            // auth DH uses the X25519 share, else the hybrid tail.
            let (mut sp, sp_end) = (2usize, (2 + u16_be(ext, 0)).min(ext.len()));
            let mut hybrid_pub = None;
            while sp + 4 <= sp_end {
                let (group, klen) = (u16_be(ext, sp), u16_be(ext, sp + 2));
                sp += 4;
                if sp + klen > sp_end {
                    break;
                }
                if group == 0x11ec && klen == 1184 + 32 {
                    if hybrid_pub.is_some() {
                        hybrid_pub = None;
                        client_pub = None;
                        break;
                    }
                    hybrid_pub = ext[sp + 1184..sp + klen].try_into().ok();
                } else if group == 0x001d && klen == 32 {
                    if client_pub.is_some() {
                        hybrid_pub = None;
                        client_pub = None;
                        break;
                    }
                    client_pub = ext[sp..sp + 32].try_into().ok();
                    break;
                }
                sp += klen;
            }
            client_pub = match (hybrid_pub, client_pub) {
                (Some(hybrid), None) => Some(hybrid),
                (Some(_), some) => some,
                (None, _) => None,
            };
        }
    }
    Some(ParsedClientHello {
        client_random,
        session_id,
        client_pub: client_pub?,
        sni,
        first_alpn,
        aad_zeroed_handshake,
    })
}

impl RealityServer {
    pub fn new(config: &RealityConfig) -> Result<Self> {
        let server_names = config.server_names.iter().cloned().collect();
        let short_ids = config
            .short_ids
            .iter()
            .filter_map(|s| crate::common::hex::decode(s).ok())
            .collect();
        let private_key = config
            .private_key
            .as_deref()
            .map(decode_reality_key32)
            .transpose()?
            .map(StaticSecret::from);
        // Go: maxTimeDiff is milliseconds (reality.Config
        // MaxTimeDiff = time.Duration(c.MaxTimeDiff) * Millisecond).
        let max_time_diff_sec = match config.max_time_diff {
            Some(0) | None => 60,
            Some(ms) => ms.div_ceil(1000).max(1) as u32,
        };
        // Go infra/conf: mldsa65Seed must differ from privateKey
        // and decode (RawURLEncoding) to exactly 32 bytes.
        let mldsa65_seed = match config.mldsa65_seed.as_deref() {
            None | Some("") => None,
            Some(seed) => {
                if Some(seed) == config.private_key.as_deref() {
                    return Err(Error::Config(format!(
                        "\"mldsa65Seed\" and \"privateKey\" can not be the same value: {seed}"
                    )));
                }
                let bytes = decode_reality_b64_exact(seed, 32, "mldsa65Seed")?;
                Some(bytes.try_into().unwrap())
            }
        };
        Ok(Self {
            server_names,
            short_ids,
            private_key,
            dest: resolve_reality_dest(config)?,
            max_time_diff_sec,
            mldsa65_seed,
            limit_fallback_upload: config.limit_fallback_upload.unwrap_or_default(),
            limit_fallback_download: config.limit_fallback_download.unwrap_or_default(),
            master_key_log: config.master_key_log.clone(),
            show: config.show,
            server_provider: None,
        })
    }
    pub async fn accept(&self, stream: BoxStream) -> Result<Option<BoxStream>> {
        self.accept_with_addrs(stream, None, None).await
    }
    /// Go REALITY server: the client connection addrs feed the
    /// PROXY protocol header written to the fallback dest when
    /// `xver` is set.
    pub async fn accept_with_addrs(
        &self,
        mut stream: BoxStream,
        remote: Option<std::net::SocketAddr>,
        local: Option<std::net::SocketAddr>,
    ) -> Result<Option<BoxStream>> {
        // Go reality.Server dials dest for every connection
        // before reading the ClientHello (flight mimicry +
        // fallback mirror); a dead dest closes the connection
        // even for authenticated clients.
        let mut target: Option<BoxStream> = None;
        if let Some(dest) = &self.dest {
            match dial_reality_dest(dest).await {
                Ok(mut dialed) => {
                    let header = proxy_protocol_header(dest, remote, local);
                    if !header.is_empty()
                        && (dialed.write_all(&header).await.is_err()
                            || dialed.flush().await.is_err())
                    {
                        return Ok(None);
                    }
                    target = Some(dialed);
                }
                Err(_) => return Ok(None),
            }
        }
        // Go reality.Server reads the ClientHello through a
        // MirrorConn: every chunk read while acquiring it is
        // written to the dest immediately, and readFromUntil
        // reads ahead (needs + bytes.MinRead = 512), so bytes
        // pipelined after the ClientHello record (CCS, early
        // application data) are mirrored too and retained for
        // the handshake. Mirroring stops once authentication
        // succeeds (hs.c.conn becomes the raw conn); on
        // failure the fallback copy forwards the rest. The
        // ClientHello may fragment across handshake records.
        let mut raw: Vec<u8> = Vec::new();
        let mut hs_payload: Vec<u8> = Vec::new();
        let mut pos = 0usize;
        let mut hello_complete = false;
        let mut acquire_failed = false;
        loop {
            while raw.len() - pos >= 5 {
                let typ = raw[pos];
                let vers = u16::from_be_bytes([raw[pos + 1], raw[pos + 2]]);
                let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
                if pos == 0 && ((typ != 21 && typ != 22) || vers >= 0x1000) {
                    acquire_failed = true;
                    break;
                }
                if rec_len > 16384 + 2048 {
                    acquire_failed = true;
                    break;
                }
                if raw.len() - pos < 5 + rec_len {
                    break;
                }
                if typ != 22 || rec_len == 0 {
                    // Alert/CCS/appdata during acquisition:
                    // Go readRecord errors after the record.
                    acquire_failed = true;
                    break;
                }
                hs_payload.extend_from_slice(&raw[pos + 5..pos + 5 + rec_len]);
                pos += 5 + rec_len;
                if hs_payload.len() >= 4 {
                    let hs_len = ((hs_payload[1] as usize) << 16)
                        | ((hs_payload[2] as usize) << 8)
                        | hs_payload[3] as usize;
                    if hs_len > 65536 {
                        acquire_failed = true;
                        break;
                    }
                    if hs_payload.len() >= 4 + hs_len {
                        hello_complete = true;
                        break;
                    }
                }
            }
            if hello_complete || acquire_failed {
                break;
            }
            let needed = if raw.len() - pos < 5 {
                pos + 5
            } else {
                pos + 5 + u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize
            };
            let want = needed.saturating_sub(raw.len()) + 512;
            let mut chunk = vec![0u8; want];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return Ok(None),
                Ok(n) => {
                    chunk.truncate(n);
                    if let Some(target) = target.as_mut() {
                        let _ = target.write_all(&chunk).await;
                        let _ = target.flush().await;
                    }
                    raw.extend_from_slice(&chunk);
                }
            }
        }
        let synthetic = if hello_complete {
            let hs_len = ((hs_payload[1] as usize) << 16)
                | ((hs_payload[2] as usize) << 8)
                | hs_payload[3] as usize;
            let mut record = vec![22, 3, 3];
            record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
            record.extend_from_slice(&hs_payload[..4 + hs_len]);
            Some(record)
        } else {
            None
        };
        let auth = synthetic
            .as_deref()
            .and_then(parse_tls_client_hello)
            .and_then(|p| {
                if !self.validate_server_name(&p.sni) {
                    return None;
                }
                self.verify_client_hello(
                    &p.client_pub,
                    &p.client_random,
                    &p.session_id,
                    &p.aad_zeroed_handshake,
                    self.max_time_diff_sec,
                )
                .ok()?;
                let server_secret = self.private_key.as_ref()?;
                let shared = server_secret.diffie_hellman(&PublicKey::from(p.client_pub));
                let auth_key = derive_auth_key(shared.as_bytes(), &p.client_random[..20]);
                Some((p.sni, p.first_alpn, auth_key))
            });
        let Some((sni, first_alpn, auth_key)) = auth else {
            return self.forward_to_dest(stream, target).await;
        };
        // Go reality.Server: mirror the authenticated
        // ClientHello to the dest and validate its flight
        // before handshaking; an invalid flight before a
        // valid ServerHello falls back to bidirectional
        // forwarding, later invalidity closes the connection.
        // The recorded lengths drive flight mimicry.
        let remote_text = remote.map(|addr| addr.to_string()).unwrap_or_default();
        let mut flight_lens = None;
        let mut dest_keep = None;
        if let Some(mut target) = target.take() {
            // ClientHello (and any pipelined read-ahead bytes)
            // were already mirrored during acquisition.
            let mut parser = DestFlightParser::new(self.show, remote_text.clone());
            let step = loop {
                let mut chunk = vec![0u8; DEST_FLIGHT_SIZE];
                match target.read(&mut chunk).await {
                    Ok(0) | Err(_) => break DestFlightStep::Close,
                    Ok(n) => match parser.feed(&chunk[..n]) {
                        DestFlightStep::NeedMore => continue,
                        step => break step,
                    },
                }
            };
            match step {
                DestFlightStep::Valid(lens) => {
                    flight_lens = Some(lens);
                    dest_keep = Some(target);
                }
                DestFlightStep::Forward(buffered) => {
                    return self.forward_dest_flight(buffered, stream, target).await;
                }
                _ => return Ok(None),
            }
        }
        // Go REALITY temp cert: Ed25519 key, certificate signature
        // replaced by HMAC-SHA512(AuthKey, public key); the client
        // verifies exactly that (VerifyPeerCertificate). The DER
        // is Go's x509.CreateCertificate output for a template
        // with only SerialNumber 0 (178 bytes, 3509 with the
        // ML-DSA-65 extension), so the natural Certificate
        // record length matches Go's for flight mimicry.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| Error::Protocol(format!("REALITY temp key failed: {e}")))?;
        let signature = hmac_sha512(&auth_key, key_pair.public_key_raw());
        let cert_der = go_reality_temp_cert(
            key_pair.public_key_raw(),
            &signature,
            self.mldsa65_seed.is_some(),
        );
        let cert_hook = self.mldsa65_seed.map(|seed| {
            let public_key = key_pair.public_key_raw().to_vec();
            std::sync::Arc::new(
                move |client_hello: &[u8], server_hello: &[u8], cert: &[u8]| {
                    let range = parse_der_cert(cert)?.first_extension_range?;
                    if range.len() != MLDSA65_SIGNATURE_LEN {
                        return None;
                    }
                    let message =
                        hmac_sha512_parts(&auth_key, &[&public_key, client_hello, server_hello]);
                    let sig = mldsa65_sign(&seed, &message)?;
                    let mut cert = cert.to_vec();
                    cert[range].copy_from_slice(&sig);
                    Some(cert)
                },
            )
                as std::sync::Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Option<Vec<u8>> + Send + Sync>
        });
        let tls_server = match &self.server_provider {
            Some(provider) => TlsServer::reality_with_provider(
                provider.clone(),
                cert_der,
                key_pair.serialize_der(),
                // Go REALITY config NextProtos is nil: the EE
                // carries only the server_name ack, no ALPN.
                Vec::new(),
                self.master_key_log.as_deref(),
                cert_hook,
                flight_lens,
            )?,
            None => TlsServer::reality(
                cert_der,
                key_pair.serialize_der(),
                // Go REALITY config NextProtos is nil: the EE
                // carries only the server_name ack, no ALPN.
                Vec::new(),
                self.master_key_log.as_deref(),
                cert_hook,
                flight_lens,
            )?,
        };
        let replayed: BoxStream = Box::pin(PrefixedStream {
            prefix: raw,
            offset: 0,
            inner: stream,
        });
        // Go DetectPostHandshakeRecordsLens + Server(): probe
        // the dest at listen time; after the client Finished,
        // wait for the recorded lengths and mimic them.
        self.detect_post_handshake_records();
        let show = self.show;
        let lens = self.wait_post_handshake_lens(&sni, &first_alpn);
        let stream = tls_server
            .accept_reality_post_handshake(replayed, async {
                let lens = lens.await;
                if show {
                    for len in &lens {
                        println!(
                            "REALITY remoteAddr: {}\tlen(postHandshakeRecord): {}",
                            remote_text, len
                        );
                    }
                }
                lens
            })
            .await?;
        drop(dest_keep);
        Ok(Some(stream))
    }
    /// Go fallback after an invalid dest flight: buffered
    /// dest bytes go to the client first, then bidirectional
    /// forwarding with the fallback rate limits.
    async fn forward_dest_flight(
        &self,
        buffered: Vec<u8>,
        client: BoxStream,
        target: BoxStream,
    ) -> Result<Option<BoxStream>> {
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut target_read, mut target_write) = tokio::io::split(target);
        let mut upload = FallbackLimiter::new(self.limit_fallback_upload);
        let mut download = FallbackLimiter::new(self.limit_fallback_download);
        let up = async {
            copy_limited(&mut client_read, &mut target_write, &mut upload).await;
            let _ = target_write.shutdown().await;
        };
        let down = async {
            if client_write.write_all(&buffered).await.is_ok() {
                let _ = client_write.flush().await;
                copy_limited(&mut target_read, &mut client_write, &mut download).await;
            }
            let _ = client_write.shutdown().await;
        };
        tokio::join!(up, down);
        Ok(None)
    }
    /// Go fallback after authentication failure: the bytes
    /// read during ClientHello acquisition were already
    /// mirrored to the dest (unlimited, MirrorConn); the
    /// fallback copy forwards the rest under
    /// limitFallbackUpload/Download.
    async fn forward_to_dest(
        &self,
        client: BoxStream,
        target: Option<BoxStream>,
    ) -> Result<Option<BoxStream>> {
        if self.dest.is_none() {
            return Err(Error::AuthFailed(
                "REALITY authentication failed and no fallback dest configured".into(),
            ));
        }
        if let Some(target) = target {
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let (mut target_read, mut target_write) = tokio::io::split(target);
            let mut upload = FallbackLimiter::new(self.limit_fallback_upload);
            let mut download = FallbackLimiter::new(self.limit_fallback_download);
            let up = async {
                copy_limited(&mut client_read, &mut target_write, &mut upload).await;
                let _ = target_write.shutdown().await;
            };
            let down = async {
                copy_limited(&mut target_read, &mut client_write, &mut download).await;
                let _ = client_write.shutdown().await;
            };
            tokio::join!(up, down);
        }
        Ok(None)
    }
    pub fn validate_short_id(&self, short_id: &[u8]) -> bool {
        if self.short_ids.is_empty() {
            return true;
        }
        self.short_ids.contains(short_id)
    }
    pub fn validate_server_name(&self, sni: &str) -> bool {
        if self.server_names.is_empty() {
            return true;
        }
        self.server_names.contains(sni)
    }
    pub fn verify_client_hello(
        &self,
        client_pub: &[u8; 32],
        client_random: &[u8; 32],
        session_id: &[u8; 32],
        client_hello_raw: &[u8],
        max_time_diff_sec: u32,
    ) -> Result<RealityAuthSession> {
        let server_secret = self.private_key.as_ref().ok_or_else(|| {
            Error::Protocol("REALITY server has no private key configured".into())
        })?;
        let peer_public = PublicKey::from(*client_pub);
        let shared_secret = server_secret.diffie_hellman(&peer_public);
        let auth_key = derive_auth_key(shared_secret.as_bytes(), &client_random[..20]);
        let session = open_session_id(
            &auth_key,
            &client_random[20..],
            session_id,
            client_hello_raw,
        )?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let diff = now_unix.abs_diff(session.timestamp);
        if diff > max_time_diff_sec {
            return Err(Error::Protocol(format!(
                "REALITY handshake timestamp expired: diff {}s > max {}s",
                diff, max_time_diff_sec
            )));
        }
        if !self.short_ids.is_empty() {
            let matched = self.short_ids.iter().any(|sid| {
                if sid.is_empty() {
                    return true;
                }
                session.short_id.starts_with(sid)
            });
            if !matched {
                return Err(Error::Protocol("REALITY short ID not recognized".into()));
            }
        }
        Ok(session)
    }
}

/// Dial the REALITY fallback dest: TCP, unix filesystem path,
/// or `@abstract` (Linux abstract namespace, name bytes after
/// `@` verbatim, including `@@` NUL padding).
async fn dial_reality_dest(dest: &ResolvedDest) -> std::io::Result<BoxStream> {
    match dest.kind.as_str() {
        "tcp" => {
            let stream = tokio::net::TcpStream::connect(dest.dest.as_str()).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::pin(stream))
        }
        "unix" => {
            #[cfg(unix)]
            {
                if let Some(name) = dest.dest.strip_prefix('@') {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        #[cfg(target_os = "android")]
                        use std::os::android::net::SocketAddrExt;
                        #[cfg(target_os = "linux")]
                        use std::os::linux::net::SocketAddrExt;
                        use std::os::unix::net::SocketAddr as UnixSocketAddr;
                        let addr = UnixSocketAddr::from_abstract_name(name.as_bytes())?;
                        let stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
                        stream.set_nonblocking(true)?;
                        return Ok(Box::pin(tokio::net::UnixStream::from_std(stream)?));
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        let _ = name;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "abstract unix dest on non-linux platform",
                        ));
                    }
                }
                Ok(Box::pin(
                    tokio::net::UnixStream::connect(dest.dest.as_str()).await?,
                ))
            }
            #[cfg(not(unix))]
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix dest on non-unix platform",
                ))
            }
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown network {other}"),
        )),
    }
}

// ---- Go DetectPostHandshakeRecordsLens (xtls/reality
// record_detect.go): at REALITY listen time, for every
// serverName x ALPN class (0 = no ALPN, 1 = http/1.1,
// 2 = h2) two probes dial the dest once per process:
//   * post-handshake: TLS handshake with HelloGolang
//     (classes 0/1) or HelloChrome_Auto (class 2); after the
//     client ChangeCipherSpec the remaining dest records
//     (session tickets) are read for up to 5s and their
//     application-data record lengths recorded. The server
//     later sends empty records of exactly those lengths
//     after an authenticated client's Finished.
//   * CCS: extra ChangeCipherSpec records (2, then 15, then
//     16, 1s apart) are injected before the real one; an
//     alert from the dest records MaxUselessRecords
//     1 / 16 / 32, otherwise unbounded.
// Failure at any point records an empty length list; there
// is no refresh and no logging, exactly like Go. The whole
// probe is bounded by a 10s deadline.

type ProbeKey = String;

#[derive(Clone)]
enum ProbeLens {
    Pending,
    Ready(Vec<usize>),
}

struct ProbeRegistry {
    lens: std::collections::HashMap<ProbeKey, ProbeLens>,
    max_ccs: std::collections::HashMap<ProbeKey, usize>,
}

fn probe_registry() -> &'static std::sync::Mutex<ProbeRegistry> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<ProbeRegistry>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        std::sync::Mutex::new(ProbeRegistry {
            lens: std::collections::HashMap::new(),
            max_ccs: std::collections::HashMap::new(),
        })
    })
}

fn probe_key(dest: &ResolvedDest, sni: &str, alpn_class: u8) -> ProbeKey {
    format!("{} {} {}", dest.dest, sni, alpn_class)
}

/// ALPN class of a ClientHello, Go Server(): no ALPN -> 0,
/// first protocol h2 -> 2, anything else -> 1.
pub(crate) fn alpn_class(first_alpn: &[u8]) -> u8 {
    if first_alpn.is_empty() {
        0
    } else if first_alpn == b"h2" {
        2
    } else {
        1
    }
}

impl RealityServer {
    /// Go `go goreality.DetectPostHandshakeRecordsLens(config)`
    /// at listen time (tcp hub / reality.NewListener).
    pub fn detect_post_handshake_records(&self) {
        for sni in &self.server_names {
            self.detect_for_server_name(sni);
        }
    }

    fn detect_for_server_name(&self, sni: &str) {
        for class in 0..3u8 {
            let Some(dest) = &self.dest else {
                // Go dials an empty dest and fails: empty lens.
                let key = format!(" {} {}", sni, class);
                probe_registry()
                    .lock()
                    .unwrap()
                    .lens
                    .entry(key)
                    .or_insert(ProbeLens::Ready(Vec::new()));
                continue;
            };
            let key = probe_key(dest, sni, class);
            {
                let mut registry = probe_registry().lock().unwrap();
                if registry.lens.contains_key(&key) {
                    continue;
                }
                registry.lens.insert(key.clone(), ProbeLens::Pending);
            }
            let dest = dest.clone();
            let sni_owned = sni.to_string();
            tokio::spawn(async move {
                let lens = run_dest_probe(&dest, &sni_owned, class, ProbeMode::PostHandshake).await;
                probe_registry()
                    .lock()
                    .unwrap()
                    .lens
                    .insert(key, ProbeLens::Ready(lens));
            });
            let dest = self.dest.clone().unwrap();
            let sni = sni.to_string();
            let key = probe_key(&dest, &sni, class);
            tokio::spawn(async move {
                if let Some(max) = run_dest_probe_ccs(&dest, &sni, class).await {
                    probe_registry().lock().unwrap().max_ccs.insert(key, max);
                }
            });
        }
    }

    /// Go Server() after readClientFinished: wait (5s polls)
    /// until the probing result for this dest/SNI/ALPN class
    /// is recorded, then return the record lengths to mimic.
    async fn wait_post_handshake_lens(&self, sni: &str, first_alpn: &[u8]) -> Vec<usize> {
        self.detect_for_server_name(sni);
        let key = match &self.dest {
            Some(dest) => probe_key(dest, sni, alpn_class(first_alpn)),
            None => format!(" {} {}", sni, alpn_class(first_alpn)),
        };
        loop {
            {
                let registry = probe_registry().lock().unwrap();
                match registry.lens.get(&key) {
                    Some(ProbeLens::Ready(lens)) => return lens.clone(),
                    Some(ProbeLens::Pending) => {}
                    None => return Vec::new(),
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    PostHandshake,
    Ccs,
}

async fn run_dest_probe(dest: &ResolvedDest, sni: &str, class: u8, mode: ProbeMode) -> Vec<usize> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        dest_probe_inner(dest, sni, class, mode),
    )
    .await
    {
        Ok(ProbeOutcome::Lens(lens)) => lens,
        _ => Vec::new(),
    }
}

async fn run_dest_probe_ccs(dest: &ResolvedDest, sni: &str, class: u8) -> Option<usize> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        dest_probe_inner(dest, sni, class, ProbeMode::Ccs),
    )
    .await
    {
        Ok(ProbeOutcome::MaxCcs(max)) => Some(max),
        _ => None,
    }
}

enum ProbeOutcome {
    Lens(Vec<usize>),
    MaxCcs(usize),
    Failed,
}

fn split_records(data: &[u8]) -> Vec<(u8, usize)> {
    let mut records = Vec::new();
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let len = 5 + u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if pos + len > data.len() {
            break;
        }
        records.push((data[pos], len));
        pos += len;
    }
    records
}

/// Parse Go's post-handshake record lengths: leading
/// application-data (23, 3, 3) records only.
pub(crate) fn post_handshake_lens(data: &[u8]) -> Vec<usize> {
    let mut lens = Vec::new();
    let mut pos = 0;
    while pos + 5 <= data.len() && data[pos..pos + 3] == [23, 3, 3] {
        let len = 5 + u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if pos + len > data.len() {
            break;
        }
        lens.push(len);
        pos += len;
    }
    lens
}

async fn dial_probe_dest(
    dest: &ResolvedDest,
) -> std::io::Result<(
    BoxStream,
    Option<std::net::SocketAddr>,
    Option<std::net::SocketAddr>,
)> {
    if dest.kind == "tcp" {
        let stream = tokio::net::TcpStream::connect(dest.dest.as_str()).await?;
        let _ = stream.set_nodelay(true);
        let local = stream.local_addr().ok();
        let remote = stream.peer_addr().ok();
        return Ok((Box::pin(stream), local, remote));
    }
    Ok((dial_reality_dest(dest).await?, None, None))
}

async fn dest_probe_inner(
    dest: &ResolvedDest,
    sni: &str,
    class: u8,
    mode: ProbeMode,
) -> ProbeOutcome {
    let Ok((mut stream, local, remote)) = dial_probe_dest(dest).await else {
        return ProbeOutcome::Failed;
    };
    if dest.xver == 1 || dest.xver == 2 {
        // Go probe: HeaderProxyFromAddrs(xver, local, remote).
        let header = proxy_protocol_header(dest, local, remote);
        if stream.write_all(&header).await.is_err() {
            return ProbeOutcome::Failed;
        }
    }
    let (fingerprint, alpn): (&str, Vec<Vec<u8>>) = match class {
        2 => ("", vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        1 => ("hellogolang", vec![b"http/1.1".to_vec()]),
        _ => ("hellogolang", vec![b"http/1.1".to_vec()]),
    };
    let Ok(client) = crate::transport::internet::tls::TlsClient::reality_dest_probe(
        sni.is_empty(),
        alpn,
        fingerprint,
    ) else {
        return ProbeOutcome::Failed;
    };
    let mut config = client.rustls_config().as_ref().clone();
    if class == 0 {
        // Go NextProtos = nil for ALPN class 0.
        config.alpn_protocols = Vec::new();
        if let Some(profile) =
            crate::transport::internet::tls::fingerprint::profile_for("hellogolang", &[])
        {
            config.utls_hello = Some(std::sync::Arc::new(profile.hello));
        }
    }
    let server_name = if sni.is_empty() {
        // IP literal: rustls omits SNI, Go uTLS with empty
        // ServerName + InsecureSkipVerify does the same.
        rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap()
    } else {
        match rustls::pki_types::ServerName::try_from(sni.to_string()) {
            Ok(name) => name,
            Err(_) => return ProbeOutcome::Failed,
        }
    };
    let Ok(mut conn) = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
    else {
        return ProbeOutcome::Failed;
    };
    let mut outgoing = Vec::new();
    if conn.write_tls(&mut outgoing).is_err()
        || stream.write_all(&outgoing).await.is_err()
        || stream.flush().await.is_err()
    {
        return ProbeOutcome::Failed;
    }
    let mut buffer: Vec<u8> = Vec::new();
    let mut held: Vec<u8> = Vec::new();
    loop {
        // Feed complete records one by one.
        let records = split_records(&buffer);
        if let Some(&(_, len)) = records.first() {
            let record: Vec<u8> = buffer.drain(..len).collect();
            // rustls read_tls consumes at most its 4 KiB
            // deframer read size per call; a record larger
            // than that (e.g. a dest Certificate record with
            // many SANs) must be fed in pieces or the tail
            // is lost and the probe stalls until its timeout.
            let mut offset = 0;
            while offset < record.len() {
                match conn.read_tls(&mut &record[offset..]) {
                    Ok(0) | Err(_) => return ProbeOutcome::Failed,
                    Ok(n) => offset += n,
                }
                if conn.process_new_packets().is_err() {
                    return ProbeOutcome::Failed;
                }
            }
            let mut out = Vec::new();
            while conn.wants_write() {
                if conn.write_tls(&mut out).is_err() {
                    return ProbeOutcome::Failed;
                }
            }
            for (typ, rlen) in split_records(&out) {
                let _ = rlen;
                if typ == 22 {
                    // ClientHello (initial/HRR): send at once.
                }
            }
            // Send handshake records now; hold CCS + Finished
            // until the server flight is fully processed, like
            // Go's client sending CCS just before Finished.
            let mut pos = 0;
            for (typ, rlen) in split_records(&out) {
                if typ == 22 {
                    if stream.write_all(&out[pos..pos + rlen]).await.is_err() {
                        return ProbeOutcome::Failed;
                    }
                } else {
                    held.extend_from_slice(&out[pos..pos + rlen]);
                }
                pos += rlen;
            }
            if stream.flush().await.is_err() {
                return ProbeOutcome::Failed;
            }
            let ccs_ready = split_records(&held).iter().any(|(typ, _)| *typ == 20);
            let tls13 = matches!(
                conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            if ccs_ready && (!tls13 || !conn.is_handshaking()) {
                return finish_probe(&mut stream, &held, buffer, mode).await;
            }
            continue;
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return ProbeOutcome::Failed,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

async fn finish_probe(
    stream: &mut BoxStream,
    held: &[u8],
    mut buffer: Vec<u8>,
    mode: ProbeMode,
) -> ProbeOutcome {
    let mut ccs: Vec<u8> = Vec::new();
    let mut pos = 0;
    for (typ, len) in split_records(held) {
        if typ == 20 {
            ccs.extend_from_slice(&held[pos..pos + len]);
        }
        pos += len;
    }
    match mode {
        ProbeMode::PostHandshake => {
            // Go: CCS + Finished complete the handshake, then
            // the next read (session tickets) is recorded.
            let _ = &ccs;
            if stream.write_all(held).await.is_err() || stream.flush().await.is_err() {
                return ProbeOutcome::Failed;
            }
            // Go: 5s read deadline, ReadAll, parse leading
            // application-data record lengths.
            let mut data = buffer;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let mut chunk = [0u8; 8192];
                match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => data.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            ProbeOutcome::Lens(post_handshake_lens(&data))
        }
        ProbeMode::Ccs => {
            const CCS_MSG: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
            for (count, max) in [(2usize, 1usize), (15, 16), (16, 32)] {
                let payload = CCS_MSG.repeat(count);
                if stream.write_all(&payload).await.is_err() || stream.flush().await.is_err() {
                    return ProbeOutcome::Failed;
                }
                // Watch 1s for an alert record from the dest.
                let scan_from = buffer.len();
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                let mut alert = false;
                loop {
                    let mut chunk = [0u8; 8192];
                    match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                        Ok(Ok(n)) if n > 0 => {
                            buffer.extend_from_slice(&chunk[..n]);
                            if split_records(&buffer[scan_from..])
                                .iter()
                                .any(|(typ, _)| *typ == 21)
                            {
                                alert = true;
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                if alert {
                    let _ = stream.write_all(held).await;
                    let _ = stream.flush().await;
                    return ProbeOutcome::MaxCcs(max);
                }
            }
            let _ = stream.write_all(held).await;
            let _ = stream.flush().await;
            ProbeOutcome::MaxCcs(usize::MAX)
        }
    }
}

pub struct RealityClient {
    pub public_key: PublicKey,
    pub short_id: Vec<u8>,
    pub server_name: String,
    pub mldsa65_verify: Option<Vec<u8>>,
    pub master_key_log: Option<String>,
    pub spider_x: String,
    pub spider_y: [i64; 10],
    pub show: bool,
    /// Auth keys by ClientHello random, recorded when the
    /// session_id is sealed and consumed by cert verification.
    auth_keys: std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 32]>>,
}

impl RealityClient {
    pub fn new(server_name: &str, public_key_str: &str, short_id_hex: &str) -> Result<Self> {
        let arr = decode_reality_key32(public_key_str)?;
        let public_key = PublicKey::from(arr);
        let short_id = crate::common::hex::decode(short_id_hex).unwrap_or_default();
        Ok(Self {
            public_key,
            short_id,
            server_name: server_name.to_string(),
            mldsa65_verify: None,
            master_key_log: None,
            spider_x: "/".into(),
            spider_y: [0; 10],
            show: false,
            auth_keys: Default::default(),
        })
    }
    /// Go JSON `mldsa65Verify`: RawURLEncoding, exactly 1952 bytes.
    pub fn with_mldsa65_verify(mut self, verify: Option<&str>) -> Result<Self> {
        self.mldsa65_verify = match verify {
            None | Some("") => None,
            Some(raw) => Some(decode_reality_b64_exact(
                raw,
                MLDSA65_VERIFY_LEN,
                "mldsa65Verify",
            )?),
        };
        Ok(self)
    }
    pub fn with_mldsa65_verify_bytes(mut self, verify: &[u8]) -> Result<Self> {
        self.mldsa65_verify = if verify.is_empty() {
            None
        } else if verify.len() == MLDSA65_VERIFY_LEN {
            Some(verify.to_vec())
        } else {
            return Err(Error::Config(format!(
                "invalid \"mldsa65Verify\": {} bytes",
                verify.len()
            )));
        };
        Ok(self)
    }
    /// Go JSON `spiderX` (see `parse_spider_x`).
    pub fn with_spider_x(mut self, spider_x: Option<&str>) -> Result<Self> {
        let (spider_x, spider_y) = parse_spider_x(spider_x)?;
        self.spider_x = spider_x;
        self.spider_y = spider_y;
        Ok(self)
    }
    /// Protobuf `spider_x`/`spider_y` as built by Go infra/conf;
    /// a short `spider_y` is zero-padded (Go would panic indexing
    /// it, which no config should rely on).
    pub fn with_spider_y(mut self, spider_x: &str, spider_y: &[i64]) -> Self {
        if !spider_x.is_empty() {
            self.spider_x = spider_x.to_string();
        }
        for (slot, value) in self.spider_y.iter_mut().zip(spider_y.iter()) {
            *slot = *value;
        }
        self
    }
    pub fn with_show(mut self, show: bool) -> Self {
        self.show = show;
        self
    }
    pub fn with_master_key_log(mut self, master_key_log: Option<&str>) -> Self {
        self.master_key_log = master_key_log.map(str::to_string);
        self
    }
    /// Verify the peer temp certificate for one dial (Go
    /// VerifyPeerCertificate + Verified check).
    pub fn verify_peer(
        &self,
        client_hello_raw: &[u8],
        server_hello_raw: &[u8],
        cert_der: &[u8],
    ) -> bool {
        // ClientHello: type(1) len(3) version(2) random(32) ...
        let Some(random) = client_hello_raw.get(6..38) else {
            return false;
        };
        let Ok(random) = <[u8; 32]>::try_from(random) else {
            return false;
        };
        let Some(auth_key) = self
            .auth_keys
            .lock()
            .ok()
            .and_then(|mut keys| keys.remove(&random))
        else {
            return false;
        };
        verify_reality_cert(
            &auth_key,
            self.mldsa65_verify.as_deref(),
            client_hello_raw,
            server_hello_raw,
            cert_der,
        )
    }
    /// Go UClient spider: when the peer certificate is a real
    /// (x509-valid) certificate instead of the REALITY temp
    /// cert, crawl the site over the same connection in the
    /// background (`spiderX`/`spiderY`) and do not close it.
    /// The caller sleeps SpiderY[8..9] and then refuses the
    /// connection with "REALITY: processed invalid connection".
    pub fn spawn_spider(&self, stream: BoxStream, local_addr: String) {
        let server_name = self.server_name.clone();
        let spider_x = self.spider_x.clone();
        let spider_y = self.spider_y;
        let show = self.show;
        tokio::spawn(async move {
            spider_crawl(stream, server_name, spider_x, spider_y, show, local_addr).await;
        });
    }
    pub fn auth_client_hello(
        &self,
        client_secret: StaticSecret,
        client_random: &[u8; 32],
        client_hello_raw: &[u8],
    ) -> Result<[u8; 32]> {
        let shared_secret = client_secret.diffie_hellman(&self.public_key);
        let auth_key = derive_auth_key(shared_secret.as_bytes(), &client_random[..20]);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        seal_session_id(
            &auth_key,
            &client_random[20..],
            (26, 11, 9),
            now_unix,
            &self.short_id,
            client_hello_raw,
        )
    }
    pub fn generate_auth(&self) -> ([u8; 32], [u8; 32]) {
        // x25519-dalek 2.0's random_from_rng takes a rand_core 0.6
        // RNG, incompatible with rand 0.10, and EphemeralSecret has
        // no byte constructor: fill manually into a StaticSecret
        // that is used once here and dropped.
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&secret);
        let shared_secret = secret.diffie_hellman(&self.public_key);
        (*client_pub.as_bytes(), *shared_secret.as_bytes())
    }
}

/// Global spider path sets per server name (Go `maps`): created
/// with `spiderX` on first sight, then grown by hrefs found in
/// crawled bodies and reused across connections.
fn spider_paths() -> &'static std::sync::Mutex<std::collections::HashMap<String, Vec<String>>> {
    static PATHS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
    > = std::sync::OnceLock::new();
    PATHS.get_or_init(Default::default)
}

fn spider_get_path(paths: &[String]) -> String {
    if paths.is_empty() {
        return "/".into();
    }
    // Go getPathLocked: stopAt = RandBetween(0, len-1), then
    // walk map iteration order to that index.
    let stop_at = rand_between(0, paths.len() as i64 - 1).max(0) as usize;
    paths.get(stop_at).cloned().unwrap_or_else(|| "/".into())
}

async fn spider_crawl(
    stream: BoxStream,
    server_name: String,
    spider_x: String,
    spider_y: [i64; 10],
    show: bool,
    local_addr: String,
) {
    let prefix = format!("https://{server_name}");
    let first_path = {
        let mut all = match spider_paths().lock() {
            Ok(all) => all,
            Err(_) => return,
        };
        let paths = all
            .entry(server_name.clone())
            .or_insert_with(|| vec![spider_x.clone()]);
        spider_get_path(paths)
    };
    let first_url = format!("{prefix}{first_path}");
    // Go speaks HTTP/2 over the connection whatever ALPN was
    // negotiated (http2.Transport with a fixed DialTLSContext).
    if show {
        println!("REALITY localAddr: {local_addr}\tDialTLSContext");
    }
    let (send_request, connection) = match h2::client::handshake(stream).await {
        Ok(pair) => pair,
        Err(_) => return,
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    spider_get(
        send_request.clone(),
        &server_name,
        &prefix,
        &first_url,
        first_path,
        true,
        spider_y,
        show,
        &local_addr,
    )
    .await;
    let concurrency = rand_between(spider_y[2], spider_y[3]);
    for _ in 0..concurrency.max(0) {
        let send_request = send_request.clone();
        let server_name = server_name.clone();
        let prefix = prefix.clone();
        let first_url = first_url.clone();
        let local_addr = local_addr.clone();
        tokio::spawn(async move {
            let path = {
                let Ok(all) = spider_paths().lock() else {
                    return;
                };
                match all.get(&server_name) {
                    Some(paths) => spider_get_path(paths),
                    None => "/".into(),
                }
            };
            spider_get(
                send_request,
                &server_name,
                &prefix,
                &first_url,
                path,
                false,
                spider_y,
                show,
                &local_addr,
            )
            .await;
        });
    }
    // Do not close the connection: the h2 driver task owns it
    // until the peer or the process goes away.
}

#[allow(clippy::too_many_arguments)]
async fn spider_get(
    mut send_request: h2::client::SendRequest<bytes::Bytes>,
    server_name: &str,
    prefix: &str,
    first_url: &str,
    initial_path: String,
    first: bool,
    spider_y: [i64; 10],
    show: bool,
    local_addr: &str,
) {
    let mut headers = std::collections::HashMap::new();
    crate::common::utils::browser::try_default_headers_with(&mut headers, "nav");
    if first && show {
        println!(
            "REALITY localAddr: {local_addr}\treq.UserAgent(): {}",
            headers.get("User-Agent").cloned().unwrap_or_default()
        );
    }
    // Go mutates req.URL.Path only; the initial query persists.
    let (path, query) = match initial_path.split_once('?') {
        Some((path, query)) => (path.to_string(), Some(query.to_string())),
        None => (initial_path, None),
    };
    let path = path.split('#').next().unwrap_or("/").to_string();
    let mut current_path = path;
    let mut referer: Option<String> = None;
    let mut cookies: Vec<String> = Vec::new();
    let times = if first {
        1
    } else {
        rand_between(spider_y[4], spider_y[5])
    };
    for j in 0..times.max(0) {
        if !first && j == 0 {
            referer = Some(first_url.to_string());
        }
        let padding = rand_between(spider_y[0], spider_y[1]).clamp(0, 1_000_000) as usize;
        cookies.push(format!("padding={}", "0".repeat(padding)));
        let request_uri = match &query {
            Some(query) if !query.is_empty() => format!("{current_path}?{query}"),
            _ => current_path.clone(),
        };
        let mut builder = http::Request::builder()
            .method("GET")
            .uri(format!("{prefix}{request_uri}"));
        for (key, value) in &headers {
            builder = builder.header(key.as_str(), value.as_str());
        }
        builder = builder.header("accept-encoding", "gzip");
        builder = builder.header("cookie", cookies.join("; "));
        if let Some(referer) = &referer {
            builder = builder.header("referer", referer.as_str());
        }
        let Ok(request) = builder.body(()) else {
            return;
        };
        let Ok(ready) = send_request.clone().ready().await else {
            return;
        };
        send_request = ready;
        let Ok((response, _send_stream)) = send_request.send_request(request, true) else {
            return;
        };
        let Ok(response) = response.await else {
            return;
        };
        referer = Some(format!("{prefix}{request_uri}"));
        let gzipped = response
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("gzip"));
        let mut body_stream = response.into_body();
        let mut body = Vec::new();
        let mut failed = false;
        while let Some(chunk) = body_stream.data().await {
            match chunk {
                Ok(chunk) => {
                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                    body.extend_from_slice(&chunk);
                    if body.len() > 64 * 1024 * 1024 {
                        failed = true;
                        break;
                    }
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            return;
        }
        if gzipped {
            use std::io::Read;
            let mut decoded = Vec::new();
            if flate2::read::GzDecoder::new(body.as_slice())
                .read_to_end(&mut decoded)
                .is_ok()
            {
                body = decoded;
            }
        }
        let (next_path, paths_len) = {
            let Ok(mut all) = spider_paths().lock() else {
                return;
            };
            let paths = all.entry(server_name.to_string()).or_default();
            for found in spider_href_paths(&body, prefix) {
                if !paths.contains(&found) {
                    paths.push(found);
                }
            }
            (spider_get_path(paths), paths.len())
        };
        current_path = next_path
            .split('?')
            .next()
            .unwrap_or("/")
            .split('#')
            .next()
            .unwrap_or("/")
            .to_string();
        if show {
            println!(
                "REALITY localAddr: {local_addr}\treq.Referer(): {}",
                referer.clone().unwrap_or_default()
            );
            println!("REALITY localAddr: {local_addr}\tlen(body): {}", body.len());
            println!("REALITY localAddr: {local_addr}\tlen(paths): {paths_len}");
        }
        if !first {
            let interval = rand_between(spider_y[6], spider_y[7]).max(0) as u64;
            tokio::time::sleep(std::time::Duration::from_millis(interval)).await;
        }
    }
}

/// Ephemeral X25519 private keys by public key, recorded by
/// [`RecordingX25519`] so the REALITY session-id hook can compute
/// the auth DH for the exact key share in the ClientHello being
/// emitted, even under concurrent dials sharing one TLS config.
pub type EphemeralKeys =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], [u8; 32]>>>;

/// Process-wide ephemeral key registry shared by every REALITY
/// dial; entries are removed by the sealing hook.
pub fn ephemeral_keys() -> EphemeralKeys {
    static KEYS: std::sync::OnceLock<EphemeralKeys> = std::sync::OnceLock::new();
    KEYS.get_or_init(Default::default).clone()
}

/// The recording kx group as a `'static` for rustls providers.
pub fn recording_x25519() -> &'static dyn rustls::crypto::SupportedKxGroup {
    static GROUP: std::sync::OnceLock<RecordingX25519> = std::sync::OnceLock::new();
    GROUP.get_or_init(|| RecordingX25519 {
        keys: ephemeral_keys(),
    })
}

/// rustls kx group that records each ephemeral private key.
/// REALITY auth needs the client ephemeral private; rustls does
/// not expose it, so reality dials restrict kx to this group.
#[derive(Debug)]
pub struct RecordingX25519 {
    pub keys: EphemeralKeys,
}

struct RecordingActive {
    secret: StaticSecret,
    public: [u8; 32],
}

impl rustls::crypto::SupportedKxGroup for RecordingX25519 {
    fn start(
        &self,
    ) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let public = *PublicKey::from(&secret).as_bytes();
        if let Ok(mut keys) = self.keys.lock() {
            if keys.len() >= 64 {
                keys.clear();
            }
            keys.insert(public, secret.to_bytes());
        }
        Ok(Box::new(RecordingActive { secret, public }))
    }
    /// Server side: no recording (the registry is for client
    /// REALITY auth; a TLS server's ephemeral must not evict
    /// pending client entries).
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let public = *PublicKey::from(&secret).as_bytes();
        let shared = secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(rustls::crypto::CompletedKeyExchange {
            group: self.name(),
            pub_key: public.to_vec(),
            secret: rustls::crypto::SharedSecret::from(shared.as_bytes().as_slice()),
        })
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }
}

impl rustls::crypto::ActiveKeyExchange for RecordingActive {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(rustls::crypto::SharedSecret::from(
            shared.as_bytes().as_slice(),
        ))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }
}

/// Extract the X25519 key_share public key from an encoded
/// ClientHello handshake message (no record header).
pub fn x25519_key_share(handshake: &[u8]) -> Option<[u8; 32]> {
    let u16_be = |s: &[u8], i: usize| -> Option<usize> {
        Some(u16::from_be_bytes([*s.get(i)?, *s.get(i + 1)?]) as usize)
    };
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return None;
    }
    let body = handshake.get(4..)?;
    // version(2) random(32) session_id(len+bytes)
    let sid_len = *body.get(34)? as usize;
    let mut pos = 35 + sid_len;
    pos += 2 + u16_be(body, pos)?;
    pos += 1 + *body.get(pos)? as usize;
    let ext_end = (pos + 2 + u16_be(body, pos)?).min(body.len());
    pos += 2;
    while pos + 4 <= ext_end {
        let (ext_type, ext_len) = (u16_be(body, pos)?, u16_be(body, pos + 2)?);
        pos += 4;
        let ext = body.get(pos..pos + ext_len)?;
        pos += ext_len;
        if ext_type == 0x0033 && ext.len() >= 2 {
            let (mut sp, sp_end) = (2usize, (2 + u16_be(ext, 0)?).min(ext.len()));
            while sp + 4 <= sp_end {
                let (group, klen) = (u16_be(ext, sp)?, u16_be(ext, sp + 2)?);
                sp += 4;
                if group == 0x001d && klen == 32 {
                    return ext.get(sp..sp + 32)?.try_into().ok();
                }
                sp += klen;
            }
        }
    }
    None
}

impl RealityClient {
    /// Seal the session_id for one ClientHello: `aad` is the
    /// encoded handshake with a zeroed session_id, exactly what
    /// the REALITY server reconstructs before opening. Also
    /// returns the plaintext session_id head and auth key head
    /// for the Go `show` lines (`hello.SessionId[:16]`,
    /// `uConn.AuthKey[:16]`).
    pub fn seal_for_hello(
        &self,
        ephemeral_private: &[u8; 32],
        random: &[u8; 32],
        aad: &[u8],
    ) -> Option<([u8; 32], [u8; 16], [u8; 16])> {
        let secret = StaticSecret::from(*ephemeral_private);
        let shared = secret.diffie_hellman(&self.public_key);
        let auth_key = derive_auth_key(shared.as_bytes(), &random[..20]);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let sealed = seal_session_id(
            &auth_key,
            &random[20..],
            (26, 11, 9),
            now_unix,
            &self.short_id,
            aad,
        )
        .ok()?;
        if let Ok(mut keys) = self.auth_keys.lock() {
            if keys.len() >= 64 {
                keys.clear();
            }
            keys.insert(*random, auth_key);
        }
        let mut session_plain = [0u8; 16];
        session_plain[0..3].copy_from_slice(&[26, 11, 9]);
        session_plain[4..8].copy_from_slice(&now_unix.to_be_bytes());
        let sid_len = self.short_id.len().min(8);
        session_plain[8..8 + sid_len].copy_from_slice(&self.short_id[..sid_len]);
        let mut auth_head = [0u8; 16];
        auth_head.copy_from_slice(&auth_key[..16]);
        Some((sealed, session_plain, auth_head))
    }
}

/// X25519MLKEM768 hybrid kx group recording the X25519 ephemeral.
/// The Go REALITY server rejects ClientHellos without an
/// X25519MLKEM768 key share before the optional X25519 share, so
/// reality dials offer this group first and plain X25519 second
/// (rustls `hybrid_component` reuses the same X25519 key).
#[derive(Debug)]
pub struct RecordingX25519MlKem768 {
    pub keys: EphemeralKeys,
}

struct RecordingHybridActive {
    dk: ml_kem::DecapsulationKey<ml_kem::MlKem768>,
    secret: StaticSecret,
    public: Vec<u8>,
    x25519_public: [u8; 32],
}

impl rustls::crypto::SupportedKxGroup for RecordingX25519MlKem768 {
    fn start(
        &self,
    ) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        use ml_kem::{Kem, KeyExport};
        let (dk, ek) = ml_kem::MlKem768::generate_keypair();
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let x25519_public = *PublicKey::from(&secret).as_bytes();
        if let Ok(mut keys) = self.keys.lock() {
            if keys.len() >= 64 {
                keys.clear();
            }
            keys.insert(x25519_public, secret.to_bytes());
        }
        let mut public = ek.to_bytes().to_vec();
        public.extend_from_slice(&x25519_public);
        Ok(Box::new(RecordingHybridActive {
            dk,
            secret,
            public,
            x25519_public,
        }))
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519MLKEM768
    }
    /// Server side (Go crypto/tls hybridKeyExchange): the
    /// client share is ML-KEM-768 encapsulation key || X25519;
    /// the server share is ciphertext || X25519 and the shared
    /// secret is ML-KEM || X25519.
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        use ml_kem::Encapsulate;
        let invalid = || rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        if peer_pub_key.len() != 1184 + 32 {
            return Err(invalid());
        }
        let ek = ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new(
            peer_pub_key[..1184].try_into().map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let (ct, mlkem_secret) = ek.encapsulate();
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let public = *PublicKey::from(&secret).as_bytes();
        let peer: [u8; 32] = peer_pub_key[1184..].try_into().unwrap();
        let shared = secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(invalid());
        }
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(&public);
        let mut secret_bytes = mlkem_secret.to_vec();
        secret_bytes.extend_from_slice(shared.as_bytes());
        Ok(rustls::crypto::CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: rustls::crypto::SharedSecret::from(secret_bytes.as_slice()),
        })
    }
    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

impl rustls::crypto::ActiveKeyExchange for RecordingHybridActive {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        use ml_kem::Decapsulate;
        // Server share: ML-KEM-768 ciphertext (1088) || X25519 (32).
        if peer_pub_key.len() != 1088 + 32 {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let mlkem_secret = self
            .dk
            .decapsulate_slice(&peer_pub_key[..1088])
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let peer: [u8; 32] = peer_pub_key[1088..].try_into().unwrap();
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        // draft-ietf-tls-hybrid-design: ML-KEM secret first.
        let mut secret = mlkem_secret.to_vec();
        secret.extend_from_slice(shared.as_bytes());
        Ok(rustls::crypto::SharedSecret::from(secret.as_slice()))
    }
    fn hybrid_component(&self) -> Option<(rustls::NamedGroup, &[u8])> {
        Some((rustls::NamedGroup::X25519, &self.x25519_public))
    }
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(rustls::crypto::SharedSecret::from(
            shared.as_bytes().as_slice(),
        ))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519MLKEM768
    }
}

/// The hybrid recording kx group as a `'static` for rustls providers.
pub fn recording_x25519_mlkem768() -> &'static dyn rustls::crypto::SupportedKxGroup {
    static GROUP: std::sync::OnceLock<RecordingX25519MlKem768> = std::sync::OnceLock::new();
    GROUP.get_or_init(|| RecordingX25519MlKem768 {
        keys: ephemeral_keys(),
    })
}

/// X25519Kyber768Draft00 (0x6399), the pre-standard hybrid
/// group in the Chrome 115/120 PQ uTLS profiles. The share has
/// the same layout as X25519MLKEM768 (1184 + 32); completion
/// uses ML-KEM-768, so a server actually selecting 0x6399 with
/// Kyber draft semantics will not interoperate, but the hello
/// shape matches uTLS and servers select another share.
#[derive(Debug)]
pub struct KyberDraftGroup {
    pub keys: EphemeralKeys,
}

struct KyberDraftActive(Box<dyn rustls::crypto::ActiveKeyExchange>);

impl rustls::crypto::SupportedKxGroup for KyberDraftGroup {
    fn start(
        &self,
    ) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        let inner = RecordingX25519MlKem768 {
            keys: self.keys.clone(),
        }
        .start()?;
        Ok(Box::new(KyberDraftActive(inner)))
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(0x6399)
    }
}

impl rustls::crypto::ActiveKeyExchange for KyberDraftActive {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        self.0.complete(peer_pub_key)
    }
    fn hybrid_component(&self) -> Option<(rustls::NamedGroup, &[u8])> {
        self.0.hybrid_component()
    }
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        self.0.complete_hybrid_component(peer_pub_key)
    }
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(0x6399)
    }
}

/// The Kyber draft group as a `'static` for rustls providers.
pub fn kyber_draft_group() -> &'static dyn rustls::crypto::SupportedKxGroup {
    static GROUP: std::sync::OnceLock<KyberDraftGroup> = std::sync::OnceLock::new();
    GROUP.get_or_init(|| KyberDraftGroup {
        keys: ephemeral_keys(),
    })
}
