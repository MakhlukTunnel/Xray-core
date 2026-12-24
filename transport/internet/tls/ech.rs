//! Encrypted Client Hello (ECH), mirroring Go
//! `transport/internet/tls/ech.go` (`ApplyECH`, `QueryRecord`,
//! `dnsQuery`, `ConvertToGoECHKeys`).
//!
//! The HPKE suites are implemented here (RFC 9180 base mode)
//! because the ring crypto provider ships no HPKE and aws-lc-rs
//! is not in the tree. They are handed to the vendored rustls
//! client ECH state machine and to the vendored rustls server
//! ECH termination (`ServerConfig::ech_keys`).

use crate::common::base64::Engine;
use rand::Rng;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::{Error as RustlsError, HpkeAead, HpkeKdf, HpkeKem, HpkeSymmetricCipherSuite};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SVCB_PARAM_ECH: u16 = 5;
/// Go ApplyECH fallback: an invalid config list that makes the
/// connection fail instead of silently sending plaintext SNI.
pub const DUMMY_FALLBACK_ECH_CONFIG: &[u8] = &[1, 1, 4, 5, 1, 4];

/// Client ECH settings from tlsSettings (`echConfigList` +
/// `echSockopt`), resolved per dial like Go `GetTLSConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchSettings {
    pub config_list: String,
    pub sockopt: Option<crate::transport::internet::SocketOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchServerKey {
    pub private_key: Vec<u8>,
    pub config: Vec<u8>,
}

/// Go `ConvertToGoECHKeys`: sequence of
/// `[u16 len private_key][private_key][u16 len config][config]`.
pub fn convert_to_ech_keys(data: &[u8]) -> Result<Vec<EchServerKey>, &'static str> {
    let (mut keys, mut off) = (Vec::new(), 0);
    while off < data.len() {
        if data.len() - off < 2 {
            return Err("goech: invalid length");
        }
        let key_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        if data.len() - off < key_len + 4 {
            return Err("goech: invalid length");
        }
        let config_len =
            u16::from_be_bytes([data[off + key_len + 2], data[off + key_len + 3]]) as usize;
        if data.len() - off < 2 + key_len + 2 + config_len {
            return Err("goech: invalid length");
        }
        keys.push(EchServerKey {
            private_key: data[off + 2..off + 2 + key_len].to_vec(),
            config: data[off + 2 + key_len + 2..off + 2 + key_len + 2 + config_len].to_vec(),
        });
        off += 2 + key_len + 2 + config_len;
    }
    Ok(keys)
}

pub fn encode_ech_keys(keys: &[EchServerKey]) -> Vec<u8> {
    let mut buf = Vec::new();
    for k in keys {
        buf.extend_from_slice(&(k.private_key.len() as u16).to_be_bytes());
        buf.extend_from_slice(&k.private_key);
        buf.extend_from_slice(&(k.config.len() as u16).to_be_bytes());
        buf.extend_from_slice(&k.config);
    }
    buf
}

pub fn parse_svcb_ech_param(svcb_params: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    while i + 4 <= svcb_params.len() {
        let (key, len) = (
            u16::from_be_bytes([svcb_params[i], svcb_params[i + 1]]),
            u16::from_be_bytes([svcb_params[i + 2], svcb_params[i + 3]]) as usize,
        );
        i += 4;
        if i + len > svcb_params.len() {
            return None;
        }
        if key == SVCB_PARAM_ECH {
            return Some(svcb_params[i..i + len].to_vec());
        }
        i += len;
    }
    None
}

pub fn encode_svcb_ech_param(ech_config: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + ech_config.len());
    buf.extend_from_slice(&SVCB_PARAM_ECH.to_be_bytes());
    buf.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    buf.extend_from_slice(ech_config);
    buf
}

/// Parsed ECHConfig contents (the fields the runtime needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfigContents {
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub suites: Vec<(u16, u16)>,
    pub maximum_name_length: u8,
    pub public_name: String,
}

/// Parse one ECHConfig (`version || u16 len || contents`).
pub fn parse_ech_config(config: &[u8]) -> Option<EchConfigContents> {
    if config.len() < 4 || config[0] != 0xfe || config[1] != 0x0d {
        return None;
    }
    let len = u16::from_be_bytes([config[2], config[3]]) as usize;
    let contents = config.get(4..4 + len)?;
    if 4 + len != config.len() {
        return None;
    }
    let mut pos = 0;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let slice = contents.get(*pos..*pos + n)?;
        *pos += n;
        Some(slice)
    };
    let config_id = take(&mut pos, 1)?[0];
    let kem = take(&mut pos, 2)?;
    let kem_id = u16::from_be_bytes([kem[0], kem[1]]);
    let pk_len = take(&mut pos, 2)?;
    let pk_len = u16::from_be_bytes([pk_len[0], pk_len[1]]) as usize;
    let public_key = take(&mut pos, pk_len)?.to_vec();
    let suites_len = take(&mut pos, 2)?;
    let suites_len = u16::from_be_bytes([suites_len[0], suites_len[1]]) as usize;
    if !suites_len.is_multiple_of(4) {
        return None;
    }
    let suites_bytes = take(&mut pos, suites_len)?;
    let suites = suites_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| {
            (
                u16::from_be_bytes([c[0], c[1]]),
                u16::from_be_bytes([c[2], c[3]]),
            )
        })
        .collect();
    let maximum_name_length = take(&mut pos, 1)?[0];
    let name_len = take(&mut pos, 1)?[0] as usize;
    let public_name = String::from_utf8(take(&mut pos, name_len)?.to_vec()).ok()?;
    Some(EchConfigContents {
        config_id,
        kem_id,
        public_key,
        suites,
        maximum_name_length,
        public_name,
    })
}

/// Build vendored-rustls server ECH keys from the Go
/// `echServerKeys` byte format. One entry per symmetric suite in
/// each ECHConfig, so suite matching at handshake time is exact.
pub fn server_ech_keys(data: &[u8]) -> Result<Vec<rustls::server::EchServerKey>, String> {
    let keys = convert_to_ech_keys(data)
        .map_err(|err| format!("Failed to unmarshal ECHKeySetList: {err}"))?;
    let mut out = Vec::new();
    for key in keys {
        let Some(contents) = parse_ech_config(&key.config) else {
            continue;
        };
        for (kdf, aead) in &contents.suites {
            if let Some(hpke) = hpke_suite(contents.kem_id, *kdf, *aead) {
                out.push(rustls::server::EchServerKey {
                    hpke,
                    private_key: key.private_key.clone(),
                    config: key.config.clone(),
                });
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// HPKE (RFC 9180, base mode)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HpkeImpl {
    kem: u16,
    kdf: u16,
    aead: u16,
}

const fn hpke(kem: u16, kdf: u16, aead: u16) -> HpkeImpl {
    HpkeImpl { kem, kdf, aead }
}

macro_rules! hpke_suites {
    ($($kem:expr),+) => {
        &[$(
            &hpke($kem, 1, 1) as &dyn Hpke, &hpke($kem, 1, 2) as &dyn Hpke,
            &hpke($kem, 1, 3) as &dyn Hpke, &hpke($kem, 2, 1) as &dyn Hpke,
            &hpke($kem, 2, 2) as &dyn Hpke, &hpke($kem, 2, 3) as &dyn Hpke,
            &hpke($kem, 3, 1) as &dyn Hpke, &hpke($kem, 3, 2) as &dyn Hpke,
            &hpke($kem, 3, 3) as &dyn Hpke,
        )+]
    };
}

/// Every HPKE suite Go's ECH can negotiate: DHKEM X25519 /
/// P-256 / P-384 / P-521, HKDF-SHA256/384/512, AES-128-GCM /
/// AES-256-GCM / ChaCha20Poly1305.
pub static HPKE_SUITES: &[&'static dyn Hpke] = hpke_suites!(0x0020, 0x0010, 0x0011, 0x0012);

pub fn hpke_suite(kem: u16, kdf: u16, aead: u16) -> Option<&'static dyn Hpke> {
    HPKE_SUITES.iter().copied().find(|suite| {
        let s = suite.suite();
        u16::from(s.kem) == kem
            && u16::from(s.sym.kdf_id) == kdf
            && u16::from(s.sym.aead_id) == aead
    })
}

fn hash_len(kdf: u16) -> usize {
    match kdf {
        1 => 32,
        2 => 48,
        _ => 64,
    }
}

/// The KDF bound to a KEM (RFC 9180 section 7.1).
fn kem_kdf(kem: u16) -> u16 {
    match kem {
        0x0011 => 2,
        0x0012 => 3,
        _ => 1,
    }
}

fn hkdf_extract(kdf: u16, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    match kdf {
        1 => hkdf::Hkdf::<sha2::Sha256>::extract(salt, ikm).0.to_vec(),
        2 => hkdf::Hkdf::<sha2::Sha384>::extract(salt, ikm).0.to_vec(),
        _ => hkdf::Hkdf::<sha2::Sha512>::extract(salt, ikm).0.to_vec(),
    }
}

fn hkdf_expand(kdf: u16, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let result = match kdf {
        1 => hkdf::Hkdf::<sha2::Sha256>::from_prk(prk)
            .map_err(|_| ())
            .and_then(|hkdf| hkdf.expand(info, &mut out).map_err(|_| ())),
        2 => hkdf::Hkdf::<sha2::Sha384>::from_prk(prk)
            .map_err(|_| ())
            .and_then(|hkdf| hkdf.expand(info, &mut out).map_err(|_| ())),
        _ => hkdf::Hkdf::<sha2::Sha512>::from_prk(prk)
            .map_err(|_| ())
            .and_then(|hkdf| hkdf.expand(info, &mut out).map_err(|_| ())),
    };
    result.expect("HPKE HKDF expand within limits");
    out
}

fn suite_id(kem: u16, kdf: u16, aead: u16) -> Vec<u8> {
    let mut id = b"HPKE".to_vec();
    id.extend_from_slice(&kem.to_be_bytes());
    id.extend_from_slice(&kdf.to_be_bytes());
    id.extend_from_slice(&aead.to_be_bytes());
    id
}

fn labeled_extract(kdf: u16, suite_id: &[u8], salt: &[u8], label: &str, ikm: &[u8]) -> Vec<u8> {
    let mut labeled_ikm = b"HPKE-v1".to_vec();
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label.as_bytes());
    labeled_ikm.extend_from_slice(ikm);
    hkdf_extract(kdf, salt, &labeled_ikm)
}

fn labeled_expand(
    kdf: u16,
    suite_id: &[u8],
    prk: &[u8],
    label: &str,
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut labeled_info = (len as u16).to_be_bytes().to_vec();
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label.as_bytes());
    labeled_info.extend_from_slice(info);
    hkdf_expand(kdf, prk, &labeled_info, len)
}

fn hpke_error(message: &str) -> RustlsError {
    RustlsError::General(message.to_string())
}

/// Generate a KEM key pair; private key is the raw scalar.
fn kem_generate(kem: u16) -> Result<(Vec<u8>, Vec<u8>), RustlsError> {
    for _ in 0..64 {
        let mut scalar = vec![0u8; kem_scalar_len(kem)];
        rand::rng().fill_bytes(&mut scalar);
        if kem == 0x0012 {
            // P-521 scalars are 521 bits in a 66-byte field.
            scalar[0] &= 0x01;
        }
        if let Some(public) = kem_public(kem, &scalar) {
            return Ok((public, scalar));
        }
    }
    Err(hpke_error("hpke: key generation failed"))
}

fn kem_scalar_len(kem: u16) -> usize {
    match kem {
        0x0011 => 48,
        0x0012 => 66,
        _ => 32,
    }
}

/// Public key for a raw scalar, None if the scalar is invalid.
fn kem_public(kem: u16, scalar: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    match kem {
        0x0020 => {
            let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(scalar).ok()?);
            Some(x25519_dalek::PublicKey::from(&secret).to_bytes().to_vec())
        }
        0x0010 => {
            let secret = p256::SecretKey::from_slice(scalar).ok()?;
            Some(secret.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        0x0011 => {
            let secret = p384::SecretKey::from_slice(scalar).ok()?;
            Some(secret.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        0x0012 => {
            let secret = p521::SecretKey::from_slice(scalar).ok()?;
            Some(secret.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        _ => None,
    }
}

/// DH(scalar, public) raw shared secret (x-coordinate for EC).
fn kem_dh(kem: u16, scalar: &[u8], public: &[u8]) -> Option<Vec<u8>> {
    match kem {
        0x0020 => {
            let secret = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(scalar).ok()?);
            let peer = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(public).ok()?);
            let shared = secret.diffie_hellman(&peer);
            if shared.as_bytes().iter().all(|b| *b == 0) {
                return None;
            }
            Some(shared.to_bytes().to_vec())
        }
        0x0010 => {
            let secret = p256::SecretKey::from_slice(scalar).ok()?;
            let peer = p256::PublicKey::from_sec1_bytes(public).ok()?;
            let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Some(shared.raw_secret_bytes().to_vec())
        }
        0x0011 => {
            let secret = p384::SecretKey::from_slice(scalar).ok()?;
            let peer = p384::PublicKey::from_sec1_bytes(public).ok()?;
            let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Some(shared.raw_secret_bytes().to_vec())
        }
        0x0012 => {
            let secret = p521::SecretKey::from_slice(scalar).ok()?;
            let peer = p521::PublicKey::from_sec1_bytes(public).ok()?;
            let shared = p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
            Some(shared.raw_secret_bytes().to_vec())
        }
        _ => None,
    }
}

fn kem_extract_and_expand(kem: u16, dh: &[u8], kem_context: &[u8]) -> Vec<u8> {
    let kdf = kem_kdf(kem);
    let mut kem_suite_id = b"KEM".to_vec();
    kem_suite_id.extend_from_slice(&kem.to_be_bytes());
    let eae_prk = labeled_extract(kdf, &kem_suite_id, &[], "eae_prk", dh);
    labeled_expand(
        kdf,
        &kem_suite_id,
        &eae_prk,
        "shared_secret",
        kem_context,
        hash_len(kdf),
    )
}

struct HpkeContext {
    aead: u16,
    key: Vec<u8>,
    base_nonce: Vec<u8>,
    seq: u64,
}

impl HpkeContext {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = <[u8; 12]>::try_from(self.base_nonce.as_slice()).unwrap_or([0; 12]);
        for (i, byte) in self.seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= byte;
        }
        nonce
    }
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let nonce = self.nonce();
        self.seq += 1;
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self.aead {
            1 => aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|_| hpke_error("hpke: bad key"))?
                .encrypt((&nonce).into(), payload)
                .map_err(|_| hpke_error("hpke: seal failed")),
            2 => aes_gcm::Aes256Gcm::new_from_slice(&self.key)
                .map_err(|_| hpke_error("hpke: bad key"))?
                .encrypt((&nonce).into(), payload)
                .map_err(|_| hpke_error("hpke: seal failed")),
            _ => {
                use chacha20poly1305::aead::{Aead as ChaChaAead, KeyInit as ChaChaKeyInit};
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| hpke_error("hpke: bad key"))?
                    .encrypt(
                        &chacha20poly1305::Nonce::try_from(nonce.as_slice())
                            .expect("12-byte nonce"),
                        chacha20poly1305::aead::Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| hpke_error("hpke: seal failed"))
            }
        }
    }
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let nonce = self.nonce();
        self.seq += 1;
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self.aead {
            1 => aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|_| hpke_error("hpke: bad key"))?
                .decrypt((&nonce).into(), payload)
                .map_err(|_| hpke_error("hpke: open failed")),
            2 => aes_gcm::Aes256Gcm::new_from_slice(&self.key)
                .map_err(|_| hpke_error("hpke: bad key"))?
                .decrypt((&nonce).into(), payload)
                .map_err(|_| hpke_error("hpke: open failed")),
            _ => {
                use chacha20poly1305::aead::{Aead as ChaChaAead, KeyInit as ChaChaKeyInit};
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| hpke_error("hpke: bad key"))?
                    .decrypt(
                        &chacha20poly1305::Nonce::try_from(nonce.as_slice())
                            .expect("12-byte nonce"),
                        chacha20poly1305::aead::Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| hpke_error("hpke: open failed"))
            }
        }
    }
}

impl HpkeImpl {
    fn key_schedule(&self, shared_secret: &[u8], info: &[u8]) -> HpkeContext {
        let id = suite_id(self.kem, self.kdf, self.aead);
        let psk_id_hash = labeled_extract(self.kdf, &id, &[], "psk_id_hash", &[]);
        let info_hash = labeled_extract(self.kdf, &id, &[], "info_hash", info);
        let mut context = vec![0u8];
        context.extend_from_slice(&psk_id_hash);
        context.extend_from_slice(&info_hash);
        let secret = labeled_extract(self.kdf, &id, shared_secret, "secret", &[]);
        let key_len = match self.aead {
            1 => 16,
            _ => 32,
        };
        HpkeContext {
            aead: self.aead,
            key: labeled_expand(self.kdf, &id, &secret, "key", &context, key_len),
            base_nonce: labeled_expand(self.kdf, &id, &secret, "base_nonce", &context, 12),
            seq: 0,
        }
    }
}

impl Hpke for HpkeImpl {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), RustlsError> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), RustlsError> {
        let (enc, ephemeral) = kem_generate(self.kem)?;
        let dh = kem_dh(self.kem, &ephemeral, &pub_key.0)
            .ok_or_else(|| hpke_error("hpke: invalid recipient public key"))?;
        let mut kem_context = enc.clone();
        kem_context.extend_from_slice(&pub_key.0);
        let shared = kem_extract_and_expand(self.kem, &dh, &kem_context);
        Ok((
            EncapsulatedSecret(enc),
            Box::new(self.key_schedule(&shared, info)),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, RustlsError> {
        let mut opener = self.setup_opener(enc, info, secret_key)?;
        opener.open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, RustlsError> {
        let scalar = secret_key.secret_bytes();
        let public =
            kem_public(self.kem, scalar).ok_or_else(|| hpke_error("hpke: invalid private key"))?;
        let dh = kem_dh(self.kem, scalar, &enc.0)
            .ok_or_else(|| hpke_error("hpke: invalid encapsulated key"))?;
        let mut kem_context = enc.0.clone();
        kem_context.extend_from_slice(&public);
        let shared = kem_extract_and_expand(self.kem, &dh, &kem_context);
        Ok(Box::new(self.key_schedule(&shared, info)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), RustlsError> {
        let (public, scalar) = kem_generate(self.kem)?;
        Ok((HpkePublicKey(public), HpkePrivateKey::from(scalar)))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::from(self.kem),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::from(self.kdf),
                aead_id: HpkeAead::from(self.aead),
            },
        }
    }
}

impl std::fmt::Debug for HpkeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HpkeContext(..)")
    }
}

impl HpkeSealer for HpkeContext {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        HpkeContext::seal(self, aad, plaintext)
    }
}

impl HpkeOpener for HpkeContext {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        HpkeContext::open(self, aad, ciphertext)
    }
}

// ---------------------------------------------------------------------------
// Go ApplyECH client resolution + QueryRecord cache + dnsQuery
// ---------------------------------------------------------------------------

/// Go `base64.StdEncoding.DecodeString` error shape:
/// `illegal base64 data at input byte N` (CR/LF ignored).
pub fn go_base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    for (i, byte) in bytes.iter().enumerate() {
        match byte {
            b'\r' | b'\n' => {}
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' => cleaned.push(*byte),
            _ => return Err(format!("illegal base64 data at input byte {i}")),
        }
    }
    crate::common::base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .map_err(|_| {
            // Padding/length errors: Go reports the offset of the
            // final quantum start (approximately; exact for the
            // common truncated cases).
            let at = cleaned.len().saturating_sub(cleaned.len() % 4);
            format!("illegal base64 data at input byte {at}")
        })
}

fn is_domain_name(name: &str) -> bool {
    !name.is_empty() && name.parse::<std::net::IpAddr>().is_err()
}

/// Go `ApplyECH` client half: resolve the configured
/// `echConfigList` (base64 list, or `[domain+]scheme://server`
/// DNS query) to ECHConfigList bytes. Failures are logged like
/// Go and yield the dummy invalid config so the dial fails.
pub async fn resolve_ech_config_list(settings: &EchSettings, server_name: &str) -> Vec<u8> {
    let mut name_to_query = if is_domain_name(server_name) {
        server_name.to_string()
    } else {
        String::new()
    };
    let config_list = &settings.config_list;
    let resolved: Result<Vec<u8>, ()> = if config_list.contains("://") {
        let (name, server) = match config_list.split_once('+') {
            Some((name, server)) => (name.to_string(), server.to_string()),
            None => (name_to_query.clone(), config_list.clone()),
        };
        name_to_query = name;
        if name_to_query.is_empty() {
            crate::common::errors::log_error(
                "transport/internet/tls: Using DNS for ECH Config needs serverName or use Server format example.com+https://1.1.1.1/dns-query",
            );
            Err(())
        } else {
            match query_record(&name_to_query, &server, settings.sockopt.as_ref()).await {
                Ok(config) => Ok(config),
                Err(err) => {
                    crate::common::errors::log_error_inner(
                        err,
                        format!(
                            "transport/internet/tls: Failed to query ECH DNS record for domain: {name_to_query} at server: {server}"
                        ),
                    );
                    Err(())
                }
            }
        }
    } else {
        match go_base64_decode(config_list) {
            Ok(config) => Ok(config),
            Err(err) => {
                crate::common::errors::log_error(format!(
                    "transport/internet/tls: Failed to unmarshal ECHConfigList: {err}"
                ));
                Err(())
            }
        }
    };
    match resolved {
        Ok(config) if !config.is_empty() => config,
        _ => DUMMY_FALLBACK_ECH_CONFIG.to_vec(),
    }
}

struct EchCacheEntry {
    record: Mutex<Option<(Vec<u8>, Instant)>>,
    update_lock: Arc<tokio::sync::Mutex<()>>,
}

fn ech_cache() -> &'static Mutex<HashMap<String, Arc<EchCacheEntry>>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, Arc<EchCacheEntry>>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ech_cache_key(
    server: &str,
    domain: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> String {
    // Go keys on the sockopt pointer; the value is the closest
    // stable equivalent here.
    format!("{server}|{domain}|{sockopt:?}")
}

/// Go `QueryRecord`: TTL cache with stale-while-revalidate.
/// Boxed future: the background refresh spawns, and the DoH
/// dial can recurse into ECH resolution at the type level.
fn query_record(
    domain: &str,
    server: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send>> {
    let domain = domain.to_string();
    let server = server.to_string();
    let sockopt = sockopt.cloned();
    Box::pin(async move {
        let domain = &domain;
        let server = &server;
        let sockopt = sockopt.as_ref();
        let key = ech_cache_key(server, domain, sockopt);
        let entry = {
            let mut cache = ech_cache().lock().unwrap();
            cache
                .entry(key)
                .or_insert_with(|| {
                    Arc::new(EchCacheEntry {
                        record: Mutex::new(None),
                        update_lock: Arc::new(tokio::sync::Mutex::new(())),
                    })
                })
                .clone()
        };
        let record = entry.record.lock().unwrap().clone();
        if let Some((config, expire)) = &record
            && *expire > Instant::now()
        {
            crate::common::errors::log_debug(format!("Cache hit for domain: {domain}"));
            return Ok(config.clone());
        }
        let stale_too_old = match &record {
            None => true,
            Some((_, expire)) => *expire + Duration::from_secs(4 * 3600) < Instant::now(),
        };
        if stale_too_old {
            update_record(&entry, domain, server, sockopt).await
        } else {
            // Return the stale value and refresh in the background if
            // nobody else is already updating.
            if let Ok(guard) = entry.update_lock.clone().try_lock_owned() {
                let entry = entry.clone();
                let domain = domain.to_string();
                let server = server.to_string();
                let sockopt = sockopt.cloned();
                tokio::spawn(async move {
                    let _guard = guard;
                    let _ = update_record_locked(&entry, &domain, &server, sockopt.as_ref()).await;
                });
            }
            Ok(record.map(|(config, _)| config).unwrap_or_default())
        }
    })
}

async fn update_record(
    entry: &Arc<EchCacheEntry>,
    domain: &str,
    server: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> Result<Vec<u8>, String> {
    let _guard = entry.update_lock.lock().await;
    update_record_locked(entry, domain, server, sockopt).await
}

async fn update_record_locked(
    entry: &Arc<EchCacheEntry>,
    domain: &str,
    server: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> Result<Vec<u8>, String> {
    let cached = entry.record.lock().unwrap().clone();
    if let Some((config, expire)) = cached
        && expire > Instant::now()
    {
        crate::common::errors::log_debug(format!(
            "Cache hit for domain after double check: {domain}"
        ));
        return Ok(config);
    }
    crate::common::errors::log_debug(format!(
        "Trying to query ECH config for domain: {domain} with ECH server: {server}"
    ));
    // Boxed to break the type-level cycle through the DoH TLS
    // dial (which can itself resolve ECH).
    let query: std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(Vec<u8>, u32), String>> + Send>,
    > = Box::pin(dns_query(server, domain, sockopt));
    let (config, ttl) = query.await?;
    *entry.record.lock().unwrap() = Some((
        config.clone(),
        Instant::now() + Duration::from_secs(u64::from(ttl)),
    ));
    Ok(config)
}

fn dns_question(domain: &str, id: u16, doh: bool) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&(if doh { 1u16 } else { 0 }).to_be_bytes()); // ARCOUNT
    for label in domain.trim_end_matches('.').split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
    msg.extend_from_slice(&1u16.to_be_bytes()); // IN
    if doh {
        // EDNS0 4096, no DNSSEC, random padding 100..300.
        let padding = 100 + (rand::rng().next_u32() % 200) as usize;
        msg.push(0);
        msg.extend_from_slice(&41u16.to_be_bytes()); // OPT
        msg.extend_from_slice(&4096u16.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        msg.extend_from_slice(&((4 + padding) as u16).to_be_bytes());
        msg.extend_from_slice(&12u16.to_be_bytes()); // EDNS0_PADDING
        msg.extend_from_slice(&(padding as u16).to_be_bytes());
        msg.resize(msg.len() + padding, 0);
    }
    msg
}

/// Skip a (possibly compressed) DNS name; returns the offset
/// after it in the original stream.
fn dns_skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            msg.get(pos + 1)?;
            return Some(pos + 2);
        }
        pos += 1 + len;
        if pos > msg.len() {
            return None;
        }
    }
}

fn dns_read_name(msg: &[u8], mut pos: usize) -> Option<String> {
    let mut name = String::new();
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            pos = target;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        name.push_str(&String::from_utf8_lossy(label));
        name.push('.');
        pos += 1 + len;
    }
    Some(name)
}

/// Parse a DNS response for the HTTPS record's `ech` SvcParam,
/// mirroring Go `dnsQuery`'s answer scan.
fn parse_dns_ech_response(msg: &[u8], domain: &str) -> Result<(Vec<u8>, u32), String> {
    let unpack_err = |detail: &str| {
        format!("transport/internet/tls: failed to unpack dns response for ECH: {detail}")
    };
    if msg.len() < 12 {
        return Err(unpack_err("dns: short message"));
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_skip_name(msg, pos).ok_or_else(|| unpack_err("dns: bad question name"))?;
        pos += 4;
        if pos > msg.len() {
            return Err(unpack_err("dns: short question"));
        }
    }
    let fqdn = format!("{}.", domain.trim_end_matches('.'));
    let mut first_ttl = 0u32;
    for index in 0..an {
        let name = dns_read_name(msg, pos).ok_or_else(|| unpack_err("dns: bad answer name"))?;
        pos = dns_skip_name(msg, pos).ok_or_else(|| unpack_err("dns: bad answer name"))?;
        if pos + 10 > msg.len() {
            return Err(unpack_err("dns: short answer"));
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let ttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        let rdata = msg
            .get(pos..pos + rdlen)
            .ok_or_else(|| unpack_err("dns: short rdata"))?;
        if index == 0 {
            first_ttl = ttl;
        }
        if rtype == 65 && name.eq_ignore_ascii_case(&fqdn) {
            // SVCB: priority(2) target(name) params...
            if rdata.len() >= 2
                && let Some(target_end) = dns_skip_name(msg, pos + 2)
            {
                let params_at = target_end - pos;
                if params_at <= rdata.len()
                    && let Some(ech) = parse_svcb_ech_param(&rdata[params_at..])
                {
                    crate::common::errors::log_debug(format!(
                        "Get ECH config:{} TTL:{}",
                        crate::common::base64::engine::general_purpose::STANDARD.encode(&ech),
                        first_ttl
                    ));
                    return Ok((ech, ttl));
                }
            }
        }
        pos += rdlen;
    }
    Err("transport/internet/tls: no valid ECH config found in DNS response".to_string())
}

/// Go `dnsQuery`: HTTPS (type 65) query over DoH (https/h2c) or
/// classic UDP.
async fn dns_query(
    server: &str,
    domain: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> Result<(Vec<u8>, u32), String> {
    let response = if server.starts_with("https://") || server.starts_with("h2c://") {
        doh_query(server, domain, sockopt).await?
    } else if let Some(rest) = server.strip_prefix("udp://") {
        udp_query(server, rest, domain, sockopt).await?
    } else {
        Vec::new()
    };
    parse_dns_ech_response(&response, domain)
}

async fn udp_query(
    server: &str,
    host_port: &str,
    domain: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> Result<Vec<u8>, String> {
    let host_port = if host_port.contains(':') && !host_port.starts_with('[')
        || host_port.starts_with('[') && host_port.contains("]:")
    {
        host_port.to_string()
    } else {
        format!("{host_port}:53")
    };
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&host_port)
        .await
        .map_err(|err| {
            format!(
                "transport/internet/tls: failed to parse udp dns server {host_port} for ECH: {err}"
            )
        })?
        .collect();
    let addr = addrs.first().copied().ok_or_else(|| {
        format!(
            "transport/internet/tls: failed to parse udp dns server {host_port} for ECH: no address"
        )
    })?;
    let _ = server;
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|err| err.to_string())?;
    #[cfg(target_os = "linux")]
    if let Some(options) = sockopt
        && options.mark != 0
    {
        let _ = socket2::SockRef::from(&socket).set_mark(options.mark);
    }
    let _ = sockopt;
    tokio::time::timeout(Duration::from_secs(5), socket.connect(addr))
        .await
        .map_err(|_| "i/o timeout".to_string())?
        .map_err(|err| err.to_string())?;
    let id = rand::rng().next_u32() as u16;
    socket
        .send(&dns_question(domain, id, false))
        .await
        .map_err(|err| err.to_string())?;
    // Go reads into a 512-byte buffer with a 5s deadline.
    let mut buf = vec![0u8; 512];
    let read = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
        .await
        .map_err(|_| "i/o timeout".to_string())?
        .map_err(|err| err.to_string())?;
    buf.truncate(read);
    Ok(buf)
}

fn doh_clients() -> &'static Mutex<HashMap<String, h2::client::SendRequest<bytes::Bytes>>> {
    static CLIENTS: std::sync::OnceLock<
        Mutex<HashMap<String, h2::client::SendRequest<bytes::Bytes>>>,
    > = std::sync::OnceLock::new();
    CLIENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn doh_query(
    server: &str,
    domain: &str,
    sockopt: Option<&crate::transport::internet::SocketOptions>,
) -> Result<Vec<u8>, String> {
    let h2c = server.starts_with("h2c://");
    let rest = server
        .strip_prefix("https://")
        .or_else(|| server.strip_prefix("h2c://"))
        .unwrap_or(server);
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse::<u16>().unwrap_or(443))
        }
        _ => (authority.to_string(), 443),
    };
    let query = dns_question(domain, 0, true);
    let work = async {
        // Go caches the DoH http.Client per server+sockopt.
        let key = ech_cache_key(server, "", sockopt);
        let mut sender = {
            let clients = doh_clients().lock().unwrap();
            clients.get(&key).cloned()
        };
        if let Some(existing) = &sender {
            match existing.clone().ready().await {
                Ok(ready) => sender = Some(ready),
                Err(_) => sender = None,
            }
        }
        let mut sender = match sender {
            Some(sender) => sender,
            None => {
                let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|err| err.to_string())?;
                #[cfg(target_os = "linux")]
                if let Some(options) = sockopt
                    && options.mark != 0
                {
                    let _ = socket2::SockRef::from(&tcp).set_mark(options.mark);
                }
                let stream: crate::common::net::BoxStream = if h2c {
                    Box::pin(tcp)
                } else {
                    // Go wraps the dial in uTLS HelloChrome_Auto
                    // with ServerName = host.
                    let client = super::tls::TlsClient::new_with_fingerprint(
                        &host,
                        false,
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                        "chrome",
                    )
                    .map_err(|err| err.to_string())?;
                    client
                        .connect(&host, Box::pin(tcp))
                        .await
                        .map_err(|err| err.to_string())?
                };
                let (send_request, connection) =
                    crate::transport::internet::internet::go_http2_client()
                        .handshake(stream)
                        .await
                        .map_err(|err| err.to_string())?;
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                doh_clients()
                    .lock()
                    .unwrap()
                    .insert(key, send_request.clone());
                send_request
            }
        };
        let mut headers =
            HashMap::from([("Accept".to_string(), "application/dns-message".to_string())]);
        crate::common::utils::browser::try_default_headers_with(&mut headers, "fetch");
        let uri = format!("https://{authority}{path}");
        let mut request = http::Request::builder()
            .method(http::Method::POST)
            .uri(&uri)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, query.len())
            .header(
                "X-Padding",
                crate::common::h2_base62_pad(100 + (rand::rng().next_u32() % 900) as usize),
            );
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request.body(()).map_err(|err| err.to_string())?;
        let (response, mut stream) = sender
            .send_request(request, false)
            .map_err(|err| err.to_string())?;
        stream
            .send_data(bytes::Bytes::from(query), true)
            .map_err(|err| err.to_string())?;
        let response = response.await.map_err(|err| err.to_string())?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|err| err.to_string())?;
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        if status != 200 {
            return Err(format!(
                "transport/internet/tls: query failed with response code:{status}"
            ));
        }
        Ok(data)
    };
    // Go http.Client Timeout 30s.
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .map_err(|_| "Client.Timeout exceeded while awaiting headers".to_string())?
}
