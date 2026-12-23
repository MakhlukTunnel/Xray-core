use rustls::{
    CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Debug)]
pub(crate) enum PeerPolicy {
    Standard,
    Insecure,
    Constrained {
        pins: Vec<[u8; 32]>,
        names: Vec<String>,
    },
}

impl PeerPolicy {
    pub(crate) fn new(
        insecure: bool,
        pins: Vec<[u8; 32]>,
        names: Vec<String>,
    ) -> crate::common::errors::Result<Self> {
        use crate::common::errors::Error as ConfigError;
        if pins.is_empty() && names.is_empty() {
            return Ok(if insecure {
                Self::Insecure
            } else {
                Self::Standard
            });
        }
        if insecure {
            return Err(ConfigError::Config("allowInsecure cannot be combined with pinnedPeerCertSha256 or verifyPeerCertByName".into()));
        }
        Ok(Self::Constrained { pins, names })
    }
}

#[derive(Debug, Clone)]
pub(super) struct PeerVerifier {
    pub roots: Arc<RootCertStore>,
    pub algorithms: WebPkiSupportedAlgorithms,
    pub pins: Vec<[u8; 32]>,
    // None checks ServerName. An explicit but empty list cannot match.
    pub names: Option<Vec<String>>,
}

impl PeerVerifier {
    /// RAW dialer replaces the first marker with the session host and its
    /// suffixes, never the final label alone. An absent host gives no match.
    pub(super) fn for_session(&self, host: &str) -> Self {
        let mut scoped = self.clone();
        let Some(names) = scoped.names.as_mut() else {
            return scoped;
        };
        if let Some(index) = names
            .iter()
            .position(|s| s.eq_ignore_ascii_case("fromMitm"))
        {
            names.swap(0, index);
            names.remove(0);
            let mut suffix = host;
            while !suffix.is_empty() {
                names.push(suffix.to_owned());
                let Some((_, next)) = suffix.split_once('.') else {
                    break;
                };
                if !next.contains('.') {
                    break;
                }
                suffix = next;
            }
            names.reverse();
        }
        scoped
    }
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, Error> {
    let invalid = || Error::InvalidCertificate(CertificateError::BadEncoding);
    let (remaining, cert) = X509Certificate::from_der(der).map_err(|_| invalid())?;
    if !remaining.is_empty() {
        return Err(invalid());
    }
    cert.extensions_map().map_err(|_| invalid())?;
    Ok(cert)
}

// RootCertStore retains only the trust anchor, dropping validity and usages.
// Go checks those fields when validating a chain to a pinned authority.
fn validate_anchor(cert: &X509Certificate<'_>, now: UnixTime) -> Result<(), Error> {
    let now = now.as_secs() as i64;
    if now < cert.validity().not_before.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now > cert.validity().not_after.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    let invalid = |_| Error::InvalidCertificate(CertificateError::BadEncoding);
    if cert
        .key_usage()
        .map_err(invalid)?
        .is_some_and(|ku| ku.value.flags != 0 && !ku.value.key_cert_sign())
        || cert
            .extended_key_usage()
            .map_err(invalid)?
            .is_some_and(|ku| !ku.value.any && !ku.value.server_auth)
    {
        return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
    }
    Ok(())
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Go parses every presented certificate before RandCarrier.verifyPeerCert.
        // A pin covers the complete DER encoding, including the signature.
        parse_cert(leaf)?;
        let mut pinned_ca = None;
        for cert in chain {
            let parsed = parse_cert(cert)?;
            if parsed.is_ca() && pinned_ca.is_none() && matches_pin(cert, &self.pins) {
                pinned_ca = Some((cert, parsed));
            }
        }
        if matches_pin(leaf, &self.pins) {
            return Ok(ServerCertVerified::assertion());
        }
        // A matching CA replaces the configured roots. An unrelated pinned
        // CA appended to a normally trusted chain must never make it valid.
        let mut exclusive = RootCertStore::empty();
        let roots = if self.pins.is_empty() {
            self.roots.as_ref()
        } else {
            let (ca, authority) = pinned_ca.ok_or(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))?;
            validate_anchor(&authority, now)?;
            exclusive.add(ca.clone())?;
            &exclusive
        };
        let parsed = ParsedCertificate::try_from(leaf)?;
        verify_server_cert_signed_by_trust_anchor(&parsed, roots, chain, now, self.algorithms.all)?;
        if let Some(names) = &self.names {
            if !names.iter().any(|name| {
                ServerName::try_from(name.as_str())
                    .is_ok_and(|candidate| verify_server_name(&parsed, &candidate).is_ok())
            }) {
                return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
            }
        } else {
            verify_server_name(&parsed, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn matches_pin(cert: &[u8], pins: &[[u8; 32]]) -> bool {
    if pins.is_empty() {
        return false;
    }
    let digest = generate_cert_hash(cert);
    pins.iter().any(|pin| {
        digest
            .iter()
            .zip(pin.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    })
}

pub fn generate_cert_hash(raw_der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_der);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

pub fn generate_cert_hash_hex(raw_der: &[u8]) -> String {
    let hash = generate_cert_hash(raw_der);
    crate::common::hex::encode(hash)
}

/// Digest membership only. TLS authentication also requires PeerVerifier.
pub fn verify_peer_cert(raw_certs: &[&[u8]], pinned_hashes: &[[u8; 32]]) -> bool {
    pinned_hashes.is_empty()
        || raw_certs
            .iter()
            .any(|cert| matches_pin(cert, pinned_hashes))
}

pub fn verify_peer_cert_hex(raw_certs: &[&[u8]], pinned_hex_hashes: &[String]) -> bool {
    if pinned_hex_hashes.is_empty() {
        return true;
    }
    for cert in raw_certs {
        let hex_hash = generate_cert_hash_hex(cert);
        for pinned in pinned_hex_hashes {
            if hex_hash.eq_ignore_ascii_case(pinned) {
                return true;
            }
        }
    }
    false
}
