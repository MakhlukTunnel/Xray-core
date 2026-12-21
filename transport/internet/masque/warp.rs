//! Cloudflare WARP client identity, mirroring Go
//! `transport/internet/masque/warp.go`: a short-lived self-signed
//! client certificate carrying the WARP ECDSA key, and SPKI pinning
//! of the WARP endpoint unless insecure verification was requested.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

use super::config_pb::Config;
use crate::common::errors::{Error, Result};

pub const WARP_HOST: &str = "cloudflareaccess.com";
pub const WARP_PATH: &str = "/";

/// Go `warpCertificate`: self-signed certificate (random 128-bit
/// serial, valid from one hour ago for 24 hours, no subject/SAN)
/// for the PKCS#8 ECDSA P-256 private key. Returns the certificate
/// DER; the key itself stays the PKCS#8 document.
pub fn warp_certificate(private_key_pkcs8: &[u8]) -> Result<Vec<u8>> {
    use p256::pkcs8::DecodePrivateKey;
    // Go distinguishes a parse failure from a non-ECDSA key; the
    // config build already normalized the key to P-256 PKCS#8, so
    // both collapse to the parse error here.
    p256::SecretKey::from_pkcs8_der(private_key_pkcs8)
        .map_err(|e| Error::Message(format!("invalid WARP private key > {e}")))?;
    let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(private_key_pkcs8.to_vec()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .map_err(|e| Error::Message(format!("invalid WARP private key > {e}")))?;
    let mut serial = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut serial);
    serial[0] &= 0x7f; // keep the INTEGER positive, like Go's big.Int
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|e| Error::Message(e.to_string()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 3600)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.not_after = time::OffsetDateTime::from_unix_timestamp(now + 24 * 3600)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.key_usages = Vec::new();
    params.extended_key_usages = Vec::new();
    params.is_ca = rcgen::IsCa::NoCa;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Message(e.to_string()))?;
    Ok(cert.der().to_vec())
}

/// SPKI-pinning verifier, mirroring Go's `VerifyPeerCertificate`
/// closure in `useWarp`: the leaf certificate's
/// SubjectPublicKeyInfo must equal the configured WARP public key.
/// Handshake signatures are still verified by rustls.
#[derive(Debug)]
struct WarpSpkiVerifier {
    public_key: Vec<u8>,
}

impl ServerCertVerifier for WarpSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        use x509_parser::prelude::FromDer;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(end_entity.as_ref())
            .map_err(|e| RustlsError::General(format!("x509: {e}")))?;
        if cert.public_key().raw != self.public_key.as_slice() {
            return Err(RustlsError::General(
                "the WARP endpoint's key doesn't match \"publicKey\"".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Go `useWarp`: install the WARP client certificate on the rustls
/// client config and, unless `allow_insecure` (Go
/// `InsecureSkipVerify`, i.e. pcs/vcn), pin the endpoint SPKI.
/// A no-op without WARP settings.
pub fn use_warp(
    config: &Config,
    allow_insecure: bool,
    tls_config: &mut rustls::ClientConfig,
) -> Result<()> {
    let Some(warp) = &config.warp else {
        return Ok(());
    };
    let cert_der = warp_certificate(&warp.private_key)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(warp.private_key.clone()));
    // rustls client auth is fixed at build time;
    // `client_auth_cert_resolver` is the post-build hook, mirroring
    // Go's GetClientCertificate always returning the WARP cert.
    #[derive(Debug)]
    struct AlwaysCert(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for AlwaysCert {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }
    tls_config.client_auth_cert_resolver =
        Arc::new(AlwaysCert(Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(cert_der)],
            rustls::crypto::ring::sign::any_ecdsa_type(&key)
                .map_err(|e| Error::Message(format!("invalid WARP private key > {e}")))?,
        ))));
    if allow_insecure {
        return Ok(()); // pcs or vcn or both
    }
    if !super::config::is_valid_spki(&warp.public_key) {
        return Err(Error::Message(
            "x509: failed to parse public key (use ParsePKIXPublicKey)".into(),
        ));
    }
    tls_config
        .dangerous()
        .set_certificate_verifier(Arc::new(WarpSpkiVerifier {
            public_key: warp.public_key.clone(),
        }));
    Ok(())
}
