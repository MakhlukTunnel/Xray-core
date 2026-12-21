//! Mirror of Go `cert_test.go` (adapted there from
//! quic-go/connect-ip-go): a package-level test CA plus leaf
//! certificate, generated once, shared by the connectip tests.
//! Go's `init()` builds `certPool` (the CA) and `tlsConf` (the leaf
//! with ALPN `h3`); here [`cert_pool`] and [`tls_conf`] build the
//! rustls equivalents from the same generated pair.
//!
//! The certificate shapes match Go exactly: RSA-2048 keys, CA serial
//! 2019 with an empty subject, `IsCA`, key usage digital-signature +
//! cert-sign, extended key usage client+server auth, 24h validity;
//! leaf serial 1, DNS SANs `localhost` and `127.0.0.1` (DNS names in
//! Go, not IP SANs), key usage digital-signature, extended key usage
//! client+server auth, 24h validity. ring cannot generate RSA keys,
//! so key generation uses the `rsa` dev-dependency; signing is
//! rcgen with `PKCS_RSA_SHA256`, Go's default for RSA keys.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

/// The generated CA/leaf pair, Go's `certPool` + `tlsConf` material.
pub struct TestCerts {
    pub ca_der: CertificateDer<'static>,
    pub leaf_der: CertificateDer<'static>,
    pub leaf_key_der: Vec<u8>,
}

fn rsa_key_pair() -> rcgen::KeyPair {
    use rsa::pkcs8::EncodePrivateKey;
    let mut rng = rand010::rng();
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA-2048 key");
    let der = key.to_pkcs8_der().expect("encode RSA key as PKCS#8");
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der.as_bytes().to_vec()),
        &rcgen::PKCS_RSA_SHA256,
    )
    .expect("rcgen RSA key pair")
}

fn validity(params: &mut rcgen::CertificateParams) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    params.not_before =
        time::OffsetDateTime::from_unix_timestamp(now).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.not_after = time::OffsetDateTime::from_unix_timestamp(now + 24 * 3600)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
}

/// Go `generateCA`.
fn generate_ca() -> (rcgen::Certificate, rcgen::KeyPair, rcgen::CertificateParams) {
    let key_pair = rsa_key_pair();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&2019u16.to_be_bytes()));
    validity(&mut params);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let cert = params.self_signed(&key_pair).expect("self-sign CA");
    (cert, key_pair, params)
}

/// Go `generateLeafCert`.
fn generate_leaf_cert(
    ca_params: &rcgen::CertificateParams,
    ca_key: &rcgen::KeyPair,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key_pair = rsa_key_pair();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
    // Go DNSNames: both entries are DNS SANs, including "127.0.0.1".
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
    ];
    validity(&mut params);
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let cert = params
        .signed_by(&key_pair, &issuer)
        .expect("sign leaf with CA");
    (cert, key_pair)
}

/// Go `init()`: generate the pair once for the whole test binary.
pub fn test_certs() -> &'static TestCerts {
    static CERTS: OnceLock<TestCerts> = OnceLock::new();
    CERTS.get_or_init(|| {
        let (ca, ca_key, ca_params) = generate_ca();
        let (leaf, leaf_key) = generate_leaf_cert(&ca_params, &ca_key);
        TestCerts {
            ca_der: ca.der().clone(),
            leaf_der: leaf.der().clone(),
            leaf_key_der: leaf_key.serialize_der(),
        }
    })
}

/// Go `certPool`: a root store holding only the test CA.
pub fn cert_pool() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(test_certs().ca_der.clone())
        .expect("add test CA to root store");
    roots
}

/// Go `tlsConf`: server config presenting the leaf, ALPN `h3`
/// (http3.NextProtoH3).
pub fn tls_conf() -> rustls::ServerConfig {
    let certs = test_certs();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certs.leaf_der.clone()],
        PrivatePkcs8KeyDer::from(certs.leaf_key_der.clone()).into(),
    )
    .expect("leaf certificate and key");
    config.alpn_protocols = vec![b"h3".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::FromDer;

    fn parse(der: &[u8]) -> x509_parser::certificate::X509Certificate<'_> {
        x509_parser::certificate::X509Certificate::from_der(der)
            .unwrap()
            .1
    }

    fn extension<'a>(
        cert: &'a x509_parser::certificate::X509Certificate<'a>,
        oid: &x509_parser::der_parser::oid::Oid<'_>,
    ) -> &'a ParsedExtension<'a> {
        cert.extensions()
            .iter()
            .find(|ext| &ext.oid == oid)
            .map(|ext| ext.parsed_extension())
            .unwrap_or_else(|| panic!("missing extension {oid}"))
    }

    #[test]
    fn ca_shape_matches_go_generate_ca() {
        let certs = test_certs();
        let ca = parse(&certs.ca_der);
        assert_eq!(ca.serial.to_bytes_be(), vec![0x07, 0xe3]); // 2019
        assert_eq!(ca.subject().iter().count(), 0, "empty subject");
        assert_eq!(ca.issuer().iter().count(), 0, "self-signed, empty issuer");
        let validity = ca.validity();
        assert_eq!(
            validity.not_after.timestamp() - validity.not_before.timestamp(),
            24 * 3600
        );
        match extension(
            &ca,
            &x509_parser::oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS,
        ) {
            ParsedExtension::BasicConstraints(bc) => assert!(bc.ca),
            other => panic!("basic constraints: {other:?}"),
        }
        match extension(&ca, &x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE) {
            ParsedExtension::KeyUsage(ku) => {
                assert!(ku.digital_signature());
                assert!(ku.key_cert_sign());
                assert!(!ku.key_encipherment());
            }
            other => panic!("key usage: {other:?}"),
        }
        match extension(
            &ca,
            &x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE,
        ) {
            ParsedExtension::ExtendedKeyUsage(eku) => {
                assert!(eku.client_auth);
                assert!(eku.server_auth);
            }
            other => panic!("extended key usage: {other:?}"),
        }
        // RSA-2048 public key.
        match ca.public_key().parsed().unwrap() {
            x509_parser::public_key::PublicKey::RSA(rsa) => {
                assert_eq!(rsa.modulus.iter().skip_while(|b| **b == 0).count(), 256);
            }
            other => panic!("public key: {other:?}"),
        }
    }

    #[test]
    fn leaf_shape_matches_go_generate_leaf_cert() {
        let certs = test_certs();
        let leaf = parse(&certs.leaf_der);
        assert_eq!(leaf.serial.to_bytes_be(), vec![1]);
        assert_eq!(
            leaf.issuer().iter().count(),
            0,
            "issued by the empty-subject CA"
        );
        let validity = leaf.validity();
        assert_eq!(
            validity.not_after.timestamp() - validity.not_before.timestamp(),
            24 * 3600
        );
        match extension(
            &leaf,
            &x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME,
        ) {
            ParsedExtension::SubjectAlternativeName(san) => {
                let names: Vec<String> = san
                    .general_names
                    .iter()
                    .map(|name| match name {
                        GeneralName::DNSName(name) => name.to_string(),
                        other => panic!("SAN must be DNS names like Go: {other:?}"),
                    })
                    .collect();
                assert_eq!(names, vec!["localhost", "127.0.0.1"]);
            }
            other => panic!("subject alt name: {other:?}"),
        }
        match extension(&leaf, &x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE) {
            ParsedExtension::KeyUsage(ku) => {
                assert!(ku.digital_signature());
                assert!(!ku.key_cert_sign());
            }
            other => panic!("key usage: {other:?}"),
        }
        match extension(
            &leaf,
            &x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE,
        ) {
            ParsedExtension::ExtendedKeyUsage(eku) => {
                assert!(eku.client_auth);
                assert!(eku.server_auth);
            }
            other => panic!("extended key usage: {other:?}"),
        }
        match leaf.public_key().parsed().unwrap() {
            x509_parser::public_key::PublicKey::RSA(rsa) => {
                assert_eq!(rsa.modulus.iter().skip_while(|b| **b == 0).count(), 256);
            }
            other => panic!("public key: {other:?}"),
        }
        // The leaf verifies against the CA pool for "localhost", the
        // name Go's dialHTTP3 uses, through rustls/webpki.
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(cert_pool()),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        use rustls::client::danger::ServerCertVerifier;
        verifier
            .verify_server_cert(
                &certs.leaf_der,
                &[],
                &"localhost".try_into().unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .expect("leaf verifies against cert pool");
        // tls_conf presents the leaf with ALPN h3.
        assert_eq!(tls_conf().alpn_protocols, vec![b"h3".to_vec()]);
    }
}
