//! Increment 171: WARP certificate + SPKI pinning, mirroring Go
//! `warp_test.go` `TestWarpCertificate` and the verification
//! behavior of `useWarp`. Full WARP dials against a Cloudflare-like
//! peer are covered by the loopback below (H2, no UDP needed).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use super::config_pb::{Config, Warp};
use super::dial;
use super::dialer::DialSettings;
use super::warp::{use_warp, warp_certificate};
use crate::common::net::{Address, Destination};
use crate::transport::internet::tls::{TlsClient, TlsServer};

fn warp_key() -> (Vec<u8>, Vec<u8>) {
    use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let private = key_pair.serialize_der();
    let secret = p256::SecretKey::from_pkcs8_der(&private).unwrap();
    let public = secret
        .public_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    (private, public)
}

#[test]
fn warp_certificate_carries_key_and_validity() {
    use x509_parser::prelude::FromDer;
    let (private, public) = warp_key();
    let cert_der = warp_certificate(&private).unwrap();
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&cert_der).unwrap();
    assert_eq!(cert.public_key().raw, public.as_slice());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(cert.validity().not_before.timestamp() <= now);
    assert!(cert.validity().not_after.timestamp() > now);
    assert!(warp_certificate(b"not a key").is_err());
}

#[test]
fn use_warp_installs_client_cert_and_pinning() {
    let (private, public) = warp_key();
    let config = Config {
        warp: Some(Warp {
            private_key: private,
            public_key: public,
            address: vec!["172.16.0.2/32".into()],
        }),
        ..Default::default()
    };
    let tls = TlsClient::new("localhost", false, vec![b"h2".to_vec()]).unwrap();
    let mut rustls_config = tls.rustls_config().as_ref().clone();
    use_warp(&config, false, &mut rustls_config).unwrap();
    assert!(rustls_config.client_auth_cert_resolver.has_certs());
    // No WARP: no-op.
    let mut rustls_config = tls.rustls_config().as_ref().clone();
    use_warp(&Config::default(), false, &mut rustls_config).unwrap();
    assert!(!rustls_config.client_auth_cert_resolver.has_certs());
}

/// WARP over HTTP/2 against a Cloudflare-like peer (bare capsules,
/// Cf-Connect-Proto): dial succeeds with the correct SPKI pin and
/// fails with a wrong pin (Go `TestDialWarpVerification` shape).
#[tokio::test]
async fn dial_warp_http2_and_wrong_pin() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (cert_der, key_der) = super::dialer_test::test_cert();
        let server_spki = {
            use x509_parser::prelude::FromDer;
            let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&cert_der).unwrap();
            cert.public_key().raw.to_vec()
        };
        let tls_server = Arc::new(
            TlsServer::from_der_with_alpn(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
                vec![b"h2".to_vec()],
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let tls_server = tls_server.clone();
                tokio::spawn(async move {
                    let Ok((stream, _alpn)) = tls_server.accept_with_alpn(Box::pin(tcp)).await
                    else {
                        return; // wrong-pin handshake aborts here
                    };
                    let mut builder = h2::server::Builder::new();
                    builder.enable_connect_protocol();
                    let Ok(mut connection) = builder.handshake::<_, bytes::Bytes>(stream).await
                    else {
                        return;
                    };
                    let Some(Ok((request, respond))) = connection.accept().await else {
                        return;
                    };
                    assert_eq!(
                        request
                            .headers()
                            .get("cf-connect-proto")
                            .and_then(|v| v.to_str().ok()),
                        Some("cf-connect-ip")
                    );
                    let conn = super::connectip::proxy::Proxy::proxy_h2(
                        respond,
                        request.into_body(),
                        true,
                    )
                    .unwrap();
                    tokio::spawn(async move {
                        while let Some(result) = connection.accept().await {
                            if result.is_err() {
                                break;
                            }
                        }
                    });
                    conn.advertise_route(vec![super::connectip::capsule::IpRoute {
                        start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                        ip_protocol: 0,
                    }])
                    .await
                    .unwrap();
                    let mut buf = [0u8; 2048];
                    let n = conn.read_packet(&mut buf).await.unwrap();
                    let mut echo = buf[..n].to_vec();
                    echo[12..16].copy_from_slice(&buf[16..20]);
                    echo[16..20].copy_from_slice(&buf[12..16]);
                    echo[8] = 64;
                    conn.write_packet(&mut echo).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = conn.close().await;
                });
            }
        });
        let (private, _public) = warp_key();
        let warp_config = |public_key: Vec<u8>| Config {
            host: "cloudflareaccess.com".into(),
            path: "/".into(),
            warp: Some(Warp {
                private_key: private.clone(),
                public_key,
                address: vec!["172.16.0.2/32".into()],
            }),
            ..Default::default()
        };
        let tls_client = || {
            Arc::new(
                TlsClient::new_with_fingerprint_and_roots(
                    false,
                    vec![b"h2".to_vec()],
                    "",
                    std::slice::from_ref(&cert_der),
                )
                .unwrap(),
            )
        };
        let dest = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), addr.port());

        let (_other_private, other_public) = warp_key();
        let wrong = dial(
            &dest,
            &DialSettings {
                config: warp_config(other_public),
                tls: Some(tls_client()),
                server_name: "127.0.0.1".into(),
                alpn: vec!["h2".into()],
                quic_params: None,
                finalmask: None,
            },
        )
        .await;
        assert!(wrong.is_err(), "wrong SPKI pin must fail");

        let conn = dial(
            &dest,
            &DialSettings {
                config: warp_config(server_spki),
                tls: Some(tls_client()),
                server_name: "127.0.0.1".into(),
                alpn: vec!["h2".into()],
                quic_params: None,
                finalmask: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            conn.local_addrs(),
            ["172.16.0.2".parse::<IpAddr>().unwrap()]
        );
        let mut packet = super::dialer_test::ipv4_packet([172, 16, 0, 2], [1, 1, 1, 1]);
        conn.write_packet(&mut packet).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[16..20], &[172, 16, 0, 2]);
        conn.close().await;
    })
    .await
    .unwrap();
}
