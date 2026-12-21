//! Port of Go `transport/internet/hysteria/hysteria_test.go`
//! (`TestDatagram`): an oversized datagram is rejected with
//! the max payload size. Go asserts exact sizes (client
//! 1197; server 1197, or 1243 with ChromeParrot). Quinn has
//! no ChromeParrot / OmitMaxDatagramFrameSize, so both sides
//! report the quinn MTU-derived size; asserted as a range
//! plus the too-large rejection itself. Needs UDP.

use std::sync::Arc;
use std::time::Duration;

use super::congestion::utils::{CongestionHandle, effective_params, transport_config};
use crate::transport::internet::tls::{TlsClient, TlsServer};

#[tokio::test]
#[ignore = "needs UDP (sandbox blocks UDP)"]
async fn test_datagram() {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let tls_server = TlsServer::from_der_with_alpn(
        vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_der,
        )),
        vec![b"h3".to_vec()],
    )
    .unwrap();
    let mut server_tls = tls_server.rustls_config().as_ref().clone();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let params = effective_params(None);
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(transport_config(
        &params,
        true,
        &CongestionHandle::new(),
    )));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        // Wait until datagram size is known, then try oversized.
        for _ in 0..100 {
            if conn.max_datagram_size().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let max = conn.max_datagram_size().expect("server max datagram size");
        let err = conn
            .send_datagram(bytes::Bytes::from(vec![0u8; 1500]))
            .unwrap_err();
        assert!(
            matches!(err, quinn::SendDatagramError::TooLarge),
            "server oversized datagram: {err:?}"
        );
        max
    });

    let tls_client =
        TlsClient::new_with_fingerprint_and_roots(false, vec![b"h3".to_vec()], "", &[cert_der])
            .unwrap();
    let mut client_tls = tls_client.rustls_config().as_ref().clone();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(transport_config(
        &params,
        false,
        &CongestionHandle::new(),
    )));
    let mut client = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    let conn = client.connect(addr, "127.0.0.1").unwrap().await.unwrap();
    for _ in 0..100 {
        if conn.max_datagram_size().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let client_max = conn.max_datagram_size().expect("client max datagram size");
    let err = conn
        .send_datagram(bytes::Bytes::from(vec![0u8; 1500]))
        .unwrap_err();
    assert!(
        matches!(err, quinn::SendDatagramError::TooLarge),
        "client oversized datagram: {err:?}"
    );
    let server_max = server_task.await.unwrap();
    // Go: 1197 both sides without ChromeParrot. Quinn derives
    // from its 1200-byte initial MTU minus datagram overhead.
    assert!(
        (1000..=1200).contains(&client_max),
        "client max {client_max}"
    );
    assert!(
        (1000..=1200).contains(&server_max),
        "server max {server_max}"
    );
}
