//! HTTP/3 loopback: DefaultDialerClient (ALPN h3) against
//! SplitHttpServer::serve_h3 for every mode. Needs UDP, so these
//! run on the VPS, not the sandbox.
use super::{config::SplitHttpConfig, download::ClientRuntime, hub::SplitHttpServer};
use crate::{
    common::net::Destination,
    transport::internet::tls::{TlsClient, TlsServer},
};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn echo_roundtrip(mode: &str) {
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
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let mut cfg = SplitHttpConfig::default();
    cfg.mode = mode.into();
    let server = SplitHttpServer::new(cfg.clone());
    let mut requests = server.serve_h3(endpoint, addr);
    let echo = tokio::spawn(async move {
        loop {
            match requests.recv().await {
                Some(Some(mut stream)) => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                        }
                    });
                }
                Some(None) => {}
                None => break,
            }
        }
    });

    let tls_client = Arc::new(
        TlsClient::new_with_fingerprint_and_roots(false, vec![b"h3".to_vec()], "", &[cert_der])
            .unwrap(),
    );
    let runtime = ClientRuntime::new(
        cfg,
        Destination::tcp("127.0.0.1".parse().unwrap(), addr.port()),
        Some(tls_client),
        Some("127.0.0.1".into()),
        None,
        None,
    )
    .unwrap();
    let mut stream = tokio::time::timeout(Duration::from_secs(10), runtime.dial())
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"ping-h3").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ping-h3");
    drop(stream);
    echo.abort();
}

#[tokio::test]
#[ignore = "needs UDP (sandbox blocks UDP)"]
async fn h3_stream_one_loopback() {
    echo_roundtrip("stream-one").await;
}

#[tokio::test]
#[ignore = "needs UDP (sandbox blocks UDP)"]
async fn h3_stream_up_loopback() {
    echo_roundtrip("stream-up").await;
}

#[tokio::test]
#[ignore = "needs UDP (sandbox blocks UDP)"]
async fn h3_packet_up_loopback() {
    echo_roundtrip("packet-up").await;
}

/// Without TLS there is no QUIC: version "3" must fail before any
/// TCP dial instead of silently downgrading.
#[tokio::test]
async fn h3_without_tls_is_rejected() {
    let client = super::client::DefaultDialerClient::new(
        SplitHttpConfig::default(),
        Destination::tcp("127.0.0.1".parse().unwrap(), 1),
        "3",
    );
    use super::client::DialerClient;
    let err = match client
        .open_stream("https://127.0.0.1/", "session", None, false)
        .await
    {
        Ok(_) => panic!("version 3 without TLS must fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("HTTP/3 requires TLS"), "{err}");
}
