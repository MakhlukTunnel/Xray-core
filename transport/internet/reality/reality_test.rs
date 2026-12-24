#[cfg(test)]
mod tests {
    use super::super::config::RealityConfig;
    use super::super::reality::{
        DestFlightParser, DestFlightStep, RealityClient, RealityServer, alpn_class,
        derive_auth_key, go_reality_temp_cert, open_session_id, parse_spider_x,
        post_handshake_lens, proxy_protocol_header, rand_between, resolve_reality_dest,
        seal_session_id, spider_href_paths,
    };
    use rand::Rng;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn test_reality_ecdh_hkdf_session_id_roundtrip() {
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);

        let client_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&client_secret);

        let shared_client = client_secret.diffie_hellman(&server_pub);
        let shared_server = server_secret.diffie_hellman(&client_pub);
        assert_eq!(shared_client.as_bytes(), shared_server.as_bytes());

        let mut client_random = [0u8; 32];
        rand::rng().fill_bytes(&mut client_random);

        let auth_key_client = derive_auth_key(shared_client.as_bytes(), &client_random[..20]);
        let auth_key_server = derive_auth_key(shared_server.as_bytes(), &client_random[..20]);
        assert_eq!(auth_key_client, auth_key_server);

        let client_hello_raw = b"synthetic-client-hello-raw-handshake-bytes";
        let timestamp = 1700000000;
        let short_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let sealed = seal_session_id(
            &auth_key_client,
            &client_random[20..],
            (26, 11, 9),
            timestamp,
            &short_id,
            client_hello_raw,
        )
        .expect("Seal session ID");

        let opened = open_session_id(
            &auth_key_server,
            &client_random[20..],
            &sealed,
            client_hello_raw,
        )
        .expect("Open session ID");

        assert_eq!(opened.version, (26, 11, 9));
        assert_eq!(opened.timestamp, timestamp);
        assert_eq!(opened.short_id, short_id.to_vec());
    }

    #[test]
    fn test_reality_client_server_full_auth_flow() {
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);
        let server_pub_hex = crate::common::hex::encode(server_pub.as_bytes());
        let server_priv_hex = crate::common::hex::encode(server_secret.to_bytes());

        let short_id = "0102030405060708";
        let config = RealityConfig {
            server_names: vec!["www.apple.com".into()],
            short_ids: vec![short_id.into()],
            private_key: Some(server_priv_hex),
            ..Default::default()
        };

        let server = RealityServer::new(&config).expect("Server new");
        let client =
            RealityClient::new("www.apple.com", &server_pub_hex, short_id).expect("Client new");

        let client_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&client_secret);

        let mut client_random = [0u8; 32];
        rand::rng().fill_bytes(&mut client_random);

        let client_hello_raw = b"full-client-hello-message";
        let session_id = client
            .auth_client_hello(client_secret, &client_random, client_hello_raw)
            .expect("Auth client hello");

        let verified = server
            .verify_client_hello(
                client_pub.as_bytes(),
                &client_random,
                &session_id,
                client_hello_raw,
                30,
            )
            .expect("Verify client hello");

        assert_eq!(verified.version, (26, 11, 9));
        assert!(server.validate_short_id(&verified.short_id));
        assert!(server.validate_server_name("www.apple.com"));
    }

    #[test]
    fn test_reality_tampered_aad_fails() {
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);
        let client_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let client_pub = PublicKey::from(&client_secret);

        let client = RealityClient::new(
            "www.apple.com",
            &crate::common::hex::encode(server_pub.as_bytes()),
            "0102030405060708",
        )
        .unwrap();

        let mut client_random = [0u8; 32];
        rand::rng().fill_bytes(&mut client_random);

        let original_aad = b"original-client-hello";
        let session_id = client
            .auth_client_hello(client_secret, &client_random, original_aad)
            .unwrap();

        let server = RealityServer::new(&RealityConfig {
            private_key: Some(crate::common::hex::encode(server_secret.to_bytes())),
            short_ids: vec!["0102030405060708".into()],
            ..Default::default()
        })
        .unwrap();

        let tampered_aad = b"tampered-client-hello";
        let result = server.verify_client_hello(
            client_pub.as_bytes(),
            &client_random,
            &session_id,
            tampered_aad,
            30,
        );
        assert!(
            result.is_err(),
            "Tampered AAD must fail AEAD authentication"
        );
    }

    #[tokio::test]
    async fn reality_tls_client_authenticates_to_reality_server() {
        use crate::transport::internet::tls::TlsClient;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);
        let server = Arc::new(
            RealityServer::new(&RealityConfig {
                private_key: Some(crate::common::hex::encode(server_secret.to_bytes())),
                server_names: vec!["www.example.com".into()],
                short_ids: vec!["0102030405060708".into()],
                ..Default::default()
            })
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut accepted = server
                .accept(Box::pin(stream))
                .await
                .unwrap()
                .expect("reality auth must succeed, not mirror");
            let mut buf = [0u8; 5];
            accepted.read_exact(&mut buf).await.unwrap();
            accepted.write_all(&buf).await.unwrap();
            accepted.flush().await.unwrap();
        });
        let client = RealityClient::new(
            "www.example.com",
            &crate::common::hex::encode(server_pub.as_bytes()),
            "0102030405060708",
        )
        .unwrap();
        let tls = TlsClient::reality(Arc::new(client), vec![], "chrome").unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut stream = tls
            .connect("www.example.com", Box::pin(tcp))
            .await
            .expect("reality TLS handshake");
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        accept.await.unwrap();
    }

    fn mldsa65_seed_and_verify() -> (String, String) {
        use crate::common::base64::Engine;
        use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};
        let seed: Vec<u8> = (0u8..32).collect();
        let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(
            <[u8; 32]>::try_from(seed.as_slice()).unwrap(),
        ));
        let encode = |bytes: &[u8]| {
            crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        };
        (encode(&seed), encode(&key.verifying_key().encode()))
    }

    #[tokio::test]
    async fn reality_mldsa65_verify_roundtrip_and_wrong_key_rejected() {
        use crate::transport::internet::tls::TlsClient;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (seed, verify) = mldsa65_seed_and_verify();
        // Wrong verify key: seed 32..64.
        let wrong_verify = {
            use crate::common::base64::Engine;
            use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};
            let seed: Vec<u8> = (32u8..64).collect();
            let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(
                <[u8; 32]>::try_from(seed.as_slice()).unwrap(),
            ));
            crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(key.verifying_key().encode())
        };
        for (verify_key, should_pass) in [(verify, true), (wrong_verify, false)] {
            let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
            let server_pub = PublicKey::from(&server_secret);
            let server = Arc::new(
                RealityServer::new(&RealityConfig {
                    private_key: Some(crate::common::hex::encode(server_secret.to_bytes())),
                    server_names: vec!["www.example.com".into()],
                    short_ids: vec!["0102030405060708".into()],
                    mldsa65_seed: Some(seed.clone()),
                    ..Default::default()
                })
                .unwrap(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(Some(mut accepted)) = server.accept(Box::pin(stream)).await {
                    let mut buf = [0u8; 5];
                    if accepted.read_exact(&mut buf).await.is_ok() {
                        let _ = accepted.write_all(&buf).await;
                        let _ = accepted.flush().await;
                    }
                }
            });
            let client = RealityClient::new(
                "www.example.com",
                &crate::common::hex::encode(server_pub.as_bytes()),
                "0102030405060708",
            )
            .unwrap()
            .with_mldsa65_verify(Some(&verify_key))
            .unwrap();
            let tls = TlsClient::reality(Arc::new(client), vec![], "chrome").unwrap();
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let result = tls.connect("www.example.com", Box::pin(tcp)).await;
            if should_pass {
                let mut stream = result.expect("mldsa65 reality handshake");
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
            } else {
                assert!(result.is_err(), "wrong mldsa65Verify must be rejected");
            }
            accept.await.unwrap();
        }
    }

    #[test]
    fn reality_mldsa65_config_validation_matches_go() {
        let (seed, verify) = mldsa65_seed_and_verify();
        // Seed equal to privateKey (same string) is rejected.
        assert!(
            RealityServer::new(&RealityConfig {
                private_key: Some(seed.clone()),
                mldsa65_seed: Some(seed.clone()),
                ..Default::default()
            })
            .is_err()
        );
        // Wrong-length seed / verify are rejected, never ignored.
        assert!(
            RealityServer::new(&RealityConfig {
                mldsa65_seed: Some("AAEC".into()),
                ..Default::default()
            })
            .is_err()
        );
        let client = RealityClient::new(
            "www.example.com",
            &crate::common::hex::encode([7u8; 32]),
            "",
        )
        .unwrap();
        assert!(client.with_mldsa65_verify(Some("AAEC")).is_err());
        let client = RealityClient::new(
            "www.example.com",
            &crate::common::hex::encode([7u8; 32]),
            "",
        )
        .unwrap();
        assert!(client.with_mldsa65_verify(Some(&verify)).is_ok());
    }

    #[test]
    fn spider_x_parse_matches_go_build() {
        assert_eq!(parse_spider_x(None).unwrap(), ("/".into(), [0; 10]));
        assert_eq!(
            parse_spider_x(Some("/start?p=5-9&c=2&t=3&i=10-20&r=100&x=1&a=2")).unwrap(),
            (
                "/start?a=2&x=1".into(),
                [5, 9, 2, 2, 3, 3, 10, 20, 100, 100]
            )
        );
        // Invalid numbers parse as 0, extra range parts ignored.
        assert_eq!(
            parse_spider_x(Some("/?p=abc&t=1-2-3")).unwrap().1,
            [0, 0, 0, 0, 1, 2, 0, 0, 0, 0]
        );
        assert!(parse_spider_x(Some("start")).is_err());
        // Go RandBetween: d 0/1 returns from, upper exclusive.
        assert_eq!(rand_between(5, 5), 5);
        assert_eq!(rand_between(5, 6), 5);
        assert_eq!(rand_between(6, 5), 5);
        for _ in 0..100 {
            assert!((5..9).contains(&rand_between(5, 9)));
        }
    }

    #[test]
    fn spider_href_extraction_matches_go() {
        let body = br#"<a href="/alpha">a</a><a href="https://example.com/beta">b</a><a href="/style.css">c</a><a href="https://other.com/x">d</a><a href="relative">e</a>"#;
        assert_eq!(
            spider_href_paths(body, "https://example.com"),
            vec!["/alpha".to_string(), "/beta".to_string()]
        );
    }

    #[test]
    fn dest_resolution_matches_go_build() {
        let resolve = |config: RealityConfig| resolve_reality_dest(&config).unwrap();
        let tcp = resolve(RealityConfig {
            dest: Some("example.com:443".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (tcp.dest.as_str(), tcp.kind.as_str()),
            ("example.com:443", "tcp")
        );
        let numeric = resolve(RealityConfig {
            dest: Some("8443".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(numeric.dest, "localhost:8443");
        let unix = resolve(RealityConfig {
            target: Some("/run/dest.sock".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(unix.kind, "unix");
        let abstract_dest = resolve(RealityConfig {
            dest: Some("@name".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(abstract_dest.dest, "@name");
        #[cfg(target_os = "linux")]
        {
            let padded = resolve(RealityConfig {
                dest: Some("@@name".into()),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(padded.dest.len(), 108);
            assert!(padded.dest.starts_with("@name\0"));
        }
        // Explicit type skips inference; invalid dest errors.
        let explicit = resolve(RealityConfig {
            dest: Some("whatever".into()),
            dest_type: Some("unix".into()),
            xver: 2,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(explicit.kind, "unix");
        assert!(
            resolve_reality_dest(&RealityConfig {
                dest: Some("no-port".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            resolve_reality_dest(&RealityConfig {
                dest: Some("example.com:443".into()),
                xver: 3,
                ..Default::default()
            })
            .is_err()
        );
        assert!(resolve(RealityConfig::default()).is_none());
    }

    #[test]
    fn proxy_protocol_header_matches_go_xver() {
        let remote: std::net::SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let local: std::net::SocketAddr = "198.51.100.2:443".parse().unwrap();
        let dest = |kind: &str, dest: &str, xver: u64| {
            resolve_reality_dest(&RealityConfig {
                dest: Some(dest.into()),
                dest_type: Some(kind.into()),
                xver,
                ..Default::default()
            })
            .unwrap()
            .unwrap()
        };
        assert_eq!(
            proxy_protocol_header(
                &dest("tcp", "example.com:443", 1),
                Some(remote),
                Some(local)
            ),
            b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n".to_vec()
        );
        assert_eq!(
            proxy_protocol_header(
                &dest("unix", "/run/dest.sock", 1),
                Some(remote),
                Some(local)
            ),
            b"PROXY UNKNOWN\r\n".to_vec()
        );
        let v2 = proxy_protocol_header(
            &dest("tcp", "example.com:443", 2),
            Some(remote),
            Some(local),
        );
        assert_eq!(&v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&v2[12..16], &[0x21, 0x11, 0, 12]);
        assert_eq!(v2.len(), 28);
        let v2_unix = proxy_protocol_header(
            &dest("unix", "/run/dest.sock", 2),
            Some(remote),
            Some(local),
        );
        assert_eq!(&v2_unix[12..16], &[0x21, 0x31, 0, 216]);
        assert_eq!(v2_unix.len(), 16 + 216);
        assert!(v2_unix[16 + 108..].starts_with(b"/run/dest.sock\0"));
    }
    #[tokio::test]
    async fn reality_hrr_mldsa65_verify_uses_final_hellos() {
        // Server kx restricted to secp384r1: the Chrome profile
        // shares MLKEM+X25519 only, so the server must send a
        // HelloRetryRequest. The ML-DSA-65 signature covers the
        // final ClientHello/ServerHello (Go HandshakeState), so
        // this only passes if the client capture also keeps the
        // final hellos. A scripted dest flight (EE/Cert/CV/
        // Finished records of 100/5000/120/80 bytes) also proves
        // dest flight lens mimicry stays active under HRR: the
        // server flight records must come out at exactly those
        // lengths even though the handshake retried.
        use crate::transport::internet::tls::TlsClient;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Scripted dest: answer every ClientHello (mirrored
        // auth hello and startup probes alike) with a fixed
        // valid flight echoing the session_id, like a real dest.
        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            while let Ok((mut conn, _)) = dest_listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 5];
                    if conn.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let mut record = vec![0u8; rec_len];
                    if conn.read_exact(&mut record).await.is_err() || record.len() < 71 {
                        return;
                    }
                    // ClientHello session_id at handshake offset
                    // 39..71 (record payload starts at the
                    // handshake header).
                    let mut flight = server_hello_record(0x001d, 32, true);
                    flight[44..76].copy_from_slice(&record[39..71]);
                    flight.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
                    for len in [100usize, 5000, 120, 80] {
                        flight.extend_from_slice(&flight_record(23, len));
                    }
                    if conn.write_all(&flight).await.is_err() {
                        return;
                    }
                    let _ = conn.flush().await;
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = conn.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });
        let (seed, verify) = mldsa65_seed_and_verify();
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);
        let mut server = RealityServer::new(&RealityConfig {
            private_key: Some(crate::common::hex::encode(server_secret.to_bytes())),
            server_names: vec!["www.example.com".into()],
            short_ids: vec!["0102030405060708".into()],
            mldsa65_seed: Some(seed),
            dest: Some(dest_addr.to_string()),
            ..Default::default()
        })
        .unwrap();
        let mut provider = rustls::crypto::ring::default_provider();
        provider
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::secp384r1);
        assert_eq!(provider.kx_groups.len(), 1);
        server.server_provider = Some(provider);
        let server = Arc::new(server);
        // Let startup dest probing finish (scripted dest fails
        // the probe handshake, lens empty) so the accept path
        // does not sit in the 5s lens poll.
        server.detect_post_handshake_records();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut accepted = server
                .accept(Box::pin(stream))
                .await
                .unwrap()
                .expect("reality auth must succeed, not mirror");
            let mut buf = [0u8; 5];
            accepted.read_exact(&mut buf).await.unwrap();
            accepted.write_all(&buf).await.unwrap();
            accepted.flush().await.unwrap();
        });
        // Recording proxy between client and server.
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_proxy = captured.clone();
        let proxy_task = tokio::spawn(async move {
            let (client, _) = proxy_listener.accept().await.unwrap();
            let upstream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut upstream_write).await;
                let _ = upstream_write.shutdown().await;
            });
            let mut buf = [0u8; 16384];
            loop {
                match upstream_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        captured_proxy.lock().unwrap().extend_from_slice(&buf[..n]);
                        if client_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = client_write.flush().await;
                    }
                }
            }
        });
        let client = RealityClient::new(
            "www.example.com",
            &crate::common::hex::encode(server_pub.as_bytes()),
            "0102030405060708",
        )
        .unwrap()
        .with_mldsa65_verify(Some(&verify))
        .unwrap();
        let tls = TlsClient::reality(Arc::new(client), vec![], "chrome").unwrap();
        let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let mut stream = tls
            .connect("www.example.com", Box::pin(tcp))
            .await
            .expect("HRR reality handshake with mldsa65Verify");
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let wire = captured.lock().unwrap().clone();
        // HelloRetryRequest magic must be on the wire.
        let hrr_magic = crate::common::hex::decode(
            "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
        )
        .unwrap();
        assert!(
            wire.windows(32).any(|w| w == hrr_magic.as_slice()),
            "server must send HelloRetryRequest"
        );
        // Server flight app-data records mimic dest lens.
        let mut app_lens = Vec::new();
        let mut pos = 0;
        while pos + 5 <= wire.len() {
            let len = 5 + u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            if pos + len > wire.len() {
                break;
            }
            if wire[pos] == 23 {
                app_lens.push(len);
            }
            pos += len;
        }
        assert_eq!(&app_lens[..4], &[100, 5000, 120, 80]);
        accept.await.unwrap();
        drop(stream);
        proxy_task.abort();
        dest_task.abort();
    }

    #[tokio::test]
    async fn reality_copied_temp_cert_with_wrong_key_rejected() {
        // A copied REALITY temp cert (valid HMAC for this dial)
        // presented by a server signing CertificateVerify with a
        // different Ed25519 key must be rejected, like Go: the
        // handshake signature is verified even though the cert
        // chain is not.
        use crate::transport::internet::reality::x25519_key_share;
        use crate::transport::internet::tls::{TlsClient, TlsServer};
        use crate::transport::internet::websocket::ws::PrefixedStream;
        use std::sync::Arc;
        use tokio::io::AsyncReadExt;
        let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let server_pub = PublicKey::from(&server_secret);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await.unwrap();
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut record = vec![0u8; 5 + rec_len];
            record[..5].copy_from_slice(&hdr);
            stream.read_exact(&mut record[5..]).await.unwrap();
            let handshake = &record[5..];
            let client_pub = x25519_key_share(handshake).expect("x25519 share");
            let random: [u8; 32] = handshake[6..38].try_into().unwrap();
            let shared = server_secret.diffie_hellman(&PublicKey::from(client_pub));
            let auth_key = derive_auth_key(shared.as_bytes(), &random[..20]);
            // Temp cert for key A, HMAC signature like REALITY.
            let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let params =
                rcgen::CertificateParams::new(vec!["www.example.com".to_string()]).unwrap();
            let cert = params.self_signed(&key_a).unwrap();
            let mut cert_der = cert.der().to_vec();
            use hkdf::hmac::{Hmac, KeyInit, Mac};
            let mut mac = <Hmac<sha2::Sha512> as KeyInit>::new_from_slice(&auth_key).unwrap();
            mac.update(key_a.public_key_raw());
            let signature = mac.finalize().into_bytes();
            let len = cert_der.len();
            cert_der[len - 64..].copy_from_slice(&signature);
            // Serve it with key B: CertificateVerify will not
            // verify against the cert public key.
            let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let tls_server = TlsServer::from_der_unchecked(
                cert_der,
                key_b.serialize_der(),
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                true,
            )
            .unwrap();
            let replayed: crate::common::net::BoxStream = Box::pin(PrefixedStream {
                prefix: record,
                offset: 0,
                inner: Box::pin(stream),
            });
            let _ = tls_server.accept(replayed).await;
        });
        let client = RealityClient::new(
            "www.example.com",
            &crate::common::hex::encode(server_pub.as_bytes()),
            "0102030405060708",
        )
        .unwrap();
        let tls = TlsClient::reality(Arc::new(client), vec![], "chrome").unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let result = tls.connect("www.example.com", Box::pin(tcp)).await;
        assert!(
            result.is_err(),
            "copied temp cert with wrong CertificateVerify key must be rejected"
        );
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn allow_insecure_bad_certificate_verify_rejected() {
        // Go InsecureSkipVerify still verifies the handshake
        // signature: a cert presented with a mismatched private
        // key fails even with allowInsecure.
        use crate::transport::internet::tls::{TlsClient, TlsServer};
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec!["www.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key_a).unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let server = TlsServer::from_der_unchecked(
                cert.der().to_vec(),
                key_b.serialize_der(),
                vec![],
                false,
            )
            .unwrap();
            let _ = server.accept(Box::pin(stream)).await;
        });
        let tls = TlsClient::new("www.example.com", true, vec![]).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let result = tls.connect("www.example.com", Box::pin(tcp)).await;
        assert!(
            result.is_err(),
            "allowInsecure must still reject a bad CertificateVerify"
        );
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn allow_insecure_self_signed_accepted() {
        // allowInsecure (user decision 2026-12-19, accepted
        // despite Go removing it) skips chain/hostname: a
        // self-signed cert for another name connects and
        // carries data when the CertificateVerify key matches.
        use crate::transport::internet::tls::{TlsClient, TlsServer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // ECDSA P-256: the default Chrome fingerprint profile
        // does not offer ed25519 in signature_algorithms.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["other.example".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let server = TlsServer::from_der_unchecked(
                cert.der().to_vec(),
                key.serialize_der(),
                vec![],
                false,
            )
            .unwrap();
            let mut stream = server.accept(Box::pin(stream)).await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });
        let tls = TlsClient::new("www.example.com", true, vec![]).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut stream = tls.connect("www.example.com", Box::pin(tcp)).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        accept.await.unwrap();
    }

    #[test]
    fn test_dest_probe_lens_and_alpn_class() {
        // Go DetectPostHandshakeRecordsLens parsing: leading
        // application-data records only, stop at anything else
        // or a truncated record.
        let mut data = Vec::new();
        for len in [100usize, 50] {
            data.extend_from_slice(&[23, 3, 3]);
            data.extend_from_slice(&((len - 5) as u16).to_be_bytes());
            data.resize(data.len() + len - 5, 0);
        }
        assert_eq!(post_handshake_lens(&data), vec![100, 50]);
        let mut ccs_first = vec![20, 3, 3, 0, 1, 1];
        ccs_first.extend_from_slice(&data);
        assert_eq!(post_handshake_lens(&ccs_first), Vec::<usize>::new());
        assert_eq!(post_handshake_lens(&data[..60]), Vec::<usize>::new());
        assert_eq!(post_handshake_lens(&[]), Vec::<usize>::new());
        // Go Server() ALPN class: none 0, h2 2, else 1.
        assert_eq!(alpn_class(b""), 0);
        assert_eq!(alpn_class(b"h2"), 2);
        assert_eq!(alpn_class(b"http/1.1"), 1);
        assert_eq!(alpn_class(b"spdy/3"), 1);
    }
    fn flight_record(typ: u8, total: usize) -> Vec<u8> {
        let mut rec = vec![typ, 3, 3];
        rec.extend_from_slice(&((total - 5) as u16).to_be_bytes());
        rec.resize(total, 0);
        rec
    }

    fn server_hello_record(group: u16, share_len: usize, tls13: bool) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(32);
        body.extend_from_slice(&[9u8; 32]);
        body.extend_from_slice(if tls13 { &[0x13, 0x01] } else { &[0xc0, 0x2f] });
        body.push(0);
        if tls13 {
            let mut exts = Vec::new();
            exts.extend_from_slice(&[0, 43, 0, 2, 0x03, 0x04]);
            exts.extend_from_slice(&51u16.to_be_bytes());
            exts.extend_from_slice(&((4 + share_len) as u16).to_be_bytes());
            exts.extend_from_slice(&group.to_be_bytes());
            exts.extend_from_slice(&(share_len as u16).to_be_bytes());
            exts.resize(exts.len() + share_len, 5);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }
        let mut hs = vec![2u8];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![22, 3, 3];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn test_dest_flight_validation_matches_go() {
        let sh = server_hello_record(0x001d, 32, true);
        let mut flight = sh.clone();
        flight.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        for len in [100usize, 500, 100, 60] {
            flight.extend_from_slice(&flight_record(23, len));
        }
        // No NST buffered: Go proceeds without waiting.
        let mut parser = DestFlightParser::new(false, String::new());
        assert_eq!(
            parser.feed(&flight),
            DestFlightStep::Valid([sh.len(), 6, 100, 500, 100, 60, 0])
        );
        // NST header buffered records its length.
        let mut with_nst = flight.clone();
        with_nst.extend_from_slice(&flight_record(23, 200)[..6]);
        let mut parser = DestFlightParser::new(false, String::new());
        assert_eq!(
            parser.feed(&with_nst),
            DestFlightStep::Valid([sh.len(), 6, 100, 500, 100, 60, 200])
        );
        // Fragmented delivery.
        let mut parser = DestFlightParser::new(false, String::new());
        let mut step = DestFlightStep::NeedMore;
        for chunk in flight.chunks(7) {
            step = parser.feed(chunk);
        }
        assert_eq!(
            step,
            DestFlightStep::Valid([sh.len(), 6, 100, 500, 100, 60, 0])
        );
        // EE record over 512 coalesces: header alone decides.
        let mut big_ee = sh.clone();
        big_ee.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        big_ee.extend_from_slice(&flight_record(23, 2000)[..6]);
        let mut parser = DestFlightParser::new(false, String::new());
        assert_eq!(
            parser.feed(&big_ee),
            DestFlightStep::Valid([sh.len(), 6, 2000, 0, 0, 0, 0])
        );
        // Invalid before valid ServerHello: forwarding.
        for bad in [
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            server_hello_record(0x0017, 65, true), // P-256 share
            server_hello_record(0x001d, 32, false), // TLS 1.2
        ] {
            let mut parser = DestFlightParser::new(false, String::new());
            assert!(
                matches!(parser.feed(&bad), DestFlightStep::Forward(_)),
                "{bad:02x?}"
            );
        }
        // Invalid after valid ServerHello: close, no forward.
        let mut bad_ccs = sh.clone();
        bad_ccs.extend_from_slice(&flight_record(20, 7));
        bad_ccs[sh.len() + 5] = 1;
        let mut parser = DestFlightParser::new(false, String::new());
        assert_eq!(parser.feed(&bad_ccs), DestFlightStep::Close);
        let mut bad_ee = sh;
        bad_ee.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        bad_ee.extend_from_slice(&flight_record(22, 100));
        let mut parser = DestFlightParser::new(false, String::new());
        assert_eq!(parser.feed(&bad_ee), DestFlightStep::Close);
    }

    #[test]
    fn test_go_reality_temp_cert_shape() {
        // Go x509.CreateCertificate, template SerialNumber 0
        // only: 178 bytes; ML-DSA-65 extension value at the
        // fixed offset 126 Go copies the signature into.
        let cert = go_reality_temp_cert(&[7u8; 32], &[9u8; 64], false);
        assert_eq!(cert.len(), 178);
        assert_eq!(&cert[cert.len() - 64..], &[9u8; 64]);
        let cert = go_reality_temp_cert(&[7u8; 32], &[9u8; 64], true);
        assert_eq!(cert.len(), 3509);
        assert!(cert[126..126 + 3309].iter().all(|b| *b == 0));
        assert_eq!(&cert[cert.len() - 64..], &[9u8; 64]);
    }
}
