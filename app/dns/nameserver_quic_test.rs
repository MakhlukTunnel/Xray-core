use super::{DnsClient, DnsServerConfig, NameServer, QuicNameServer, nameserver_quic::destination};
use crate::common::errors::Error;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::time::timeout;

#[test]
fn test_quic_nameserver_creation() {
    let quic = QuicNameServer::new("dns.adguard.com:853");
    assert_eq!(quic.url(), "dns.adguard.com:853");
    assert_eq!(quic.name(), "quic://dns.adguard.com:853");
    for (url, host, port) in [
        ("quic://localhost", "localhost", 853),
        ("quic+local://[::1]:8853/dns", "::1", 8853),
        ("QuIC+Local://127.0.0.1:0?test=1", "127.0.0.1", 0),
        ("quic+local://:8853", "", 8853),
        ("quic+local:///host", "", 853),
    ] {
        assert_eq!(destination(url).unwrap(), (host.into(), port));
    }
}

#[test]
fn quic_config_rolls_back_invalid_resolvers() {
    let cfg = |address: &str| DnsServerConfig {
        address: address.into(),
        ..Default::default()
    };
    let mut client = DnsClient::new();
    let good = cfg("QuIC+Local://localhost");
    for bad in [
        "localhost:65536",
        "host name",
        "localhost:abc",
        "[::1",
        "localhost/%gg",
    ] {
        assert!(
            client
                .add_servers([good.clone(), cfg(&format!("quic+local://{bad}"))])
                .is_err(),
            "{bad}"
        );
        assert!(client.may_use_system_resolver());
    }
    client.add_server(good).unwrap();
    assert!(!client.may_use_system_resolver());
}

#[tokio::test]
async fn empty_quic_resolver_never_looks_up_the_query_locally() {
    for url in ["quic+local://", "quic+local:///host", "quic+local://:853"] {
        let server = QuicNameServer::new(url);
        assert!(server.query_ip("localhost").await.is_err());
        assert!(server.cached_ips("localhost", true, true).is_none());
    }
}

#[tokio::test]
async fn shutdown_during_quic_handshake() {
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = QuicNameServer::new(peer.local_addr().unwrap().to_string());
    timeout(Duration::from_secs(3), async {
        let (result, ()) =
            tokio::join!(server.query_ip_with_opt("localhost", true, false), async {
                let mut buf = [0; 2048];
                let (size, _) = peer.recv_from(&mut buf).await.unwrap();
                assert!(size >= 1200);
                assert_eq!(buf[0] & 0xc0, 0xc0);
                server.shutdown();
            });
        assert!(matches!(result, Err(Error::Closed)));
        assert!(matches!(
            server.query_ip("localhost").await,
            Err(Error::Closed)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dual_quic_lookup_shares_session_and_caches_each_family() {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let peer = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let resolver =
        QuicNameServer::with_root(format!("quic://{}", peer.local_addr().unwrap()), roots);
    let serve = async {
        let conn = peer.accept().await.unwrap().await.unwrap();
        let mut responses = Vec::new();
        for _ in 0..2 {
            let (send, mut recv) = conn.accept_bi().await.unwrap();
            let frame = recv.read_to_end(512).await.unwrap();
            let mut message = frame[2..].to_vec();
            assert_eq!(&frame[..2], &(message.len() as u16).to_be_bytes());
            assert_eq!(&message[..12], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(&message[12..message.len() - 4], b"\x04test\x07example\0");
            let family = message[message.len() - 3];
            let ip: &[u8] = match family {
                1 => &[192, 0, 2, 54],
                28 => &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x54],
                _ => panic!("unexpected family {family}"),
            };
            message[2..4].copy_from_slice(&[0x81, 0x80]);
            message[7] = 1;
            message.extend_from_slice(&[0xc0, 12, 0, family, 0, 1, 0, 0, 0, 37, 0, ip.len() as u8]);
            message.extend_from_slice(ip);
            responses.push((send, message));
        }
        // Hold both streams open until both queries arrived, then reverse replies.
        for (mut send, message) in responses.into_iter().rev() {
            send.write_all(&(message.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&message).await.unwrap();
            send.finish().unwrap();
        }
        tokio::select! {
            Ok(_) = conn.accept_bi() => panic!("unexpected cache miss"),
            reason = conn.closed() => assert!(matches!(reason,quinn::ConnectionError::ApplicationClosed(_))),
        }
    };
    let query = async {
        let v4 = "192.0.2.54".parse::<IpAddr>().unwrap();
        let v6 = "2001:db8::54".parse::<IpAddr>().unwrap();
        for (ipv4, ipv6, ips) in [
            (true, true, vec![v4, v6]),
            (true, true, vec![v4, v6]),
            (true, false, vec![v4]),
            (false, true, vec![v6]),
        ] {
            let (actual, ttl) = resolver
                .query_ip_with_opt("test.example", ipv4, ipv6)
                .await
                .unwrap();
            assert_eq!(actual, ips);
            assert!((34..=37).contains(&ttl));
        }
        resolver.shutdown();
    };
    timeout(Duration::from_secs(4), async { tokio::join!(serve, query) })
        .await
        .unwrap();
}
