//! Increment 171: transport dialer/hub loopback, mirroring Go
//! `dialer_test.go` cases plus end-to-end H3/H2 tunnels. UDP cases
//! are proven on the VPS (sandbox blocks UDP).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::config_pb::Config;
use super::conn::ServerConn;
use super::connectip::Prefix;
use super::connectip::capsule::{AddressRequestId, AssignedAddress, IpRoute};
use super::dialer::{DialSettings, authority, local_addrs, set_user_agent, uses_http2};
use super::hub::{ConnHandler, ListenSettings, listen};
use super::{DEFAULT_PATH, dial};
use crate::common::net::{Address, Destination};
use crate::transport::internet::tls::{TlsClient, TlsServer};

pub(crate) fn test_cert() -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    (cert.cert.der().to_vec(), cert.signing_key.serialize_der())
}

pub(crate) fn echo_handler() -> ConnHandler {
    Arc::new(|conn: Arc<ServerConn>| {
        tokio::spawn(async move {
            let ip_conn = conn.accept().await.unwrap();
            ip_conn
                .advertise_route(vec![IpRoute {
                    start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                    ip_protocol: 0,
                }])
                .await
                .unwrap();
            let request = ip_conn.receive_address_request().await.unwrap();
            request
                .respond(
                    &[
                        Some(Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 32)),
                        None,
                    ],
                    &[],
                )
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
            conn.close().await;
        });
    })
}

pub(crate) fn ipv4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    packet
}

#[test]
fn uses_http2_cases() {
    for (alpn, want) in [
        (vec![], false),
        (vec!["h3"], false),
        (vec!["h2"], true),
        (vec!["h2", "http/1.1"], true),
        (vec!["h3", "h2"], false),
        (vec!["http/1.1"], false),
    ] {
        let alpn: Vec<String> = alpn.into_iter().map(str::to_string).collect();
        assert_eq!(uses_http2(&alpn), want, "{alpn:?}");
    }
}

#[test]
fn authority_cases() {
    for (host, server_name, port, want) in [
        ("", "example.com", 443, "example.com"),
        ("", "example.com", 8443, "example.com:8443"),
        ("", "127.0.0.1", 443, "127.0.0.1"),
        ("", "[2001:db8::1]", 443, "[2001:db8::1]"),
        ("", "[2001:db8::1]", 8443, "[2001:db8::1]:8443"),
        ("", "2001:db8::1", 8443, "[2001:db8::1]:8443"),
        ("proxy.example", "example.com", 8443, "proxy.example"),
    ] {
        let config = Config {
            host: host.into(),
            ..Default::default()
        };
        assert_eq!(authority(&config, server_name, port), want);
    }
}

#[test]
fn local_addrs_cases() {
    let assigned = |prefixes: &[&str]| -> Vec<AssignedAddress> {
        prefixes
            .iter()
            .map(|p| AssignedAddress {
                request_id: AddressRequestId(1),
                ip_prefix: p.parse().unwrap(),
            })
            .collect()
    };
    assert_eq!(
        local_addrs(&assigned(&["192.0.2.2/32", "2001:db8::2/128"])),
        vec![
            "192.0.2.2".parse::<IpAddr>().unwrap(),
            "2001:db8::2".parse().unwrap()
        ]
    );
    assert_eq!(
        local_addrs(&assigned(&[
            "2001:db8::/64",
            "192.0.2.0/24",
            "198.51.100.7/32"
        ])),
        vec![
            "2001:db8::1".parse::<IpAddr>().unwrap(),
            "192.0.2.1".parse().unwrap()
        ]
    );
    assert_eq!(
        local_addrs(&assigned(&["0.0.0.0/32", "2001:db8::2/128"])),
        vec!["2001:db8::2".parse::<IpAddr>().unwrap()]
    );
    assert!(local_addrs(&assigned(&["0.0.0.0/32", "::/128"])).is_empty());
}

#[test]
fn set_user_agent_cases() {
    let mut headers = Vec::new();
    set_user_agent(&mut headers);
    assert!(headers[0].1.contains("Chrome/"), "{headers:?}");
    let mut headers = vec![("User-Agent".into(), String::new())];
    set_user_agent(&mut headers);
    assert_eq!(headers[0].1, "");
    let mut headers = vec![("User-Agent".into(), "firefox".into())];
    set_user_agent(&mut headers);
    assert!(headers[0].1.contains("Firefox/"));
    let mut headers = vec![("User-Agent".into(), "custom/1.0".into())];
    set_user_agent(&mut headers);
    assert_eq!(headers[0].1, "custom/1.0");
    let mut headers = vec![("User-Agent".into(), "golang".into())];
    set_user_agent(&mut headers);
    assert!(headers.is_empty());
}

async fn loopback(alpn: &[&str]) {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (cert_der, key_der) = test_cert();
        let tls_server = Arc::new(
            TlsServer::from_der_with_alpn(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
                alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
            )
            .unwrap(),
        );
        let listener = listen(
            "127.0.0.1:0".parse().unwrap(),
            &ListenSettings {
                config: Config {
                    path: DEFAULT_PATH.into(),
                    ..Default::default()
                },
                tls: Some(tls_server),
                alpn: alpn.iter().map(|p| p.to_string()).collect(),
                quic_params: None,
                finalmask: None,
            },
            echo_handler(),
        )
        .await
        .unwrap();
        let addr: SocketAddr = listener.addr();
        let tls_client = Arc::new(
            TlsClient::new_with_fingerprint_and_roots(
                false,
                alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
                "",
                &[cert_der],
            )
            .unwrap(),
        );
        let dest = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), addr.port());
        let conn = dial(
            &dest,
            &DialSettings {
                config: Config {
                    path: DEFAULT_PATH.into(),
                    ..Default::default()
                },
                tls: Some(tls_client),
                server_name: "127.0.0.1".into(),
                alpn: alpn.iter().map(|p| p.to_string()).collect(),
                quic_params: None,
                finalmask: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(conn.local_addrs(), ["192.0.2.2".parse::<IpAddr>().unwrap()]);
        let mut packet = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1]);
        conn.write_packet(&mut packet).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[12..16], &[198, 51, 100, 1]);
        assert_eq!(&buf[16..20], &[192, 0, 2, 2]);
        assert_eq!(buf[8], 63);
        conn.close().await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dial_hub_http3_loopback() {
    loopback(&["h3"]).await;
}

#[tokio::test]
async fn dial_hub_http2_loopback() {
    loopback(&["h2"]).await;
}

#[tokio::test]
async fn dial_without_tls_fails_like_go() {
    let dest = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 443);
    let error = dial(
        &dest,
        &DialSettings {
            config: Config::default_config(),
            tls: None,
            server_name: String::new(),
            alpn: Vec::new(),
            quic_params: None,
            finalmask: None,
        },
    )
    .await;
    let error = match error {
        Ok(_) => panic!("dial without TLS must fail"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("tls config is nil"), "{error}");
}

/// Interop: Rust dialer against the Go transport hub
/// (`testing/interop/masque/transport` hub mode, env
/// `XRAY_MASQUE_TRANSPORT_GO`). Needs UDP; run on the VPS.
#[tokio::test]
#[ignore = "needs Go transport driver + UDP"]
async fn independent_go_masque_hub() {
    let driver = std::env::var("XRAY_MASQUE_TRANSPORT_GO").unwrap();
    let mut child = tokio::process::Command::new(&driver)
        .arg("hub")
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut line = Vec::new();
    {
        use tokio::io::AsyncReadExt;
        let mut byte = [0u8; 1];
        loop {
            stdout.read_exact(&mut byte).await.unwrap();
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
    }
    let line = String::from_utf8(line).unwrap();
    let mut parts = line.split_whitespace();
    let addr: SocketAddr = parts.next().unwrap().parse().unwrap();
    let cert_der = {
        use crate::common::base64::Engine;
        crate::common::base64::engine::general_purpose::STANDARD
            .decode(parts.next().unwrap())
            .unwrap()
    };
    let tls_client = Arc::new(
        TlsClient::new_with_fingerprint_and_roots(false, vec![b"h3".to_vec()], "", &[cert_der])
            .unwrap(),
    );
    let dest = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), addr.port());
    let conn = tokio::time::timeout(
        Duration::from_secs(20),
        dial(
            &dest,
            &DialSettings {
                config: Config {
                    path: DEFAULT_PATH.into(),
                    ..Default::default()
                },
                tls: Some(tls_client),
                server_name: "127.0.0.1".into(),
                alpn: vec!["h3".into()],
                quic_params: None,
                finalmask: None,
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(conn.local_addrs(), ["192.0.2.2".parse::<IpAddr>().unwrap()]);
    let mut packet = ipv4_packet([192, 0, 2, 2], [198, 51, 100, 1]);
    conn.write_packet(&mut packet).await.unwrap();
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(10), conn.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[12..16], &[198, 51, 100, 1]);
    assert_eq!(n, 20);
    conn.close().await;
    let _ = child.wait().await;
}

/// Interop: Go transport dialer against the Rust hub
/// (`testing/interop/masque/transport` dial mode). Needs UDP.
#[tokio::test]
#[ignore = "needs Go transport driver + UDP"]
async fn independent_go_masque_dialer() {
    let driver = std::env::var("XRAY_MASQUE_TRANSPORT_GO").unwrap();
    let (cert_der, key_der) = test_cert();
    let tls_server = Arc::new(TlsServer::new(cert_der.clone(), key_der).unwrap());
    let listener = listen(
        "127.0.0.1:0".parse().unwrap(),
        &ListenSettings {
            config: Config {
                path: DEFAULT_PATH.into(),
                ..Default::default()
            },
            tls: Some(tls_server),
            alpn: vec!["h3".into()],
            quic_params: None,
            finalmask: None,
        },
        echo_handler(),
    )
    .await
    .unwrap();
    let cert_b64 = {
        use crate::common::base64::Engine;
        crate::common::base64::engine::general_purpose::STANDARD.encode(&cert_der)
    };
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(&driver)
            .arg("dial")
            .arg(listener.addr().to_string())
            .arg(cert_b64)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "go dialer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ok"));
    listener.close().await;
}

/// Increment 237: quicParams values exactly like Go masque
/// dialer/hub — quic-go window defaults (2 MiB/3 MiB, not
/// hysteria's 8/20 MiB), idle 0 -> 30s, client bidi 0,
/// keepalive precedence quicParams > xmux > 10s with xmux
/// negative disabling, server keepalive purely quicParams.
#[test]
fn masque_quic_values_match_go() {
    use super::config_pb::{Config as MasqueConfig, XmuxConfig};
    use super::dialer::{client_values, server_values};
    use crate::transport::internet::config_pb::QuicParams;
    use crate::transport::internet::hysteria::congestion::utils::effective_params;

    let config = MasqueConfig::default();
    let params = effective_params(None);
    let client = client_values(&params, &config);
    assert_eq!(client.stream_window, 2_097_152);
    assert_eq!(client.conn_window, 3_145_728);
    assert_eq!(client.idle_secs, 30);
    assert_eq!(client.keep_alive, Some(Duration::from_secs(10)));
    assert_eq!(client.bidi_streams, 0);
    let server = server_values(&params);
    assert_eq!(server.stream_window, 2_097_152);
    assert_eq!(server.conn_window, 3_145_728);
    assert_eq!(server.idle_secs, 30);
    assert_eq!(server.keep_alive, None);
    assert_eq!(server.bidi_streams, 100);

    // xmux keepalive applies only when quicParams is 0;
    // quicParams wins; xmux negative disables.
    let mut xmux = MasqueConfig::default();
    xmux.xmux = Some(XmuxConfig {
        h_keep_alive_period: -1,
        ..Default::default()
    });
    assert_eq!(client_values(&params, &xmux).keep_alive, None);
    let custom = QuicParams {
        init_stream_receive_window: 1_048_576,
        init_conn_receive_window: 2_097_152,
        max_idle_timeout: 45,
        keep_alive_period: 5,
        max_incoming_streams: 16,
        ..Default::default()
    };
    let custom = effective_params(Some(&custom));
    let client = client_values(&custom, &xmux);
    assert_eq!(client.stream_window, 1_048_576);
    assert_eq!(client.conn_window, 2_097_152);
    assert_eq!(client.idle_secs, 45);
    assert_eq!(client.keep_alive, Some(Duration::from_secs(5)));
    assert_eq!(client.bidi_streams, 0, "client stays -1 in Go");
    let server = server_values(&custom);
    assert_eq!(server.keep_alive, Some(Duration::from_secs(5)));
    assert_eq!(server.bidi_streams, 16);
}
