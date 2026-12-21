//! Mirrors Go `testing/scenarios/masque_test.go`: a MASQUE server
//! instance (masque inbound, TCP/UDP routing to freedom redirects at
//! xor echo targets) driven by a client instance (dokodemo inbounds
//! for TCP/IPv4, TCP/IPv6 and UDP into the masque outbound), wrong
//! password rejection, and client-to-client IP packets through the
//! server. Go's separate raw connect-ip server variant
//! (`TestMasque`/`TestMasqueHTTP2`) exercises the same client instance
//! against a hand-rolled server; the transport-level server is already
//! covered by the masque dialer/hub tests, so this scenario keeps the
//! full-instance server shape. HTTP/2 TCP traffic runs anywhere;
//! HTTP/3 and the UDP traffic leg need real UDP sockets and are
//! ignored in the sandbox (EPERM), for the VPS suite.
#[cfg(test)]
mod tests {
    use crate::common::net::{Address, Destination};
    use crate::infra::conf::Config;
    use crate::testing::scenarios::common::{TestEnvironment, pick_port, random_payload, xor};
    use crate::testing::servers::tcp::{Server as TcpServer, xor_processor};
    use crate::transport::internet::masque::{DialSettings, MasqueSettings, dial};
    use crate::transport::internet::tls::TlsClient;
    use sha2::{Digest, Sha256};
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ECHO_PORT: u16 = 7;
    const USER: &str = "u@example.com";
    const PASS: &str = "p";

    struct Cert {
        cert_pem: Vec<String>,
        key_pem: Vec<String>,
        der: Vec<u8>,
        pin: String,
    }

    fn test_cert() -> Cert {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().to_vec();
        let pin = Sha256::digest(&der)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Cert {
            cert_pem: cert.cert.pem().lines().map(str::to_string).collect(),
            key_pem: cert
                .signing_key
                .serialize_pem()
                .lines()
                .map(str::to_string)
                .collect(),
            der,
            pin,
        }
    }

    /// Go `masqueServerConfig`: masque inbound plus routing that sends
    /// TCP and UDP to separate freedom redirects at the echo targets.
    fn server_config(
        server_port: u16,
        cert: &Cert,
        alpn: &[&str],
        tcp_dest: u16,
        udp_dest: u16,
    ) -> Config {
        serde_json::from_value(serde_json::json!({
            "log": {"loglevel": "warning"},
            "routing": {"rules": [
                {"type": "field", "network": "tcp", "outboundTag": "tcp"},
                {"type": "field", "network": "udp", "outboundTag": "udp"},
            ]},
            "inbounds": [{
                "tag": "masque-in",
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "masque",
                "settings": {
                    "users": [{"email": USER, "pass": PASS}],
                    "address": ["10.14.0.1/24", "fd14::1/64"],
                },
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificate": cert.cert_pem,
                            "key": cert.key_pem,
                        }],
                        "alpn": alpn,
                    },
                    "masqueSettings": {},
                },
            }],
            "outbounds": [
                {"tag": "tcp", "protocol": "freedom", "settings": {
                    "redirect": format!("127.0.0.1:{tcp_dest}"),
                    "firewall": [{"action": "allow"}],
                }},
                {"tag": "udp", "protocol": "freedom", "settings": {
                    "redirect": format!("127.0.0.1:{udp_dest}"),
                    "firewall": [{"action": "allow"}],
                }},
            ],
        }))
        .unwrap()
    }

    fn dokodemo(tag: &str, port: u16, address: &str, network: &str) -> serde_json::Value {
        serde_json::json!({
            "tag": tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "dokodemo-door",
            "settings": {"address": address, "port": ECHO_PORT, "network": network},
        })
    }

    /// Go `masqueClientConfig`: dokodemo inbounds rewriting to the echo
    /// port of a v4 and a v6 destination, one masque outbound.
    fn client_config(
        server_port: u16,
        cert: &Cert,
        alpn: &[&str],
        pass: &str,
        tcp_port: u16,
        tcp6_port: u16,
        udp_port: u16,
    ) -> Config {
        serde_json::from_value(serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo("tcp-in", tcp_port, "192.0.2.1", "tcp"),
                dokodemo("tcp6-in", tcp6_port, "2001:db8::1", "tcp"),
                dokodemo("udp-in", udp_port, "192.0.2.1", "udp"),
            ],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "masque",
                "settings": {"address": "127.0.0.1", "port": server_port},
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": cert.pin,
                        "alpn": alpn,
                    },
                    "masqueSettings": {"user": USER, "pass": pass},
                },
            }],
        }))
        .unwrap()
    }

    async fn echo_targets() -> (TcpServer, u16) {
        let tcp = TcpServer::start(None, Some(xor_processor(b'c')), None)
            .await
            .unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let _ = udp.send_to(&xor(&buf[..n], b'c'), peer).await;
            }
        });
        (tcp, udp_port)
    }

    async fn attempt_tcp(port: u16, size: usize) -> std::io::Result<()> {
        let payload = random_payload(size);
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        // Write and read concurrently, as Go's testTCPConn does:
        // writing the whole payload before reading deadlocks against
        // the tunnel's flow-control windows at this size.
        let (mut reader, mut writer) = stream.into_split();
        let write_payload = payload.clone();
        let write = tokio::spawn(async move { writer.write_all(&write_payload).await });
        let mut got = vec![0u8; size];
        tokio::time::timeout(Duration::from_secs(20), reader.read_exact(&mut got))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp echo"))??;
        write.await.unwrap()?;
        if got != xor(&payload, b'c') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "tcp payload was not xor-echoed",
            ));
        }
        Ok(())
    }

    /// Go `testMasqueTraffic`: concurrent TCP flows on the v4 and v6
    /// dokodemo inbounds plus one UDP exchange.
    async fn masque_traffic(tcp_port: u16, tcp6_port: u16, udp_port: u16, include_udp: bool) {
        let udp = async {
            if !include_udp {
                return;
            }
            let payload = random_payload(1024);
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(("127.0.0.1", udp_port)).await.unwrap();
            socket.send(&payload).await.unwrap();
            let mut got = [0u8; 2048];
            let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut got))
                .await
                .expect("udp echo timed out")
                .unwrap();
            assert_eq!(&got[..n], xor(&payload, b'c').as_slice());
        };
        let (a, b, c, d, ()) = tokio::join!(
            attempt_tcp(tcp_port, 512 * 1024),
            attempt_tcp(tcp_port, 512 * 1024),
            attempt_tcp(tcp_port, 512 * 1024),
            attempt_tcp(tcp6_port, 512 * 1024),
            udp,
        );
        for result in [a, b, c, d] {
            result.unwrap();
        }
    }

    async fn test_masque_server(
        alpn: &[&str],
        pass: &str,
        include_udp: bool,
    ) -> std::io::Result<()> {
        let (tcp_echo, udp_echo_port) = echo_targets().await;
        let cert = test_cert();
        let server_port = pick_port().await;
        let tcp_port = pick_port().await;
        let tcp6_port = pick_port().await;
        let udp_port = pick_port().await;
        let mut env = TestEnvironment::new();
        env.start_node(server_config(
            server_port,
            &cert,
            alpn,
            tcp_echo.port(),
            udp_echo_port,
        ))
        .await
        .unwrap();
        env.start_node(client_config(
            server_port,
            &cert,
            alpn,
            pass,
            tcp_port,
            tcp6_port,
            udp_port,
        ))
        .await
        .unwrap();
        if pass != PASS {
            // Go: a wrong password must not get traffic through.
            return attempt_tcp(tcp_port, 1024).await;
        }
        masque_traffic(tcp_port, tcp6_port, udp_port, include_udp).await;
        Ok(())
    }

    #[tokio::test]
    async fn test_masque_server_http2() {
        tokio::time::timeout(
            Duration::from_secs(60),
            test_masque_server(&["h2"], PASS, false),
        )
        .await
        .unwrap()
        .unwrap();
    }

    /// The UDP leg of Go `testMasqueTraffic` over HTTP/2: the tunnel
    /// itself is TCP, but the freedom redirect dials the echo target
    /// over a real UDP socket, which the sandbox blocks with EPERM.
    #[tokio::test]
    #[ignore = "UDP echo dial blocked in the sandbox (EPERM); runs on the VPS"]
    async fn test_masque_server_http2_udp() {
        tokio::time::timeout(
            Duration::from_secs(60),
            test_masque_server(&["h2"], PASS, true),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "HTTP/3 needs UDP, blocked in the sandbox (EPERM); runs on the VPS"]
    async fn test_masque_server_http3() {
        tokio::time::timeout(
            Duration::from_secs(60),
            test_masque_server(&["h3"], PASS, true),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn test_masque_server_rejects_wrong_password_http2() {
        let result = tokio::time::timeout(
            Duration::from_secs(60),
            test_masque_server(&["h2"], "wrong", false),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "a wrong password got through (h2)");
    }

    #[tokio::test]
    #[ignore = "HTTP/3 needs UDP, blocked in the sandbox (EPERM); runs on the VPS"]
    async fn test_masque_server_rejects_wrong_password_http3() {
        let result = tokio::time::timeout(
            Duration::from_secs(60),
            test_masque_server(&["h3"], "wrong", false),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "a wrong password got through (h3)");
    }

    /// Go `masqueIPPacket`.
    fn masque_ip_packet(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut packet = vec![0u8; 20];
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
                packet[8] = 64;
                packet[9] = 253;
                packet[12..16].copy_from_slice(&src.octets());
                packet[16..20].copy_from_slice(&dst.octets());
                packet.extend(payload);
                packet
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut packet = vec![0u8; 40];
                packet[0] = 0x60;
                packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
                packet[6] = 253;
                packet[7] = 64;
                packet[8..24].copy_from_slice(&src.octets());
                packet[24..40].copy_from_slice(&dst.octets());
                packet.extend(payload);
                packet
            }
            _ => unreachable!("address families differ"),
        }
    }

    fn masque_ip_addrs(packet: &[u8]) -> (IpAddr, IpAddr) {
        if packet[0] >> 4 == 4 {
            (
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap()),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()),
            )
        } else {
            (
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()),
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()),
            )
        }
    }

    /// Go `TestMasqueServerClientToClient`: two raw MASQUE clients on
    /// one server exchange IP packets in both directions, for each
    /// assigned address family. Go pairs an HTTP/3 client with an
    /// HTTP/2 client; the HTTP/2-only pairing runs anywhere and the
    /// mixed pairing is the ignored HTTP/3 variant.
    async fn test_client_to_client(alpns: [&[&str]; 2]) {
        let (tcp_echo, udp_echo_port) = echo_targets().await;
        let cert = test_cert();
        let server_port = pick_port().await;
        let mut env = TestEnvironment::new();
        env.start_node(server_config(
            server_port,
            &cert,
            &["h3", "h2"],
            tcp_echo.port(),
            udp_echo_port,
        ))
        .await
        .unwrap();

        let mut conns = Vec::new();
        for alpn in alpns {
            let config = MasqueSettings {
                user: USER.into(),
                pass: PASS.into(),
                ..Default::default()
            }
            .build()
            .unwrap();
            let tls = TlsClient::new_with_fingerprint_and_roots(
                false,
                alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
                "",
                std::slice::from_ref(&cert.der),
            )
            .unwrap();
            let conn = dial(
                &Destination::tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), server_port),
                &DialSettings {
                    config,
                    tls: Some(Arc::new(tls)),
                    server_name: "localhost".into(),
                    alpn: alpn.iter().map(|p| p.to_string()).collect(),
                    quic_params: None,
                    finalmask: None,
                },
            )
            .await
            .unwrap();
            conns.push(conn);
        }
        assert_eq!(conns[0].local_addrs().len(), conns[1].local_addrs().len());
        assert!(!conns[0].local_addrs().is_empty());

        for (from, to) in [(0, 1), (1, 0)] {
            for i in 0..conns[from].local_addrs().len() {
                let src = conns[from].local_addrs()[i];
                let dst = conns[to].local_addrs()[i];
                let payload = random_payload(1000);
                let mut packet = masque_ip_packet(src, dst, &payload);
                conns[from].write_packet(&mut packet).await.unwrap();
                let mut buf = [0u8; 2048];
                let n =
                    tokio::time::timeout(Duration::from_secs(5), conns[to].read_packet(&mut buf))
                        .await
                        .unwrap_or_else(|_| panic!("no packet from {src} to {dst}"))
                        .unwrap();
                let received = &buf[..n];
                assert_eq!(masque_ip_addrs(received), (src, dst));
                assert!(received.ends_with(&payload), "packet {src} -> {dst}");
            }
        }
        for conn in conns {
            conn.close().await;
        }
    }

    #[tokio::test]
    async fn test_masque_server_client_to_client_http2() {
        tokio::time::timeout(
            Duration::from_secs(60),
            test_client_to_client([&["h2"], &["h2"]]),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "HTTP/3 needs UDP, blocked in the sandbox (EPERM); runs on the VPS"]
    async fn test_masque_server_client_to_client_http3_http2() {
        tokio::time::timeout(
            Duration::from_secs(60),
            test_client_to_client([&["h3"], &["h2"]]),
        )
        .await
        .unwrap();
    }
}
