use super::config::{TCPConfig, TCPItem, TCPSequence};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn cfg(server_packet: Option<Vec<u8>>) -> TCPConfig {
    TCPConfig {
        clients: vec![TCPSequence {
            sequence: vec![TCPItem {
                rand: 2,
                rand_min: 0x2A,
                rand_max: 0x2A,
                save: "txid".into(),
                ..Default::default()
            }],
        }],
        servers: vec![TCPSequence {
            sequence: vec![match server_packet {
                Some(packet) => TCPItem {
                    packet,
                    ..Default::default()
                },
                None => TCPItem {
                    var: "txid".into(),
                    ..Default::default()
                },
            }],
        }],
        errors: vec![],
    }
}

#[tokio::test]
async fn dsl_tcp_handshake_reuses_captured_value() {
    let config = cfg(None);
    let (client_stream, server_stream) = tokio::io::duplex(1024);
    let mut client = config.wrap_conn_client(client_stream);
    let mut server = config.wrap_conn_server(server_stream);
    let write = tokio::spawn(async move {
        client.write_all(b"payload").await.unwrap();
        client
    });
    let mut buf = [0u8; 7];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        server.read_exact(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&buf, b"payload");
    write.await.unwrap();
}

#[tokio::test]
async fn dsl_tcp_client_rejects_mismatched_response_sequence() {
    let client_cfg = cfg(None);
    // Server captures whatever arrives but replies fixed bytes.
    let server_cfg = TCPConfig {
        clients: vec![TCPSequence {
            sequence: vec![TCPItem {
                rand: 2,
                save: "txid".into(),
                ..Default::default()
            }],
        }],
        servers: vec![TCPSequence {
            sequence: vec![TCPItem {
                packet: vec![0x01, 0x02],
                ..Default::default()
            }],
        }],
        errors: vec![],
    };
    let (client_stream, server_stream) = tokio::io::duplex(1024);
    let mut client = client_cfg.wrap_conn_client(client_stream);
    let mut server = server_cfg.wrap_conn_server(server_stream);
    let write = tokio::spawn(async move {
        let r = client.write_all(b"payload").await;
        (client, r)
    });
    let mut buf = [0u8; 7];
    let read =
        tokio::time::timeout(std::time::Duration::from_millis(500), server.read(&mut buf)).await;
    let (_client, write_result) = write.await.unwrap();
    let write_err = write_result.unwrap_err();
    assert!(
        write_err.to_string().contains("header auth failed"),
        "{write_err}"
    );
    assert!(
        read.is_err(),
        "server read should time out after client auth failure"
    );
}

/// Interop vs Go header/custom (driver testing/interop/finalmask/
/// custom.go, env XRAY_CUSTOM_GO; UDP needs a UDP-capable host):
/// TCP + UDP prefix + UDP standalone, both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Go interop driver (XRAY_CUSTOM_GO) and UDP"]
async fn custom_interop_go() {
    use super::config::{UDPConfig, UDPItem, UDPStandaloneConfig};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    let driver = std::env::var("XRAY_CUSTOM_GO").expect("XRAY_CUSTOM_GO");
    fn spawn_server(driver: &str, mode: &str) -> (Child, std::net::SocketAddr) {
        let mut child = Command::new(driver)
            .arg(mode)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (child, line.trim().parse().unwrap())
    }
    fn run_client(driver: &str, mode: &str, addr: std::net::SocketAddr) -> String {
        let out = Command::new(driver)
            .args([mode, &addr.to_string()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    let tcp_cfg = TCPConfig {
        clients: vec![TCPSequence {
            sequence: vec![
                TCPItem {
                    rand: 2,
                    rand_min: 0x2A,
                    rand_max: 0x2A,
                    save: "txid".into(),
                    ..Default::default()
                },
                TCPItem {
                    packet: b"HELLO".to_vec(),
                    ..Default::default()
                },
            ],
        }],
        servers: vec![TCPSequence {
            sequence: vec![
                TCPItem {
                    var: "txid".into(),
                    ..Default::default()
                },
                TCPItem {
                    packet: b"WORLD".to_vec(),
                    ..Default::default()
                },
            ],
        }],
        errors: vec![],
    };
    let udp_cfg = UDPConfig {
        client: vec![
            UDPItem {
                rand: 2,
                rand_min: 0x2A,
                rand_max: 0x2A,
                save: "txid".into(),
                ..Default::default()
            },
            UDPItem {
                packet: b"MAGIC".to_vec(),
                ..Default::default()
            },
        ],
        server: vec![
            UDPItem {
                var: "txid".into(),
                ..Default::default()
            },
            UDPItem {
                packet: b"RESP".to_vec(),
                ..Default::default()
            },
        ],
    };
    let standalone_cfg = UDPStandaloneConfig {
        client: vec![UDPItem {
            packet: b"HS-REQ!".to_vec(),
            ..Default::default()
        }],
        server: vec![UDPItem {
            packet: b"HS-RESP".to_vec(),
            ..Default::default()
        }],
    };

    // TCP: Rust client <-> Go server.
    let (mut child, addr) = spawn_server(&driver, "tcp-server");
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (local, remote) = (stream.local_addr().ok(), stream.peer_addr().ok());
    let mut conn =
        super::tcp::TcpCustomClientConn::with_addrs(tcp_cfg.clone(), stream, local, remote);
    conn.write_all(b"hello-custom").await.unwrap();
    let mut buf = [0u8; 12];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-custom");
    drop(conn);
    let _ = child.kill();

    // TCP: Go client <-> Rust server.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_cfg = tcp_cfg.clone();
    let server = tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        let local = stream.local_addr().ok();
        let mut conn =
            super::tcp::TcpCustomServerConn::with_addrs(server_cfg, stream, local, Some(remote));
        let mut buf = [0u8; 12];
        conn.read_exact(&mut buf).await.unwrap();
        conn.write_all(&buf).await.unwrap();
    });
    assert_eq!(
        run_client(&driver, "tcp-client", addr).trim(),
        "hello-custom"
    );
    server.await.unwrap();

    // UDP prefix: Rust client <-> Go server (state reuse on reply).
    let (mut child, addr) = spawn_server(&driver, "udp-server");
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = udp_cfg.wrap_packet_conn_client().unwrap();
    for _ in 0..2 {
        let wire = client
            .wrap_payload_to(b"hello-custom", socket.local_addr().ok(), Some(addr))
            .unwrap();
        socket.send_to(&wire, addr).await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            client.unwrap_payload_from(&buf[..n], Some(from)).unwrap(),
            b"hello-custom"
        );
    }
    let _ = child.kill();

    // UDP prefix: Go client <-> Rust server.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = udp_cfg.wrap_packet_conn_server().unwrap();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut buf = [0u8; 4096];
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let payload = server
                .unwrap_payload_from(&buf[..n], Some(from))
                .unwrap()
                .to_vec();
            let wire = server
                .wrap_payload_to(&payload, socket.local_addr().ok(), Some(from))
                .unwrap();
            socket.send_to(&wire, from).await.unwrap();
        }
    });
    assert_eq!(
        run_client(&driver, "udp-client", addr).trim(),
        "hello-custom\nhello-custom"
    );
    server_task.await.unwrap();

    // UDP standalone: Rust client <-> Go server.
    let (mut child, addr) = spawn_server(&driver, "udp-standalone-server");
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = standalone_cfg.wrap_packet_conn_client().unwrap();
    let request = client
        .handshake_request(socket.local_addr().ok(), Some(addr))
        .unwrap();
    socket.send_to(&request, addr).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, from) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(client.try_complete_handshake(Some(from), &buf[..n]));
    for _ in 0..2 {
        socket.send_to(b"hello-custom", addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], b"hello-custom");
    }
    let _ = child.kill();

    // UDP standalone: Go client <-> Rust server.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = standalone_cfg.wrap_packet_conn_server().unwrap();
    let server_task = tokio::spawn(async move {
        let mut echoed = 0;
        while echoed < 2 {
            let mut buf = [0u8; 4096];
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            match server
                .handle_packet(socket.local_addr().ok(), Some(from), &buf[..n])
                .unwrap()
            {
                Some(response) => {
                    socket.send_to(&response, from).await.unwrap();
                }
                None => {
                    socket.send_to(&buf[..n], from).await.unwrap();
                    echoed += 1;
                }
            }
        }
    });
    assert_eq!(
        run_client(&driver, "udp-standalone-client", addr).trim(),
        "hello-custom\nhello-custom"
    );
    server_task.await.unwrap();
}
