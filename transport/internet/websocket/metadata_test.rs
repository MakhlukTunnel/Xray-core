use super::WebSocketStream;
use super::protocol::{Message, Role, TestPeer, derive_accept_key};
use crate::common::net::BoxStream;
use std::{net::SocketAddr, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

async fn head(stream: &mut BoxStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    head
}
async fn rust_metadata_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let hub = super::WebSocketHub::listen("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .with_heartbeat(1);
    let address = hub.local_addr();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, remote) = hub.accept().await.unwrap();
            tokio::spawn(async move {
                let mut bytes = [0; 1024];
                while let Ok(size) = stream.read(&mut bytes).await {
                    if size == 0
                        || stream
                            .write_all(remote.to_string().as_bytes())
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (address, task)
}
async fn metadata_cases(address: SocketAddr) {
    for (i, (header, expected)) in [
        ("", None),
        (
            "X-Forwarded-For: 198.51.100.8, 192.0.2.9\r\n",
            Some("198.51.100.8:0"),
        ),
        (
            "X-Forwarded-For: [2001:db8::8]\r\n",
            Some("[2001:db8::8]:0"),
        ),
        (
            "X-Forwarded-For: ::ffff:198.51.100.9\r\n",
            Some("198.51.100.9:0"),
        ),
        ("X-Forwarded-For: domain.example, 198.51.100.8\r\n", None),
        ("X-Forwarded-For: , 198.51.100.8\r\n", None),
        (
            "X-Forwarded-For: 198.51.100.8:80\r\n",
            Some("198.51.100.8:0"),
        ),
        (
            "X-Forwarded-For: domain.example\r\nX-Forwarded-For: 198.51.100.8\r\n",
            None,
        ),
        (
            "X-Forwarded-For: 198.51.100.8\r\nX-Forwarded-For: domain.example\r\n",
            Some("198.51.100.8:0"),
        ),
        (
            "X-Forwarded-For: 198.51.100.8 , domain.example\r\n",
            Some("198.51.100.8:0"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let peer = tcp.local_addr().unwrap().to_string();
        let mut stream: BoxStream = Box::pin(tcp);
        stream.write_all(format!("PATCH / HTTP/1.1\r\nHost: host.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{header}\r\n").as_bytes()).await.unwrap();
        assert!(head(&mut stream).await.starts_with(b"HTTP/1.1 101 "));
        let mut websocket = TestPeer::from_raw_socket(stream, Role::Client);
        if i == 0 {
            assert!(
                tokio::time::timeout(Duration::from_millis(700), websocket.next())
                    .await
                    .is_err(),
                "heartbeat fired immediately"
            );
            for _ in 0..2 {
                let frame = tokio::time::timeout(Duration::from_millis(1400), websocket.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(frame, Message::Ping(Vec::new()));
                websocket.send(Message::Pong(Vec::new())).await.unwrap();
            }
        }
        websocket
            .send(Message::Binary(b"request".to_vec()))
            .await
            .unwrap();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(2), websocket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            match frame {
                Message::Ping(bytes) => websocket.send(Message::Pong(bytes)).await.unwrap(),
                Message::Binary(bytes) => {
                    assert_eq!(
                        bytes,
                        expected.unwrap_or(&peer).as_bytes(),
                        "case {i}: {header:?}"
                    );
                    break;
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
    }
}
#[tokio::test]
async fn websocket_inbound_metadata_and_periodic_heartbeat() {
    let (address, task) = rust_metadata_server().await;
    tokio::time::timeout(Duration::from_secs(15), metadata_cases(address))
        .await
        .unwrap();
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn websocket_configured_inbound_propagates_source_and_heartbeat() {
    let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1080,"streamSettings":{"network":"ws","wsSettings":{"heartbeatPeriod":1}}}]})).unwrap();
    let built = config.build().unwrap();
    let handler = built.inbounds[0].1.clone();
    let (raw, peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        handler
            .handle_connection(Box::pin(raw), "127.0.0.1:1234".parse().unwrap())
            .await
            .unwrap()
    });
    let mut stream: BoxStream = Box::pin(peer);
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: server.example\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nx-forwarded-for: 198.51.100.77\r\n\r\n")
        .await
        .unwrap();
    let response = head(&mut stream).await;
    assert!(response.starts_with(b"HTTP/1.1 101 "), "{response:?}");
    assert!(
        String::from_utf8_lossy(&response)
            .contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n")
    );
    let mut ws = TestPeer::from_raw_socket(stream, Role::Client);
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(1500), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Message::Ping(Vec::new())
    );
    ws.send(Message::Binary(b"\x05\x01\x00".to_vec()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Binary(b"\x05\x00".to_vec())
    );
    ws.send(Message::Binary(
        b"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb".to_vec(),
    ))
    .await
    .unwrap();
    let result = server.await.unwrap();
    assert_eq!(
        result.session.source,
        Some("198.51.100.77:0".parse().unwrap())
    );
}

async fn validation_case(exe: Option<&std::path::Path>, case: usize, early: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream: BoxStream = Box::pin(tcp);
        let request = String::from_utf8(head(&mut stream).await).unwrap();
        let key = request
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, v)| v.trim())
            })
            .unwrap();
        let key = derive_accept_key(key.as_bytes());
        let mut response = format!(
            "HTTP/1.1 101 Any Reason\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Accept: {key}\r\n\r\n"
        );
        match case {
            0 => {}
            1 => {
                response = response
                    .replace("Upgrade: websocket", "Upgrade: other, WebSocket")
                    .replace("Connection: upgrade", "Connection: keep-alive, UpGrAdE")
            }
            2 => response = response.replace(&key, "wrong"),
            3 => response = response.replace("Upgrade: websocket\r\n", ""),
            4 => response = response.replace("Connection: upgrade", "Connection: keep-alive"),
            5 => response = response.replace("101 Any Reason", "200 101 Trick"),
            6 => {
                response =
                    response.replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: unexpected\r\n\r\n")
            }
            _ => unreachable!(),
        }
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let accepted = if let Some(exe) = exe {
        let mut command = tokio::process::Command::new(exe);
        command.arg("handshake-client").arg(address.to_string());
        if early {
            command.arg("early");
        }
        let output = command.kill_on_drop(true).output().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim() == "accepted"
    } else {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        WebSocketStream::client_handshake_with_options(
            &format!("ws://{address}/"),
            None,
            Box::pin(stream),
            0,
            early.then_some(b"early".as_slice()),
        )
        .await
        .is_ok()
    };
    assert_eq!(
        accepted,
        matches!(case, 0 | 1 | 6),
        "Go={} response case={case} early={early}",
        exe.is_some()
    );
    task.await.unwrap();
}
#[tokio::test]
async fn websocket_client_validates_response_with_and_without_early_data() {
    for early in [false, true] {
        for case in 0..7 {
            validation_case(None, case, early).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires Go and read-only supplemental WebSocket baseline"]
async fn independent_go_websocket_metadata_heartbeat_and_client_validation() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = std::env::temp_dir().join(format!(
            "xray-ws-metadata-{}",
            crate::common::uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let output = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&exe)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/transport/internet/websocket/testdata/raw_peer.go"
            ))
            .current_dir("/root/proyek/Xray-core")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut peer = tokio::process::Command::new(&exe)
            .arg("inbound")
            .arg(port.to_string())
            .arg("metadata")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(peer.stdout.take().unwrap());
        let mut line = String::new();
        let go_address = loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if let Ok(address) = line.trim().parse::<SocketAddr>() {
                break address;
            }
        };
        let (rust_address, task) = rust_metadata_server().await;
        for (name, address) in [("Go", go_address), ("Rust", rust_address)] {
            metadata_cases(address).await;
            eprintln!("{name}: 10 XFF cases + two periodic empty pings passed");
        }
        for go in [false, true] {
            for early in [false, true] {
                for case in 0..7 {
                    validation_case(go.then_some(exe.as_path()), case, early).await;
                }
            }
        }
        eprintln!("Go/Rust clients: 28 independent response validation cases passed");
        for go in [true, false] {
            routed_source_cases(&exe, &dir, go).await;
        }
        eprintln!("Go/Rust core inbounds: six XFF source routing cases passed");
        task.abort();
        let _ = task.await;
        drop(peer.stdin.take());
        let output = peer.wait_with_output().await.unwrap();
        assert!(output.status.success());
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .unwrap();
}

async fn routed_source_cases(exe: &std::path::Path, dir: &std::path::Path, go: bool) {
    let default = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forwarded = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = serde_json::json!({"log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"},"streamSettings":{"network":"ws"}}],
        "outbounds":[
            {"tag":"default","protocol":"freedom","settings":{"redirect":default.local_addr().unwrap().to_string(),"firewall":[{"action":"allow"}]}},
            {"tag":"forwarded","protocol":"freedom","settings":{"redirect":forwarded.local_addr().unwrap().to_string(),"firewall":[{"action":"allow"}]}}
        ],"routing":{"rules":[{"type":"field","source":["198.51.100.0/24"],"outboundTag":"forwarded"}]}});
    let mut child = None;
    let mut rust = None;
    if go {
        let path = dir.join("routing.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut peer = tokio::process::Command::new(exe)
            .arg("protocol")
            .arg(path)
            .arg(format!("127.0.0.1:{port}"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(peer.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line.trim().parse::<SocketAddr>().is_ok() {
                break;
            }
        }
        child = Some(peer);
    } else {
        let instance =
            crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();
        instance.start().await.unwrap();
        rust = Some(instance);
    }
    for (value, use_forwarded) in [
        (None, false),
        (Some("198.51.100.77"), true),
        (Some("domain.example, 198.51.100.77"), false),
    ] {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let headers = value.map(|value| {
            std::collections::HashMap::from([("X-Forwarded-For".into(), value.into())])
        });
        let mut stream = WebSocketStream::client_handshake_with_headers(
            &format!("ws://127.0.0.1:{port}/"),
            None,
            headers.as_ref(),
            Box::pin(tcp),
            0,
            None,
        )
        .await
        .unwrap();
        crate::proxy::socks::protocol::SocksProtocol::client_handshake(
            &mut stream,
            &crate::common::net::Destination::tcp("192.0.2.99".parse().unwrap(), 443),
        )
        .await
        .unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.flush().await.unwrap();
        let selected = if use_forwarded { &forwarded } else { &default };
        let (mut endpoint, _) = tokio::time::timeout(Duration::from_secs(2), selected.accept())
            .await
            .expect("source routing chose wrong outbound")
            .unwrap();
        let mut payload = [0; 7];
        endpoint.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"request");
        endpoint.write_all(b"response").await.unwrap();
        let mut response = [0; 8];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");
    }
    if let Some(instance) = rust {
        instance.close().unwrap();
    }
    if let Some(mut peer) = child {
        drop(peer.stdin.take());
        assert!(peer.wait_with_output().await.unwrap().status.success());
    }
}
