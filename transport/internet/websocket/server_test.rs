use super::WebSocketStream;
use crate::common::net::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn response_head(stream: &mut BoxStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("HTTP response head"));
        assert!(head.len() < 8192);
    }
    String::from_utf8(head).unwrap()
}

fn request(method: &str, headers: &str) -> Vec<u8> {
    format!("{method} /different?x=1 HTTP/1.1\r\nHost: other.example\r\n{headers}\r\n").into_bytes()
}
const VALID: &str = "Connection: keep-alive, UpGrAdE\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 12, 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
const MARKER: &[u8] = b"HTTP/ 200 OK\r\n\r\n";
const FRAME: &[u8] = b"\x82\x87\x01\x02\x03\x04sgrqdqw"; // masked "request"

async fn rust_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                if let Ok(mut stream) = WebSocketStream::server_handshake_with_config(
                    Box::pin(stream),
                    Some("/configured"),
                    Some("configured.example"),
                )
                .await
                {
                    let mut bytes = [0; 1024];
                    while let Ok(n) = stream.read(&mut bytes).await {
                        if n == 0 || stream.write_all(&bytes[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    (address, task)
}

async fn handshake_cases(address: std::net::SocketAddr) -> usize {
    let mut count = 0;
    // No GET restriction, no configured host/path filter, token-list matching.
    // The optional marker must remain lazy: no read before the 101 response.
    for method in ["GET", "PATCH", "POST"] {
        for marker in ["none", "coalesced", "late_fragmented"] {
            let mut stream: BoxStream =
                Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
            let mut wire = request(method, VALID);
            if marker == "coalesced" {
                wire.extend_from_slice(MARKER);
                wire.extend_from_slice(FRAME);
            }
            stream.write_all(&wire).await.unwrap();
            let response = response_head(&mut stream).await;
            assert!(
                response.starts_with("HTTP/1.1 101 "),
                "{method}/{marker}: {response}"
            );
            assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
            if marker == "late_fragmented" {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                for byte in MARKER {
                    stream.write_all(&[*byte]).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }
            if marker != "coalesced" {
                stream.write_all(FRAME).await.unwrap();
            }
            let mut websocket = tokio_tungstenite::WebSocketStream::from_raw_socket(
                stream,
                tokio_tungstenite::tungstenite::protocol::Role::Client,
                None,
            )
            .await;
            use futures::StreamExt;
            let echoed = websocket.next().await.unwrap().unwrap();
            assert_eq!(echoed.into_data(), b"request", "{method}/{marker}");
            count += 1;
        }
    }
    // Both valid and invalid ED: only successfully decoded nonempty ED is echoed.
    for (ed, expected) in [
        ("+/8=", b"\xfb\xff".as_slice()),
        ("Zh==", b"f".as_slice()),
        ("!invalid!", b"".as_slice()),
    ] {
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        stream
            .write_all(&request(
                "PATCH",
                &format!("{VALID}Sec-WebSocket-Protocol: {ed}\r\n"),
            ))
            .await
            .unwrap();
        let response = response_head(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 101 "));
        assert_eq!(
            response.contains("Sec-WebSocket-Protocol:"),
            !expected.is_empty()
        );
        stream.write_all(FRAME).await.unwrap();
        use futures::StreamExt;
        let mut websocket = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let mut echoed = Vec::new();
        while echoed.len() < expected.len() + 7 {
            echoed.extend(websocket.next().await.unwrap().unwrap().into_data());
        }
        assert_eq!(echoed, [expected, b"request"].concat());
        count += 1;
    }
    for preludes in 0..=4 {
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        for _ in 0..preludes {
            stream
                .write_all(b"GET /front HTTP/1.1\r\nHost: front.example\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(
                response_head(&mut stream).await,
                "HTTP/1.1 301 Moved Permanently\r\nLocation: /\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
            );
        }
        if preludes < 4 {
            stream.write_all(&request("PATCH", VALID)).await.unwrap();
            assert!(
                response_head(&mut stream)
                    .await
                    .starts_with("HTTP/1.1 101 ")
            );
        } else {
            assert!(
                response_head(&mut stream)
                    .await
                    .starts_with("HTTP/1.1 400 Bad Request\r\n")
            );
        }
        count += 1;
    }
    for invalid in [
        VALID.replace("keep-alive, UpGrAdE", "keep-alive"),
        VALID.replace("WebSocket", "h2c"),
        VALID.replace("12, 13", "12"),
        VALID.replace("dGhlIHNhbXBsZSBub25jZQ==", ""),
        VALID.replace("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", ""),
    ] {
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        stream.write_all(&request("GET", &invalid)).await.unwrap();
        assert!(
            response_head(&mut stream)
                .await
                .starts_with("HTTP/1.1 301 ")
        );
        // The camouflage request must not poison the following real upgrade.
        stream.write_all(&request("PATCH", VALID)).await.unwrap();
        assert!(
            response_head(&mut stream)
                .await
                .starts_with("HTTP/1.1 101 ")
        );
        count += 1;
    }
    // An initial marker consumes one of the same four prelude attempts.
    for markers in [1, 3, 4] {
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        stream.write_all(&MARKER.repeat(markers)).await.unwrap();
        if markers < 4 {
            stream.write_all(&request("GET", VALID)).await.unwrap();
            assert!(
                response_head(&mut stream)
                    .await
                    .starts_with("HTTP/1.1 101 ")
            );
        } else {
            assert!(
                response_head(&mut stream)
                    .await
                    .starts_with("HTTP/1.1 400 Bad Request\r\n")
            );
        }
        count += 1;
    }
    count + boundary_cases(address).await + frame_cases(address).await
}

#[tokio::test]
async fn websocket_server_enhanced_handshake_contract() {
    let (address, server) = rust_server().await;
    tokio::time::timeout(std::time::Duration::from_secs(60), handshake_cases(address))
        .await
        .unwrap();
    server.abort();
    let _ = server.await;
}

#[tokio::test]
#[ignore = "requires Go and read-only supplemental dharak36 WebSocket baseline"]
async fn independent_go_websocket_inbound_handshakes() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(std::time::Duration::from_secs(180), async {
        let dir = std::env::temp_dir().join(format!("xray-ws-inbound-{}", uuid::Uuid::new_v4()));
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
            if reader.read_line(&mut line).await.unwrap() == 0 {
                let output = peer.wait_with_output().await.unwrap();
                panic!("Go startup: {}", String::from_utf8_lossy(&output.stderr));
            }
            if let Ok(address) = line.trim().parse::<std::net::SocketAddr>() {
                break address;
            }
        };
        let (rust_address, server) = rust_server().await;
        for (name, address) in [("Go", go_address), ("Rust", rust_address)] {
            let count = handshake_cases(address).await;
            eprintln!("{name}: {count} WebSocket inbound handshake scenarios passed");
            for method in ["GET", "PATCH", "POST"] {
                let output = tokio::process::Command::new(&exe)
                    .arg("client")
                    .arg(address.to_string())
                    .arg(method)
                    .kill_on_drop(true)
                    .output()
                    .await
                    .unwrap();
                assert!(
                    output.status.success(),
                    "Go client -> {name} server {method}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            eprintln!("Go Dialer -> {name}: GET/PATCH/POST after camouflage passed");
        }
        server.abort();
        let _ = server.await;
        drop(peer.stdin.take());
        let output = peer.wait_with_output().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .expect("Go/Rust WebSocket inbound differential timeout");
}

async fn boundary_cases(address: std::net::SocketAddr) -> usize {
    use futures::StreamExt;
    for size in [8191, 8192, 9000] {
        let mut wire = request("PATCH", &format!("{VALID}X-Padding: \r\n"));
        let position = wire.len() - 4;
        wire.splice(position..position, vec![b'a'; size - wire.len()]);
        assert_eq!(wire.len(), size);
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        stream.write_all(&wire).await.unwrap();
        let response = response_head(&mut stream).await;
        assert!(
            response.starts_with(if size < 8192 {
                "HTTP/1.1 101 "
            } else {
                "HTTP/1.1 400 "
            }),
            "header bytes={size}: {response}"
        );
    }
    // Bytes read ahead after a small head must not count toward the head limit.
    let payload = vec![0x61; 32768];
    let mut wire = request("PATCH", VALID);
    wire.extend_from_slice(MARKER);
    wire.extend_from_slice(&[0x82, 0xfe, 0x80, 0x00, 1, 2, 3, 4]);
    wire.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ [1, 2, 3, 4][i % 4]),
    );
    let mut stream: BoxStream = Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
    stream.write_all(&wire).await.unwrap();
    assert!(
        response_head(&mut stream)
            .await
            .starts_with("HTTP/1.1 101 ")
    );
    let mut websocket = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    let mut echoed = Vec::new();
    while echoed.len() < payload.len() {
        echoed.extend(websocket.next().await.unwrap().unwrap().into_data());
    }
    assert_eq!(echoed, payload);
    drop(websocket);
    // An inexact enhanced marker must not be treated as a valid frame prefix.
    let mut stream: BoxStream = Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
    stream.write_all(&request("PATCH", VALID)).await.unwrap();
    assert!(
        response_head(&mut stream)
            .await
            .starts_with("HTTP/1.1 101 ")
    );
    stream.write_all(b"HTTP/ 201 OK\r\n\r\n").await.unwrap();
    let mut websocket = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    assert!(!matches!(
        websocket.next().await,
        Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(_)))
    ));
    drop(websocket);
    // One deadline covers the entire prelude sequence; a redirect cannot reset it.
    let mut stream: BoxStream = Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
    let started = tokio::time::Instant::now();
    stream
        .write_all(b"GET /front HTTP/1.1\r\nHost: front.example\r\n\r\n")
        .await
        .unwrap();
    assert!(
        response_head(&mut stream)
            .await
            .starts_with("HTTP/1.1 301 ")
    );
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    stream
        .write_all(b"GET /front HTTP/1.1\r\nHost: front.example\r\n\r\n")
        .await
        .unwrap();
    assert!(
        response_head(&mut stream)
            .await
            .starts_with("HTTP/1.1 301 ")
    );
    let end = tokio::time::timeout(
        std::time::Duration::from_millis(2400),
        stream.read(&mut [0]),
    )
    .await
    .expect("prelude deadline reset")
    .unwrap();
    assert_eq!(end, 0);
    assert!(started.elapsed() >= std::time::Duration::from_millis(3500));
    6
}

async fn frame_cases(address: std::net::SocketAddr) -> usize {
    use futures::{SinkExt, StreamExt};
    for text in [false, true] {
        let mut stream: BoxStream =
            Box::pin(tokio::net::TcpStream::connect(address).await.unwrap());
        stream.write_all(&request("PATCH", VALID)).await.unwrap();
        assert!(
            response_head(&mut stream)
                .await
                .starts_with("HTTP/1.1 101 ")
        );
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        use tokio_tungstenite::tungstenite::Message;
        ws.send(Message::Ping(b"probe".to_vec())).await.unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Message::Pong(b"probe".to_vec())
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), ws.next())
                .await
                .is_err(),
            "duplicate pong"
        );
        ws.send(if text {
            Message::Text("request".into())
        } else {
            Message::Binary(b"request".to_vec())
        })
        .await
        .unwrap();
        let echo = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
            .await
            .expect("Go NewConnection forwards both text and binary payloads")
            .unwrap()
            .unwrap();
        assert_eq!(echo, Message::Binary(b"request".to_vec()));
    }
    2
}
