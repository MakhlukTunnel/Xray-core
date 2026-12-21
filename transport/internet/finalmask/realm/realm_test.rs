use super::config_pb::{Config, Family};
use super::http::{Client, PunchMetadata, new_punch_metadata, path_escape};
use super::portmap::{DEFAULT_PORT_MAP_LIFETIME, DEFAULT_PORT_MAP_TIMEOUT, PortMapConfig};
use super::punch::{PunchPacketType, decode_punch_packet, encode_punch_packet};
use super::stun::{
    candidate_punch_addrs, expand_symmetric_nat_candidates, is_stun_message,
    parse_stun_binding_response,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn punch_roundtrip_and_errors() {
    let meta = new_punch_metadata().unwrap();
    assert_eq!(meta.nonce.len(), 32);
    assert_eq!(meta.obfs.len(), 64);
    for ty in [PunchPacketType::Hello, PunchPacketType::Ack] {
        let packet = encode_punch_packet(ty, &meta).unwrap();
        let decoded = decode_punch_packet(&packet, &meta).unwrap();
        assert_eq!(decoded.packet_type, ty);
        assert_eq!(decoded.padding_length, packet.len() - 33);
    }
    let packet = encode_punch_packet(PunchPacketType::Hello, &meta).unwrap();
    assert!(
        decode_punch_packet(&packet[..20], &meta)
            .unwrap_err()
            .to_string()
            .contains("packet too short")
    );
    let other = new_punch_metadata().unwrap();
    assert!(decode_punch_packet(&packet, &other).is_err());
    let bad = PunchMetadata {
        nonce: "zz".into(),
        obfs: meta.obfs.clone(),
    };
    assert!(
        encode_punch_packet(PunchPacketType::Hello, &bad)
            .unwrap_err()
            .to_string()
            .contains("invalid nonce")
    );
}

fn stun_response(xor: bool, ip: [u8; 4], port: u16, id: [u8; 12]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&0x0101u16.to_be_bytes());
    raw.extend_from_slice(&12u16.to_be_bytes());
    raw.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    raw.extend_from_slice(&id);
    raw.extend_from_slice(&(if xor { 0x0020u16 } else { 0x0001 }).to_be_bytes());
    raw.extend_from_slice(&8u16.to_be_bytes());
    raw.push(0);
    raw.push(1);
    let wire_port = if xor { port ^ 0x2112 } else { port };
    raw.extend_from_slice(&wire_port.to_be_bytes());
    let mut wire_ip = ip;
    if xor {
        for (i, b) in [0x21, 0x12, 0xA4, 0x42].iter().enumerate() {
            wire_ip[i] ^= b;
        }
    }
    raw.extend_from_slice(&wire_ip);
    raw
}

#[test]
fn stun_binding_response_parse() {
    let id = [7u8; 12];
    for xor in [true, false] {
        let raw = stun_response(xor, [192, 0, 2, 9], 54321, id);
        assert!(is_stun_message(&raw));
        let (got_id, addr) = parse_stun_binding_response(&raw).unwrap();
        assert_eq!(got_id, id);
        assert_eq!(addr, "192.0.2.9:54321".parse::<SocketAddr>().unwrap());
    }
    assert!(!is_stun_message(b"hello world hello world!"));
    let mut req = stun_response(true, [192, 0, 2, 9], 54321, id);
    req[0] = 0;
    req[1] = 1;
    assert!(parse_stun_binding_response(&req).is_err());
}

#[test]
fn candidate_filter_and_symmetric_expansion() {
    let locals: Vec<SocketAddr> = vec!["192.0.2.1:1000".parse().unwrap()];
    let peers: Vec<SocketAddr> = vec![
        "198.51.100.2:2000".parse().unwrap(),
        "198.51.100.2:2002".parse().unwrap(),
        "198.51.100.2:2000".parse().unwrap(),
        "[2001:db8::2]:2000".parse().unwrap(),
    ];
    let (filtered, mut seen) = candidate_punch_addrs(&locals, &peers, Family::Dual);
    assert_eq!(filtered.len(), 2);
    let expanded = expand_symmetric_nat_candidates(filtered, &mut seen);
    // ports 2000,2002 predictable: fill 2000..=2006
    assert_eq!(expanded.len(), 7);
    assert!(expanded.contains(&"198.51.100.2:2006".parse().unwrap()));
    // v6 family with only v4 locals: nothing allowed
    let (none, _) = candidate_punch_addrs(&locals, &peers, Family::V6);
    assert!(none.is_empty());
}

#[test]
fn portmap_config_defaults() {
    let c = PortMapConfig::default();
    assert!(c.timeout.is_zero());
    assert_eq!(DEFAULT_PORT_MAP_TIMEOUT.as_secs(), 10);
    assert_eq!(DEFAULT_PORT_MAP_LIFETIME.as_secs(), 600);
    assert_eq!(path_escape("a/b c"), "a%2Fb%20c");
}

/// Minimal realm signaling server over TCP for http client tests.
async fn mock_signaling() -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            requests.push(req.clone());
            let (status, body) = if req.contains("/events") {
                (
                    "200 OK",
                    "event: punch\ndata: {\"addresses\":[\"192.0.2.2:1234\"],\"nonce\":\"aa\",\"obfs\":\"bb\"}\n\n",
                )
            } else if req.contains("/connect") && !req.contains("/connects/") {
                (
                    "200 OK",
                    "{\"addresses\":[\"192.0.2.2:1234\"],\"nonce\":\"aa\",\"obfs\":\"bb\"}",
                )
            } else if req.contains("DELETE") {
                ("204 No Content", "")
            } else if req.contains("badroom") {
                (
                    "401 Unauthorized",
                    "{\"error\":\"unauthorized\",\"message\":\"bad token\"}",
                )
            } else {
                ("200 OK", "{\"session_id\":\"sess1\",\"ttl\":30}")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        requests
    });
    (port, handle)
}

#[tokio::test]
async fn http_client_signaling() {
    let (port, handle) = mock_signaling().await;
    let client = Client::new("http", "127.0.0.1", &port.to_string(), "tok123", None);
    let resp = client
        .register("room1", vec!["192.0.2.1:1000".into()])
        .await
        .unwrap();
    assert_eq!(resp.session_id, "sess1");
    assert_eq!(resp.ttl, 30);

    let meta = new_punch_metadata().unwrap();
    let conn = client
        .connect(
            "room1",
            super::http::ConnectRequest {
                addresses: vec!["192.0.2.1:1000".into()],
                punch_metadata: meta,
            },
        )
        .await
        .unwrap();
    assert_eq!(conn.addresses, vec!["192.0.2.2:1234"]);

    let mut events = client.events("room1", "sess1").await.unwrap();
    let ev = events.next().await.unwrap().unwrap();
    assert_eq!(ev.addresses, vec!["192.0.2.2:1234"]);
    assert_eq!(ev.punch_metadata.nonce, "aa");
    drop(events);

    let err = client.register("badroom", vec![]).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "realm server returned 401: unauthorized: bad token"
    );
    assert_eq!(super::http::status_code_of(&err), Some(401));

    let requests = handle.await.unwrap();
    assert!(requests[0].starts_with("POST /v1/room1 HTTP/1.1"));
    assert!(requests[0].contains("authorization: Bearer tok123"));
    assert!(requests[1].starts_with("POST /v1/room1/connect "));
    assert!(requests[2].starts_with("GET /v1/room1/events "));
    assert!(requests[2].contains("authorization: Bearer sess1"));
}

fn realm_config(signaling_port: u16, stun_port: u16) -> Config {
    Config {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: signaling_port.to_string(),
        token: "tok123".into(),
        id: "room1".into(),
        stun_servers: vec![format!("127.0.0.1:{stun_port}")],
        tls_config: None,
        ip_mode: "v4".into(),
        port_mapping: None,
    }
}

/// Interop vs Go realm (driver in testing/interop/finalmask):
/// Rust client <-> Go server, then Go client <-> Rust server.
#[tokio::test]
#[ignore = "needs XRAY_REALM_GO driver and UDP"]
async fn realm_interop_go() {
    let driver = std::env::var("XRAY_REALM_GO").expect("XRAY_REALM_GO");
    // Part 1: Go server (signaling+STUN+echo), Rust client.
    let mut child = tokio::process::Command::new(&driver)
        .arg("server")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let ready = read_ready(&mut stdout).await;
    let (sig_port, stun_port) = parse_ready(&ready);
    let config = realm_config(sig_port, stun_port);
    let raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = config.wrap_packet_conn_client(raw).await.unwrap();
    client
        .write_to(b"hello-realm", client.peer())
        .await
        .unwrap();
    // Late punch packets can pass the server filter after the
    // punch event closes and get echoed; skip non-data packets.
    let mut buf = [0u8; 1500];
    loop {
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        if &buf[..n] == b"hello-realm" {
            break;
        }
    }
    client.close().await;
    let _ = child.kill().await;

    // Part 2: signaling+STUN driver, Rust server echo, Go client.
    let mut child = tokio::process::Command::new(&driver)
        .arg("signal")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let ready = read_ready(&mut stdout).await;
    let (sig_port, stun_port) = parse_ready(&ready);
    let config = realm_config(sig_port, stun_port);
    let raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server = Arc::new(config.wrap_packet_conn_server(raw).await.unwrap());
    let echo_server = server.clone();
    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            match echo_server.read_from(&mut buf).await {
                Ok((n, addr)) => {
                    let _ = echo_server.write_to(&buf[..n], addr).await;
                }
                Err(_) => break,
            }
        }
    });
    // Give the server a moment to register.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let output = tokio::process::Command::new(&driver)
        .args(["client", &sig_port.to_string(), &stun_port.to_string()])
        .output()
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("OK"),
        "go client failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    echo.abort();
    let _ = child.kill().await;
}

async fn read_ready(stdout: &mut tokio::process::ChildStdout) -> String {
    loop {
        let line = read_line(stdout).await;
        if line.starts_with("READY ") {
            return line;
        }
    }
}

async fn read_line(stdout: &mut tokio::process::ChildStdout) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stdout.read(&mut byte).await.unwrap();
        assert!(n > 0, "driver exited before READY");
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).unwrap()
}

fn parse_ready(line: &str) -> (u16, u16) {
    // READY <signalingPort> <stunPort>
    let parts: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(parts[0], "READY", "unexpected driver line: {line}");
    (parts[1].parse().unwrap(), parts[2].parse().unwrap())
}
