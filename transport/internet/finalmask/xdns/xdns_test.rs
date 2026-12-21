//! Port of Go `xdns/xdns_test.go` scenarios (TestXxx/TestTXT/
//! TestAlphabet) plus domain/frag/resp/runtime tests.

use super::client::ClientId;
use super::config_pb::{Config, DomainProto, ResolverProto};
use super::dns::{Message, Name, Question};
use super::domain::Domain;
use super::frag::{FragKey, FragManager};
use super::resp::Resp;
use std::sync::Arc;

fn domain(types: &[u16]) -> Arc<Domain> {
    Arc::new(Domain::new("t.example.com", 255, 63, types, 0, "").unwrap())
}

fn query(name: Name, qtype: u16) -> Message {
    Message {
        id: 0x1234,
        flags: 0x0100,
        questions: vec![Question {
            name,
            qtype,
            qclass: 1,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
    }
}

#[test]
fn test_domain_cap_len_max() {
    // Go: a.example.com, lenLimit 200, labelLimit 1 -> cap 57.
    let d = Domain::new("a.example.com", 200, 1, &[16], 0, "").unwrap();
    assert_eq!(d.cap, 57);
    assert_eq!(d.len_max, 199);
    assert_eq!(d.show(), "a.example.com.57");
}

#[test]
fn test_domain_validation() {
    for (name, len, label, types, edns0, alphabet) in [
        ("a..b", 255, 63, vec![16], 0, ""),
        ("", 255, 63, vec![16], 0, ""),
        ("t.example.com", 256, 63, vec![16], 0, ""),
        ("t.example.com", 255, 64, vec![16], 0, ""),
        ("t.example.com", 255, 63, vec![], 0, ""),
        ("t.example.com", 255, 63, vec![2], 0, ""),
        ("t.example.com", 255, 63, vec![16], 511, ""),
        ("t.example.com", 255, 63, vec![16], 4097, ""),
        ("t.example.com", 255, 63, vec![16], 0, "abc"),
        (
            "t.example.com",
            255,
            63,
            vec![16],
            0,
            "abcdefghijklmnopqrstuvwxyz23456A",
        ),
        (
            "t.example.com",
            255,
            63,
            vec![16],
            0,
            "abcdefghijklmnopqrstuvwxyz23456-",
        ),
        ("t.example.com", 20, 63, vec![16], 0, ""),
    ] {
        assert!(
            Domain::new(name, len, label, &types, edns0, alphabet).is_err(),
            "{name} {len} {label} {types:?} {edns0} {alphabet}"
        );
    }
}

#[test]
fn test_alphabet_encode_decode() {
    let data: Vec<u8> = (0u8..40).collect();
    for alphabet in [
        "",
        "abcdefghijklmnopqrstuvwxyz234567",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        "0123456789abcdefghijklmnopqrstuv",
    ] {
        let d = Domain::new("t.example.com", 255, 63, &[16], 0, alphabet).unwrap();
        let name = d.encode(&data);
        assert!(d.is_domain(&name));
        assert_eq!(d.decode(&name), data);
        // case-insensitive decode
        let upper = Name {
            labels: name.labels.iter().map(|l| l.to_ascii_uppercase()).collect(),
        };
        assert_eq!(d.decode(&upper), data);
    }
    let d = domain(&[16]);
    assert!(!d.is_domain(&Name::parse("t.example.com").unwrap()));
    assert!(!d.is_domain(&Name::parse("x.other.com").unwrap()));
    assert!(
        d.decode(&Name::parse("z.t.example.com").unwrap())
            .is_empty()
    );
}

#[test]
fn test_resp_round_trip_all_types() {
    for qtype in [1u16, 5, 16, 28] {
        let d = domain(&[qtype]);
        let name = d.encode(&[7u8; 17]);
        let resp = Resp::new(query(name, qtype), d.clone(), 0);
        assert!(resp.cap > 0, "qtype {qtype}");
        let data: Vec<u8> = (0..resp.cap).map(|i| i as u8).collect();
        let wire = resp.encode(&data);
        let msg = Message::from_wire_format(&wire).unwrap();
        assert_eq!(msg.flags & 0x8400, 0x8400);
        let decoded = Resp::new(msg, d, 0).decode();
        assert_eq!(decoded, data, "qtype {qtype}");
    }
}

#[test]
fn test_resp_txt_long_and_empty() {
    let d = domain(&[16]);
    let name = d.encode(&[7u8; 17]);
    for data in [vec![0xABu8; 256], Vec::new()] {
        let resp = Resp::new(query(name.clone(), 16), d.clone(), 1232);
        let wire = resp.encode(&data);
        let msg = Message::from_wire_format(&wire).unwrap();
        assert_eq!(msg.additional.len(), 1);
        assert_eq!(msg.additional[0].class, 1232);
        assert_eq!(Resp::new(msg, d.clone(), 0).decode(), data);
    }
}

#[test]
fn test_frag_manager() {
    let fm = FragManager::new();
    let key = FragKey {
        client_id: ClientId::from_raw([1; 8]),
        frag_id: 9,
    };
    assert!(fm.feed(key, 1, 2, b"world").is_none());
    assert!(fm.feed(key, 1, 2, b"world").is_none()); // duplicate
    assert_eq!(fm.feed(key, 0, 2, b"hello ").unwrap(), b"hello world");
    assert!(fm.feed(key, 0, 1, b"x").is_none()); // fragN < 2
}

#[test]
fn test_client_id_addr() {
    let id = ClientId::from_raw([0xFF, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(id.0[0], 0xFC);
    assert_eq!(ClientId::from_addr(id.addr()), id);
}

fn test_config(resolver_addr: String) -> Config {
    Config {
        domains: vec![DomainProto {
            name: "t.example.com".into(),
            len_limit: 255,
            label_limit: 63,
            types: vec![16, 1],
            edns0: 4096,
            alphabet: String::new(),
        }],
        resolvers: vec![ResolverProto {
            r#type: "udp".into(),
            addr: resolver_addr,
            worker: 0,
            tls_config: None,
            quic_config: None,
        }],
        extra_poll: 1,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs UDP (sandbox blocks UDP)"]
async fn test_client_server_loopback() {
    let raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = raw.local_addr().unwrap();
    let server = test_config(String::new())
        .wrap_packet_conn_server(raw)
        .await
        .unwrap();
    let echo = {
        let server = server.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, addr) = server.read_from(&mut buf).await.unwrap();
                server.write_to(&buf[..n], addr).unwrap();
            }
        })
    };
    let client = test_config(server_addr.to_string())
        .wrap_packet_conn_client()
        .await
        .unwrap();
    for payload in [b"hello xdns".to_vec(), vec![0x5Au8; 600]] {
        client
            .write_to(&payload, "0.0.0.0:0".parse().unwrap())
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], &payload[..]);
    }
    client.close();
    server.close();
    echo.abort();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs XRAY_XDNS_GO driver and UDP"]
async fn test_xdns_interop_go() {
    let driver = std::env::var("XRAY_XDNS_GO").expect("XRAY_XDNS_GO");
    // Rust client -> Go server (echo).
    let _ = std::fs::remove_file("/tmp/xdns-go-addr.txt");
    let log = std::fs::File::create("/tmp/xdns-go-server.log").unwrap();
    let mut child = std::process::Command::new(&driver)
        .arg("server")
        .env("XDNS_ADDR_FILE", "/tmp/xdns-go-addr.txt")
        .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
        .stderr(std::process::Stdio::from(log))
        .spawn()
        .unwrap();
    let server_addr = loop {
        if let Ok(addr) = std::fs::read_to_string("/tmp/xdns-go-addr.txt") {
            break addr.trim().to_string();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let client = test_config(server_addr.clone())
        .wrap_packet_conn_client()
        .await
        .unwrap();
    for payload in [b"rust-to-go".to_vec(), vec![0xA5u8; 600]] {
        client
            .write_to(&payload, "0.0.0.0:0".parse().unwrap())
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            client.read_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], &payload[..]);
    }
    client.close();
    let _ = child.kill();

    // Go client -> Rust server (echo).
    let raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = raw.local_addr().unwrap();
    let server = test_config(String::new())
        .wrap_packet_conn_server(raw)
        .await
        .unwrap();
    let echo = {
        let server = server.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match server.read_from(&mut buf).await {
                    Ok((n, a)) => {
                        let _ = server.write_to(&buf[..n], a);
                    }
                    Err(_) => return,
                }
            }
        })
    };
    let output = std::process::Command::new(&driver)
        .args(["client", &addr.to_string()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "go client: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("go-to-rust-ok"));
    server.close();
    echo.abort();
}
