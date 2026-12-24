//! Optional live interoperability tests against the read-only rust_proxy binary.
use super::super::config::JsonSettings;
use super::*;
use crate::{
    common::{
        net::{Address, Destination},
        protocol::SessionContext,
    },
    features::outbound::OutboundHandler,
    proxy::ssh,
};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    task::JoinHandle,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("xray-rs-slowdns-interop-{}", rand::random::<u64>()));
        std::fs::create_dir(&path).expect("create temp dir");
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn reserve_tcp() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}
fn reserve_udp() -> u16 {
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.local_addr().unwrap().port()
}

#[tokio::test]
#[ignore = "requires XRAY_RUST_PROXY_BIN and the baseline production license helper"]
async fn slowdns_ssh_outbound_interoperates_with_rust_proxy_across_concurrent_sessions() {
    let baseline = std::env::var_os("XRAY_RUST_PROXY_BIN").expect("set XRAY_RUST_PROXY_BIN");
    let baseline = PathBuf::from(baseline);
    assert!(
        baseline.is_file(),
        "baseline binary is missing: {}",
        baseline.display()
    );
    let temp = TempDir::new();
    let private_key = temp.path().join("slowdns.key");
    let public_key = temp.path().join("slowdns.pub");
    let generated = Command::new(&baseline)
        .arg("--gen-key")
        .arg("--privkey-file")
        .arg(&private_key)
        .arg("--pubkey-file")
        .arg(&public_key)
        .output()
        .await
        .expect("run baseline key generator");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let public_key = tokio::fs::read_to_string(public_key)
        .await
        .unwrap()
        .trim()
        .to_owned();

    let ssh_port = reserve_tcp();
    let dns_port = reserve_udp();
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = Task(tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = echo.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                loop {
                    let Ok(length) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if length == 0 {
                        return;
                    }
                    if stream.write_all(&buffer[..length]).await.is_err() {
                        return;
                    }
                }
            });
        }
    }));

    let config = json!({
        "schemaVersion": 1,
        "log": {"level":"error"},
        "api": {"enabled":false},
        "inbounds": [
            {
                "tag":"ssh-raw", "protocol":"ssh", "listen":"127.0.0.1", "port":ssh_port,
                "settings":{"clients":[{"email":"tester@example.com", "password":"testpass", "expiresAt":"2999-12-31 23:59:59"}]},
                "streamSettings":{"network":"raw"}
            },
            {
                "tag":"slowdns", "protocol":"ssh", "listen":"127.0.0.1", "port":dns_port,
                "settings":{"serverTag":"ssh-raw"},
                "streamSettings":{"network":"slowdns", "slowdnsSettings":{
                    "domain":"t.example.com", "privateKeyFile":private_key, "mtu":1232
                }}
            }
        ],
        "outbounds":[{"tag":"direct", "protocol":"direct"}],
        "routing":{"defaultOutbound":"direct", "rules":[]}
    });
    let config_path = temp.path().join("rust_proxy.json");
    tokio::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap())
        .await
        .unwrap();

    let child = Command::new(&baseline)
        .arg("--config")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start rust_proxy baseline");
    let mut child = ChildGuard(child);
    let mut ready = false;
    for _ in 0..100 {
        if let Some(status) = child.0.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(output) = child.0.stderr.as_mut() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    output.read_to_string(&mut stderr),
                )
                .await;
            }
            panic!("rust_proxy exited before readiness: {status}; stderr: {stderr}");
        }
        if TcpStream::connect(("127.0.0.1", ssh_port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "rust_proxy raw SSH listener did not start");

    let settings: ssh::Settings = serde_json::from_value(json!({
        "address":"127.0.0.1", "port":ssh_port, "username":"tester@example.com", "password":"testpass",
        "connectTimeout":45
    }))
    .unwrap();
    let slowdns = JsonSettings {
        domain: "t.example.com".into(),
        public_key,
        resolver: super::super::config::ResolverInput::One(format!("udp://127.0.0.1:{dns_port}")),
        ..Default::default()
    }
    .build()
    .unwrap();
    let carrier = Client::new(slowdns.clone());
    let outbound = ssh::Client::new("rust-proxy-interop-one", settings, None)
        .unwrap()
        .with_carrier(carrier);
    let second_settings: ssh::Settings = serde_json::from_value(json!({
        "address":"127.0.0.1", "port":ssh_port, "username":"tester@example.com", "password":"testpass",
        "connectTimeout":45
    }))
    .unwrap();
    let second_carrier = Client::new(slowdns);
    let second_outbound = ssh::Client::new("rust-proxy-interop-two", second_settings, None)
        .unwrap()
        .with_carrier(second_carrier);

    let destination = Destination::tcp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), echo_port);
    let contexts = [
        SessionContext::new("slowdns-session-one-channel-one", destination.clone()),
        SessionContext::new("slowdns-session-one-channel-two", destination.clone()),
        SessionContext::new("slowdns-session-two-channel-one", destination.clone()),
        SessionContext::new("slowdns-session-two-channel-two", destination),
    ];
    let (first, second, third, fourth) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(
            outbound.connect(&contexts[0]),
            outbound.connect(&contexts[1]),
            second_outbound.connect(&contexts[2]),
            second_outbound.connect(&contexts[3]),
        )
    })
    .await
    .expect("concurrent SlowDNS and independent SSH handshakes timed out");
    let (mut first, mut second, mut third, mut fourth) = (
        first.unwrap(),
        second.unwrap(),
        third.unwrap(),
        fourth.unwrap(),
    );
    let payloads: [&[u8]; 4] = [
        b"rust_proxy reference stream one",
        b"rust_proxy reference stream two",
        b"rust_proxy independent session three",
        b"rust_proxy independent session four",
    ];
    let streams = [&mut first, &mut second, &mut third, &mut fourth];
    for (stream, payload) in streams.into_iter().zip(payloads) {
        stream.write_all(payload).await.unwrap();
    }
    let mut received_one = vec![0; payloads[0].len()];
    let mut received_two = vec![0; payloads[1].len()];
    let mut received_three = vec![0; payloads[2].len()];
    let mut received_four = vec![0; payloads[3].len()];
    let (r1, r2, r3, r4) = tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(
            first.read_exact(&mut received_one),
            second.read_exact(&mut received_two),
            third.read_exact(&mut received_three),
            fourth.read_exact(&mut received_four),
        )
    })
    .await
    .expect("concurrent SSH echo relays timed out");
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();
    r4.unwrap();
    assert_eq!(received_one, payloads[0]);
    assert_eq!(received_two, payloads[1]);
    assert_eq!(received_three, payloads[2]);
    assert_eq!(received_four, payloads[3]);
    outbound.close().await.unwrap();
    second_outbound.close().await.unwrap();
    drop(echo_task);
}

/// Covers the complete UDP DNS -> KCP -> Noise -> smux stack, independently
/// from the Rust session/codec tests. All streams use the same carrier session.
#[tokio::test]
#[ignore = "requires XRAY_SLOWDNS_CARRIER_PEER built by testing/interop/slowdns/build_carrier_peer.py"]
async fn go_listener_all_qtypes_bulk_multiplex_and_shutdown() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let binary =
        std::env::var_os("XRAY_SLOWDNS_CARRIER_PEER").expect("set XRAY_SLOWDNS_CARRIER_PEER");
    let process = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start Go baseline listener");
    let mut peer = ChildGuard(process);
    let mut stdout = BufReader::new(peer.0.stdout.take().unwrap());
    let mut ready = String::new();
    tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut ready))
        .await
        .expect("Go baseline readiness timed out")
        .unwrap();
    let ready: serde_json::Value = serde_json::from_str(&ready).expect("baseline readiness JSON");
    for qtype in [
        "TXT", "NULL", "NS", "CNAME", "MX", "SRV", "SOA", "PTR", "DNAME", "SPF", "CAA", "HINFO",
        "URI", "NAPTR", "RRSIG", "DNSKEY",
    ] {
        let settings = JsonSettings {
            domain: "t.example".into(),
            public_key: ready["publicKey"].as_str().unwrap().into(),
            resolver: super::super::config::ResolverInput::One(format!(
                "udp://{}",
                ready["resolver"].as_str().unwrap()
            )),
            qtype: Some(qtype.into()),
            ..Default::default()
        }
        .build()
        .unwrap();
        let carrier = Client::new(settings);
        tokio::time::timeout(Duration::from_secs(60), async {
            let (first, second, third) = tokio::join!(
                carrier.open_stream(),
                carrier.open_stream(),
                carrier.open_stream()
            );
            async fn echo(mut stream: SlowDnsStream, salt: u8) {
                let payload: Vec<_> = (0..224 * 1024)
                    .map(|i| (i as u8).wrapping_add(salt))
                    .collect();
                let (mut read, mut write) = tokio::io::split(&mut stream);
                let mut got = vec![0; payload.len()];
                let (sent, received) =
                    tokio::join!(write.write_all(&payload), read.read_exact(&mut got));
                sent.unwrap();
                received.unwrap();
                assert_eq!(got, payload);
            }
            tokio::join!(
                echo(first.unwrap(), 1),
                echo(second.unwrap(), 2),
                echo(third.unwrap(), 3)
            );
        })
        .await
        .unwrap_or_else(|_| panic!("{qtype} bulk/multiplex timed out"));
        eprintln!("{qtype}: three 224 KiB streams verified");
        let mut active = carrier.open_stream().await.unwrap();
        active.write_all(b"shutdown probe").await.unwrap();
        let mut probe = [0; 14];
        tokio::time::timeout(Duration::from_secs(5), active.read_exact(&mut probe))
            .await
            .unwrap()
            .unwrap();
        carrier.shutdown();
        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_secs(2), active.read(&mut byte))
            .await
            .expect("shutdown left a stream blocked");
        assert!(matches!(closed, Ok(0) | Err(_)));
        assert!(matches!(
            carrier.open_stream().await,
            Err(crate::common::errors::Error::Closed)
        ));
    }
    peer.0.kill().await.unwrap();
    peer.0.wait().await.unwrap();
}

#[tokio::test]
async fn shutdown_cancels_pending_carrier_handshake() {
    let resolver = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let settings = JsonSettings {
        domain: "t.example".into(),
        public_key: "01".repeat(32),
        resolver: super::super::config::ResolverInput::One(format!(
            "udp://{}",
            resolver.local_addr().unwrap()
        )),
        qtype: Some("TXT".into()),
        ..Default::default()
    }
    .build()
    .unwrap();
    let carrier = Client::new(settings);
    let opening = {
        let carrier = carrier.clone();
        tokio::spawn(async move { carrier.open_stream().await })
    };
    // Wait for an actual outgoing query before cancelling; this proves the
    // pending Noise handshake is interrupted instead of waiting out its timeout.
    let mut query = [0; 1500];
    tokio::time::timeout(Duration::from_secs(2), resolver.recv_from(&mut query))
        .await
        .unwrap()
        .unwrap();
    carrier.shutdown();
    let result = tokio::time::timeout(Duration::from_secs(1), opening)
        .await
        .expect("shutdown did not interrupt handshake")
        .unwrap();
    assert!(matches!(result, Err(crate::common::errors::Error::Closed)));
}
