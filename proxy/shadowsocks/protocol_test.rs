use super::protocol::*;
use crate::common::net::{BoxStream, Destination, Network};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn transport(bytes: Vec<u8>) -> BoxStream {
    Box::pin(crate::common::net::CncConnection::new(
        std::io::Cursor::new(bytes),
        tokio::io::sink(),
        None,
        None,
    ))
}

fn vectors() -> Vec<serde_json::Value> {
    serde_json::from_str(include_str!("testdata/xray_aead.json")).unwrap()
}
fn bytes(vector: &serde_json::Value, key: &str) -> Vec<u8> {
    crate::common::hex::decode(vector[key].as_str().unwrap()).unwrap()
}
fn account(vector: &serde_json::Value) -> Account {
    Account::new(
        CipherType::parse(vector["method"].as_str().unwrap()).unwrap(),
        vector["password"].as_str().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn upstream_tcp_request_and_large_chunk_fixtures_decrypt() {
    for vector in vectors() {
        let expected: Vec<Vec<u8>> = vector["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| crate::common::hex::decode(v.as_str().unwrap()).unwrap())
            .collect();
        let wire = bytes(&vector, "tcp");
        let stream: BoxStream = transport(wire);
        let mut stream = AeadStream::new(stream, account(&vector)).unwrap();
        let mut plain = vec![0; expected.iter().map(Vec::len).sum()];
        stream.read_exact(&mut plain).await.unwrap();
        assert_eq!(plain, expected.concat(), "{}", vector["method"]);
    }
}
#[test]
fn upstream_udp_encoding_decoding_and_short_payload() {
    for vector in vectors() {
        let account = account(&vector);
        assert_eq!(
            evp_bytes_to_key(
                vector["password"].as_str().unwrap().as_bytes(),
                account.key_len()
            ),
            bytes(&vector, "key")
        );
        let packet = bytes(&vector, "udp");
        let (dest, payload) = parse_udp_packet(&account, &packet).unwrap();
        assert_eq!(dest, Destination::udp("127.0.0.1".parse().unwrap(), 1234));
        assert_eq!(payload, b"test string");
        for n in 0..packet.len() {
            assert!(parse_udp_packet(&account, &packet[..n]).is_err());
        }
        let mut bad = packet;
        *bad.last_mut().unwrap() ^= 1;
        assert!(parse_udp_packet(&account, &bad).is_err());
    }
}
#[tokio::test]
async fn damaged_or_truncated_tcp_frames_never_expose_payload() {
    for vector in vectors() {
        let wire = bytes(&vector, "tcp");
        for mut broken in [
            wire[..account(&vector).key_len() + 4].to_vec(),
            wire.clone(),
        ] {
            if broken.len() == wire.len() {
                broken[account(&vector).key_len() + 20] ^= 1;
            }
            let mut stream = AeadStream::new(transport(broken), account(&vector)).unwrap();
            assert!(stream.read_u8().await.is_err());
            assert!(stream.read_u8().await.is_err(), "failed frame was retried");
        }
    }
}
#[tokio::test]
async fn all_ciphers_support_fragmentation_large_payload_and_half_close() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for method in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-poly1305",
            "xchacha20-poly1305",
        ] {
            let account = Account::new(CipherType::parse(method).unwrap(), "p").unwrap();
            let (a, b) = tokio::io::duplex(13);
            let mut a = AeadStream::new(Box::pin(a), account.clone()).unwrap();
            let mut b = AeadStream::new(Box::pin(b), account).unwrap();
            let payload: Vec<u8> = (0..150_000).map(|n| n as u8).collect();
            let expected = payload.clone();
            let sender = tokio::spawn(async move {
                a.write_all(&payload).await.unwrap();
                a.shutdown().await.unwrap();
                let mut reply = Vec::new();
                a.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"after EOF");
            });
            let receiver = tokio::spawn(async move {
                let mut received = Vec::new();
                b.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected);
                b.write_all(b"after EOF").await.unwrap();
                b.shutdown().await.unwrap();
            });
            sender.await.unwrap();
            receiver.await.unwrap();
        }
    })
    .await
    .expect("fragmented AEAD stream timed out");
}
#[test]
fn udp_empty_packet_and_all_address_families() {
    for method in [
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-poly1305",
        "xchacha20-poly1305",
    ] {
        let account = Account::new(CipherType::parse(method).unwrap(), "password").unwrap();
        for address in ["127.0.0.1", "::1", "example.com"] {
            let dest = Destination::udp(address.parse().unwrap(), 1234);
            let packet = make_udp_packet(&account, dest.clone(), Vec::new()).unwrap();
            let (decoded, payload) = parse_udp_packet(&account, &packet).unwrap();
            assert_eq!(decoded.network, Network::Udp);
            assert_eq!(decoded, dest);
            assert!(payload.is_empty());
        }
    }
}

#[tokio::test]
#[ignore = "requires Go and the /root/Xray-core baseline checkout"]
async fn independent_go_peer_accepts_rust_client_and_rust_server() {
    use crate::features::inbound::InboundHandler;
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let dir = std::env::temp_dir().join(format!("xray-ss-interop-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let executable = dir.join("peer");
        let output = tokio::process::Command::new("go")
            .arg("build")
            .arg("-mod=readonly")
            .arg("-o")
            .arg(&executable)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/proxy/shadowsocks/testdata/peer.go"
            ))
            .current_dir("/root/Xray-core")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for method in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-poly1305",
            "xchacha20-poly1305",
        ] {
            let mut peer = tokio::process::Command::new(&executable)
                .args(["server", method])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
            let address = lines.next_line().await.unwrap().unwrap();
            let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({"outbounds":[{
                "protocol":"shadowsocks", "tag":"ss", "settings":{"address":"127.0.0.1","port":address.parse::<std::net::SocketAddr>().unwrap().port(),"method":method,"password":"interop-password"}
            }]})).unwrap();
            let client = config.build().unwrap().outbounds.remove("ss").unwrap();
            let session = crate::common::protocol::SessionContext::new(
                "test",
                Destination::from_domain_port("example.com", 1234),
            );
            let mut connection = client.connect(&session).await.unwrap();
            let expected: Vec<u8> = (0..150000).map(|n| n as u8).collect();
            let sent = expected.clone();
            let (mut read, mut write) = tokio::io::split(connection.as_mut());
            let sending = async {
                write.write_all(&sent).await.unwrap();
                write.shutdown().await.unwrap();
            };
            let reading = async {
                let mut data = Vec::new();
                read.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, expected);
            };
            tokio::join!(sending, reading);
            drop(connection);
            let output = peer.wait_with_output().await.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );

            let mut peer = tokio::process::Command::new(&executable)
                .args(["udp", method])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
            let address = lines.next_line().await.unwrap().unwrap();
            let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({"outbounds":[{
                "protocol":"shadowsocks", "tag":"ss", "settings":{"servers":[{"address":"127.0.0.1","port":address.parse::<std::net::SocketAddr>().unwrap().port(),"method":method,"password":"interop-password"}]}
            }]})).unwrap();
            let client = config.build().unwrap().outbounds.remove("ss").unwrap();
            let session = crate::common::protocol::SessionContext::new(
                "test",
                Destination::udp("example.com".parse().unwrap(), 1234),
            );
            let socket = client.connect_packet(&session).await.unwrap();
            for payload in [vec![], b"test string".to_vec(), vec![0x83; 1024]] {
                socket.send(&payload).await.unwrap();
                assert_eq!(socket.recv().await.unwrap(), payload);
            }
            socket.close();
            let output = peer.wait_with_output().await.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let settings: crate::infra::conf::shadowsocks::ShadowsocksServerConfig = serde_json::from_value(serde_json::json!({"clients":[
                {"method":"aes-128-gcm","password":"wrong-password","email":"wrong"},
                {"method":method,"password":"interop-password","email":"matched","level":7}
            ]})).unwrap();
            let server = super::server::Server::from_protobuf("ss",settings.build().unwrap()).unwrap();
            let serving = tokio::spawn(async move {
                let (stream, remote) = listener.accept().await.unwrap();
                let result = server
                    .handle_connection(Box::pin(stream), remote)
                    .await
                    .unwrap();
                assert_eq!(
                    result.session.destination,
                    Destination::tcp("127.0.0.1".parse().unwrap(), 1234)
                );
                assert_eq!(result.session.user.as_ref().unwrap().email,"matched");
                assert_eq!(result.session.user.as_ref().unwrap().level,7);
                let (mut read, mut write) = tokio::io::split(result.stream);
                tokio::io::copy(&mut read, &mut write).await.unwrap();
                write.shutdown().await.unwrap();
            });
            let output = tokio::process::Command::new(&executable)
                .args(["client", method, &address.to_string()])
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            serving.await.unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .expect("Go Shadowsocks interop timed out");
}

#[tokio::test]
async fn configured_udp_inbound_routes_authenticated_shadowsocks_packets() {
    use crate::common::net::Address;
    use crate::core::Instance;
    use crate::infra::conf::Config;
    use tokio::net::UdpSocket;

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other.local_addr().unwrap();
    let (observed, mut sources) = tokio::sync::mpsc::unbounded_channel();
    let echo_task = tokio::spawn(async move {
        let mut packet = vec![0u8; 2048];
        let mut other_packet = vec![0u8; 2048];
        loop {
            let (socket, payload, source) = tokio::select! {
                result = echo.recv_from(&mut packet) => {
                    let (size, source) = result.unwrap(); (&echo, &packet[..size], source)
                }
                result = other.recv_from(&mut other_packet) => {
                    let (size, source) = result.unwrap(); (&other, &other_packet[..size], source)
                }
            };
            observed.send(source).unwrap();
            if socket.send_to(payload, source).await.is_err() {
                break;
            }
        }
    });
    let server_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let password = "ordinary-ss-udp";
    let server = Instance::from_config(serde_json::from_value::<Config>(serde_json::json!({
        "inbounds": [{
            "tag": "ss-in", "listen": "127.0.0.1", "port": server_port,
            "protocol": "shadowsocks",
            "settings": {"method": "aes-128-gcm", "password": password, "network": ["tcp", "udp"]}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}}, {"tag":"blocked", "protocol":"blackhole"}],
        "routing": {"rules":[{"type":"field", "port":other_addr.port().to_string(), "outboundTag":"blocked"}]}
    })).unwrap()).unwrap();
    server.start().await.unwrap();

    let client = serde_json::from_value::<Config>(serde_json::json!({
        "outbounds": [{
            "tag": "ss-out", "protocol": "shadowsocks",
            "settings": {"address": "127.0.0.1", "port": server_port,
                         "method": "aes-128-gcm", "password": password}
        }]
    }))
    .unwrap()
    .build()
    .unwrap()
    .outbounds
    .remove("ss-out")
    .unwrap();
    let session = crate::common::protocol::SessionContext::new(
        "udp-test",
        crate::common::net::Destination::udp(Address::ip(echo_addr.ip()), echo_addr.port()),
    );
    let packet = client.connect_packet(&session).await.unwrap();
    for payload in [b"first datagram".to_vec(), vec![0x5a; 1024], Vec::new()] {
        packet.send(&payload).await.unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), packet.recv())
                .await
                .unwrap()
                .unwrap(),
            payload
        );
    }
    let target = Destination::udp(Address::ip(other_addr.ip()), other_addr.port());
    packet
        .send_to(b"second destination", &target)
        .await
        .unwrap();
    let (response, source) =
        tokio::time::timeout(std::time::Duration::from_secs(2), packet.recv_from())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(response, b"second destination");
    assert_eq!(source, target);
    let first_source = sources.recv().await.unwrap();
    for _ in 0..3 {
        assert_eq!(
            sources.recv().await.unwrap(),
            first_source,
            "all destinations must share the same outbound socket/ray"
        );
    }
    packet.close();
    server.close().unwrap();
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn configured_udp_inbound_pins_the_first_user_per_source() {
    use crate::common::net::Address;
    use crate::core::Instance;
    use crate::infra::conf::Config;
    use tokio::net::UdpSocket;

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut packet = vec![0u8; 2048];
        loop {
            let (size, source) = match echo.recv_from(&mut packet).await {
                Ok(value) => value,
                Err(_) => break,
            };
            if echo.send_to(&packet[..size], source).await.is_err() {
                break;
            }
        }
    });
    let server_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let server = Instance::from_config(
        serde_json::from_value::<Config>(serde_json::json!({
            "inbounds": [{
                "tag": "ss-in", "listen": "127.0.0.1", "port": server_port,
                "protocol": "shadowsocks",
                "settings": {"clients": [
                    {"method":"aes-128-gcm","password":"first","email":"first"},
                    {"method":"aes-128-gcm","password":"second","email":"second"}
                ], "network": ["udp"]}
            }],
            "outbounds": [{"tag":"direct", "protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}}]
        }))
        .unwrap(),
    )
    .unwrap();
    server.start().await.unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target =
        crate::common::net::Destination::udp(Address::ip(echo_addr.ip()), echo_addr.port());
    let first = Account::new(CipherType::Aes128Gcm, "first").unwrap();
    let second = Account::new(CipherType::Aes128Gcm, "second").unwrap();
    let first_wire = make_udp_packet(&first, target.clone(), b"first-user".to_vec()).unwrap();
    socket
        .send_to(&first_wire, ("127.0.0.1", server_port))
        .await
        .unwrap();
    let mut response = vec![0u8; 65535];
    let (size, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let (_, payload) = parse_udp_packet(&first, &response[..size]).unwrap();
    assert_eq!(payload, b"first-user");

    let second_wire = make_udp_packet(&second, target, b"second-user".to_vec()).unwrap();
    socket
        .send_to(&second_wire, ("127.0.0.1", server_port))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            socket.recv_from(&mut response)
        )
        .await
        .is_err(),
        "a source pinned to the first authenticated account must not receive a second-user response"
    );

    server.close().unwrap();
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
#[ignore = "requires Go and the /root/Xray-core baseline checkout"]
async fn independent_go_peer_sends_udp_to_configured_rust_inbound() {
    use crate::core::Instance;
    use crate::infra::conf::Config;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::UdpSocket,
    };

    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let dir = std::env::temp_dir().join(format!("xray-ss-udp-interop-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let executable = dir.join("peer");
        let output = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"]).arg(&executable)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/proxy/shadowsocks/testdata/peer.go"))
            .current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

        let (observed, mut sources) = tokio::sync::mpsc::unbounded_channel();
        let mut addresses = Vec::new();
        let mut echoes = Vec::new();
        for _ in 0..2 {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addresses.push(echo.local_addr().unwrap());
            let observed = observed.clone();
            echoes.push(tokio::spawn(async move {
                let mut packet = vec![0u8; 65535];
                loop {
                    let (size, source) = echo.recv_from(&mut packet).await.unwrap();
                    observed.send(source).unwrap();
                    echo.send_to(&packet[..size], source).await.unwrap();
                }
            }));
        }
        let config = |port| serde_json::json!({
            "inbounds": [{"tag":"ss-in", "listen":"127.0.0.1", "port":port,
                "protocol":"shadowsocks", "settings":{"method":"aes-128-gcm",
                    "password":"interop-password", "network":"tcp,udp"}}],
            "outbounds":[{"tag":"direct", "protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}}, {"tag":"blocked", "protocol":"blackhole"}],
            "routing":{"rules":[{"type":"field", "port":addresses[1].port().to_string(), "outboundTag":"blocked"}]}
        });
        // The second destination matches a blackhole rule. Both runtimes must
        // retain the outbound selected by the first packet rather than reroute.
        for go_server in [false, true] {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let mut rust = None;
            let mut go = None;
            let mut go_stdout = None;
            if go_server {
                let path = dir.join("server.json");
                let go_config = config(port);
                std::fs::write(&path, serde_json::to_vec(&go_config).unwrap()).unwrap();
                let mut process = tokio::process::Command::new(&executable)
                    .arg("instance").arg(&path)
                    .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
                let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
                loop {
                    let line = lines.next_line().await.unwrap().expect("Go instance exited before ready");
                    if line == "ready" { break; }
                }
                go_stdout = Some(lines);
                go = Some(process);
            } else {
                let instance = Instance::from_config(serde_json::from_value::<Config>(config(port)).unwrap()).unwrap();
                instance.start().await.unwrap();
                rust = Some(instance);
            }
            let output = tokio::process::Command::new(&executable)
                .args(["udpclient", "aes-128-gcm", &format!("127.0.0.1:{port}"),
                    &addresses[0].to_string(), &addresses[1].to_string()])
                .kill_on_drop(true).output().await.unwrap();
            assert!(output.status.success(), "Go server={go_server}: {}{}",
                String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            let source = sources.recv().await.unwrap();
            for _ in 0..2 { assert_eq!(sources.recv().await.unwrap(), source, "Go server={go_server}: one socket per source ray"); }

            // Also exercise Rust's metadata-aware outbound against each server.
            let client = serde_json::from_value::<Config>(serde_json::json!({"outbounds":[{
                "tag":"ss", "protocol":"shadowsocks", "settings":{"address":"127.0.0.1", "port":port,
                    "method":"aes-128-gcm", "password":"interop-password"}}]}))
                .unwrap().build().unwrap().outbounds.remove("ss").unwrap();
            let first = Destination::udp(addresses[0].ip().into(), addresses[0].port());
            let packet = client.connect_packet(&crate::common::protocol::SessionContext::new("test", first.clone())).await.unwrap();
            for destination in [first.clone(), Destination::udp(addresses[1].ip().into(), addresses[1].port()), first] {
                packet.send_to(b"Rust multi-destination", &destination).await.unwrap();
                let (payload, source) = packet.recv_from().await.unwrap();
                assert_eq!(payload, b"Rust multi-destination");
                assert_eq!(source, destination);
            }
            packet.close();
            let source = sources.recv().await.unwrap();
            for _ in 0..2 { assert_eq!(sources.recv().await.unwrap(), source); }
            if let Some(instance) = rust { instance.close().unwrap(); }
            if let Some(mut process) = go {
                drop(process.stdin.take());
                let output = process.wait_with_output().await.unwrap();
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            }
            drop(go_stdout);
        }
        for echo in echoes { echo.abort(); let _ = echo.await; }
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Go/Rust Shadowsocks UDP interop timed out");
}

#[tokio::test]
async fn concurrent_read_before_buffered_write_wakes_both_halves() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for method in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-poly1305",
            "xchacha20-poly1305",
        ] {
            let account = Account::new(CipherType::parse(method).unwrap(), "p").unwrap();
            let (a, b) = tokio::io::duplex(13);
            let a = AeadStream::new(Box::pin(a), account.clone()).unwrap();
            let mut b = AeadStream::new(Box::pin(b), account).unwrap();
            let (mut read, mut write) = tokio::io::split(a);
            let (started, waiting) = tokio::sync::oneshot::channel();
            let reader = tokio::spawn(async move {
                let mut data = vec![0; 8192];
                let mut receive = Box::pin(read.read_exact(&mut data));
                assert!(crate::poll_now!(receive.as_mut()).is_pending());
                started.send(()).unwrap();
                receive.await.unwrap();
                assert_eq!(data, vec![7; 8192]);
            });
            let peer = tokio::spawn(async move {
                let mut data = vec![0; 8192];
                b.read_exact(&mut data).await.unwrap();
                assert_eq!(data, vec![7; 8192]);
                b.write_all(&data).await.unwrap();
                b.flush().await.unwrap();
            });
            waiting.await.unwrap();
            write.write_all(&vec![7; 8192]).await.unwrap();
            reader.await.unwrap();
            peer.await.unwrap();
        }
    })
    .await
    .expect("buffered AEAD writer was not awakened by the reader");
}
