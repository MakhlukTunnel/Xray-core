use super::frame::{FrameMetadata, OPTION_DATA, SessionStatus, write_payload};
use crate::common::net::{Address, Destination};
use crate::common::protocol::RequestCommand;
use crate::common::protocol::SessionContext;
use crate::common::uuid::Uuid;
use crate::infra::conf::Config;
use crate::proxy::vless::encoding::{RequestHeader, ResponseHeader};
use crate::testing::scenarios::common::{TestEnvironment, pick_port};
use crate::testing::servers::tcp::{Server as TcpServer, xor_processor};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

struct GoPeer {
    process: tokio::process::Child,
    config_path: std::path::PathBuf,
}

impl GoPeer {
    async fn start(binary: &std::ffi::OsStr, config: serde_json::Value, port: u16) -> Self {
        let config_path =
            std::env::temp_dir().join(format!("xray-rs-go-vless-mux-{}.json", Uuid::new_v4()));
        tokio::fs::write(&config_path, serde_json::to_vec(&config).unwrap())
            .await
            .unwrap();
        let process = tokio::process::Command::new(binary)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut peer = Self {
            process,
            config_path,
        };
        for _ in 0..100 {
            assert!(
                peer.process.try_wait().unwrap().is_none(),
                "Go baseline exited during startup"
            );
            if let Ok(stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                drop(stream);
                return peer;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("Go baseline did not start its listener");
    }

    async fn stop(&mut self) {
        self.process.kill().await.unwrap();
        let _ = self.process.wait().await;
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.config_path);
    }
}

struct CarrierRelay {
    port: u16,
    connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl CarrierRelay {
    async fn start(target_port: u16) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = connections.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut child, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target_port))
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut child, &mut upstream).await;
                });
            }
        });
        Self {
            port,
            connections,
            task,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for CarrierRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> FrameMetadata {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await.unwrap();
    let metadata_length = u16::from_be_bytes(length) as usize;
    let mut wire = vec![0u8; 2 + metadata_length];
    wire[..2].copy_from_slice(&length);
    stream.read_exact(&mut wire[2..]).await.unwrap();
    FrameMetadata::unmarshal(&wire, false).unwrap().0
}

async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &FrameMetadata,
    payload: Option<&[u8]>,
) {
    let mut wire = Vec::new();
    frame.write_to(&mut wire, false).unwrap();
    if let Some(payload) = payload {
        write_payload(&mut wire, payload).unwrap();
    }
    stream.write_all(&wire).await.unwrap();
}

async fn read_payload<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let length = stream.read_u16().await.unwrap() as usize;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

#[tokio::test]
async fn vless_mux_command_dispatches_a_tcp_child_through_the_real_inbound() {
    let xor_key = b'v';
    let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let target_port = tcp_server.port();
    let second_xor_key = b'x';
    let second_tcp_server = TcpServer::start(None, Some(xor_processor(second_xor_key)), None)
        .await
        .unwrap();
    let second_target_port = second_tcp_server.port();
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let mut env = TestEnvironment::new();

    let server_config: Config = serde_json::from_value(serde_json::json!({
        "inbounds": [{
            "tag": "vless-mux-in",
            "port": inbound_port,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": user_id.to_string() }] }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
        }]
    }))
    .unwrap();
    env.start_node(server_config).await.unwrap();

    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", inbound_port)),
    )
    .await
    .unwrap()
    .unwrap();
    let request = RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    );
    request.encode(&mut stream).await.unwrap();
    ResponseHeader::decode(&mut stream).await.unwrap();

    let mut new_one = FrameMetadata::new(11, SessionStatus::New);
    new_one.option = OPTION_DATA;
    new_one.target = Some(Destination::tcp(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        target_port,
    ));
    write_frame(&mut stream, &new_one, Some(b"mux child one")).await;
    let mut new_two = FrameMetadata::new(12, SessionStatus::New);
    new_two.option = OPTION_DATA;
    new_two.target = Some(Destination::tcp(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        second_target_port,
    ));
    write_frame(&mut stream, &new_two, Some(b"mux child two")).await;

    let mut replies = std::collections::HashMap::new();
    for _ in 0..2 {
        let response = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
            .await
            .unwrap();
        assert_eq!(response.session_status, SessionStatus::Keep);
        assert_eq!(response.option, OPTION_DATA);
        let response_payload =
            tokio::time::timeout(Duration::from_secs(5), read_payload(&mut stream))
                .await
                .unwrap();
        replies.insert(response.session_id, response_payload);
    }
    for (id, original, key) in [
        (11, b"mux child one".as_slice(), xor_key),
        (12, b"mux child two".as_slice(), second_xor_key),
    ] {
        assert_eq!(
            replies.remove(&id).unwrap(),
            original.iter().map(|byte| byte ^ key).collect::<Vec<_>>()
        );
    }

    for session_id in [11, 12] {
        write_frame(
            &mut stream,
            &FrameMetadata::new(session_id, SessionStatus::End),
            None,
        )
        .await;
    }
    // Peer End does not request an End acknowledgement. A later child reply
    // verifies that the same carrier remains usable without echoed terminals.
    new_one.session_id = 13;
    write_frame(&mut stream, &new_one, Some(b"after End")).await;
    let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .unwrap();
    assert_eq!(
        (frame.session_id, frame.session_status, frame.option),
        (13, SessionStatus::Keep, OPTION_DATA)
    );
    assert_eq!(
        read_payload(&mut stream).await,
        b"after End"
            .iter()
            .map(|byte| byte ^ xor_key)
            .collect::<Vec<_>>()
    );

    // Exercise the Rust client implementation against the actual VLESS inbound
    // and dispatcher, including New-without-DATA and a subsequent Keep frame.
    let physical = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", inbound_port)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut client = crate::proxy::vless::multiplex::client::open(
        Box::pin(physical),
        user_id,
        Destination::tcp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), target_port),
    )
    .await
    .unwrap();
    client.write_all(b"client mux echo").await.unwrap();
    client.flush().await.unwrap();
    let mut client_reply = vec![0u8; b"client mux echo".len()];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut client_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        client_reply,
        b"client mux echo"
            .iter()
            .map(|byte| byte ^ xor_key)
            .collect::<Vec<_>>()
    );
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn configured_vless_multiplex_outbound_reuses_one_carrier_for_two_streams() {
    let xor_key = b'm';
    let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let target_port = tcp_server.port();
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let mut env = TestEnvironment::new();
    let server_config: Config = serde_json::from_value(serde_json::json!({
        "inbounds": [{
            "tag": "vless-mux-client-in",
            "port": inbound_port,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": user_id.to_string() }] }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
        }]
    }))
    .unwrap();
    env.start_node(server_config).await.unwrap();

    let outbound_config: Config = serde_json::from_value(serde_json::json!({
        "outbounds": [{
            "tag": "configured-vless-mux",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": inbound_port,
                    "users": [{ "id": user_id.to_string(), "encryption": "none" }]
                }],
                "multiplex": { "concurrency": 2 }
            }
        }]
    }))
    .unwrap();
    let built = outbound_config.build().unwrap();
    let client = built.outbounds.get("configured-vless-mux").unwrap();
    let target = Destination::from_ip_port(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        target_port,
    );

    let mut first = client
        .connect(&SessionContext::new("mux-one", target.clone()))
        .await
        .unwrap();
    let mut second = client
        .connect(&SessionContext::new("mux-two", target))
        .await
        .unwrap();
    first.write_all(b"first inbound request").await.unwrap();
    second.write_all(b"second inbound request").await.unwrap();

    let first_expected = b"first inbound request"
        .iter()
        .map(|byte| byte ^ xor_key)
        .collect::<Vec<_>>();
    let second_expected = b"second inbound request"
        .iter()
        .map(|byte| byte ^ xor_key)
        .collect::<Vec<_>>();
    let mut first_reply = vec![0; first_expected.len()];
    let mut second_reply = vec![0; second_expected.len()];
    tokio::time::timeout(Duration::from_secs(5), first.read_exact(&mut first_reply))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut second_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_reply, first_expected);
    assert_eq!(second_reply, second_expected);
    client.close().await.unwrap();
}

#[tokio::test]
async fn configured_rust_multiplex_outbound_interoperates_with_go_baseline_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline interop: XRAY_GO_PEER is not set");
        return;
    };
    let xor_key = b'g';
    let tcp_server = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let target_port = tcp_server.port();
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let go_config = serde_json::json!({
        "log": { "loglevel": "none" },
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": inbound_port,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": user_id.to_string() }],
                "decryption": "none"
            }
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
        }]
    });
    let mut peer = GoPeer::start(&go_peer, go_config, inbound_port).await;
    let relay = CarrierRelay::start(inbound_port).await;

    let outbound_config: Config = serde_json::from_value(serde_json::json!({
        "outbounds": [{
            "tag": "configured-vless-mux-go-peer",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": relay.port,
                    "users": [{ "id": user_id.to_string(), "encryption": "none" }]
                }],
                "multiplex": { "concurrency": 2 }
            }
        }]
    }))
    .unwrap();
    let built = outbound_config.build().unwrap();
    let client = built.outbounds.get("configured-vless-mux-go-peer").unwrap();
    let target = Destination::from_ip_port(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        target_port,
    );
    let mut first = tokio::time::timeout(
        Duration::from_secs(5),
        client.connect(&SessionContext::new("go-peer-mux-one", target.clone())),
    )
    .await
    .unwrap()
    .unwrap();
    let mut second = client
        .connect(&SessionContext::new("go-peer-mux-two", target))
        .await
        .unwrap();
    first.write_all(b"first Go peer request").await.unwrap();
    second.write_all(b"second Go peer request").await.unwrap();
    let first_expected = b"first Go peer request"
        .iter()
        .map(|byte| byte ^ xor_key)
        .collect::<Vec<_>>();
    let second_expected = b"second Go peer request"
        .iter()
        .map(|byte| byte ^ xor_key)
        .collect::<Vec<_>>();
    let mut first_reply = vec![0; first_expected.len()];
    let mut second_reply = vec![0; second_expected.len()];
    tokio::time::timeout(Duration::from_secs(5), first.read_exact(&mut first_reply))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut second_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_reply, first_expected);
    assert_eq!(second_reply, second_expected);
    assert_eq!(
        relay.connections(),
        1,
        "both children must share one VLESS carrier"
    );

    client.close().await.unwrap();
    peer.stop().await;
}

#[tokio::test]
async fn go_multiplex_outbound_interoperates_with_rust_inbound_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline interop: XRAY_GO_PEER is not set");
        return;
    };
    let xor_key = b'b';
    let backend = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let socks_port = pick_port().await;
    let mut env = TestEnvironment::new();
    let config: Config = serde_json::from_value(serde_json::json!({
        "inbounds": [{
            "listen": "127.0.0.1", "port": inbound_port, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": user_id.to_string() }] }
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
        }]
    }))
    .unwrap();
    env.start_node(config).await.unwrap();
    let relay = CarrierRelay::start(inbound_port).await;
    let mut peer = GoPeer::start(
        &go_peer,
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                "settings": { "auth": "noauth" }
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1", "port": relay.port,
                        "users": [{ "id": user_id.to_string(), "encryption": "none" }]
                    }],
                    "multiplex": { "concurrency": 2 }
                }
            }]
        }),
        socks_port,
    )
    .await;
    let mut children = Vec::new();
    for _ in 0..2 {
        children.push(
            tokio::time::timeout(
                Duration::from_secs(5),
                crate::testing::scenarios::common::socks5_connect(
                    socks_port,
                    "127.0.0.1",
                    backend.port(),
                ),
            )
            .await
            .unwrap()
            .unwrap(),
        );
    }
    for (index, child) in children.iter_mut().enumerate() {
        let payload = format!("Go client child {index}");
        child.write_all(payload.as_bytes()).await.unwrap();
    }
    for (index, child) in children.iter_mut().enumerate() {
        let payload = format!("Go client child {index}");
        let mut reply = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), child.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply,
            payload
                .as_bytes()
                .iter()
                .map(|byte| byte ^ xor_key)
                .collect::<Vec<_>>()
        );
        child.shutdown().await.unwrap();
    }
    assert_eq!(backend.connections(), 2);
    assert_eq!(
        relay.connections(),
        1,
        "Go must dispatch both children on one VLESS carrier"
    );
    peer.stop().await;
}

async fn exercise_control_payloads(port: u16, user_id: Uuid, target_port: u16, xor_key: u8) {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    )
    .encode(&mut stream)
    .await
    .unwrap();
    for status in [
        SessionStatus::End,
        SessionStatus::KeepAlive,
        SessionStatus::Keep,
    ] {
        let mut frame = FrameMetadata::new(44, status);
        frame.option = OPTION_DATA;
        write_frame(
            &mut stream,
            &frame,
            Some(b"ignored payload must not become metadata"),
        )
        .await;
    }
    let request = b"echo after control DATA";
    let expected = request
        .iter()
        .map(|byte| byte ^ xor_key)
        .collect::<Vec<_>>();
    let mut new = FrameMetadata::new(11, SessionStatus::New);
    new.option = OPTION_DATA;
    new.target = Some(Destination::from_ip_port(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        target_port,
    ));
    write_frame(&mut stream, &new, Some(request)).await;
    ResponseHeader::decode(&mut stream).await.unwrap();
    let mut unknown_end = false;
    let mut reply = Vec::new();
    while !unknown_end || reply.len() < expected.len() {
        let frame = read_frame(&mut stream).await;
        match frame.session_status {
            SessionStatus::End => {
                assert_eq!(
                    (frame.session_id, frame.option),
                    (44, 0),
                    "unknown Keep receives a normal END"
                );
                unknown_end = true;
            }
            SessionStatus::Keep => {
                assert_eq!((frame.session_id, frame.option), (11, OPTION_DATA));
                reply.extend_from_slice(&read_payload(&mut stream).await);
            }
            status => panic!("unexpected reply after control DATA: {status:?}"),
        }
    }
    assert_eq!(reply, expected);
}

#[tokio::test]
async fn control_payloads_and_unknown_keep_match_go_baseline_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline control DATA interop: XRAY_GO_PEER is not set");
        return;
    };
    let xor_key = b'd';
    let backend = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let user_id = Uuid::new_v4();
    let go_port = pick_port().await;
    let rust_port = pick_port().await;
    let config = |port| {
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": { "clients": [{ "id": user_id.to_string() }], "decryption": "none" }
            }],
            "outbounds": [{ "protocol": "freedom", "settings": {
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
        })
    };
    let mut peer = GoPeer::start(&go_peer, config(go_port), go_port).await;
    let mut env = TestEnvironment::new();
    env.start_node(serde_json::from_value(config(rust_port)).unwrap())
        .await
        .unwrap();
    for (name, port) in [("Go baseline", go_port), ("Rust inbound", rust_port)] {
        eprintln!("checking control DATA against {name}");
        tokio::time::timeout(
            Duration::from_secs(5),
            exercise_control_payloads(port, user_id, backend.port(), xor_key),
        )
        .await
        .expect("peer must preserve frame boundaries after control DATA");
    }
    peer.stop().await;
}

async fn read_child_bytes<S: AsyncRead + Unpin>(stream: &mut S, id: u16, length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < length {
        let frame = read_frame(stream).await;
        assert_eq!(
            (frame.session_id, frame.session_status, frame.option),
            (id, SessionStatus::Keep, OPTION_DATA)
        );
        bytes.extend_from_slice(&read_payload(stream).await);
    }
    assert_eq!(bytes.len(), length);
    bytes
}

async fn exercise_partial_payloads(port: u16, user_id: Uuid, target_port: u16, xor_key: u8) {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    )
    .encode(&mut stream)
    .await
    .unwrap();
    for status in [SessionStatus::New, SessionStatus::Keep] {
        let mut frame = FrameMetadata::new(1, status);
        frame.option = OPTION_DATA;
        if status == SessionStatus::New {
            frame.target = Some(Destination::from_ip_port(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                target_port,
            ));
        }
        let mut wire = Vec::new();
        frame.write_to(&mut wire, false).unwrap();
        wire.extend_from_slice(&10u16.to_be_bytes());
        wire.extend_from_slice(b"first");
        stream.write_all(&wire).await.unwrap();
        if status == SessionStatus::New {
            ResponseHeader::decode(&mut stream).await.unwrap();
        }
        // Deliberately withhold the tail until the peer has forwarded and
        // returned the prefix. Waiting for a whole frame deadlocks this test.
        let prefix = read_child_bytes(&mut stream, 1, 5).await;
        assert_eq!(
            prefix,
            b"first"
                .iter()
                .map(|byte| byte ^ xor_key)
                .collect::<Vec<_>>()
        );
        stream.write_all(b"later").await.unwrap();
        let tail = read_child_bytes(&mut stream, 1, 5).await;
        assert_eq!(
            tail,
            b"later"
                .iter()
                .map(|byte| byte ^ xor_key)
                .collect::<Vec<_>>()
        );
    }
    let mut next = FrameMetadata::new(2, SessionStatus::New);
    next.option = OPTION_DATA;
    next.target = Some(Destination::from_ip_port(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        target_port,
    ));
    write_frame(&mut stream, &next, Some(b"next child")).await;
    assert_eq!(
        read_child_bytes(&mut stream, 2, 10).await,
        b"next child"
            .iter()
            .map(|byte| byte ^ xor_key)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn partial_tcp_payload_forwarding_matches_go_baseline_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline partial DATA interop: XRAY_GO_PEER is not set");
        return;
    };
    let xor_key = b'p';
    let backend = TcpServer::start(None, Some(xor_processor(xor_key)), None)
        .await
        .unwrap();
    let user_id = Uuid::new_v4();
    let go_port = pick_port().await;
    let rust_port = pick_port().await;
    let config = |port| {
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": { "clients": [{ "id": user_id.to_string() }], "decryption": "none" }
            }],
            "outbounds": [{ "protocol": "freedom", "settings": {
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
        })
    };
    let mut peer = GoPeer::start(&go_peer, config(go_port), go_port).await;
    let mut env = TestEnvironment::new();
    env.start_node(serde_json::from_value(config(rust_port)).unwrap())
        .await
        .unwrap();
    for (name, port) in [("Go baseline", go_port), ("Rust inbound", rust_port)] {
        eprintln!("checking partial TCP DATA against {name}");
        tokio::time::timeout(
            Duration::from_secs(5),
            exercise_partial_payloads(port, user_id, backend.port(), xor_key),
        )
        .await
        .expect("peer must forward TCP prefixes before the frame tail arrives");
    }
    peer.stop().await;
}

async fn exercise_peer_end_and_replacement(port: u16, user_id: Uuid) {
    let backend = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let target_port = backend.local_addr().unwrap().port();
    let replacement = TcpServer::start(None, Some(xor_processor(b'r')), None)
        .await
        .unwrap();
    let (closed_tx, mut closed_rx) = tokio::sync::mpsc::channel(4);
    let backend_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accept = backend.accept() => {
                    let (mut stream, _) = accept.unwrap();
                    let closed = closed_tx.clone();
                    tasks.spawn(async move {
                        let mut bytes = [0; 4096];
                        loop {
                            match stream.read(&mut bytes).await {
                                Ok(0) | Err(_) => break,
                                Ok(length) => { stream.write_all(&bytes[..length]).await.unwrap(); }
                            }
                        }
                        let _ = closed.send(()).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    // Ensure the observer is torn down even when an assertion fails.
    struct Abort(tokio::task::JoinHandle<()>);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _observer = Abort(backend_task);
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    )
    .encode(&mut stream)
    .await
    .unwrap();
    let target =
        |port| Destination::from_ip_port(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
    let mut first = FrameMetadata::new(7, SessionStatus::New);
    first.option = OPTION_DATA;
    first.target = Some(target(target_port));
    write_frame(&mut stream, &first, Some(b"before peer End")).await;
    ResponseHeader::decode(&mut stream).await.unwrap();
    assert_eq!(
        read_child_bytes(&mut stream, 7, 15).await,
        b"before peer End"
    );
    let mut end = FrameMetadata::new(7, SessionStatus::End);
    end.option = OPTION_DATA;
    write_frame(&mut stream, &end, Some(b"discarded terminal DATA")).await;
    tokio::time::timeout(Duration::from_secs(3), closed_rx.recv())
        .await
        .unwrap()
        .expect("peer End must close the old backend");
    first.session_id = 8;
    write_frame(&mut stream, &first, Some(b"old ID route")).await;
    assert_eq!(read_child_bytes(&mut stream, 8, 12).await, b"old ID route");
    first.target = Some(target(replacement.port()));
    write_frame(&mut stream, &first, Some(b"new ID route")).await;
    assert_eq!(
        read_child_bytes(&mut stream, 8, 12).await,
        b"new ID route"
            .iter()
            .map(|byte| byte ^ b'r')
            .collect::<Vec<_>>()
    );
    tokio::time::timeout(Duration::from_secs(3), closed_rx.recv())
        .await
        .unwrap()
        .expect("replacement must close the old backend");
    let mut keep = FrameMetadata::new(8, SessionStatus::Keep);
    keep.option = OPTION_DATA;
    write_frame(&mut stream, &keep, Some(b"after old closure")).await;
    assert_eq!(
        read_child_bytes(&mut stream, 8, 17).await,
        b"after old closure"
            .iter()
            .map(|byte| byte ^ b'r')
            .collect::<Vec<_>>()
    );
    write_frame(
        &mut stream,
        &FrameMetadata::new(8, SessionStatus::End),
        None,
    )
    .await;
    first.session_id = 9;
    write_frame(&mut stream, &first, Some(b"carrier still usable")).await;
    assert_eq!(
        read_child_bytes(&mut stream, 9, 20).await,
        b"carrier still usable"
            .iter()
            .map(|byte| byte ^ b'r')
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn peer_end_and_reused_id_match_go_baseline_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline session lifecycle: XRAY_GO_PEER is not set");
        return;
    };
    let user_id = Uuid::new_v4();
    let go_port = pick_port().await;
    let rust_port = pick_port().await;
    let config = |port| {
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{ "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": { "clients": [{ "id": user_id.to_string() }], "decryption": "none" }
            }],
            "outbounds": [{ "protocol": "freedom", "settings": {
                "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }]
            } }]
        })
    };
    let mut peer = GoPeer::start(&go_peer, config(go_port), go_port).await;
    let mut env = TestEnvironment::new();
    env.start_node(serde_json::from_value(config(rust_port)).unwrap())
        .await
        .unwrap();
    for (name, port) in [("Go baseline", go_port), ("Rust inbound", rust_port)] {
        eprintln!("checking peer End and reused ID against {name}");
        tokio::time::timeout(
            Duration::from_secs(8),
            exercise_peer_end_and_replacement(port, user_id),
        )
        .await
        .expect("peer End/replacement lifecycle must complete");
    }
    peer.stop().await;
}

async fn exercise_route_and_backend_failure(
    port: u16,
    user_id: Uuid,
    backend_port: u16,
    refused_port: u16,
) {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    )
    .encode(&mut stream)
    .await
    .unwrap();
    let mut good = FrameMetadata::new(1, SessionStatus::New);
    good.option = OPTION_DATA;
    good.target = Some(Destination::tcp(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        backend_port,
    ));
    write_frame(&mut stream, &good, Some(b"healthy before failure")).await;
    ResponseHeader::decode(&mut stream).await.unwrap();
    let expected = |bytes: &[u8]| bytes.iter().map(|byte| byte ^ b'f').collect::<Vec<_>>();
    assert_eq!(
        read_child_bytes(&mut stream, 1, 22).await,
        expected(b"healthy before failure")
    );
    for (id, target, option) in [
        (
            2,
            Destination::tcp(Address::Domain("missing-route.invalid".into()), 80),
            0,
        ),
        (
            3,
            Destination::tcp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), refused_port),
            super::frame::OPTION_ERROR,
        ),
    ] {
        let mut failed = FrameMetadata::new(id, SessionStatus::New);
        failed.option = OPTION_DATA;
        failed.target = Some(target);
        // Completion must reach the peer before it releases the input frame
        // tail. The failed child must not block a later sibling exchange.
        let mut wire = Vec::new();
        failed.write_to(&mut wire, false).unwrap();
        wire.extend_from_slice(&100u16.to_be_bytes());
        wire.push(b'a');
        stream.write_all(&wire).await.unwrap();
        let end = read_frame(&mut stream).await;
        assert_eq!(
            (end.session_id, end.session_status, end.option),
            (id, SessionStatus::End, option)
        );
        stream.write_all(&[0x55; 99]).await.unwrap();
        let mut keep = FrameMetadata::new(1, SessionStatus::Keep);
        keep.option = OPTION_DATA;
        write_frame(&mut stream, &keep, Some(b"sibling after failure")).await;
        assert_eq!(
            read_child_bytes(&mut stream, 1, 21).await,
            expected(b"sibling after failure")
        );
    }
    good.session_id = 4;
    write_frame(&mut stream, &good, Some(b"new child after failure")).await;
    assert_eq!(
        read_child_bytes(&mut stream, 4, 23).await,
        expected(b"new child after failure")
    );
}

#[tokio::test]
async fn missing_route_and_backend_failure_match_go_without_closing_siblings_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline route/backend failure: XRAY_GO_PEER is not set");
        return;
    };
    let backend = TcpServer::start(None, Some(xor_processor(b'f')), None)
        .await
        .unwrap();
    // Bind a TCP socket without listening: its port is reserved, and connects
    // receive refusal without a race with another ephemeral listener.
    let refused = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    refused
        .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let refused_port = refused.local_addr().unwrap().as_socket().unwrap().port();
    let user_id = Uuid::new_v4();
    let go_port = pick_port().await;
    let rust_port = pick_port().await;
    let config = |port| {
        serde_json::json!({
            "log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"clients": [{"id": user_id.to_string()}], "decryption": "none"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {
                "firewall": [{"action": "allow", "ip": ["127.0.0.0/8", "::1/128"]}]}}],
            "routing": {"rules": [{"type": "field", "domain": ["full:missing-route.invalid"], "outboundTag": "absent-handler"}]}
        })
    };
    let mut peer = GoPeer::start(&go_peer, config(go_port), go_port).await;
    let mut env = TestEnvironment::new();
    env.start_node(serde_json::from_value(config(rust_port)).unwrap())
        .await
        .unwrap();
    for (name, port) in [("Go baseline", go_port), ("Rust inbound", rust_port)] {
        eprintln!("checking route/backend failure against {name}");
        tokio::time::timeout(
            Duration::from_secs(12),
            exercise_route_and_backend_failure(port, user_id, backend.port(), refused_port),
        )
        .await
        .expect("route/backend failure must preserve the carrier and healthy sibling");
    }
    peer.stop().await;
}

async fn exercise_backend_response_shutdown(port: u16, user_id: Uuid, reset: bool) {
    let backend = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let backend_task = tokio::spawn(async move {
        let (mut stream, _) = backend.accept().await.unwrap();
        let mut first = [0; 1];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(first, [b'a']);
        if reset {
            socket2::SockRef::from(&stream)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(stream);
            let _ = ended_tx.send(());
            return;
        }
        stream.write_all(b"backend final response").await.unwrap();
        stream.shutdown().await.unwrap();
        // Keep reading to expose a downlink EOF while the uplink remains open.
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert!(
            rest.is_empty(),
            "the withheld input tail belongs to a closed child"
        );
        let _ = ended_tx.send(());
    });
    struct Abort(tokio::task::JoinHandle<()>);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _backend = Abort(backend_task);
    let echo = TcpServer::start(None, Some(xor_processor(b'h')), None)
        .await
        .unwrap();
    let mut physical = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    RequestHeader::new(
        user_id,
        RequestCommand::Mux,
        Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
    )
    .encode(&mut physical)
    .await
    .unwrap();
    let mut first = FrameMetadata::new(7, SessionStatus::New);
    first.option = OPTION_DATA;
    first.target = Some(Destination::tcp(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        backend_port,
    ));
    let mut wire = Vec::new();
    first.write_to(&mut wire, false).unwrap();
    wire.extend_from_slice(&100u16.to_be_bytes());
    wire.push(b'a');
    physical.write_all(&wire).await.unwrap();
    ResponseHeader::decode(&mut physical).await.unwrap();
    if !reset {
        assert_eq!(
            read_child_bytes(&mut physical, 7, 22).await,
            b"backend final response"
        );
    }
    let end = read_frame(&mut physical).await;
    assert_eq!(
        (end.session_id, end.session_status, end.option),
        (
            7,
            SessionStatus::End,
            if reset { super::frame::OPTION_ERROR } else { 0 }
        )
    );
    ended_rx
        .await
        .expect("local response completion must close the backend without the missing input tail");
    physical.write_all(&[0x55; 99]).await.unwrap();
    first.target.as_mut().unwrap().port = echo.port();
    write_frame(&mut physical, &first, Some(b"reused after EOF")).await;
    assert_eq!(
        read_child_bytes(&mut physical, 7, 16).await,
        b"reused after EOF"
            .iter()
            .map(|byte| byte ^ b'h')
            .collect::<Vec<_>>()
    );
    let mut keep = FrameMetadata::new(7, SessionStatus::Keep);
    keep.option = OPTION_DATA;
    write_frame(&mut physical, &keep, Some(b"carrier after EOF")).await;
    assert_eq!(
        read_child_bytes(&mut physical, 7, 17).await,
        b"carrier after EOF"
            .iter()
            .map(|byte| byte ^ b'h')
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn backend_response_shutdown_matches_go_before_the_input_tail_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline response shutdown: XRAY_GO_PEER is not set");
        return;
    };
    let user_id = Uuid::new_v4();
    let go_port = pick_port().await;
    let rust_port = pick_port().await;
    let config = |port| {
        serde_json::json!({
            "log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"clients": [{"id": user_id.to_string()}], "decryption": "none"}}],
            "outbounds": [{"protocol": "freedom", "settings": {
                "firewall": [{"action": "allow", "ip": ["127.0.0.0/8", "::1/128"]}]}}]
        })
    };
    let mut peer = GoPeer::start(&go_peer, config(go_port), go_port).await;
    let mut env = TestEnvironment::new();
    env.start_node(serde_json::from_value(config(rust_port)).unwrap())
        .await
        .unwrap();
    for (name, port) in [("Go baseline", go_port), ("Rust inbound", rust_port)] {
        for reset in [false, true] {
            eprintln!("checking backend response shutdown against {name}, reset={reset}");
            tokio::time::timeout(
                Duration::from_secs(4),
                exercise_backend_response_shutdown(port, user_id, reset),
            )
            .await
            .expect("response End must arrive before the sender releases the input tail");
        }
    }
    peer.stop().await;
}

async fn start_udp_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..length], peer).await;
        }
    });
    (port, task)
}

/// Rust XUDP client (configured xudpConcurrency) against the Go baseline
/// server: two packets on one carrier, per-packet destination preserved.
#[tokio::test]
async fn configured_rust_xudp_outbound_interoperates_with_go_baseline_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline XUDP interop: XRAY_GO_PEER is not set");
        return;
    };
    let (echo_port, echo_task) = start_udp_echo().await;
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let mut peer = GoPeer::start(
        &go_peer,
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": inbound_port, "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_id.to_string() }],
                    "decryption": "none"
                }
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
            }]
        }),
        inbound_port,
    )
    .await;
    let relay = CarrierRelay::start(inbound_port).await;
    let outbound_config: Config = serde_json::from_value(serde_json::json!({
        "outbounds": [{
            "tag": "configured-vless-xudp-go-peer",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1", "port": relay.port,
                    "users": [{ "id": user_id.to_string(), "encryption": "none" }]
                }],
                "multiplex": { "concurrency": 0, "xudpConcurrency": 2, "xudpProxyUDP443": "allow" }
            }
        }]
    }))
    .unwrap();
    let built = outbound_config.build().unwrap();
    let client = built
        .outbounds
        .get("configured-vless-xudp-go-peer")
        .unwrap();
    let target = Destination::udp(
        crate::common::net::Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        echo_port,
    );
    let mut session =
        SessionContext::new("xudp-go-peer", target.clone()).with_inbound_name("socks");
    session.source = Some("127.0.0.1:40000".parse().unwrap());
    let child = tokio::time::timeout(Duration::from_secs(5), client.connect_packet(&session))
        .await
        .unwrap()
        .unwrap();
    child.send(b"rust-xudp-one").await.unwrap();
    let (payload, source) = tokio::time::timeout(Duration::from_secs(5), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"rust-xudp-one");
    assert_eq!(source, target);
    child.send_to(b"rust-xudp-two", &target).await.unwrap();
    let (payload, _) = tokio::time::timeout(Duration::from_secs(5), child.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"rust-xudp-two");
    assert_eq!(relay.connections(), 1, "XUDP packets share one carrier");
    child.close();
    client.close().await.unwrap();
    peer.stop().await;
    echo_task.abort();
}

/// Go XUDP client (socks UDP associate -> vless multiplex xudp) against the
/// Rust inbound: association dispatch and response framing on our server.
#[tokio::test]
async fn go_xudp_outbound_interoperates_with_rust_inbound_when_enabled() {
    let Some(go_peer) = std::env::var_os("XRAY_GO_PEER") else {
        eprintln!("skipping Go baseline XUDP interop: XRAY_GO_PEER is not set");
        return;
    };
    let (echo_port, echo_task) = start_udp_echo().await;
    let user_id = Uuid::new_v4();
    let inbound_port = pick_port().await;
    let socks_port = pick_port().await;
    let mut env = TestEnvironment::new();
    let config: Config = serde_json::from_value(serde_json::json!({
        "inbounds": [{
            "listen": "127.0.0.1", "port": inbound_port, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": user_id.to_string() }] }
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "firewall": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] }
        }]
    }))
    .unwrap();
    env.start_node(config).await.unwrap();
    let relay = CarrierRelay::start(inbound_port).await;
    let mut peer = GoPeer::start(
        &go_peer,
        serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true }
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1", "port": relay.port,
                        "users": [{ "id": user_id.to_string(), "encryption": "none" }]
                    }],
                    "multiplex": { "concurrency": 0, "xudpConcurrency": 2, "xudpProxyUDP443": "allow" }
                }
            }]
        }),
        socks_port,
    )
    .await;

    // SOCKS5 UDP associate.
    let mut control = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "UDP associate must succeed");
    let relay_addr = std::net::SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for payload in [b"go-xudp-one".as_slice(), b"go-xudp-two".as_slice()] {
        let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1];
        datagram.extend_from_slice(&echo_port.to_be_bytes());
        datagram.extend_from_slice(payload);
        udp.send_to(&datagram, relay_addr).await.unwrap();
        let mut buffer = vec![0u8; 65535];
        let (length, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(length > 10);
        assert_eq!(&buffer[10..length], payload);
    }
    assert_eq!(relay.connections(), 1, "Go XUDP shares one carrier");
    peer.stop().await;
    echo_task.abort();
}
