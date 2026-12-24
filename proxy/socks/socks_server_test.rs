use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};

struct Task(Option<JoinHandle<()>>);
impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
impl Task {
    async fn wait(mut self) {
        if let Some(task) = self.0.take() {
            task.await.unwrap();
        }
    }
}

fn dispatcher(
    blocked_port: u16,
) -> (
    Arc<crate::app::dispatcher::DefaultDispatcher>,
    Arc<crate::features::stats::DefaultStatsManager>,
) {
    let config = serde_json::json!({
        "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
        "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
        "routing":{"rules":[{"type":"field","port":blocked_port.to_string(),"network":"udp","outboundTag":"blocked"}]}
    });
    let built = crate::infra::conf::xray::ConfigLoader::load_from_json_value(config)
        .unwrap()
        .build()
        .unwrap();
    let stats = Arc::new(crate::features::stats::DefaultStatsManager::new());
    (
        Arc::new(
            crate::app::dispatcher::DefaultDispatcher::new(built.outbounds, Arc::new(built.router))
                .with_default_outbound(built.default_outbound_tag.unwrap())
                .with_policy(built.policy_manager)
                .with_stats(stats.clone()),
        ),
        stats,
    )
}

async fn start(
    settings: Settings,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
) -> (SocketAddr, Arc<Server>, Task) {
    let server = Arc::new(Server::with_settings("socks-in", settings).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let active = server.clone();
    let task = Task(Some(tokio::spawn(async move {
        if let Ok((stream, remote)) = listener.accept().await {
            let _ = active
                .serve_connection(Box::pin(stream), remote, dispatcher)
                .await;
        }
    })));
    (address, server, task)
}

async fn udp_associate(
    address: SocketAddr,
    username: Option<&str>,
    password: Option<&str>,
) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut control = TcpStream::connect(address).await.unwrap();
    let auth = username.is_some();
    if auth {
        control
            .write_all(&[5, 2, AUTH_NO_AUTH, AUTH_PASSWORD])
            .await
            .unwrap();
    } else {
        control.write_all(&[5, 1, AUTH_NO_AUTH]).await.unwrap();
    }
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, if auth { AUTH_PASSWORD } else { AUTH_NO_AUTH }]);
    if let Some(user) = username {
        let user = user.as_bytes();
        let pass = password.unwrap().as_bytes();
        control.write_all(&[1, user.len() as u8]).await.unwrap();
        control.write_all(user).await.unwrap();
        control.write_all(&[pass.len() as u8]).await.unwrap();
        control.write_all(pass).await.unwrap();
        let mut auth_reply = [0; 2];
        control.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [1, 0]);
    }
    control
        .write_all(&[5, CMD_UDP_ASSOCIATE, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut header = [0; 4];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..3], &[5, STATUS_SUCCESS, 0]);
    let proxy = match header[3] {
        1 => {
            let mut bytes = [0; 6];
            control.read_exact(&mut bytes).await.unwrap();
            SocketAddr::new(
                std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into(),
                u16::from_be_bytes([bytes[4], bytes[5]]),
            )
        }
        4 => {
            let mut bytes = [0; 18];
            control.read_exact(&mut bytes).await.unwrap();
            SocketAddr::new(
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap()).into(),
                u16::from_be_bytes([bytes[16], bytes[17]]),
            )
        }
        atyp => panic!("unexpected SOCKS reply address type: {atyp}"),
    };
    let udp = UdpSocket::bind(if proxy.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    })
    .await
    .unwrap();
    let _ = socket2::SockRef::from(&udp).set_recv_buffer_size(1024 * 1024);
    udp.connect(proxy).await.unwrap();
    (control, udp, proxy)
}

async fn echo_udp(bind: &str) -> (SocketAddr, Task) {
    let socket = UdpSocket::bind(bind).await.unwrap();
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(1024 * 1024);
    let address = socket.local_addr().unwrap();
    (
        address,
        Task(Some(tokio::spawn(async move {
            let mut bytes = vec![0; 65535];
            while let Ok((size, source)) = socket.recv_from(&mut bytes).await {
                let _ = socket.send_to(&bytes[..size], source).await;
            }
        }))),
    )
}

async fn echo_tcp() -> (SocketAddr, Task) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (address, Task(Some(task)))
}

async fn send_packet(
    client: &UdpSocket,
    _proxy: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> Vec<u8> {
    let destination = Destination::udp(Address::ip(target.ip()), target.port());
    // Send raw client frames even when a reply of this size would overflow Xray's buffer.
    let mut request = SocksProtocol::encode_udp_packet(&destination, &[]).unwrap();
    request.extend_from_slice(payload);
    client.send(&request).await.unwrap();
    let mut response = vec![0; 65535];
    let size = tokio::time::timeout(Duration::from_secs(15), client.recv(&mut response))
        .await
        .unwrap()
        .unwrap();
    let (source, payload) = SocksProtocol::decode_udp_packet(&response[..size]).unwrap();
    assert_eq!(source, destination);
    payload
}

#[tokio::test]
async fn udp_associate_routes_packets_locks_client_endpoint_and_closes_with_tcp() {
    let (target, _echo) = echo_udp("127.0.0.1:0").await;
    let (blocked_target, _blocked_echo) = echo_udp("127.0.0.1:0").await;
    let (dispatcher, stats) = dispatcher(blocked_target.port());
    let settings: Settings =
        serde_json::from_value(serde_json::json!({"auth":"noauth","udp":true,"ip":"127.0.0.1"}))
            .unwrap();
    let (address, server, _listener) = start(settings, dispatcher).await;
    let (control, udp, relay) = udp_associate(address, None, None).await;
    let large = vec![0x5a; 9000];
    assert_eq!(
        send_packet(&udp, relay, target, &large).await,
        &large[..8182]
    );
    let header = SocksProtocol::encode_udp_packet(
        &Destination::udp(Address::ip(target.ip()), target.port()),
        b"",
    )
    .unwrap();
    udp.send(&header).await.unwrap();
    assert_eq!(send_packet(&udp, relay, target, b"next").await, b"next");
    // The first packet selected freedom for the association. Packet metadata
    // can change destinations without evaluating the route for the new port.
    assert_eq!(
        send_packet(&udp, relay, blocked_target, b"same route").await,
        b"same route"
    );
    let mut response = [0; 256];
    let counters = stats.all_counters();
    assert!(counters.iter().any(
        |(name, counter)| name == "outbound>>>direct>>>traffic>>>uplink"
            && counter.value() == 8182 + 4 + 10
    ));
    // A second local socket uses a different source port and is rejected after endpoint pinning.
    let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    spoof
        .send_to(
            &SocksProtocol::encode_udp_packet(
                &Destination::udp(Address::ip(target.ip()), target.port()),
                b"spoof",
            )
            .unwrap(),
            relay,
        )
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), spoof.recv_from(&mut response))
            .await
            .is_err()
    );
    drop(control);
    _listener.wait().await;
    let _ = udp
        .send(
            &SocksProtocol::encode_udp_packet(
                &Destination::udp(Address::ip(target.ip()), target.port()),
                b"after control close",
            )
            .unwrap(),
        )
        .await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_millis(100), udp.recv(&mut response)).await,
        Err(_) | Ok(Err(_))
    ));
    drop(server);
}

#[tokio::test]
async fn udp_associate_authenticates_accounts_and_password_settings_build_from_xray_shape() {
    let (target, _echo) = echo_udp("127.0.0.1:0").await;
    let (dispatcher, _) = dispatcher(0);
    let settings: Settings = serde_json::from_value(serde_json::json!({"auth":"password","accounts":[{"user":"alice","pass":"secret"}],"userLevel":4,"udp":true,"ip":"127.0.0.1"})).unwrap();
    assert_eq!(
        settings.accounts.get("alice").map(String::as_str),
        Some("secret")
    );
    assert!(
        Server::with_settings(
            "password-without-accounts",
            serde_json::from_value(serde_json::json!({"auth":"password"})).unwrap()
        )
        .is_ok()
    );
    assert!(
        Server::with_settings(
            "unknown-auth-falls-back-to-noauth",
            serde_json::from_value(serde_json::json!({"auth":"gssapi"})).unwrap()
        )
        .is_ok()
    );
    let noauth_accounts: Settings = serde_json::from_value(serde_json::json!({
        "auth":"noauth", "accounts":[{"user":"alice","pass":"secret"}]
    }))
    .unwrap();
    assert!(!noauth_accounts.password_required());
    let account_precedence: Settings = serde_json::from_value(serde_json::json!({
        "auth":"password", "accounts":[{"user":"alice","pass":"secret"}], "users":[{"user":"ignored","pass":"ignored"}]
    })).unwrap();
    assert_eq!(account_precedence.accounts.len(), 1);
    assert!(account_precedence.accounts.contains_key("alice"));
    let (address, _server, _listener) = start(settings, dispatcher).await;
    let (control, udp, relay) = udp_associate(address, Some("alice"), Some("secret")).await;
    assert_eq!(
        send_packet(&udp, relay, target, b"authenticated").await,
        b"authenticated"
    );
    drop(control);
}

#[tokio::test]
async fn socks4_and_socks4a_match_xray_handshake_and_domain_rules() {
    use crate::common::net::Address;

    let server = Server::with_settings("socks4", Settings::default()).unwrap();
    let remote = "127.0.0.1:12345".parse().unwrap();
    let target = "legacy.test";
    let port = 443u16;
    let request = [
        vec![4, CMD_TCP_CONNECT],
        port.to_be_bytes().to_vec(),
        vec![0, 0, 0, 1],
        b"user".to_vec(),
        vec![0],
        target.as_bytes().to_vec(),
        vec![0],
    ]
    .concat();
    let (mut client, peer) = tokio::io::duplex(512);
    client.write_all(&request).await.unwrap();
    let result = server
        .handle_connection(Box::pin(peer), remote)
        .await
        .unwrap();
    assert_eq!(
        result.session.destination.address,
        Address::Domain(target.into())
    );
    assert_eq!(result.session.destination.port, port);
    let mut response = [0; 8];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, SOCKS4_GRANTED, 0, 0, 0, 0, 0, 0]);

    let (dispatcher, _) = dispatcher(0);
    let (target, _echo) = echo_tcp().await;
    let (address, server, listener) = start(Settings::default(), dispatcher).await;
    let mut control = TcpStream::connect(address).await.unwrap();
    let request = [
        vec![4, CMD_TCP_CONNECT],
        target.port().to_be_bytes().to_vec(),
        [127, 0, 0, 1].to_vec(),
        vec![0],
    ]
    .concat();
    control.write_all(&request).await.unwrap();
    control.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, SOCKS4_GRANTED, 0, 0, 0, 0, 0, 0]);
    control.write_all(b"hello").await.unwrap();
    let mut reply = [0; 5];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello");
    drop(control);
    listener.wait().await;
    drop(server);
}

#[tokio::test]
async fn socks4_rejects_password_authentication_and_non_connect_commands() {
    let (dispatch, _) = dispatcher(0);
    let settings: Settings = serde_json::from_value(serde_json::json!({
        "auth":"password", "accounts":{"alice":"secret"}
    }))
    .unwrap();
    let server = Server::with_settings("socks4-auth", settings).unwrap();
    let (mut client, peer) = tokio::io::duplex(64);
    let task = tokio::spawn(async move {
        server
            .serve_connection(Box::pin(peer), "127.0.0.1:1234".parse().unwrap(), dispatch)
            .await
    });
    client
        .write_all(&[VERSION_4, CMD_TCP_CONNECT])
        .await
        .unwrap();
    let mut response = [0; 8];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, SOCKS4_REJECTED, 0, 0, 0, 0, 0, 0]);
    assert!(task.await.unwrap().is_err());

    let (dispatch, _) = dispatcher(0);
    let server = Server::with_settings("socks4-bind", Settings::default()).unwrap();
    let (mut client, peer) = tokio::io::duplex(64);
    let task = tokio::spawn(async move {
        server
            .serve_connection(Box::pin(peer), "127.0.0.1:1234".parse().unwrap(), dispatch)
            .await
    });
    client
        .write_all(&[VERSION_4, 2, 0, 80, 127, 0, 0, 1, 0])
        .await
        .unwrap();
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, SOCKS4_REJECTED, 0, 0, 0, 0, 0, 0]);
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn socks5_replies_with_command_and_address_type_errors() {
    let (dispatcher, _) = dispatcher(0);
    for (request, expected_status, settings) in [
        (
            vec![5, 2, 0],
            Some(STATUS_COMMAND_NOT_SUPPORTED),
            serde_json::json!({"auth":"noauth","udp":true}),
        ),
        (
            vec![5, CMD_TCP_CONNECT, 0, 9],
            None,
            serde_json::json!({"auth":"noauth","udp":false}),
        ),
        (
            vec![5, CMD_UDP_ASSOCIATE, 0],
            Some(STATUS_COMMAND_NOT_SUPPORTED),
            serde_json::json!({"auth":"noauth","udp":false}),
        ),
        (
            vec![5, 0x7f, 0],
            Some(STATUS_COMMAND_NOT_SUPPORTED),
            serde_json::json!({"auth":"noauth","udp":false}),
        ),
    ] {
        let settings: Settings = serde_json::from_value(settings).unwrap();
        let (address, _server, listener) = start(settings, dispatcher.clone()).await;
        let mut control = TcpStream::connect(address).await.unwrap();
        control.write_all(&[5, 1, AUTH_NO_AUTH]).await.unwrap();
        let mut method = [0; 2];
        control.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, AUTH_NO_AUTH]);
        control.write_all(&request).await.unwrap();
        if let Some(expected_status) = expected_status {
            let mut reply = [0; 4];
            control.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], expected_status);
            assert_eq!(reply[3], 1);
            let mut address_and_port = [0; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
        } else {
            let mut reply = Vec::new();
            control.read_to_end(&mut reply).await.unwrap();
            assert!(reply.is_empty());
        }
        drop(control);
        listener.wait().await;
    }
}

#[tokio::test]
async fn socks5_tor_resolve_commands_follow_xray_tcp_connect_path() {
    let remote = "127.0.0.1:12345".parse().unwrap();
    for command in [CMD_TOR_RESOLVE, CMD_TOR_RESOLVE_PTR] {
        let server = Server::with_settings("socks-tor", Settings::default()).unwrap();
        let (mut client, peer) = tokio::io::duplex(128);
        client
            .write_all(&[
                1,
                AUTH_NO_AUTH,
                VERSION_5,
                command,
                0,
                1,
                127,
                0,
                0,
                1,
                0x23,
                0x28,
            ])
            .await
            .unwrap();
        let mut stream: crate::common::net::BoxStream = Box::pin(peer);
        let request = server
            .read_request(&mut stream, VERSION_5, remote)
            .await
            .unwrap();
        assert_eq!(
            request.destination.network,
            crate::common::net::Network::Tcp
        );
        assert_eq!(request.destination.port, 9000);
        assert_eq!(request.destination.address.to_string(), "127.0.0.1");
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [VERSION_5, AUTH_NO_AUTH]);
    }
}

#[test]
fn socks5_domain_addresses_match_go_parser_cases() {
    use crate::common::net::Address;

    assert_eq!(
        parse_socks_domain(b"example.com").unwrap(),
        Address::Domain("example.com".into())
    );
    assert_eq!(
        parse_socks_domain(b"_service._tcp").unwrap(),
        Address::Domain("_service._tcp".into())
    );
    assert_eq!(
        parse_socks_domain(b"8.8.8.8").unwrap(),
        Address::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8))
    );
    assert_eq!(
        parse_socks_domain(b"[2001:db8::1]").unwrap(),
        Address::Ipv6("2001:db8::1".parse().unwrap())
    );
    assert_eq!(
        parse_socks_domain(b"[::ffff:127.0.0.1]").unwrap(),
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST)
    );
    for invalid in [&b"bad@name"[..], b"non-ascii-\xff"] {
        assert!(parse_socks_domain(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn socks5_empty_domain_is_rejected_without_panicking() {
    assert!(parse_socks_domain(b"").is_err());
}

#[tokio::test]
async fn socks5_ignores_request_version_and_reserved_octet_like_xray() {
    use crate::common::net::Address;

    let server = Server::with_settings("socks5", Settings::default()).unwrap();
    let remote = "127.0.0.1:12345".parse().unwrap();
    let (mut client, peer) = tokio::io::duplex(512);
    client
        .write_all(&[
            VERSION_5,
            1,
            AUTH_NO_AUTH,
            VERSION_4,
            CMD_TCP_CONNECT,
            0xfe,
            1,
            127,
            0,
            0,
            1,
            0,
            80,
        ])
        .await
        .unwrap();

    let result = server
        .handle_connection(Box::pin(peer), remote)
        .await
        .unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [VERSION_5, AUTH_NO_AUTH]);
    assert_eq!(
        result.session.destination.address,
        Address::ipv4("127.0.0.1".parse().unwrap())
    );
    assert_eq!(result.session.destination.port, 80);
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn udp_packet_codec_matches_rfc1928_ipv4_ipv6_domain_and_rejects_fragments() {
    for destination in [
        Destination::udp(Address::Ipv4("192.0.2.1".parse().unwrap()), 53),
        Destination::udp(Address::Ipv6("2001:db8::1".parse().unwrap()), 443),
        Destination::udp(Address::Domain("dns.example".into()), 53),
    ] {
        let bytes = SocksProtocol::encode_udp_packet(&destination, b"body").unwrap();
        assert_eq!(
            SocksProtocol::decode_udp_packet(&bytes).unwrap(),
            (destination, b"body".to_vec())
        );
    }
    for packet in [
        &b"\0\0\0\x03\x09127.0.0.1\0\x35body"[..],
        &b"\0\0\0\x04\0\0\0\0\0\0\0\0\0\0\xff\xff\x7f\0\0\x01\0\x35body"[..],
    ] {
        let (target, body) = SocksProtocol::decode_udp_packet(packet).unwrap();
        assert_eq!(
            target,
            Destination::udp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 53)
        );
        assert_eq!(body, b"body");
    }
    assert!(SocksProtocol::decode_udp_packet(b"\0\0\0\x03\x03a/b\0\x35").is_err());
    assert!(SocksProtocol::decode_udp_packet(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_err());
    let (destination, body) =
        SocksProtocol::decode_udp_packet(&[1, 2, 0, 1, 127, 0, 0, 1, 0, 53, 7]).unwrap();
    assert_eq!(body, [7]);
    assert!(
        SocksProtocol::encode_udp_packet(&destination, &[0; 8183])
            .unwrap()
            .is_empty()
    );
    assert!(SocksProtocol::decode_udp_packet(&[0, 0, 0, 9]).is_err());
}
