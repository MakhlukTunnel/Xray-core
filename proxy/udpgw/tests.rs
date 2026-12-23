use super::{
    client,
    codec::{self, Frame},
    server,
};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[test]
fn roundtrips_ipv4_ipv6_dns_rebind_and_keepalive_frames() {
    let cases = [
        Frame {
            flags: 0,
            id: 7,
            remote: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
            payload: b"hello".to_vec(),
        },
        Frame {
            flags: codec::IPV6 | codec::DNS | codec::REBIND,
            id: 65535,
            remote: SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53),
            payload: vec![0; 1200],
        },
        Frame {
            flags: codec::KEEPALIVE,
            id: 12,
            remote: SocketAddr::from(([0, 0, 0, 0], 0)),
            payload: Vec::new(),
        },
    ];
    for expected in cases {
        let encoded = expected.encode().unwrap();
        assert_eq!(
            u16::from_le_bytes([encoded[0], encoded[1]]) as usize,
            encoded.len() - 2
        );
        assert_eq!(Frame::decode(&encoded[2..]).unwrap(), expected);
    }
}

#[test]
fn client_and_server_helpers_preserve_wire_contract() {
    let remote = SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 53);
    let encoded = client::encode_datagram(42, remote, b"dns", true).unwrap();
    let decoded = server::decode_client_frame(&encoded[2..]).unwrap();
    assert_eq!(decoded.id, 42);
    assert_eq!(decoded.remote, remote);
    assert_eq!(
        decoded.flags & (codec::DNS | codec::REBIND),
        codec::DNS | codec::REBIND
    );
    let reply = server::encode_reply(decoded.id, decoded.remote, b"reply").unwrap();
    assert_eq!(
        client::decode_datagram(&reply[2..]).unwrap().payload,
        b"reply"
    );
}

#[tokio::test]
async fn reads_length_prefixed_frames_and_rejects_truncation() {
    let expected = Frame {
        flags: 0,
        id: 1,
        remote: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9),
        payload: b"x".to_vec(),
    };
    let encoded = expected.encode().unwrap();
    let mut input = encoded.as_slice();
    assert_eq!(Frame::read(&mut input).await.unwrap(), expected);
    let mut truncated = &encoded[..encoded.len() - 1];
    assert!(Frame::read(&mut truncated).await.is_err());
}

#[test]
fn rejects_length_overflow_family_mismatch_and_truncated_addresses() {
    let remote = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    assert!(
        Frame {
            flags: codec::IPV6,
            id: 1,
            remote,
            payload: vec![]
        }
        .encode()
        .is_err()
    );
    assert!(
        Frame {
            flags: 0,
            id: 1,
            remote,
            payload: vec![0; codec::MAX_FRAME]
        }
        .encode()
        .is_err()
    );
    assert!(Frame::decode(&[0, 0, 0]).is_err());
    assert!(Frame::decode(&[codec::IPV6, 0, 1, 0, 0]).is_err());
}

#[test]
fn matches_independent_little_endian_wire_fixtures() {
    // length=12 LE, flags DNS|REBIND, id=0x1234 LE, address octets, port=53 BE.
    let bytes = crate::common::hex::decode("0c00063412080804040035646e73").unwrap();
    let frame = Frame::decode(&bytes[2..]).unwrap();
    assert_eq!(frame.id, 0x1234);
    assert_eq!(frame.remote, "8.8.4.4:53".parse::<SocketAddr>().unwrap());
    assert_eq!(frame.payload, b"dns");
    assert_eq!(frame.encode().unwrap(), bytes);
    let bytes =
        crate::common::hex::decode("15000802000000000000000000000000000000000101bb").unwrap();
    let frame = Frame::decode(&bytes[2..]).unwrap();
    assert_eq!(frame.remote, "[::1]:443".parse::<SocketAddr>().unwrap());
    assert_eq!(frame.encode().unwrap(), bytes);
}

use crate::{common::net::BoxPacketConn, features::inbound::InboundHandler};
use std::{sync::Arc, time::Duration};
use tokio::{net::UdpSocket, task::JoinHandle};
use tokio_util::sync::CancellationToken;

struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn echo(address: &str) -> (SocketAddr, Task) {
    let socket = UdpSocket::bind(address).await.unwrap();
    let local = socket.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        let mut data = vec![0; 65535];
        while let Ok((size, remote)) = socket.recv_from(&mut data).await {
            let _ = socket.send_to(&data[..size], remote).await;
        }
    }));
    (local, task)
}

async fn receive(connection: &BoxPacketConn) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), connection.recv())
        .await
        .unwrap()
        .unwrap()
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

#[tokio::test]
async fn gateway_routes_real_datagrams_and_preserves_empty_and_large_packets_across_flows() {
    let (remote, _echo) = echo("127.0.0.1:0").await;
    let (other, _other_echo) = echo("[::1]:0").await;
    let (blocked, _blocked_echo) = echo("127.0.0.1:0").await;
    let (dispatcher, stats) = dispatcher(blocked.port());
    let server = Arc::new(server::Server::new("gateway", server::Settings::default()).unwrap());
    let (socket, peer) = tokio::io::duplex(4096);
    let serving = {
        let server = server.clone();
        Task(tokio::spawn(async move {
            let _ = server
                .serve(
                    Box::pin(peer),
                    "127.0.0.1:1234".parse().unwrap(),
                    dispatcher,
                )
                .await;
        }))
    };
    let gateway = client::Gateway::start(Box::pin(socket), &CancellationToken::new());
    let first = gateway.open_flow(remote).unwrap();
    let second = gateway.open_flow(remote).unwrap();
    let ipv6 = gateway.open_flow(other).unwrap();
    let denied = gateway.open_flow(blocked).unwrap();
    // The receiver starts first: a pending read must not block the sender.
    let payload = vec![
        0x5a;
        if cfg!(target_os = "macos") {
            8000
        } else {
            60000
        }
    ];
    let (sent, received) = tokio::join!(first.send(&payload), receive(&first));
    sent.unwrap();
    assert_eq!(received, payload);
    first.send(b"one").await.unwrap();
    first.send(b"two").await.unwrap();
    assert_eq!(receive(&first).await, b"one");
    assert_eq!(receive(&first).await, b"two");
    second.send(b"").await.unwrap();
    assert!(receive(&second).await.is_empty());
    ipv6.send(b"ipv6").await.unwrap();
    assert_eq!(receive(&ipv6).await, b"ipv6");
    denied.send(b"blocked").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), denied.recv())
            .await
            .is_err()
    );
    first.close();
    assert!(first.send(b"late").await.is_err());
    assert!(first.recv().await.is_err());
    second.send(b"still alive").await.unwrap();
    assert_eq!(receive(&second).await, b"still alive");
    assert!(
        stats
            .get_counter("outbound>>>direct>>>traffic>>>uplink")
            .unwrap()
            .value()
            >= payload.len() as i64
    );
    assert!(
        stats
            .get_counter("outbound>>>direct>>>traffic>>>downlink")
            .unwrap()
            .value()
            >= payload.len() as i64
    );
    server.shutdown();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), second.recv())
            .await
            .unwrap()
            .is_err()
    );
    drop(serving);
}

#[tokio::test]
async fn client_uses_fixed_flow_ids_and_drops_unknown_or_wrong_source_replies() {
    use tokio::io::AsyncWriteExt;
    let remote: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let (socket, mut peer) = tokio::io::duplex(4096);
    let gateway = client::Gateway::start(Box::pin(socket), &CancellationToken::new());
    let first = gateway.open_flow(remote).unwrap();
    let second = gateway.open_flow(remote).unwrap();
    first.send(b"a").await.unwrap();
    first.send(b"b").await.unwrap();
    second.send(b"c").await.unwrap();
    let a = Frame::read(&mut peer).await.unwrap();
    let b = Frame::read(&mut peer).await.unwrap();
    let c = Frame::read(&mut peer).await.unwrap();
    assert_eq!(a.id, b.id);
    assert_ne!(a.id, c.id);
    assert_ne!(a.flags & codec::REBIND, 0);
    assert_eq!(b.flags & codec::REBIND, 0);
    for (id, address, bytes) in [
        (65535, remote, &b"unknown"[..]),
        (a.id, "127.0.0.2:9000".parse().unwrap(), &b"spoof"[..]),
        (c.id, remote, &b"second"[..]),
        (a.id, remote, &b"first"[..]),
    ] {
        peer.write_all(&server::encode_reply(id, address, bytes).unwrap())
            .await
            .unwrap();
    }
    assert_eq!(receive(&first).await, b"first");
    assert_eq!(receive(&second).await, b"second");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), first.recv())
            .await
            .is_err()
    );
    first.close();
    let cleanup = Frame::read(&mut peer).await.unwrap();
    assert_eq!(cleanup.id, a.id);
    assert_eq!(cleanup.flags, codec::REBIND | codec::DNS);
    assert_eq!(
        cleanup.remote,
        "127.0.0.1:53".parse::<SocketAddr>().unwrap()
    );
    assert!(cleanup.payload.is_empty());
    gateway.close();
    assert!(first.send(b"late").await.is_err());
}

#[tokio::test]
async fn dns_tcp_packet_adapter_keeps_message_boundaries() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (stream, mut server) = tokio::io::duplex(128);
    let connection: BoxPacketConn = Arc::new(crate::common::net::packet::DnsTcpConn::new(
        Box::pin(stream),
        &CancellationToken::new(),
    ));
    let peer = tokio::spawn(async move {
        for expected in [&b"query"[..], &b""[..], &b"next"[..]] {
            let len = server.read_u16().await.unwrap() as usize;
            let mut payload = vec![0; len];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, expected);
            server.write_u16(len as u16).await.unwrap();
            server.write_all(&payload).await.unwrap();
        }
    });
    for payload in [&b"query"[..], &b""[..], &b"next"[..]] {
        let (sent, received) = tokio::join!(connection.send(payload), receive(&connection));
        sent.unwrap();
        assert_eq!(received, payload);
    }
    peer.await.unwrap();
    connection.close();
    assert!(connection.recv().await.is_err());
}

#[test]
fn gateway_configuration_rejects_public_listener_and_unbounded_limits() {
    for settings in [
        serde_json::json!({"maxFlows":0}),
        serde_json::json!({"maxClients":1025}),
        serde_json::json!({"idleTimeout":0}),
    ] {
        let settings: server::Settings = serde_json::from_value(settings).unwrap();
        assert!(settings.validate().is_err());
    }
    let config = serde_json::json!({"inbounds":[{"protocol":"udpgw","listen":"0.0.0.0","port":7300}],"outbounds":[{"protocol":"freedom"}]});
    assert!(
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(config)
            .unwrap()
            .build()
            .is_err()
    );
}

#[tokio::test]
async fn configured_listener_enforces_flow_budget_rebind_cleanup_and_instance_shutdown() {
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
    };
    let (remote, _echo) = echo("127.0.0.1:0").await;
    let (other, _other_echo) = echo("127.0.0.1:0").await;
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = reservation.local_addr().unwrap();
    let config = serde_json::json!({
        "inbounds":[{"tag":"gateway","protocol":"udpgw","listen":"127.0.0.1","port":listen.port(),
            "settings":{"maxClients":1,"maxFlows":1,"idleTimeout":1}}],
        "outbounds":[{"protocol":"freedom","tag":"direct"}]
    });
    let instance = crate::core::xray::Instance::new(
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(config).unwrap(),
    )
    .unwrap();
    drop(reservation);
    instance.inbound_manager.start().await.unwrap();
    assert_eq!(
        crate::features::inbound::InboundManager::list_handlers(&*instance.inbound_manager)
            .await
            .len(),
        1
    );
    let mut peer = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match TcpStream::connect(listen).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .unwrap();
    peer.write_all(&client::encode_datagram(1, remote, b"first", true).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), Frame::read(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload, b"first");
    // Exhausted budget and a changed destination without rebind both drop.
    for (id, address) in [(2, remote), (1, other)] {
        peer.write_all(&client::encode_datagram(id, address, b"drop", false).unwrap())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), Frame::read(&mut peer))
                .await
                .is_err()
        );
    }
    peer.write_all(&client::encode_datagram(1, other, b"rebound", true).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), Frame::read(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.remote, other);
    assert_eq!(reply.payload, b"rebound");
    // Reference-client cleanup frees a slot immediately, without waiting for idle expiry.
    peer.write_all(
        &client::encode_datagram(1, "127.0.0.1:53".parse().unwrap(), &[], true).unwrap(),
    )
    .await
    .unwrap();
    peer.write_all(&client::encode_datagram(2, remote, b"replacement", true).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), Frame::read(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.id, 2);
    assert_eq!(reply.payload, b"replacement");
    // Admission budget is per active carrier connection.
    let mut extra = TcpStream::connect(listen).await.unwrap();
    use tokio::io::AsyncReadExt;
    let mut byte = [0; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), extra.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    // Expired flow sockets release their slots when the next frame arrives.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    peer.write_all(&client::encode_datagram(3, other, b"after idle", true).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), Frame::read(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.id, 3);
    assert_eq!(reply.payload, b"after idle");
    instance.close().unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn dns_flag_uses_resolver_and_keeps_the_requested_destination() {
    use crate::{
        app::dispatcher::DefaultDispatcher, app::router::Router,
        features::outbound::OutboundHandler, proxy::freedom::Handler as Freedom,
    };
    use std::{collections::HashMap, sync::Arc};
    use tokio::{io::AsyncWriteExt, net::UdpSocket};

    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver_address = resolver.local_addr().unwrap();
    let resolver_task = tokio::spawn(async move {
        let mut packet = [0; 512];
        let (length, peer) = resolver.recv_from(&mut packet).await.unwrap();
        packet[2] |= 0x80;
        resolver.send_to(&packet[..length], peer).await.unwrap();
    });

    let direct: Arc<dyn OutboundHandler> = Arc::new(Freedom::new("direct"));
    let dispatcher = Arc::new(DefaultDispatcher::new(
        HashMap::from([("direct".to_owned(), direct)]),
        Arc::new(Router::new(Vec::new(), Some("direct".to_owned()))),
    ));
    let server = server::Server::new("gateway", server::Settings::default())
        .unwrap()
        .with_dns_servers(vec![resolver_address]);
    let (mut client, peer) = tokio::io::duplex(65536);
    let serve = tokio::spawn(async move {
        server
            .serve(
                Box::pin(peer),
                "127.0.0.1:23456".parse().unwrap(),
                dispatcher,
            )
            .await
    });

    let requested = "8.8.8.8:53".parse().unwrap();
    let mut query = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
    client
        .write_all(&client::encode_datagram(7, requested, &query, true).unwrap())
        .await
        .unwrap();

    let response = tokio::time::timeout(Duration::from_secs(3), Frame::read(&mut client))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.remote, requested);
    assert_eq!(response.id, 7);
    assert_ne!(response.flags & codec::DNS, 0);
    let mut expected = query;
    expected[2] |= 0x80;
    assert_eq!(response.payload, expected);
    resolver_task.await.unwrap();
    drop(client);
    let _ = serve.await;
}

#[tokio::test]
async fn cancellation_of_partial_dns_frames_retires_the_connection() {
    use tokio::io::AsyncWriteExt;
    let (stream, mut server) = tokio::io::duplex(8);
    let connection =
        crate::common::net::packet::DnsTcpConn::new(Box::pin(stream), &CancellationToken::new());
    use crate::common::net::PacketConn;
    server.write_all(&[0, 5, b'a']).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), connection.recv())
            .await
            .is_err()
    );
    assert!(connection.recv().await.is_err());
    assert!(connection.send(b"later").await.is_err());

    let (stream, _server) = tokio::io::duplex(1);
    let connection =
        crate::common::net::packet::DnsTcpConn::new(Box::pin(stream), &CancellationToken::new());
    assert!(
        tokio::time::timeout(Duration::from_millis(30), connection.send(b"blocked"))
            .await
            .is_err()
    );
    assert!(connection.send(b"later").await.is_err());
    assert!(connection.recv().await.is_err());
}

#[tokio::test]
async fn closing_gateway_wakes_senders_blocked_by_backpressure() {
    let (stream, _peer) = tokio::io::duplex(1);
    let gateway = client::Gateway::start(Box::pin(stream), &CancellationToken::new());
    let flow = gateway
        .open_flow("127.0.0.1:9000".parse().unwrap())
        .unwrap();
    let sender = tokio::spawn(async move {
        loop {
            flow.send(&vec![0; 60000]).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), crate::common::errors::Error>(())
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!sender.is_finished());
    gateway.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), sender)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
}
