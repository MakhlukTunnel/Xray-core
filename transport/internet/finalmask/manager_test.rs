//! Increment 196: FinalMask manager wiring (Go finalmask.go
//! DialTCP/Listen/DialUDP/ListenPacket semantics).

use super::finalmask::{DialUdpFn, FinalMask, MkcpLegacyLayer, TcpMaskLayer, UdpMaskLayer};
use crate::common::net::Destination;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn custom_tcp() -> TcpMaskLayer {
    use super::header::custom::{TCPConfig, TCPItem, TCPSequence};
    let sequence = |packet: &[u8]| TCPSequence {
        sequence: vec![TCPItem {
            packet: packet.to_vec(),
            ..Default::default()
        }],
    };
    TcpMaskLayer::HeaderCustom(TCPConfig {
        clients: vec![sequence(b"HELLO-CLIENT")],
        servers: vec![sequence(b"HELLO-CLIENT")],
        errors: Vec::new(),
    })
}

fn proxy_protocol() -> TcpMaskLayer {
    TcpMaskLayer::ProxyProtocol(super::proxyprotocol::Config { version: 1 })
}

async fn echo_roundtrip(manager: Arc<FinalMask>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_manager = manager.clone();
    tokio::spawn(async move {
        let (stream, remote) = listener.accept().await.unwrap();
        let local = stream.local_addr().unwrap();
        let mut stream = server_manager
            .wrap_conn_server(Box::pin(stream), remote, local)
            .unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while got.len() < 4000 {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
        stream.write_all(&got).await.unwrap();
        stream.flush().await.unwrap();
    });
    let dest = Destination::tcp("127.0.0.1".parse().unwrap(), addr.port());
    let mut stream = manager
        .dial_tcp(&dest, Some("127.0.0.1:12345".parse().unwrap()), || async {
            Ok(Box::pin(tokio::net::TcpStream::connect(addr).await?)
                as crate::common::net::BoxStream)
        })
        .await
        .unwrap();
    let payload = vec![b'x'; 4000];
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while got.len() < payload.len() {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, payload);
}

/// Both mask orders work end to end; the manager reverses the
/// configured order like Go NewFinalMask (last configured is
/// innermost on the wire).
#[tokio::test]
async fn manager_tcp_mask_order_both_ways() {
    echo_roundtrip(Arc::new(FinalMask::new(
        vec![proxy_protocol(), custom_tcp()],
        Vec::new(),
    )))
    .await;
    echo_roundtrip(Arc::new(FinalMask::new(
        vec![custom_tcp(), proxy_protocol()],
        Vec::new(),
    )))
    .await;
    // Fragment alone with a payload larger than one chunk: queued
    // chunks must drain while the client waits for the echo.
    echo_roundtrip(Arc::new(FinalMask::new(
        vec![TcpMaskLayer::Fragment(super::fragment::Config {
            packets_from: 1,
            packets_to: 3,
            length_min: 10,
            length_max: 30,
            delay_min: 1,
            delay_max: 2,
            lengths_min: vec![10],
            lengths_max: vec![30],
            delays_min: vec![1],
            delays_max: vec![2],
            ..Default::default()
        })],
        Vec::new(),
    )))
    .await;
}

/// Wire order proof: the last configured mask is innermost, so
/// its handshake precedes the outer mask's header on the wire:
/// [proxy-protocol, header-custom] sends HELLO-CLIENT first,
/// [header-custom, proxy-protocol] sends the PROXY header first.
#[tokio::test]
async fn manager_tcp_wire_order() {
    for (masks, expect_proxy_first) in [
        (vec![proxy_protocol(), custom_tcp()], false),
        (vec![custom_tcp(), proxy_protocol()], true),
    ] {
        let manager = FinalMask::new(masks, Vec::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let capture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 128];
            let mut read = 0;
            let mut replied = false;
            while read < 24 {
                let n = stream.read(&mut buf[read..]).await.unwrap();
                if n == 0 {
                    break;
                }
                read += n;
                // Complete the custom handshake so the client
                // releases the buffered PROXY header + payload.
                if !replied && buf[..read].windows(12).any(|w| w == b"HELLO-CLIENT") {
                    stream.write_all(b"HELLO-CLIENT").await.unwrap();
                    stream.flush().await.unwrap();
                    replied = true;
                }
            }
            buf.truncate(read);
            buf
        });
        let dest = Destination::tcp("127.0.0.1".parse().unwrap(), addr.port());
        let mut stream = manager
            .dial_tcp(&dest, Some("127.0.0.1:12345".parse().unwrap()), || async {
                Ok(Box::pin(tokio::net::TcpStream::connect(addr).await?)
                    as crate::common::net::BoxStream)
            })
            .await
            .unwrap();
        stream.write_all(b"payload").await.unwrap();
        stream.flush().await.unwrap();
        let wire = capture.await.unwrap();
        let text = String::from_utf8_lossy(&wire);
        if expect_proxy_first {
            assert!(text.starts_with("PROXY TCP4 127.0.0.1"), "wire: {text:?}");
        } else {
            assert!(text.starts_with("HELLO-CLIENT"), "wire: {text:?}");
        }
    }
}

/// Filter rejects a blocked source before outer masks run.
#[tokio::test]
async fn manager_tcp_filter_rejects() {
    let blocked =
        crate::common::geodata::rule_parser::parse_ip_rules(&["127.0.0.0/8".into()], None).unwrap();
    let manager = FinalMask::new(
        vec![TcpMaskLayer::Filter(super::filter::Config {
            blocked_source_ips: blocked,
            allowed_source_ips: Vec::new(),
        })],
        Vec::new(),
    );
    let (client, server) = tokio::io::duplex(64);
    let _ = client;
    let result = manager.wrap_conn_server(
        Box::pin(server),
        "127.0.0.1:9999".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
    );
    assert!(result.is_err());
}

fn udp_dial() -> DialUdpFn {
    Arc::new(|dest: SocketAddr| {
        Box::pin(async move {
            let bind: SocketAddr = if dest.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            Ok(Arc::new(tokio::net::UdpSocket::bind(bind).await?))
        })
    })
}

/// Header conns group into one headerManagerConn (salamander +
/// mkcp-legacy original), echo both ways; oversize writes drop
/// with Ok(0) like Go.
#[tokio::test]
async fn manager_udp_header_grouping() {
    let manager = Arc::new(FinalMask::new(
        Vec::new(),
        vec![
            UdpMaskLayer::Salamander(super::salamander::Config {
                password: "grouping-password".into(),
            }),
            UdpMaskLayer::MkcpLegacy(MkcpLegacyLayer::Original),
        ],
    ));
    let server_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_socket.local_addr().unwrap();
    let server_conn = manager
        .listen_packet(server_socket, server_addr)
        .await
        .unwrap();
    let echo = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let (n, remote) = server_conn.recv_from(&mut buf).await.unwrap();
        server_conn.send_to(&buf[..n], remote).await.unwrap();
    });
    let client_conn = manager.dial_udp(server_addr, udp_dial()).await.unwrap();
    // Go headerManagerConn: payload + headroom over 4096 drops.
    let sent = client_conn
        .send_to(&vec![7u8; 4096], server_addr)
        .await
        .unwrap();
    assert_eq!(sent, 0);
    client_conn.send_to(b"udp-ping", server_addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client_conn.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&buf[..n], b"udp-ping");
    echo.await.unwrap();
}

/// udphop must be innermost (last configured); elsewhere Go
/// reports `incorrect index`.
#[tokio::test]
async fn manager_udp_udphop_incorrect_index() {
    let manager = FinalMask::new(
        Vec::new(),
        vec![
            UdpMaskLayer::UdpHop(super::udphop::Config::default()),
            UdpMaskLayer::Noise(Arc::new(super::noise::Config::default())),
        ],
    );
    let dest: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let error = match manager.dial_udp(dest, udp_dial()).await {
        Ok(_) => panic!("expected incorrect index error"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("incorrect index: 1"), "error: {error}");
}
