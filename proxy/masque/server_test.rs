//! MASQUE proxy end-to-end over HTTP/2 loopback (TCP, runs in the
//! sandbox) plus Go `server_test.go` helper cases. HTTP/3 variants
//! need UDP and are proven on the VPS / in Go interop.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::client::Client;
use super::config_pb::{Account, ClientConfig, ServerConfig};
use super::server::{Server, basic_auth, packet_destination};
use crate::app::dispatcher::DefaultDispatcher;
use crate::common::errors::Result;
use crate::common::net::{Address, Destination, Network};
use crate::common::net::{BoxPacketConn, BoxStream};
use crate::common::protocol::SessionContext;
use crate::common::protocol::user_pb::User;
use crate::common::serial::TypedMessage;
use crate::core::wire::common::net::{IpOrDomain, ip_or_domain};
use crate::features::outbound::OutboundHandler;
use crate::features::routing::DefaultRouter;
use crate::transport::internet::masque::config_pb::Config as TransportConfig;
use crate::transport::internet::masque::{DEFAULT_PATH, DialSettings, ListenSettings};
use crate::transport::internet::tls::{TlsClient, TlsServer};
use prost::Message;

#[test]
fn packet_destination_cases() {
    let mut v4 = vec![0u8; 20];
    v4[0] = 0x45;
    v4[16..20].copy_from_slice(&[10, 0, 0, 9]);
    assert_eq!(packet_destination(&v4).unwrap().to_string(), "10.0.0.9");
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[39] = 7;
    assert_eq!(packet_destination(&v6).unwrap().to_string(), "::7");
    assert!(packet_destination(&[0x45; 10]).is_none());
    assert!(packet_destination(&[0x60; 20]).is_none());
    assert!(packet_destination(&[]).is_none());
}

#[test]
fn basic_auth_cases() {
    assert_eq!(basic_auth(None), ("".into(), "".into()));
    assert_eq!(
        basic_auth(Some("Basic dXNlcjpwOnNz")),
        ("user".into(), "p:ss".into())
    );
    assert_eq!(basic_auth(Some("Bearer x")), ("".into(), "".into()));
    assert_eq!(basic_auth(Some("Basic !!!")), ("".into(), "".into()));
}

fn test_cert() -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    (cert.cert.der().to_vec(), cert.signing_key.serialize_der())
}

fn user(email: &str, pass: &str) -> User {
    User {
        level: 0,
        email: email.into(),
        account: Some(TypedMessage {
            r#type: "xray.proxy.masque.Account".into(),
            value: Account {
                password: pass.into(),
            }
            .encode_to_vec(),
        }),
    }
}

async fn start_server(alpn: &[&str], pass: &str) -> (Arc<Server>, SocketAddr, Vec<u8>) {
    let (cert_der, key_der) = test_cert();
    let tls_server = TlsServer::from_der_with_alpn(
        vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_der,
        )),
        alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
    )
    .unwrap();
    let server = Server::new(
        "masque-in",
        ServerConfig {
            users: vec![user("a@example.com", pass)],
            address: vec!["10.14.0.1/24".into(), "fd14::1/64".into()],
            mtu: 0,
        },
        ListenSettings {
            config: TransportConfig {
                path: DEFAULT_PATH.into(),
                ..Default::default()
            },
            tls: Some(Arc::new(tls_server)),
            alpn: alpn.iter().map(|p| p.to_string()).collect(),
            quic_params: None,
            finalmask: None,
        },
        None,
    )
    .unwrap();
    server.register_arc();
    let dispatcher = Arc::new(
        DefaultDispatcher::new(
            HashMap::from([(
                "direct".into(),
                Arc::new(EchoOutbound) as Arc<dyn OutboundHandler>,
            )]),
            Arc::new(DefaultRouter),
        )
        .with_default_outbound("direct"),
    );
    let addr = server
        .start_listening("127.0.0.1:0".parse().unwrap(), dispatcher)
        .await
        .unwrap();
    (server, addr, cert_der)
}

fn make_client(addr: SocketAddr, cert_der: &[u8], alpn: &[&str], pass: &str) -> Client {
    let config = crate::transport::internet::masque::MasqueSettings {
        user: "a@example.com".into(),
        pass: pass.into(),
        ..Default::default()
    }
    .build()
    .unwrap();
    let tls_client = TlsClient::new_with_fingerprint_and_roots(
        false,
        alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
        "",
        &[cert_der.to_vec()],
    )
    .unwrap();
    Client::new(
        "masque-out",
        ClientConfig {
            server: Some(crate::core::wire::common::protocol::ServerEndpoint {
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: u32::from(addr.port()),
                user: None,
            }),
            remote_dns: vec!["1.1.1.1".into()],
        },
        DialSettings {
            config,
            tls: Some(Arc::new(tls_client)),
            server_name: "127.0.0.1".into(),
            alpn: alpn.iter().map(|p| p.to_string()).collect(),
            quic_params: None,
            finalmask: None,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn masque_http2_tcp_udp_end_to_end() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // TCP echo target.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        // UDP echo target.
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let _ = udp.send_to(&buf[..n], peer).await;
            }
        });

        let (server, addr, cert_der) = start_server(&["h2"], "secret").await;
        let client = make_client(addr, &cert_der, &["h2"], "secret");

        // TCP through the tunnel.
        let session = SessionContext::new(
            "test",
            Destination {
                network: Network::Tcp,
                address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: echo_addr.port(),
            },
        );
        let mut stream = client.connect(&session).await.unwrap();
        let payload = vec![0x5au8; 64 * 1024];
        stream.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        drop(stream);

        // UDP through the tunnel.
        let session = SessionContext::new(
            "test",
            Destination {
                network: Network::Udp,
                address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: udp_addr.port(),
            },
        );
        let packet = client.connect_packet(&session).await.unwrap();
        packet.send(b"masque-udp").await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), packet.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"masque-udp");
        packet.close();
        client.close();
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_http2_wrong_password_rejected() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, addr, cert_der) = start_server(&["h2"], "secret").await;
        let client = make_client(addr, &cert_der, &["h2"], "wrong");
        let session = SessionContext::new(
            "test",
            Destination {
                network: Network::Tcp,
                address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: 80,
            },
        );
        assert!(client.connect(&session).await.is_err());
        client.close();
        server.close().await;
    })
    .await
    .unwrap();
}

/// Echo outbound: freedom correctly blocks private destinations
/// for masque inbounds, so the loopback echo target cannot be
/// reached through it (Go scenarios use dokodemo redirect).
struct EchoOutbound;

#[async_trait::async_trait]
impl OutboundHandler for EchoOutbound {
    fn tag(&self) -> &str {
        "direct"
    }
    async fn connect(&self, _session: &SessionContext) -> Result<BoxStream> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(server);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        Ok(Box::pin(client))
    }
    async fn connect_packet(&self, _session: &SessionContext) -> Result<BoxPacketConn> {
        Ok(Arc::new(EchoPacket::default()))
    }
}

#[derive(Default)]
struct EchoPacket {
    queue: tokio::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
    notify: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl crate::common::net::PacketConn for EchoPacket {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.queue.lock().await.push_back(payload.to_vec());
        self.notify.notify_waiters();
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        loop {
            if let Some(packet) = self.queue.lock().await.pop_front() {
                return Ok(packet);
            }
            self.notify.notified().await;
        }
    }
    async fn send_to(&self, _payload: &[u8], _destination: &Destination) -> Result<()> {
        Ok(())
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        std::future::pending().await
    }
    fn close(&self) {}
}

// ---- Go interop (increment 172), env XRAY_MASQUE_PROXY_GO ----

fn go_driver() -> Option<String> {
    std::env::var("XRAY_MASQUE_PROXY_GO").ok()
}

async fn spawn_go(args: &[String]) -> (tokio::process::Child, String) {
    use tokio::io::AsyncBufReadExt;
    let mut child = tokio::process::Command::new(go_driver().unwrap())
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    // Go core may log to stdout before our ready line.
    let line = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let line = lines
                .next_line()
                .await
                .unwrap()
                .expect("go driver printed nothing");
            let mut parts = line.split_whitespace();
            if parts.next().is_some_and(|p| p.parse::<u16>().is_ok()) && parts.next().is_some() {
                return line;
            }
        }
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("go: {line}");
        }
    });
    (child, line)
}

async fn echo_targets() -> (SocketAddr, SocketAddr) {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                break;
            };
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    (tcp_addr, udp_addr)
}

async fn rust_client_go_server(proto: &str, udp: bool) {
    let (tcp_echo, udp_echo) = echo_targets().await;
    let (_child, line) = spawn_go(&[
        "server".into(),
        tcp_echo.to_string(),
        udp_echo.to_string(),
        proto.into(),
    ])
    .await;
    let mut parts = line.split_whitespace();
    let port: u16 = parts.next().unwrap().parse().unwrap();
    use crate::common::base64::Engine;
    let cert_der = crate::common::base64::engine::general_purpose::STANDARD
        .decode(parts.next().unwrap())
        .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let client = make_client(addr, &cert_der, &[proto], "secret");
    let session = SessionContext::new(
        "test",
        Destination {
            network: Network::Tcp,
            address: Address::Ipv4("192.0.2.1".parse().unwrap()),
            port: 443,
        },
    );
    let mut stream = client.connect(&session).await.unwrap();
    let payload = vec![0xa5u8; 256 * 1024];
    stream.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(got, payload);
    drop(stream);
    if !udp {
        client.close();
        return;
    }
    let session = SessionContext::new(
        "test",
        Destination {
            network: Network::Udp,
            address: Address::Ipv4("192.0.2.1".parse().unwrap()),
            port: 443,
        },
    );
    let packet = client.connect_packet(&session).await.unwrap();
    packet.send(b"go-server-udp").await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), packet.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"go-server-udp");
    packet.close();
    client.close();
}

async fn go_client_rust_server(proto: &str, udp: bool) {
    use crate::common::base64::Engine;
    let (server, addr, cert_der) = start_server(&[proto], "secret").await;
    let (_child, line) = spawn_go(&[
        "client".into(),
        addr.port().to_string(),
        crate::common::base64::engine::general_purpose::STANDARD.encode(&cert_der),
        proto.into(),
        "secret".into(),
    ])
    .await;
    let mut parts = line.split_whitespace();
    let tcp_port: u16 = parts.next().unwrap().parse().unwrap();
    let udp_port: u16 = parts.next().unwrap().parse().unwrap();
    // TCP through Go dokodemo -> Go masque client -> Rust server
    // -> echo outbound.
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", tcp_port))
        .await
        .unwrap();
    let payload = vec![0x3cu8; 256 * 1024];
    stream.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(got, payload);
    drop(stream);
    if !udp {
        server.close().await;
        return;
    }
    // UDP likewise.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(("127.0.0.1", udp_port)).await.unwrap();
    udp.send(b"go-client-udp").await.unwrap();
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(5), udp.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"go-client-udp");
    server.close().await;
}

#[tokio::test]
#[ignore = "needs XRAY_MASQUE_PROXY_GO driver"]
async fn independent_go_masque_proxy_http2() {
    if go_driver().is_none() {
        return;
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        rust_client_go_server("h2", false).await;
        go_client_rust_server("h2", false).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "needs XRAY_MASQUE_PROXY_GO driver and UDP (VPS)"]
async fn independent_go_masque_proxy_http3() {
    if go_driver().is_none() {
        return;
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        rust_client_go_server("h3", true).await;
        go_client_rust_server("h3", true).await;
    })
    .await
    .unwrap();
}
