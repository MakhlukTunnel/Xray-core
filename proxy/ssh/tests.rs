use super::*;
use crate::features::inbound::InboundHandler;
use crate::proxy::ssh::InboundServer;
use russh::{
    Channel,
    keys::{HashAlg, PrivateKey, ssh_key::private::Ed25519Keypair},
    server,
};
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

fn key() -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&rand::random()).into(), "test").unwrap()
}

fn settings(port: u16, host_key: Option<String>) -> Settings {
    serde_json::from_value(serde_json::json!({
        "address":"127.0.0.1", "port":port, "username":"tester@example.com", "password":"test-password",
        "hostKey":host_key, "connectTimeout":3
    }))
    .unwrap()
}

struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "linux")]
struct TempFile(std::path::PathBuf);
#[cfg(target_os = "linux")]
impl TempFile {
    fn new(name: &str, contents: &[u8]) -> Self {
        let path =
            std::env::temp_dir().join(format!("xray-rs-ssh-{name}-{}.tmp", rand::random::<u64>()));
        std::fs::write(&path, contents).unwrap();
        Self(path)
    }
}
#[cfg(target_os = "linux")]
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Clone)]
struct Peer {
    channels: Arc<AtomicUsize>,
    dns_target: Option<u16>,
}
impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> std::result::Result<server::Auth, Self::Error> {
        Ok(
            if user == "tester@example.com" && password == "test-password" {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        _: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        if host != "127.0.0.1" {
            return Ok(false);
        }
        let port = if port == 53 {
            self.dns_target.unwrap_or(53)
        } else {
            port as u16
        };
        let Ok(mut tcp) = TcpStream::connect((host, port)).await else {
            return Ok(false);
        };
        self.channels.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut tcp).await;
        });
        Ok(true)
    }
}

struct Fixture {
    port: u16,
    target: Destination,
    host_key: String,
    sessions: Arc<AtomicUsize>,
    channels: Arc<AtomicUsize>,
    _tasks: Vec<Task>,
}

impl Fixture {
    async fn start(tls: bool) -> Self {
        Self::start_with_dns(tls, None).await
    }

    async fn start_with_header(tls: bool) -> Self {
        Self::start_inner(tls, None, true).await
    }

    async fn start_with_dns(tls: bool, dns_target: Option<u16>) -> Self {
        Self::start_inner(tls, dns_target, false).await
    }

    async fn start_inner(tls: bool, dns_target: Option<u16>, header: bool) -> Self {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap().into();
        let echo_task = Task(tokio::spawn(async move {
            while let Ok((socket, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        }));
        let host = key();
        let host_key = host.public_key().fingerprint(HashAlg::Sha256).to_string();
        let config = Arc::new(server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let acceptor = if tls {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            Some(
                crate::transport::internet::TlsServer::new(
                    cert.cert.der().to_vec(),
                    cert.signing_key.serialize_der(),
                )
                .unwrap(),
            )
        } else {
            None
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sessions = Arc::new(AtomicUsize::new(0));
        let channels = Arc::new(AtomicUsize::new(0));
        let counter = sessions.clone();
        let peer = Peer {
            channels: channels.clone(),
            dns_target,
        };
        let task = Task(tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let config = config.clone();
                let peer = peer.clone();
                let stream: BoxStream = if let Some(tls) = &acceptor {
                    match tls.accept(Box::pin(socket)).await {
                        Ok(stream) => stream,
                        Err(_) => continue,
                    }
                } else {
                    Box::pin(socket)
                };
                // Go tcp hub order: header authenticator inside
                // TLS, below the SSH handshake.
                let stream: BoxStream = if header {
                    crate::transport::internet::headers::http::new_authenticator(
                        tcp_header_config(),
                    )
                    .server_stream(stream)
                } else {
                    stream
                };
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, peer).await {
                        let _ = session.await;
                    }
                });
            }
        }));
        Self {
            port,
            target,
            host_key,
            sessions,
            channels,
            _tasks: vec![echo_task, task],
        }
    }

    fn client(&self) -> Client {
        Client::new(
            "ssh",
            settings(self.port, Some(self.host_key.clone())),
            None,
        )
        .unwrap()
    }
    fn context(&self) -> SessionContext {
        SessionContext::new("test", self.target.clone())
    }
}

async fn roundtrip(mut stream: BoxStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn ssh_inbound_authenticates_and_routes_direct_tcpip_through_dispatcher() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));

    let inbound = Arc::new(
        InboundServer::new(
            "ssh-in",
            serde_json::from_value(serde_json::json!({
                "clients": [{"email": "tester@example.com", "password":"test-password"}],
                "maxChannels": 8
            }))
            .unwrap(),
        )
        .unwrap(),
    );
    let host_key_pin = inbound.host_key_fingerprints()[0].clone();
    assert_eq!(inbound.host_key_fingerprints().len(), 3);
    let direct: Arc<dyn OutboundHandler> = Arc::new(crate::proxy::freedom::Handler::new("direct"));
    let dispatcher = Arc::new(crate::app::dispatcher::DefaultDispatcher::new(
        std::collections::HashMap::from([("direct".into(), direct)]),
        Arc::new(crate::app::router::Router::new(
            Vec::new(),
            Some("direct".into()),
        )),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let server_inbound = inbound.clone();
    let server = Task(tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        server_inbound
            .serve_connection(Box::pin(stream), peer, dispatcher)
            .await
            .unwrap();
    }));

    let client = Client::new("ssh-out", settings(server_port, Some(host_key_pin)), None).unwrap();
    let stream = client
        .connect(&SessionContext::new(
            "test",
            Destination::from(target_address),
        ))
        .await
        .unwrap();
    roundtrip(stream, b"SSH inbound routed payload").await;
    let mut active = client
        .connect(&SessionContext::new(
            "test",
            Destination::from(target_address),
        ))
        .await
        .unwrap();
    active.write_all(b"before inbound shutdown").await.unwrap();
    let mut echoed = vec![0; 23];
    active.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"before inbound shutdown");
    inbound.close().await.unwrap();
    let mut trailing = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), active.read_to_end(&mut trailing))
        .await
        .expect("inbound shutdown must close active SSH channels");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.0.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("inbound session task should stop on shutdown");
    client.close().await.unwrap();
    drop(server);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn openssh_client_authenticates_to_ssh_inbound_and_uses_direct_tcpip() {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, process::Stdio};

    if tokio::process::Command::new("ssh")
        .arg("-V")
        .output()
        .await
        .is_err()
    {
        return;
    }
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));

    let banner_text = "Authorized xray-rs SSH test server\n";
    let banner_file = TempFile::new("banner", banner_text.as_bytes());
    let inbound = Arc::new(
        InboundServer::new(
            "ssh-openssh-in",
            serde_json::from_value(serde_json::json!({
                "clients": [{"email": "alice@example.com", "password": "openssh-secret"}],
                "banner": format!("file:{}", banner_file.0.display()),
                "authenticationTimeout": 10
            }))
            .unwrap(),
        )
        .unwrap(),
    );
    let direct: Arc<dyn OutboundHandler> = Arc::new(crate::proxy::freedom::Handler::new("direct"));
    let dispatcher = Arc::new(crate::app::dispatcher::DefaultDispatcher::new(
        std::collections::HashMap::from([("direct".into(), direct)]),
        Arc::new(crate::app::router::Router::new(
            Vec::new(),
            Some("direct".into()),
        )),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let server_inbound = inbound.clone();
    let server = Task(tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        server_inbound
            .serve_connection(Box::pin(stream), peer, dispatcher)
            .await
            .unwrap();
    }));

    // Password-only auth: feed the password through SSH_ASKPASS.
    let askpass_path =
        std::env::temp_dir().join(format!("xray-rs-ssh-askpass-{}.sh", rand::random::<u64>()));
    let _askpass_cleanup = TempFile(askpass_path.clone());
    let mut askpass_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&askpass_path)
        .unwrap();
    askpass_file
        .write_all(b"#!/bin/sh\necho openssh-secret\n")
        .unwrap();
    drop(askpass_file);

    let payload = b"OpenSSH direct-tcpip inbound interop";
    let mut child = tokio::process::Command::new("ssh")
        .args([
            "-F",
            "/dev/null",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "PasswordAuthentication=yes",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ConnectTimeout=5",
            "-v",
            "-p",
            &server_port.to_string(),
            "-W",
            &format!("{}:{}", target_address.ip(), target_address.port()),
            "alice@example.com@127.0.0.1",
        ])
        .env("SSH_ASKPASS", &askpass_path)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload).await.unwrap();
    drop(stdin);
    let result = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("OpenSSH interop timed out")
        .unwrap();
    assert!(
        result.status.success(),
        "OpenSSH failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stderr).contains(banner_text),
        "OpenSSH did not display the configured banner: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, payload);
    inbound.close().await.unwrap();
    drop(server);
}

#[tokio::test]
async fn routed_dns_uses_ssh_tcp_without_opening_a_gateway() {
    use crate::app::dns::{
        nameserver::NameServer, nameserver_doh::DohRoutingCtx, nameserver_udp::UdpNameServer,
    };
    use std::sync::OnceLock;
    let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::start_with_dns(false, Some(dns.local_addr().unwrap().port())).await;
    let _dns = Task(tokio::spawn(async move {
        let (mut stream, _) = dns.accept().await.unwrap();
        let size = stream.read_u16().await.unwrap();
        let mut query = vec![0; usize::from(size)];
        stream.read_exact(&mut query).await.unwrap();
        let mut response = query;
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 5]);
        stream.write_u16(response.len() as u16).await.unwrap();
        // Fragmented TCP delivery must still yield exactly one DNS response.
        for chunk in response.chunks(3) {
            stream.write_all(chunk).await.unwrap();
        }
    }));
    let mut options = settings(fixture.port, Some(fixture.host_key.clone()));
    options.udp_gateway_ports = vec![1]; // No gateway is listening here.
    let client = Arc::new(Client::new("ssh-dns", options, None).unwrap());
    let mut outbounds = std::collections::HashMap::new();
    outbounds.insert("ssh-dns".into(), client.clone() as Arc<dyn OutboundHandler>);
    let dispatcher = Arc::new(
        crate::app::dispatcher::DefaultDispatcher::new(
            outbounds,
            Arc::new(crate::features::routing::DefaultRouter),
        )
        .with_default_outbound("ssh-dns"),
    );
    let routing = Arc::new(OnceLock::new());
    assert!(
        routing
            .set(DohRoutingCtx {
                dispatcher: Arc::downgrade(&dispatcher)
            })
            .is_ok()
    );
    let nameserver =
        UdpNameServer::new_routed("127.0.0.1:53".parse().unwrap(), None, routing, None);
    let (addresses, ttl) = tokio::time::timeout(
        Duration::from_secs(3),
        nameserver.query_ip_with_opt("test.invalid", true, false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        addresses,
        vec!["192.0.2.5".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(ttl, 30);
    assert_eq!(fixture.channels.load(Ordering::SeqCst), 1);
    assert!(client.gateway.lock().await.is_none());
    client.close().await.unwrap();
}

// HTTP endpoint with an independent TCP backend. It never speaks WebSocket.
async fn http_custom_bridge(
    backend_port: u16,
    tls: bool,
    read_response: bool,
) -> (u16, Task, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cert_pin = String::new();
    let acceptor = if tls {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        {
            use sha2::Digest;
            cert_pin = crate::common::hex::encode(sha2::Sha256::digest(cert.cert.der()));
        }
        Some(Arc::new(
            crate::transport::internet::TlsServer::new(
                cert.cert.der().to_vec(),
                cert.signing_key.serialize_der(),
            )
            .unwrap(),
        ))
    } else {
        None
    };
    let task = Task(tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream: BoxStream = if let Some(tls) = acceptor {
                    tls.accept(Box::pin(socket)).await.unwrap()
                } else {
                    Box::pin(socket)
                };
                let expected = b"GET / HTTP/1.1\r\n\r\nPATCH /tunnel HTTP/1.1\r\nHost: ssh.example\r\n\r\nTAIL\r\n\r\n";
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, expected);
                if read_response {
                    stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 301 Redirect\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n").await.unwrap();
                }
                let mut backend = TcpStream::connect(("127.0.0.1", backend_port))
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
            });
        }
    }));
    (port, task, cert_pin)
}

fn http_custom_settings(read_response: bool) -> serde_json::Value {
    serde_json::json!({
        "path":"/tunnel", "host":"ssh.example", "readResponse":read_response,
        "rawRequest":{"template":"GET / HTTP/1.1[crlf*2]PATCH [path] [protocol][crlf]Host: [host][crlf*2][split]TAIL[real_raw]", "responseTimeoutMs":2000}
    })
}

#[tokio::test]
async fn httpcustom_authenticates_ssh_and_relays_multiple_channels_with_or_without_tls() {
    let fixture = Fixture::start(false).await;
    for tls in [false, true] {
        for read_response in [false, true] {
            let (port, _bridge, cert_pin) =
                http_custom_bridge(fixture.port, tls, read_response).await;
            let config = serde_json::json!({"outbounds":[{
                "tag":"ssh-custom", "protocol":"ssh", "settings":{
                    "address":"127.0.0.1", "port":port, "username":"tester@example.com", "password":"test-password",
                    "hostKey":fixture.host_key, "connectTimeout":5
                }, "streamSettings":{
                    "network":"httpcustom", "security":if tls {"tls"} else {"none"},
                    "tlsSettings":{"serverName":"localhost", "pinnedPeerCertSha256":cert_pin},
                    "httpcustomSettings":http_custom_settings(read_response)
                }
            }]});
            let built = crate::infra::conf::xray::ConfigLoader::load_from_json_value(config)
                .unwrap()
                .build()
                .unwrap();
            let client = built.outbounds.get("ssh-custom").unwrap();
            let context = fixture.context();
            let (first, second) = tokio::join!(client.connect(&context), client.connect(&context));
            let payload = vec![0x6d; 300_000];
            tokio::join!(
                roundtrip(first.unwrap(), &payload),
                roundtrip(second.unwrap(), b"HTTP Custom SSH channel")
            );
            client.close().await.unwrap();
        }
    }
    assert_eq!(fixture.sessions.load(Ordering::SeqCst), 4);
    assert_eq!(fixture.channels.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn httpcustom_http_success_does_not_bypass_ssh_authentication() {
    let fixture = Fixture::start(false).await;
    let (port, _bridge, _pin) = http_custom_bridge(fixture.port, false, true).await;
    let mut settings = settings(port, Some(fixture.host_key.clone()));
    settings.password = "wrong".into();
    let custom = serde_json::from_value(http_custom_settings(true)).unwrap();
    let client = Client::new("bad-auth", settings, None)
        .unwrap()
        .with_httpcustom(custom)
        .unwrap();
    assert!(
        matches!(client.connect(&fixture.context()).await, Err(Error::Protocol(message)) if message.contains("authentication rejected"))
    );
    assert_eq!(fixture.channels.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn udpgw_shares_one_ssh_channel_for_concurrent_udp_flows_and_tcp() {
    use crate::common::net::BoxPacketConn;
    let fixture = Fixture::start(false).await;
    let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target = udp.local_addr().unwrap();
    let echo = udp.clone();
    let _echo = Task(tokio::spawn(async move {
        let mut bytes = vec![0; 65535];
        while let Ok((n, remote)) = echo.recv_from(&mut bytes).await {
            let _ = echo.send_to(&bytes[..n], remote).await;
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_port = listener.local_addr().unwrap().port();
    let built = crate::infra::conf::xray::ConfigLoader::load_from_json_value(
        serde_json::json!({"outbounds":[{"tag":"direct","protocol":"freedom"}]}),
    )
    .unwrap()
    .build()
    .unwrap();
    let dispatcher = Arc::new(
        crate::app::dispatcher::DefaultDispatcher::new(built.outbounds, Arc::new(built.router))
            .with_default_outbound(built.default_outbound_tag.unwrap()),
    );
    let gateway_server =
        Arc::new(crate::proxy::udpgw::server::Server::new("gateway", Default::default()).unwrap());
    let server = gateway_server.clone();
    let _gateway = Task(tokio::spawn(async move {
        while let Ok((stream, remote)) = listener.accept().await {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            tokio::spawn(async move {
                let _ = server.serve(Box::pin(stream), remote, dispatcher).await;
            });
        }
    }));
    async fn packet_roundtrip(connection: &BoxPacketConn, payload: &[u8]) {
        let receive = async {
            tokio::time::timeout(Duration::from_secs(3), connection.recv())
                .await
                .unwrap()
                .unwrap()
        };
        let (sent, reply) = tokio::join!(connection.send(payload), receive);
        sent.unwrap();
        assert_eq!(reply, payload);
    }
    // HTTP Custom transports UDPGW too, since it is a carrier for the SSH session.
    for custom in [false, true] {
        let (port, _bridge) = if custom {
            let (port, bridge, _pin) = http_custom_bridge(fixture.port, false, true).await;
            (port, Some(bridge))
        } else {
            (fixture.port, None)
        };
        let mut options = settings(port, Some(fixture.host_key.clone()));
        options.udp_gateway_ports = vec![1, gateway_port]; // A rejected candidate must fall through.
        options.dns_over_tcp = false;
        let mut client = Client::new("udp", options, None).unwrap();
        if custom {
            client = client
                .with_httpcustom(serde_json::from_value(http_custom_settings(true)).unwrap())
                .unwrap();
        }
        let client = Arc::new(client);
        let mut destination = Destination::from(target);
        destination.network = Network::Udp;
        let context = SessionContext::new("udp", destination);
        let (one, two) = tokio::join!(
            client.connect_packet(&context),
            client.connect_packet(&context)
        );
        let (one, two) = (one.unwrap(), two.unwrap());
        let bytes = vec![
            0x71;
            if cfg!(target_os = "macos") {
                8000
            } else {
                60000
            }
        ];
        tokio::join!(
            packet_roundtrip(&one, &bytes),
            packet_roundtrip(&two, b"other flow")
        );
        packet_roundtrip(&one, b"").await;
        roundtrip(
            client.connect(&fixture.context()).await.unwrap(),
            b"TCP alongside UDP",
        )
        .await;
        one.close();
        packet_roundtrip(&two, b"after other flow closed").await;
        // Exercise the exact userspace flow entry point called by TunRunner.
        // No privileged device or system routes are needed for this test.
        let mut handlers = std::collections::HashMap::new();
        handlers.insert("udp".into(), client.clone() as Arc<dyn OutboundHandler>);
        let dispatcher = Arc::new(crate::app::dispatcher::DefaultDispatcher::new(
            handlers,
            Arc::new(crate::app::router::Router::new(
                Vec::new(),
                Some("udp".into()),
            )),
        ));
        let (reply_tx, mut replies) = tokio::sync::mpsc::unbounded_channel();
        let (destroy, destroyed) = tokio::sync::oneshot::channel();
        let local = "10.0.0.2:12345".parse().unwrap();
        let tun = crate::proxy::tun::ipstack::IpStackUdpStream::new(
            local,
            target,
            Vec::new(),
            reply_tx,
            65535,
            Duration::from_secs(30),
            Some(destroy),
        );
        let input = tun.stream_sender();
        let relay = tokio::spawn(crate::proxy::tun::runner::dispatch_tun_stream(
            crate::proxy::tun::ipstack::IpStackStream::Udp(tun),
            dispatcher,
            None,
        ));
        let first = tokio::time::timeout(Duration::from_secs(3), replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(first.payload.as_ref().unwrap().is_empty());
        assert_eq!(first.src_addr(), target);
        assert_eq!(first.dst_addr(), local);
        for payload in [
            vec![
                0x5a;
                if cfg!(target_os = "macos") {
                    8000
                } else {
                    60000
                }
            ],
            b"next packet".to_vec(),
            Vec::new(),
        ] {
            let mut packet = first.clone();
            packet.payload = Some(payload.clone());
            input.send(packet).unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(3), replies.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.payload.unwrap(), payload);
        }
        client.close().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), relay)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), destroyed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), two.recv())
                .await
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(fixture.sessions.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.channels.load(Ordering::SeqCst), 4); // One gateway and one TCP channel per SSH session.
    use crate::features::inbound::InboundHandler;
    gateway_server.shutdown();
}

#[tokio::test]
async fn password_channels_share_session_and_close() {
    let fixture = Fixture::start(false).await;
    let client = fixture.client();
    let context = fixture.context();
    let (first, second) = tokio::join!(client.connect(&context), client.connect(&context));
    let payload = vec![0x5a; 300_000];
    tokio::join!(
        roundtrip(first.unwrap(), &payload),
        roundtrip(second.unwrap(), b"second channel")
    );
    assert_eq!(fixture.sessions.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.channels.load(Ordering::SeqCst), 2);
    client.close().await.unwrap();
    assert!(matches!(client.connect(&context).await, Err(Error::Closed)));
}

#[tokio::test]
async fn reconnects_after_the_previous_session_has_disconnected() {
    let fixture = Fixture::start(false).await;
    let client = fixture.client();
    roundtrip(
        client.connect(&fixture.context()).await.unwrap(),
        b"first session",
    )
    .await;
    let old = client.session.lock().await.as_ref().unwrap().clone();
    old.lifetime.0.cancel();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !old.handle.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    roundtrip(
        client.connect(&fixture.context()).await.unwrap(),
        b"new session",
    )
    .await;
    assert_eq!(fixture.sessions.load(Ordering::SeqCst), 2);
    client.close().await.unwrap();
}

#[tokio::test]
async fn rejects_bad_password_host_key_and_channel_without_reusing_failed_auth() {
    let fixture = Fixture::start(false).await;
    let mut config = settings(fixture.port, Some(fixture.host_key.clone()));
    config.password = "wrong".into();
    let client = Client::new("bad-password", config, None).unwrap();
    assert!(
        matches!(client.connect(&fixture.context()).await, Err(Error::Protocol(message)) if message.contains("authentication rejected"))
    );
    assert!(client.session.lock().await.is_none());
    let pin = key().public_key().fingerprint(HashAlg::Sha256).to_string();
    let client = Client::new("bad-pin", settings(fixture.port, Some(pin)), None).unwrap();
    assert!(client.connect(&fixture.context()).await.is_err());
    assert!(client.session.lock().await.is_none());
    let client = fixture.client();
    let mut context = fixture.context();
    context.destination.address = Address::Domain("not-allowed.test".into());
    assert!(
        matches!(client.connect(&context).await, Err(Error::Io(error)) if error.kind() == io::ErrorKind::ConnectionRefused)
    );
    roundtrip(
        client.connect(&fixture.context()).await.unwrap(),
        b"after-rejection",
    )
    .await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn tls_carrier_performs_real_ssh_authentication() {
    let fixture = Fixture::start(true).await;
    let tls = TlsClient::new("localhost", true, vec![]).unwrap();
    let client = Client::new(
        "tls",
        settings(fixture.port, Some(fixture.host_key.clone())),
        Some((tls, "localhost".into())),
    )
    .unwrap();
    roundtrip(
        client.connect(&fixture.context()).await.unwrap(),
        b"SSH inside TLS",
    )
    .await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn closing_cancels_a_stalled_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Arc::new(
        Client::new(
            "stalled",
            settings(listener.local_addr().unwrap().port(), None),
            None,
        )
        .unwrap(),
    );
    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(&SessionContext::new(
                    "test",
                    Destination::from_domain_port("example.test", 80),
                ))
                .await
        })
    };
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut byte = [0];
    socket.read_exact(&mut byte).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), client.close())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(connecting.await.unwrap(), Err(Error::Closed)));
    let mut tail = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn handshake_timeout_closes_the_carrier() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = settings(listener.local_addr().unwrap().port(), None);
    config.connect_timeout = 1;
    let client = Arc::new(Client::new("timeout", config, None).unwrap());
    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(&SessionContext::new(
                    "test",
                    Destination::from_domain_port("target.test", 80),
                ))
                .await
        })
    };
    let (mut socket, _) = listener.accept().await.unwrap();
    assert!(
        matches!(connecting.await.unwrap(), Err(Error::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(client.session.lock().await.is_none());
}

#[tokio::test]
async fn unpinned_host_key_is_remembered_and_changed_key_is_rejected() {
    let state = Arc::new(StdMutex::new(None));
    let mut handler = HostKey(state.clone());
    let original = key();
    let changed = key();
    use client::Handler;
    assert!(
        handler
            .check_server_key(original.public_key())
            .await
            .unwrap()
    );
    assert!(
        handler
            .check_server_key(original.public_key())
            .await
            .unwrap()
    );
    assert!(
        !handler
            .check_server_key(changed.public_key())
            .await
            .unwrap()
    );
    assert_eq!(
        state.lock().unwrap().as_deref(),
        Some(
            original
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string()
                .as_str()
        )
    );
}

#[tokio::test]
async fn instance_shutdown_stops_active_channels_and_rejects_new_ones() {
    let fixture = Fixture::start(false).await;
    let config = serde_json::json!({"outbounds":[{"tag":"ssh", "protocol":"ssh", "settings":{
        "address":"127.0.0.1", "port":fixture.port, "username":"tester@example.com", "password":"test-password",
        "hostKey":fixture.host_key
    }}]});
    let config = crate::infra::conf::xray::ConfigLoader::load_from_json_value(config).unwrap();
    let instance = crate::core::Instance::from_config(config).unwrap();
    let client = instance.dispatcher.get_handler("ssh").unwrap();
    let mut stream = client.connect(&fixture.context()).await.unwrap();
    stream.write_all(b"before close").await.unwrap();
    let mut data = [0; 12];
    stream.read_exact(&mut data).await.unwrap();
    instance.close().unwrap();
    assert!(matches!(
        client.connect(&fixture.context()).await,
        Err(Error::Closed)
    ));
    let mut tail = Vec::new();
    // A closed session may surface EOF or a connection error, both end the relay.
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut tail))
        .await
        .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn host_keys_generated_three_algorithms_and_reused_for_same_tag() {
    let settings = || {
        serde_json::from_value(serde_json::json!({
            "clients": [{"email": "alice@example.com", "password":"secret"}]
        }))
        .unwrap()
    };
    let first = InboundServer::new("ssh-hostkey-reuse-test", settings()).unwrap();
    let fingerprints = first.host_key_fingerprints();
    assert_eq!(fingerprints.len(), 3, "Ed25519 + ECDSA P-256 + RSA");
    drop(first);
    // Reload in-process: previous keys for the tag are reused.
    let second = InboundServer::new("ssh-hostkey-reuse-test", settings()).unwrap();
    assert_eq!(second.host_key_fingerprints(), fingerprints);
}

fn tcp_header_json() -> serde_json::Value {
    serde_json::json!({
        "type": "http",
        "request": {"version": "1.1", "method": "GET", "path": ["/ssh"],
                    "headers": {"Host": ["ssh.example"]}},
        "response": {"version": "1.1", "status": "200", "reason": "OK",
                     "headers": {"Content-Type": ["text/html"]}}
    })
}

fn tcp_header_config() -> crate::transport::internet::headers::http::Config {
    crate::infra::conf::transport_method::TcpConfig {
        header: Some(tcp_header_json()),
        accept_proxy_protocol: false,
    }
    .build()
    .unwrap()
    .header_config
    .unwrap()
}

#[tokio::test]
async fn tcp_http_header_inside_tls_before_russh_echoes() {
    // Increment 252: header authenticator sits after TLS and
    // before russh on the client, mirrored by the fixture
    // server (TLS -> header -> russh). Both plain and TLS.
    for tls in [false, true] {
        let fixture = Fixture::start_with_header(tls).await;
        let tls_client = tls.then(|| {
            (
                TlsClient::new("localhost", true, vec![]).unwrap(),
                "localhost".to_string(),
            )
        });
        let client = Client::new(
            "ssh-header",
            settings(fixture.port, Some(fixture.host_key.clone())),
            tls_client,
        )
        .unwrap()
        .with_tcp_header(tcp_header_config());
        roundtrip(
            client
                .connect(&fixture.context())
                .await
                .unwrap_or_else(|e| panic!("tls={tls}: {e}")),
            b"SSH behind tcp http header",
        )
        .await;
        client.close().await.unwrap();
        assert_eq!(fixture.channels.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn json_ssh_outbound_and_inbound_tcp_http_header_echo() {
    // Full JSON wiring both sides: outbound ssh + tcpSettings
    // header -> inbound ssh + tcpSettings header -> freedom
    // -> TCP echo. Raw alias + rawSettings on the client.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));
    let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let server_config =
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
            "inbounds": [{
                "tag": "ssh-in", "listen": "127.0.0.1", "port": server_port,
                "protocol": "ssh",
                "settings": {"clients": [{"email": "tester@example.com", "password": "test-password"}]},
                "streamSettings": {"network": "tcp", "security": "none",
                                   "tcpSettings": {"header": tcp_header_json()}}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap();
    let server = crate::core::Instance::from_config(server_config).unwrap();
    server.start().await.unwrap();

    let built = crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
        "outbounds": [{
            "tag": "ssh-out", "protocol": "ssh",
            "settings": {"address": "127.0.0.1", "port": server_port,
                         "username": "tester@example.com", "password": "test-password",
                         "connectTimeout": 5},
            "streamSettings": {"network": "raw", "security": "none",
                               "rawSettings": {"header": tcp_header_json()}}
        }]
    }))
    .unwrap()
    .build()
    .unwrap();
    let client = built.outbounds.get("ssh-out").unwrap();
    let context = SessionContext::new("test", Destination::from(echo_address));
    roundtrip(
        client.connect(&context).await.unwrap(),
        b"JSON SSH tcp header echo",
    )
    .await;
    client.close().await.unwrap();

    // Negative control: without the header the inbound must
    // not let a plain SSH handshake through, proving the
    // header layer is really wired on the server side.
    let plain = Client::new("ssh-plain", settings(server_port, None), None).unwrap();
    assert!(plain.connect(&context).await.is_err());
    plain.close().await.unwrap();
    server.close().unwrap();
}

#[test]
fn json_ssh_tcp_http_header_rejected_off_raw_tcp() {
    let outbound = |stream: serde_json::Value| {
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
            "outbounds": [{
                "tag": "ssh-out", "protocol": "ssh",
                "settings": {"address": "127.0.0.1", "port": 22,
                             "username": "tester@example.com", "password": "test-password"},
                "streamSettings": stream
            }]
        }))
        .unwrap()
        .build()
        .map(|_| ())
        .unwrap_err()
        .to_string()
    };
    let header = serde_json::json!({"header": tcp_header_json()});
    // header + httpcustom: clear rejection, never a silent drop.
    let error = outbound(serde_json::json!({
        "network": "httpcustom", "security": "none",
        "httpcustomSettings": http_custom_settings(true),
        "tcpSettings": header
    }));
    assert!(error.contains("tcp http header"), "{error}");
    assert!(error.contains("httpcustom"), "{error}");
    // header + slowdns.
    let error = outbound(serde_json::json!({
        "network": "slowdns", "security": "none",
        "slowdnsSettings": {"domain": "t.example.com",
                            "publicKey": "00".repeat(32),
                            "resolver": "127.0.0.1"},
        "tcpSettings": {"header": tcp_header_json()}
    }));
    assert!(error.contains("tcp http header"), "{error}");
    assert!(error.contains("slowdns"), "{error}");
    // header on any other network (ws) is rejected too.
    let error = outbound(serde_json::json!({
        "network": "ws", "security": "none",
        "tcpSettings": {"header": tcp_header_json()}
    }));
    assert!(error.contains("tcp http header"), "{error}");
    assert!(error.contains("raw/tcp"), "{error}");

    // Inbound side: header + httpcustom and header + slowdns.
    for stream in [
        serde_json::json!({
            "network": "httpcustom", "security": "none",
            "tcpSettings": {"header": tcp_header_json()}
        }),
        serde_json::json!({
            "network": "slowdns", "security": "none",
            "slowdnsSettings": {"domain": "t.example.com",
                                "privateKey": "00".repeat(32)},
            "tcpSettings": {"header": tcp_header_json()}
        }),
    ] {
        let error =
            crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                "inbounds": [{
                    "tag": "ssh-in", "listen": "127.0.0.1", "port": 2222,
                    "protocol": "ssh",
                    "settings": {"clients": [{"email": "tester@example.com",
                                              "password": "test-password"}]},
                    "streamSettings": stream
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }))
            .unwrap()
            .build()
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(error.contains("tcp http header"), "{error}");
        assert!(error.contains("inbound"), "{error}");
    }

    // Header type "none" is a noop: still allowed on httpcustom.
    let built = crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
        "outbounds": [{
            "tag": "ssh-out", "protocol": "ssh",
            "settings": {"address": "127.0.0.1", "port": 22,
                         "username": "tester@example.com", "password": "test-password"},
            "streamSettings": {"network": "httpcustom", "security": "none",
                               "httpcustomSettings": http_custom_settings(true),
                               "tcpSettings": {"header": {"type": "none"}}}
        }]
    }))
    .unwrap()
    .build()
    .unwrap();
    assert!(built.outbounds.contains_key("ssh-out"));
}

#[tokio::test]
async fn json_ssh_outbound_ws_wss_httpupgrade_echo() {
    // Increment 253: SSH-WS / SSH-WSS / httpupgrade client
    // against the httpcustom inbound prelude (WS framed /
    // legacy upgrade), echo TCP through the session.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_lines: Vec<String> = cert.cert.pem().lines().map(str::to_owned).collect();
    let key_lines: Vec<String> = cert
        .signing_key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect();
    for (network, tls) in [
        ("ws", false),
        ("ws", true),
        ("httpupgrade", false),
        ("httpupgrade", true),
    ] {
        let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = reserve.local_addr().unwrap().port();
        drop(reserve);
        let server_config =
            crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                "inbounds": [{
                    "tag": "ssh-in", "listen": "127.0.0.1", "port": server_port,
                    "protocol": "ssh",
                    "settings": {"clients": [{"email": "tester@example.com", "password": "test-password"}]},
                    "streamSettings": {"network": if network == "ws" {"httpcustom"} else {"httpupgrade"},
                                       "httpupgradeSettings": {"path": "/ssh", "host": "ssh.example"},
                                       "security": if tls {"tls"} else {"none"},
                                       "tlsSettings": {"certificates": [{
                                           "certificate": cert_lines, "key": key_lines}]}}
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }))
            .unwrap();
        let server = crate::core::Instance::from_config(server_config).unwrap();
        server.start().await.unwrap();
        let settings_key = if network == "ws" {
            "wsSettings"
        } else {
            "httpupgradeSettings"
        };
        let mut stream = serde_json::json!({
            "network": network, "security": if tls {"tls"} else {"none"},
            "tlsSettings": {"serverName": "localhost", "allowInsecure": true}
        });
        stream[settings_key] = serde_json::json!({"path": "/ssh", "host": "ssh.example"});
        let built =
            crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                "outbounds": [{
                    "tag": "ssh-out", "protocol": "ssh",
                    "settings": {"address": "127.0.0.1", "port": server_port,
                                 "username": "tester@example.com", "password": "test-password",
                                 "connectTimeout": 5},
                    "streamSettings": stream
                }]
            }))
            .unwrap()
            .build()
            .unwrap();
        let client = built.outbounds.get("ssh-out").unwrap();
        let context = SessionContext::new("test", Destination::from(echo_address));
        roundtrip(
            client
                .connect(&context)
                .await
                .unwrap_or_else(|e| panic!("{network} tls={tls}: {e}")),
            b"SSH over upgrade echo",
        )
        .await;
        client.close().await.unwrap();
        server.close().unwrap();
    }
}

#[test]
fn json_ssh_upgrade_rejected_combinations() {
    let outbound = |stream: serde_json::Value| {
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
            "outbounds": [{
                "tag": "ssh-out", "protocol": "ssh",
                "settings": {"address": "127.0.0.1", "port": 22,
                             "username": "tester@example.com", "password": "test-password"},
                "streamSettings": stream
            }]
        }))
        .unwrap()
        .build()
        .map(|_| ())
        .unwrap_err()
        .to_string()
    };
    // upgrade + tcp header
    let error = outbound(serde_json::json!({
        "network": "ws", "security": "none",
        "wsSettings": {"path": "/ssh"},
        "tcpSettings": {"header": tcp_header_json()}
    }));
    assert!(error.contains("tcp http header"), "{error}");
    // upgrade + httpcustomSettings pairing
    let error = outbound(serde_json::json!({
        "network": "ws", "security": "none",
        "wsSettings": {"path": "/ssh"},
        "httpcustomSettings": http_custom_settings(true)
    }));
    assert!(error.contains("httpcustom"), "{error}");
    // upgrade + slowdnsSettings pairing
    let error = outbound(serde_json::json!({
        "network": "httpupgrade", "security": "none",
        "httpupgradeSettings": {"path": "/ssh"},
        "slowdnsSettings": {"domain": "t.example.com",
                            "publicKey": "00".repeat(32),
                            "resolver": "127.0.0.1"}
    }));
    assert!(error.contains("slowdns"), "{error}");
    // xhttp stays unsupported for SSH (grpc is supported)
    let error = outbound(serde_json::json!({
        "network": "xhttp", "security": "none",
        "xhttpSettings": {"path": "/ssh"}
    }));
    assert!(error.contains("SSH"), "{error}");
}

#[tokio::test]
async fn runtime_added_user_authenticates_and_removed_user_is_rejected() {
    use crate::proxy::UserManager;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));
    let inbound = Arc::new(
        InboundServer::new(
            "ssh-usermanage-e2e",
            serde_json::from_value(serde_json::json!({
                "clients": [{"email": "alice@example.com", "password": "secret"}]
            }))
            .unwrap(),
        )
        .unwrap(),
    );
    let host_key_pin = inbound.host_key_fingerprints()[0].clone();
    let direct: Arc<dyn OutboundHandler> = Arc::new(crate::proxy::freedom::Handler::new("direct"));
    let dispatcher = Arc::new(crate::app::dispatcher::DefaultDispatcher::new(
        std::collections::HashMap::from([("direct".into(), direct)]),
        Arc::new(crate::app::router::Router::new(
            Vec::new(),
            Some("direct".into()),
        )),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let server_inbound = inbound.clone();
    let _server = Task(tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let inbound = server_inbound.clone();
            let dispatcher = dispatcher.clone();
            tokio::spawn(async move {
                let _ = inbound
                    .serve_connection(Box::pin(stream), peer, dispatcher)
                    .await;
            });
        }
    }));
    let connect = |username: &str, password: &str| {
        let client = Client::new(
            "ssh-out",
            serde_json::from_value(serde_json::json!({
                "address": "127.0.0.1", "port": server_port,
                "username": username, "password": password,
                "hostKey": host_key_pin, "connectTimeout": 3
            }))
            .unwrap(),
            None,
        )
        .unwrap();
        async move {
            let stream = client
                .connect(&SessionContext::new(
                    "test",
                    Destination::from(target_address),
                ))
                .await?;
            // The client owns the SSH session; dropping it would
            // close the channel stream.
            Ok::<_, crate::common::errors::Error>((client, stream))
        }
    };
    // Bob does not exist yet: login rejected.
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            connect("bob@example.com", "hunter2")
        )
        .await
        .unwrap()
        .is_err()
    );
    // Runtime add (HandlerService AddUserOperation path) takes
    // effect on the next login without restarting the inbound.
    inbound
        .add_user(
            crate::proxy::ssh::config_pb::Account {
                password: "hunter2".into(),
            }
            .to_user("bob@example.com".into(), 0),
        )
        .unwrap();
    let (_client, stream) = tokio::time::timeout(
        Duration::from_secs(5),
        connect("bob@example.com", "hunter2"),
    )
    .await
    .unwrap()
    .unwrap();
    roundtrip(stream, b"runtime user payload").await;
    // Runtime remove rejects new logins; the static user remains.
    inbound.remove_user("bob@example.com").unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            connect("bob@example.com", "hunter2")
        )
        .await
        .unwrap()
        .is_err()
    );
    let (_client, stream) = tokio::time::timeout(
        Duration::from_secs(5),
        connect("alice@example.com", "secret"),
    )
    .await
    .unwrap()
    .unwrap();
    roundtrip(stream, b"static user payload").await;
    inbound.close().await.unwrap();
}

#[tokio::test]
async fn json_ssh_grpc_echo_with_or_without_tls() {
    // SSH over the gRPC transport (HTTP/2 hunk stream below
    // russh), plain and inside TLS, echo TCP through the
    // session. Minimal support: serviceName/multiMode ride
    // the shared carrier/worker gRPC hub like other protocols.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_lines: Vec<String> = cert.cert.pem().lines().map(str::to_owned).collect();
    let key_lines: Vec<String> = cert
        .signing_key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect();
    for tls in [false, true] {
        let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = reserve.local_addr().unwrap().port();
        drop(reserve);
        let server_config =
            crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                "inbounds": [{
                    "tag": "ssh-in", "listen": "127.0.0.1", "port": server_port,
                    "protocol": "ssh",
                    "settings": {"clients": [{"email": "tester@example.com", "password": "test-password"}]},
                    "streamSettings": {"network": "grpc",
                                       "grpcSettings": {"serviceName": "ssh"},
                                       "security": if tls {"tls"} else {"none"},
                                       "tlsSettings": {"certificates": [{
                                           "certificate": cert_lines, "key": key_lines}]}}
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }))
            .unwrap();
        let server = crate::core::Instance::from_config(server_config).unwrap();
        server.start().await.unwrap();
        let built =
            crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
                "outbounds": [{
                    "tag": "ssh-out", "protocol": "ssh",
                    "settings": {"address": "127.0.0.1", "port": server_port,
                                 "username": "tester@example.com", "password": "test-password",
                                 "connectTimeout": 5},
                    "streamSettings": {"network": "grpc",
                                       "grpcSettings": {"serviceName": "ssh"},
                                       "security": if tls {"tls"} else {"none"},
                                       "tlsSettings": {"serverName": "localhost", "allowInsecure": true}}
                }]
            }))
            .unwrap()
            .build()
            .unwrap();
        let client = built.outbounds.get("ssh-out").unwrap();
        let context = SessionContext::new("test", Destination::from(echo_address));
        roundtrip(
            client
                .connect(&context)
                .await
                .unwrap_or_else(|e| panic!("grpc tls={tls}: {e}")),
            b"SSH over gRPC echo",
        )
        .await;
        client.close().await.unwrap();
        server.close().unwrap();
    }
}

#[tokio::test]
async fn httpcustom_inbound_serves_non_ssh_protocols() {
    // HTTP Custom inbound is a generic worker prelude layer:
    // a VLESS inbound on network=httpcustom accepts the
    // prelude (inside no TLS here) and then the VLESS stream.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }));
    let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let server_config =
        crate::infra::conf::xray::ConfigLoader::load_from_json_value(serde_json::json!({
            "inbounds": [{
                "tag": "vless-in", "listen": "127.0.0.1", "port": server_port,
                "protocol": "vless",
                "settings": {"clients": [{
                    "id": "a0000000-0000-0000-0000-000000000001",
                    "email": "alice@example.com"
                }], "decryption": "none"},
                "streamSettings": {"network": "httpcustom", "security": "none"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                           "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
        }))
        .unwrap();
    let server = crate::core::Instance::from_config(server_config).unwrap();
    server.start().await.unwrap();
    let settings: crate::transport::internet::httpcustom::Settings =
        serde_json::from_value(http_custom_settings(true)).unwrap();
    let client = crate::proxy::vless::OutboundClient::new(
        "vless-out",
        Destination::tcp("127.0.0.1".parse().unwrap(), server_port),
        "a0000000-0000-0000-0000-000000000001".parse().unwrap(),
        None,
        None,
        None,
        None,
    )
    .with_httpcustom(settings)
    .unwrap();
    let context = SessionContext::new("test", Destination::from(echo_address));
    let mut stream = client.connect(&context).await.unwrap();
    stream
        .write_all(b"VLESS over HTTP Custom inbound")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut received = [0u8; 30];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"VLESS over HTTP Custom inbound");
    server.close().unwrap();
}
