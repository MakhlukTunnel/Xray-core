use super::listener::ListeningInbound;
use crate::app::proxyman::DefaultInboundManager;
use crate::common::{
    errors::{Error, Result},
    net::BoxStream,
};
use crate::core::Instance;
use crate::features::inbound::{InboundHandler, InboundManager, InboundResult};
use crate::infra::conf::Config;
use async_trait::async_trait;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
struct Echo {
    tag: String,
    datagrams: bool,
    #[cfg(target_os = "linux")]
    expected_mark: Option<u32>,
    starts: AtomicUsize,
    closes: AtomicUsize,
}

impl Echo {
    fn new(tag: &str) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            ..Self::default()
        })
    }
}

#[async_trait]
impl InboundHandler for Echo {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn supports_datagram(&self) -> bool {
        self.datagrams
    }
    fn supports_unix(&self) -> bool {
        true
    }
    async fn handle_datagram(
        &self,
        packet: Vec<u8>,
        peer: SocketAddr,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        _: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(mark) = self.expected_mark {
            assert_eq!(socket.mark(), mark);
        }
        socket.send_to(&packet, peer).await?;
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn handle_connection(&self, _: BoxStream, _: SocketAddr) -> Result<InboundResult> {
        Err(Error::Closed)
    }
    async fn serve_connection(
        &self,
        mut stream: BoxStream,
        _: SocketAddr,
        _: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        let (mut read, mut write) = tokio::io::split(&mut stream);
        tokio::io::copy(&mut read, &mut write).await?;
        Ok(())
    }
}

fn ephemeral() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_sockopt_reaches_udp_and_mixed_keepalive_fails_before_bind() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let instance = Instance::new(Config::default()).unwrap();
        instance.inbound_manager.start().await.unwrap();
        // SO_MARK needs CAP_NET_ADMIN: root on the VPS has it, the
        // unprivileged GitHub runner does not (EPERM). Probe first and
        // only assert the mark when the environment allows setting it;
        // the UDP echo and keepalive parts run either way.
        let can_mark = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)
            .and_then(|socket| socket.set_mark(63))
            .is_ok();
        let inner = Arc::new(Echo {
            tag: "marked".into(),
            datagrams: true,
            expected_mark: can_mark.then_some(63),
            ..Default::default()
        });
        let handler = Arc::new(
            super::worker::StreamInboundHandler::new(inner, None, false, None, None)
                .with_socket_options(if can_mark {
                    crate::transport::internet::SocketOptions::new().with_mark(63)
                } else {
                    crate::transport::internet::SocketOptions::new()
                }),
        );
        let listener = instance
            .inbound_manager
            .add_listener(ephemeral(), handler, instance.dispatcher.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind(ephemeral()).await.unwrap();
        client.send_to(b"mark", addr).await.unwrap();
        let mut reply = [0; 4];
        let (n, _) = client.recv_from(&mut reply).await.unwrap();
        assert_eq!(n, 4);
        assert_eq!(&reply, b"mark");
        let invalid = Arc::new(
            super::worker::StreamInboundHandler::new(Echo::new("invalid"), None, false, None, None)
                .with_socket_options(crate::transport::internet::SocketOptions {
                    tcp_keep_alive_idle: 17,
                    tcp_keep_alive_interval: -1,
                    ..Default::default()
                }),
        );
        assert!(
            instance
                .inbound_manager
                .add_listener(ephemeral(), invalid, instance.dispatcher.clone())
                .await
                .is_err()
        );
        assert!(
            instance
                .inbound_manager
                .get_handler("invalid")
                .await
                .is_err()
        );
        instance.inbound_manager.close().await.unwrap();
    })
    .await
    .expect("managed socket options timed out");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_tcp_and_udp_listeners_share_port_and_survive_sibling_removal() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        for ip in ["127.0.0.1", "::1"] {
            let instance = Instance::new(Config::default()).unwrap();
            instance.inbound_manager.start().await.unwrap();
            let addr = SocketAddr::new(ip.parse().unwrap(), 0);
            let first = Arc::new(Echo {
                tag: "first".into(),
                datagrams: true,
                ..Default::default()
            });
            let second = Arc::new(Echo {
                tag: "second".into(),
                datagrams: true,
                ..Default::default()
            });
            let listener = instance
                .inbound_manager
                .add_listener(addr, first, instance.dispatcher.clone())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let sibling = instance
                .inbound_manager
                .add_listener(address, second, instance.dispatcher.clone())
                .await
                .unwrap();
            assert_eq!(sibling.local_addr(), Some(address));
            let client = tokio::net::UdpSocket::bind(addr).await.unwrap();
            for solo in [false, true] {
                if solo {
                    instance
                        .inbound_manager
                        .remove_handler("first")
                        .await
                        .unwrap();
                }
                for _ in 0..16 {
                    let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
                    tcp.write_all(b"managed").await.unwrap();
                    // close() waits for the accept loop, while already accepted
                    // connections finish independently. Drain the echo through
                    // EOF before testing exclusive ownership of the listen port.
                    tcp.shutdown().await.unwrap();
                    let mut response = [0; 7];
                    tcp.read_exact(&mut response).await.unwrap();
                    assert_eq!(&response, b"managed");
                    assert_eq!(tcp.read(&mut response).await.unwrap(), 0);
                    client.send_to(b"managed", address).await.unwrap();
                    let (n, peer) = client.recv_from(&mut response).await.unwrap();
                    assert_eq!(n, 7);
                    assert_eq!(peer, address);
                    assert_eq!(&response, b"managed");
                }
            }
            instance.inbound_manager.close().await.unwrap();
            let _tcp = std::net::TcpListener::bind(address)
                .unwrap_or_else(|e| panic!("exclusive TCP rebind {address}: {e}"));
            let _udp = std::net::UdpSocket::bind(address)
                .unwrap_or_else(|e| panic!("exclusive UDP rebind {address}: {e}"));
        }
    })
    .await
    .expect("managed shared listener lifecycle timed out");
}

#[tokio::test]
async fn dynamic_listener_is_ready_on_success_and_port_is_released_on_remove() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let instance = Instance::new(Config::default()).unwrap();
        instance.inbound_manager.start().await.unwrap();
        let echo = Echo::new("dynamic");
        let listener = instance
            .inbound_manager
            .add_listener(ephemeral(), echo.clone(), instance.dispatcher.clone())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
        assert!(
            instance
                .inbound_manager
                .get_handler("dynamic")
                .await
                .is_ok()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"first").await.unwrap();
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"first");
        assert!(
            instance
                .inbound_manager
                .add_listener(
                    ephemeral(),
                    Echo::new("dynamic"),
                    instance.dispatcher.clone()
                )
                .await
                .is_err()
        );
        assert_eq!(echo.starts.load(Ordering::SeqCst), 1);
        instance
            .inbound_manager
            .remove_handler("dynamic")
            .await
            .unwrap();
        assert!(
            instance
                .inbound_manager
                .get_handler("dynamic")
                .await
                .is_err()
        );
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        // Listener removal does not cancel generic already accepted streams.
        stream.write_all(b"after").await.unwrap();
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"after");
        assert_eq!(echo.closes.load(Ordering::SeqCst), 1);
        let replacement = instance
            .inbound_manager
            .add_listener(addr, Echo::new("dynamic"), instance.dispatcher.clone())
            .await
            .unwrap();
        assert_eq!(replacement.local_addr(), Some(addr));
        instance.inbound_manager.close().await.unwrap();
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    })
    .await
    .expect("dynamic listener test timed out");
}

#[tokio::test]
async fn failed_bind_rolls_back_tag_and_closes_handler() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    let instance = Instance::new(Config::default()).unwrap();
    instance.inbound_manager.start().await.unwrap();
    let occupied = std::net::TcpListener::bind(ephemeral()).unwrap();
    let addr = occupied.local_addr().unwrap();
    let echo = Echo::new("busy");
    let error = instance
        .inbound_manager
        .add_listener(addr, echo.clone(), instance.dispatcher.clone())
        .await
        .err()
        .expect("busy port");
    assert!(
        matches!(error.root_cause(), Error::Io(e) if e.kind() == std::io::ErrorKind::AddrInUse)
    );
    assert!(
        error
            .to_string()
            .contains(&format!("listen tcp {addr}: bind:"))
    );
    assert_eq!(echo.starts.load(Ordering::SeqCst), 1);
    assert_eq!(echo.closes.load(Ordering::SeqCst), 1);
    assert!(instance.inbound_manager.get_handler("busy").await.is_err());
    drop(occupied);
    instance
        .inbound_manager
        .add_listener(addr, Echo::new("busy"), instance.dispatcher.clone())
        .await
        .unwrap();
    instance.inbound_manager.close().await.unwrap();
}

#[tokio::test]
async fn untagged_failed_bind_is_rolled_back_and_shutdown_releases_listeners() {
    let instance = Instance::new(Config::default()).unwrap();
    instance.inbound_manager.start().await.unwrap();
    let listener = instance
        .inbound_manager
        .add_listener(ephemeral(), Echo::new(""), instance.dispatcher.clone())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    // Another Xray listener now permits port sharing, as in the primary.
    // Use an exclusive external owner to exercise failed-bind rollback.
    let occupied = std::net::TcpListener::bind(ephemeral()).unwrap();
    assert!(
        instance
            .inbound_manager
            .add_listener(
                occupied.local_addr().unwrap(),
                Echo::new(""),
                instance.dispatcher.clone()
            )
            .await
            .is_err()
    );
    assert_eq!(instance.inbound_manager.list_handlers().await.len(), 1);
    assert!(instance.inbound_manager.remove_handler("").await.is_err());
    instance.close().unwrap();
    // Synchronous shutdown requests task cancellation; wait for the runtime to
    // drop the socket before verifying the address can be reused.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if std::net::TcpListener::bind(addr).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_a_started_listener_releases_its_port() {
    let instance = Instance::new(Config::default()).unwrap();
    let listener =
        ListeningInbound::new(ephemeral(), Echo::new("drop"), instance.dispatcher.clone());
    listener.start().await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if std::net::TcpListener::bind(addr).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_roundtrips_and_unlinks_path_on_close() {
    let path = format!(
        "/tmp/xray-rs-unix-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let instance = Instance::new(Config::default()).unwrap();
    instance.inbound_manager.start().await.unwrap();
    let listener = instance
        .inbound_manager
        .add_unix_listener(&path, Echo::new("unix"), instance.dispatcher.clone())
        .await
        .unwrap();
    assert!(listener.local_addr().is_none());
    assert!(std::path::Path::new(&path).exists());

    let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
    client.write_all(b"unix").await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"unix");

    instance.inbound_manager.close().await.unwrap();
    assert!(!std::path::Path::new(&path).exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn abstract_unix_listener_roundtrips_without_a_filesystem_path() {
    use std::{os::unix::ffi::OsStrExt, path::Path};

    let name = format!("@xray-rs-abstract-{}", std::process::id());
    let instance = Instance::new(Config::default()).unwrap();
    instance.inbound_manager.start().await.unwrap();
    let listener = instance
        .inbound_manager
        .add_unix_listener(
            &name,
            Echo::new("abstract-unix"),
            instance.dispatcher.clone(),
        )
        .await
        .unwrap();
    assert!(listener.local_addr().is_none());

    let mut abstract_name = vec![0];
    abstract_name.extend_from_slice(name.trim_start_matches('@').as_bytes());
    let sockaddr =
        socket2::SockAddr::unix(Path::new(std::ffi::OsStr::from_bytes(&abstract_name))).unwrap();
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    socket.connect(&sockaddr).unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut client = tokio::net::UnixStream::from_std(socket.into()).unwrap();
    client.write_all(b"abstract").await.unwrap();
    let mut reply = [0u8; 8];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"abstract");

    instance.inbound_manager.close().await.unwrap();
}

#[tokio::test]
async fn concurrent_duplicate_inbound_add_has_one_winner() {
    let manager = Arc::new(DefaultInboundManager::new());
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let manager = manager.clone();
        tasks.push(tokio::spawn(async move {
            manager.add_handler(Echo::new("same")).await
        }));
    }
    let mut successes = 0;
    for task in tasks {
        if task.await.unwrap().is_ok() {
            successes += 1;
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(manager.list_handlers().await.len(), 1);
}

#[tokio::test]
async fn configured_http_inbound_is_listed_serves_traffic_and_is_removed_from_instance() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reservation, addr) = crate::testing::reserve_tcp_port();
        let echo = tokio::net::TcpListener::bind(ephemeral()).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let config: Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": addr.port()}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        })).unwrap();
        let instance = Instance::new(config).unwrap();
        assert_eq!(instance.inbound_manager.list_handlers().await.len(), 1);
        instance.inbound_manager.start().await.unwrap();
        drop(reservation);
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes()).await.unwrap();
        let mut header = Vec::new();
        loop {
            header.push(stream.read_u8().await.unwrap());
            if header.ends_with(b"\r\n\r\n") { break; }
            assert!(header.len() < 4096);
        }
        assert!(String::from_utf8_lossy(&header).contains("200"));
        stream.write_all(b"runtime").await.unwrap();
        let mut reply = [0; 7];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"runtime");
        let service = crate::app::proxyman::command::HandlerService::new(
            Some(instance.inbound_manager.clone()), Some(instance.outbound_manager.clone()),
        );
        assert!(service.remove_inbound("http").await.unwrap());
        assert!(instance.inbound_manager.list_handlers().await.is_empty());
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        drop(stream);
        server.await.unwrap();
    }).await.expect("configured HTTP inbound test timed out");
}

#[tokio::test]
async fn instance_bind_failure_is_reported_and_running_flag_is_cleared() {
    if crate::testing::run_listener_test_in_child().await {
        return;
    }
    let occupied = std::net::TcpListener::bind(ephemeral()).unwrap();
    let addr = occupied.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind(ephemeral()).unwrap();
    let started_addr = reservation.local_addr().unwrap();
    let config: Config = serde_json::from_value(serde_json::json!({
        "inbounds": [
            {"tag": "started", "protocol": "http", "listen": "127.0.0.1", "port": started_addr.port()},
            {"tag": "", "protocol": "http", "listen": "127.0.0.1", "port": addr.port()}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))
    .unwrap();
    let instance = Instance::new(config).unwrap();
    drop(reservation);
    assert!(instance.start().await.is_err());
    assert!(!instance.is_running());
    // The tagged listener starts first; startup rollback must release it.
    assert!(std::net::TcpListener::bind(started_addr).is_ok());
}

struct Broken {
    tag: &'static str,
    closes: AtomicUsize,
    fail_start: bool,
}

#[async_trait]
impl InboundHandler for Broken {
    fn tag(&self) -> &str {
        self.tag
    }
    async fn start(&self) -> Result<()> {
        if self.fail_start {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    async fn close(&self) -> Result<()> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Err(Error::Closed)
    }
    async fn handle_connection(&self, _: BoxStream, _: SocketAddr) -> Result<InboundResult> {
        Err(Error::Closed)
    }
}

#[tokio::test]
async fn start_failure_is_rolled_back_even_when_cleanup_fails() {
    let manager = DefaultInboundManager::new();
    manager.start().await.unwrap();
    let broken = Arc::new(Broken {
        tag: "broken",
        closes: AtomicUsize::new(0),
        fail_start: true,
    });
    assert!(manager.add_handler(broken.clone()).await.is_err());
    assert_eq!(broken.closes.load(Ordering::SeqCst), 1);
    assert!(manager.get_handler("broken").await.is_err());
    manager.add_handler(Echo::new("broken")).await.unwrap();
}

#[tokio::test]
async fn remove_ignores_close_error_and_close_attempts_every_handler() {
    let manager = DefaultInboundManager::new();
    let broken = Arc::new(Broken {
        tag: "broken",
        closes: AtomicUsize::new(0),
        fail_start: false,
    });
    let echo = Echo::new("echo");
    manager.add_handler(broken.clone()).await.unwrap();
    manager.add_handler(echo.clone()).await.unwrap();
    assert!(manager.close().await.is_err());
    assert_eq!(echo.closes.load(Ordering::SeqCst), 1);
    manager.remove_handler("broken").await.unwrap();
    assert!(manager.get_handler("broken").await.is_err());
    assert_eq!(broken.closes.load(Ordering::SeqCst), 2);
    assert!(manager.remove_handler("missing").await.is_err());
}

// Mirrors testing/interop/handler_api/inbound_manager.go, linked against Xray.
struct RecordedHandler {
    tag: &'static str,
    events: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait]
impl InboundHandler for RecordedHandler {
    fn tag(&self) -> &str {
        self.tag
    }
    async fn start(&self) -> Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("start {}", self.tag));
        if self.tag == "fail" {
            return Err(Error::Message("start failure".into()));
        }
        Ok(())
    }
    async fn close(&self) -> Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("close {}", self.tag));
        Err(Error::Message(format!("stop({})", self.tag)))
    }
    async fn handle_connection(&self, _: BoxStream, _: SocketAddr) -> Result<InboundResult> {
        Err(Error::Closed)
    }
}

#[tokio::test]
async fn inbound_manager_order_and_errors_match_go() {
    let manager = DefaultInboundManager::new();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let entry = |tag| {
        Arc::new(RecordedHandler {
            tag,
            events: events.clone(),
        })
    };
    manager.add_handler(entry("")).await.unwrap();
    manager.add_handler(entry("first")).await.unwrap();
    manager.start().await.unwrap();
    assert_eq!(
        manager
            .add_handler(entry("first"))
            .await
            .unwrap_err()
            .to_string(),
        "app/proxyman/inbound: existing tag found: first"
    );
    assert_eq!(
        manager
            .add_handler(entry("fail"))
            .await
            .unwrap_err()
            .to_string(),
        "start failure"
    );
    assert_eq!(
        manager.get_handler("fail").await.err().unwrap().to_string(),
        "app/proxyman/inbound: handler not found: fail"
    );
    for tag in ["", "missing"] {
        assert_eq!(
            manager.remove_handler(tag).await.unwrap_err().to_string(),
            "common: not enough information for making a decision"
        );
    }
    let list = manager.list_handlers().await;
    assert_eq!(
        list.iter().map(|h| h.tag()).collect::<Vec<_>>(),
        ["", "first"]
    );
    assert_eq!(
        manager.close().await.unwrap_err().to_string(),
        "app/proxyman/inbound: failed to close all handlers > app/proxyman/inbound: stop(first)stop()"
    );
    manager.remove_handler("first").await.unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "start first",
            "start ",
            "start fail",
            "close fail",
            "close first",
            "close ",
            "close first"
        ]
    );
}

#[tokio::test]
async fn readers_wait_for_start_rollback_and_close() {
    struct Pending {
        tag: &'static str,
        shutdowns: AtomicUsize,
        fail: bool,
        resume: tokio::sync::Notify,
    }
    #[async_trait]
    impl InboundHandler for Pending {
        fn tag(&self) -> &str {
            self.tag
        }
        fn shutdown(&self) {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
        }
        async fn start(&self) -> Result<()> {
            self.resume.notified().await;
            if self.fail {
                Err(Error::Closed)
            } else {
                Ok(())
            }
        }
        async fn close(&self) -> Result<()> {
            self.resume.notified().await;
            Ok(())
        }
        async fn handle_connection(&self, _: BoxStream, _: SocketAddr) -> Result<InboundResult> {
            Err(Error::Closed)
        }
    }
    let manager = DefaultInboundManager::new();
    manager.start().await.unwrap();
    for tag in ["pending", ""] {
        let handler = Arc::new(Pending {
            tag,
            shutdowns: Default::default(),
            fail: false,
            resume: Default::default(),
        });
        let mut add = std::pin::pin!(manager.add_handler(handler.clone()));
        assert!(crate::poll_now!(add.as_mut()).is_pending());
        drop(add);
        assert_eq!(handler.shutdowns.load(Ordering::SeqCst), 1);
        assert!(manager.list_handlers().await.is_empty());
    }
    for fail in [true, false] {
        let handler = Arc::new(Pending {
            tag: "pending",
            shutdowns: Default::default(),
            fail,
            resume: Default::default(),
        });
        let mut add = std::pin::pin!(manager.add_handler(handler.clone()));
        assert!(crate::poll_now!(add.as_mut()).is_pending());
        let mut list = std::pin::pin!(manager.list_handlers());
        let mut get = std::pin::pin!(manager.get_handler("pending"));
        assert!(crate::poll_now!(list.as_mut()).is_pending());
        assert!(crate::poll_now!(get.as_mut()).is_pending());
        handler.resume.notify_one();
        if fail {
            assert!(crate::poll_now!(add.as_mut()).is_pending());
            assert!(crate::poll_now!(list.as_mut()).is_pending());
            handler.resume.notify_one();
        }
        assert_eq!(add.await.is_err(), fail);
        assert_eq!(list.await.is_empty(), fail);
        assert_eq!(get.await.is_err(), fail);
        if !fail {
            let mut remove = std::pin::pin!(manager.remove_handler("pending"));
            assert!(crate::poll_now!(remove.as_mut()).is_pending());
            let mut list = std::pin::pin!(manager.list_handlers());
            assert!(crate::poll_now!(list.as_mut()).is_pending());
            handler.resume.notify_one();
            remove.await.unwrap();
            assert!(list.await.is_empty());
        }
    }
}
