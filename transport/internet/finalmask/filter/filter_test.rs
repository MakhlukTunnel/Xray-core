//! Mirrors Go `transport/internet/finalmask/filter/filter_test.go`
//! scenarios: TCP filtering before other masks (blacklist,
//! whitelist, both), filtering on the address a PROXY header
//! reports, UDP filtering, empty filter identity, and UDP read
//! errors carrying partial data.
use super::config_pb::Config;
use super::filter::{FilterListener, FilterPacketConn, Listener, PacketConn, SourceConn};
use crate::common::geodata::rule_parser::parse_ip_rules;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

fn test_config(entries: &[&str]) -> Config {
    let entries: Vec<String> = entries.iter().map(|s| s.to_string()).collect();
    Config {
        blocked_source_ips: parse_ip_rules(&entries, None).unwrap(),
        allowed_source_ips: Vec::new(),
    }
}

fn policies() -> Vec<(&'static str, Config)> {
    let blocked = test_config(&["192.0.2.0/24", "2001:db8::/48"]).blocked_source_ips;
    let allowed = test_config(&["198.51.100.0/24", "2001:db8:1::/48"]).blocked_source_ips;
    let broader =
        test_config(&["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]).blocked_source_ips;
    vec![
        (
            "blacklist",
            Config {
                blocked_source_ips: blocked.clone(),
                allowed_source_ips: Vec::new(),
            },
        ),
        (
            "whitelist",
            Config {
                blocked_source_ips: Vec::new(),
                allowed_source_ips: allowed,
            },
        ),
        (
            "both",
            Config {
                blocked_source_ips: blocked,
                allowed_source_ips: broader,
            },
        ),
    ]
}

#[derive(Clone, Debug)]
struct TestConn {
    id: usize,
    // None = unknown (unix) or missing source address.
    ip: Option<IpAddr>,
    closed: Arc<Mutex<bool>>,
}

fn source_conn(id: usize, ip: &str) -> TestConn {
    TestConn {
        id,
        ip: Some(ip.parse().unwrap()),
        closed: Arc::new(Mutex::new(false)),
    }
}

fn unknown_conn(id: usize) -> TestConn {
    TestConn {
        id,
        ip: None,
        closed: Arc::new(Mutex::new(false)),
    }
}

impl SourceConn for TestConn {
    fn remote_ip(&self) -> Option<IpAddr> {
        self.ip
    }
    fn close(&mut self) {
        *self.closed.lock().unwrap() = true;
    }
}

struct TestListener {
    conns: VecDeque<TestConn>,
}

#[async_trait::async_trait]
impl Listener for TestListener {
    type Conn = TestConn;
    async fn accept(&mut self) -> std::io::Result<TestConn> {
        self.conns
            .pop_front()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF"))
    }
}

#[tokio::test]
async fn tcp_filter_before_other_masks() {
    for (name, config) in policies() {
        let blocked4 = source_conn(0, "192.0.2.1");
        let blocked6 = source_conn(1, "2001:db8::1");
        let unknown = unknown_conn(2);
        let missing = unknown_conn(3);
        let allowed = source_conn(4, "198.51.100.1");
        let allowed6 = source_conn(5, "2001:db8:1::1");
        let all = [
            blocked4.clone(),
            blocked6.clone(),
            unknown.clone(),
            missing.clone(),
            allowed.clone(),
            allowed6.clone(),
        ];
        let raw = TestListener {
            conns: all.into_iter().collect(),
        };
        // Spy mask downstream of the filter, like Go recordMask
        // wrapped by NewFinalMask after the filter listener.
        let mut listener = config.listen(raw).unwrap().unwrap();
        let whitelist = !config.allowed_source_ips.is_empty();
        let mut want = vec![allowed.id, allowed6.id];
        if !whitelist {
            want = [vec![unknown.id, missing.id], want].concat();
        }
        let mut seen = Vec::new();
        for expected in &want {
            let conn = listener.accept().await.unwrap();
            assert_eq!(conn.id, *expected, "{name}");
            seen.push(conn.id);
        }
        assert_eq!(seen, want, "{name}: blocked conn reached next mask");
        let closed = |c: &TestConn| *c.closed.lock().unwrap();
        assert!(closed(&blocked4) && closed(&blocked6), "{name}");
        assert_eq!(closed(&unknown), whitelist, "{name}");
        assert_eq!(closed(&missing), whitelist, "{name}");
        assert!(!closed(&allowed) && !closed(&allowed6), "{name}");
        let err = listener.accept().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof, "{name}");
    }
}

#[tokio::test]
async fn tcp_filter_uses_proxy_header() {
    // The conn reports the PROXY-header address as its source, so
    // the filter follows the header, not the TCP peer (Go
    // proxyproto.Conn.RemoteAddr). Real PROXY parsing belongs to
    // the proxyprotocol mask; here the reported address is modeled
    // directly, as in Go's fake conns.
    for (name, reported, blocked) in [
        ("blocked_header", "192.0.2.1", true),
        ("allowed_header", "198.51.100.1", false),
    ] {
        let conn = source_conn(0, reported);
        let next = source_conn(1, "198.51.100.2");
        let raw = TestListener {
            conns: [conn.clone(), next].into_iter().collect(),
        };
        let mut listener = test_config(&["192.0.2.0/24"]).listen(raw).unwrap().unwrap();
        let got = listener.accept().await.unwrap();
        assert_eq!(got.id, usize::from(blocked), "{name}");
        assert_eq!(*conn.closed.lock().unwrap(), blocked, "{name}");
    }
}

struct Datagram {
    data: Vec<u8>,
    addr: Option<SocketAddr>,
    err: Option<std::io::ErrorKind>,
}

struct TestPacketConn {
    reads: Mutex<VecDeque<Datagram>>,
    closed: Arc<Mutex<bool>>,
}

#[async_trait::async_trait]
impl PacketConn for TestPacketConn {
    async fn read_from(
        &self,
        buf: &mut [u8],
    ) -> (usize, Option<SocketAddr>, Option<std::io::Error>) {
        let Some(packet) = self.reads.lock().unwrap().pop_front() else {
            return (
                0,
                None,
                Some(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF",
                )),
            );
        };
        let n = packet.data.len().min(buf.len());
        buf[..n].copy_from_slice(&packet.data[..n]);
        (
            n,
            packet.addr,
            packet
                .err
                .map(|kind| std::io::Error::new(kind, "short buffer")),
        )
    }
    async fn write_to(&self, buf: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
        Ok(buf.len())
    }
}

fn udp(ip: &str) -> Option<SocketAddr> {
    Some(format!("{ip}:1234").parse().unwrap())
}

fn datagram(data: &str, addr: Option<SocketAddr>) -> Datagram {
    Datagram {
        data: data.as_bytes().to_vec(),
        addr,
        err: None,
    }
}

#[tokio::test]
async fn udp_filter() {
    for (name, config) in policies() {
        let allowed = udp("198.51.100.1");
        let allowed6 = udp("[2001:db8:1::1]");
        let closed = Arc::new(Mutex::new(false));
        let raw = TestPacketConn {
            reads: Mutex::new(
                vec![
                    datagram("blocked", udp("192.0.2.1")),
                    datagram("", udp("[2001:db8::1]")),
                    datagram("unknown", None),
                    datagram("missing address", None),
                    datagram("", allowed),
                    datagram("allowed", allowed),
                    datagram("allowed6", allowed6),
                    datagram("blocked again", udp("192.0.2.2")),
                ]
                .into(),
            ),
            closed: closed.clone(),
        };
        let conn: FilterPacketConn<TestPacketConn> =
            config.wrap_packet_conn_server(raw).unwrap().unwrap();
        let mut buf = [0u8; 64];
        if config.allowed_source_ips.is_empty() {
            for expected in ["unknown", "missing address"] {
                let (n, addr, err) = conn.read_from(&mut buf).await;
                assert!(err.is_none() && addr.is_none(), "{name}");
                assert_eq!(&buf[..n], expected.as_bytes(), "{name}");
            }
        }
        let (n, addr, err) = conn.read_from(&mut buf).await;
        assert_eq!((n, addr, err.is_none()), (0, allowed, true), "{name}");
        let (n, addr, err) = conn.read_from(&mut buf).await;
        assert!(err.is_none() && addr == allowed, "{name}");
        assert_eq!(&buf[..n], b"allowed", "{name}");
        let (n, addr, err) = conn.read_from(&mut buf).await;
        assert!(err.is_none() && addr == allowed6, "{name}");
        assert_eq!(&buf[..n], b"allowed6", "{name}");
        let (_, _, err) = conn.read_from(&mut buf).await;
        assert_eq!(
            err.unwrap().kind(),
            std::io::ErrorKind::UnexpectedEof,
            "{name}"
        );
        assert!(!*closed.lock().unwrap(), "{name}: socket closed");
        assert!(!*conn.into_inner().closed.lock().unwrap(), "{name}");
    }
}

#[tokio::test]
async fn empty_filter() {
    for empty in [Config::default(), Config::default()] {
        let raw = TestListener {
            conns: VecDeque::new(),
        };
        assert!(empty.listen(raw).unwrap().is_none());
        let raw = TestPacketConn {
            reads: Mutex::new(VecDeque::new()),
            closed: Arc::new(Mutex::new(false)),
        };
        assert!(empty.wrap_packet_conn_server(raw).unwrap().is_none());
        // Client wraps and per-connection server wrap are identity.
        assert_eq!(empty.wrap_conn_client(7).unwrap(), 7);
        assert_eq!(empty.wrap_conn_server(7).unwrap(), 7);
        assert_eq!(empty.wrap_packet_conn_client(7).unwrap(), 7);
    }
}

#[tokio::test]
async fn udp_filter_read_error() {
    for (name, config) in policies() {
        let whitelist = !config.allowed_source_ips.is_empty();
        for (case, source, blocked) in [
            ("blocked", udp("192.0.2.1"), true),
            ("allowed", udp("198.51.100.1"), false),
            ("missing address", None, whitelist),
            ("unknown address", None, whitelist),
        ] {
            let raw = TestPacketConn {
                reads: Mutex::new(
                    vec![Datagram {
                        data: b"partial".to_vec(),
                        addr: source,
                        err: Some(std::io::ErrorKind::InvalidData),
                    }]
                    .into(),
                ),
                closed: Arc::new(Mutex::new(false)),
            };
            let conn = config.wrap_packet_conn_server(raw).unwrap().unwrap();
            let mut buf = [0u8; 32];
            let (n, addr, err) = conn.read_from(&mut buf).await;
            assert_eq!(err.unwrap().kind(), std::io::ErrorKind::InvalidData);
            if blocked {
                assert_eq!((n, addr), (0, None), "{name}/{case}");
            } else {
                assert_eq!((n, addr), (7, source), "{name}/{case}");
                assert_eq!(&buf[..n], b"partial", "{name}/{case}");
            }
        }
    }
}

#[tokio::test]
async fn real_tcp_listener_filters_loopback() {
    // End-to-end on a real socket: whitelist without loopback
    // drops the first connection, then a permissive listener
    // accepts. (Source IPs other than loopback cannot be faked
    // with real sockets; the matrix above covers them.)
    let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw.local_addr().unwrap();
    let config = Config {
        blocked_source_ips: Vec::new(),
        allowed_source_ips: test_config(&["198.51.100.0/24"]).blocked_source_ips,
    };
    let mut listener: FilterListener<tokio::net::TcpListener> =
        config.listen(raw).unwrap().unwrap();
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "blocked loopback was accepted");
    drop(client);
    drop(listener);

    let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw.local_addr().unwrap();
    let mut listener = test_config(&["192.0.2.0/24"]).listen(raw).unwrap().unwrap();
    let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.peer_addr().unwrap().ip().to_string(), "127.0.0.1");
}

fn spawn_driver(args: &[&str]) -> std::process::Child {
    let driver = std::env::var("XRAY_FILTER_GO").expect("XRAY_FILTER_GO");
    std::process::Command::new(driver)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap()
}

fn read_line(child: &mut std::process::Child) -> String {
    use std::io::BufRead;
    let stdout = child.stdout.as_mut().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .unwrap();
    line.trim().to_string()
}

/// Interop vs official Go filter (testing/interop/finalmask/
/// filter.go), both directions, TCP and UDP: blocked loopback
/// (127.0.0.0/8) gets no echo, allowed (block only 192.0.2.0/24)
/// echoes. Needs UDP for the packet cases, so it runs on the VPS.
#[ignore = "needs XRAY_FILTER_GO driver and UDP"]
#[tokio::test]
async fn filter_interop_go() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Go filter server <- Rust client.
    for (cidr, blocked) in [("127.0.0.0/8", true), ("192.0.2.0/24", false)] {
        let mut server = spawn_driver(&["tcp-server", cidr]);
        let addr = read_line(&mut server);
        let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 64];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf)).await;
        if blocked {
            assert!(
                matches!(read, Ok(Ok(0)) | Ok(Err(_))),
                "go tcp filter let blocked source through: {read:?}"
            );
        } else {
            let n = read.unwrap().unwrap();
            assert_eq!(&buf[..n], b"ping");
        }
        server.kill().unwrap();
    }
    for (cidr, blocked) in [("127.0.0.0/8", true), ("192.0.2.0/24", false)] {
        let mut server = spawn_driver(&["udp-server", cidr]);
        let addr = read_line(&mut server);
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", &addr).await.unwrap();
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await;
        if blocked {
            assert!(read.is_err(), "go udp filter let blocked source through");
        } else {
            let (n, _) = read.unwrap().unwrap();
            assert_eq!(&buf[..n], b"ping");
        }
        server.kill().unwrap();
    }
    // Rust filter server <- Go plain client.
    for (cidr, blocked) in [("127.0.0.0/8", true), ("192.0.2.0/24", false)] {
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw.local_addr().unwrap().to_string();
        let mut listener = test_config(&[cidr]).listen(raw).unwrap().unwrap();
        let echo = tokio::spawn(async move {
            if let Ok(mut conn) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = conn.read(&mut buf).await {
                    let _ = conn.write_all(&buf[..n]).await;
                }
            }
        });
        // Blocking read_line would starve the echo task on the
        // current-thread runtime; run the client off-thread.
        let out = tokio::task::spawn_blocking(move || {
            let mut client = spawn_driver(&["tcp-client", &addr]);
            let out = read_line(&mut client);
            client.kill().unwrap();
            out
        })
        .await
        .unwrap();
        assert_eq!(out, if blocked { "EOF" } else { "ping" }, "tcp {cidr}");
        echo.abort();
    }
    for (cidr, blocked) in [("127.0.0.0/8", true), ("192.0.2.0/24", false)] {
        let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = raw.local_addr().unwrap().to_string();
        let conn = test_config(&[cidr])
            .wrap_packet_conn_server(raw)
            .unwrap()
            .unwrap();
        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, src, err) = conn.read_from(&mut buf).await;
            if err.is_none() {
                if let Some(src) = src {
                    let _ = conn.write_to(&buf[..n], src).await;
                }
            }
        });
        let out = tokio::task::spawn_blocking(move || {
            let mut client = spawn_driver(&["udp-client", &addr]);
            let out = read_line(&mut client);
            client.kill().unwrap();
            out
        })
        .await
        .unwrap();
        assert_eq!(out, if blocked { "TIMEOUT" } else { "ping" }, "udp {cidr}");
        echo.abort();
    }
}
