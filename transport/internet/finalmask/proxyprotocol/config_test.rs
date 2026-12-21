//! Counterpart of Go `config_test.go` (`TestClientHeader` matrix:
//! version 0/1/2 x no source / IPv4 source / IPv6 source through
//! the client and server wraps), plus format/parse/error cases
//! for the go-proxyproto behavior and the filter pairing.
use super::config::{Addr, Command, Header, Transport};
use super::config_pb::Config;
use crate::transport::internet::finalmask::filter::SourceConn;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn tcp(text: &str) -> Addr {
    Addr::Tcp(text.parse().unwrap())
}

fn normalized(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{}", addr.port()),
            None => addr.to_string(),
        },
        _ => addr.to_string(),
    }
}

/// Go TestClientHeader, same matrix and assertions (addresses
/// compared in Go rendering, where v4-mapped collapses to v4).
#[tokio::test]
async fn client_header() {
    for version in [0u32, 1, 2] {
        for source_ip in ["", "198.51.100.7", "2001:db8::7"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listener_addr = listener.local_addr().unwrap();
            let config = Config { version };
            let client = tokio::net::TcpStream::connect(listener_addr).await.unwrap();
            let client_local = client.local_addr().unwrap();
            let source = if source_ip.is_empty() {
                None
            } else {
                Some(Addr::Tcp(SocketAddr::new(
                    source_ip.parse().unwrap(),
                    12345,
                )))
            };
            let mut client = config.wrap_conn_client(client, source).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let mut server = config.wrap_conn_server(server);
            let header = server
                .proxy_header()
                .await
                .unwrap()
                .expect("proxy header")
                .clone();
            let want_version = if version == 0 { 2 } else { version as u8 };
            assert_eq!(header.version, want_version, "v{version}/{source_ip}");
            assert_eq!(header.command, Command::Proxy);
            let want_source = if source_ip.is_empty() {
                client_local.to_string()
            } else if source_ip.contains(':') {
                format!("[{source_ip}]:12345")
            } else {
                format!("{source_ip}:12345")
            };
            assert_eq!(
                normalized(server.remote_addr().unwrap()),
                want_source,
                "v{version}/{source_ip}"
            );
            assert_eq!(
                normalized(server.local_addr().unwrap()),
                listener_addr.to_string(),
                "v{version}/{source_ip}"
            );
            for client_to_server in [true, true, false] {
                let payload = b"application payload";
                if client_to_server {
                    client.write_all(payload).await.unwrap();
                    let mut buf = vec![0u8; payload.len()];
                    server.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, payload);
                } else {
                    server.write_all(payload).await.unwrap();
                    let mut buf = vec![0u8; payload.len()];
                    client.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, payload);
                }
            }
        }
    }
}

#[test]
fn format_vectors() {
    // v1 TCP4 / TCP6 (v4 side serialized v4-mapped) / UNKNOWN.
    let header = Header::from_addrs(
        1,
        Some(tcp("192.0.2.1:1234")),
        Some(tcp("198.51.100.2:443")),
    );
    assert_eq!(header.transport, Transport::TcpV4);
    assert_eq!(
        header.format().unwrap(),
        b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n"
    );
    let header = Header::from_addrs(
        1,
        Some(tcp("[2001:db8::7]:12345")),
        Some(tcp("127.0.0.1:8080")),
    );
    assert_eq!(header.transport, Transport::TcpV6);
    assert_eq!(
        header.format().unwrap(),
        b"PROXY TCP6 2001:db8::7 ::ffff:127.0.0.1 12345 8080\r\n"
    );
    // Mismatched kinds stay LOCAL/UNSPEC (UDP source, TCP dest).
    let header = Header::from_addrs(
        1,
        Some(Addr::Udp("192.0.2.1:1234".parse().unwrap())),
        Some(tcp("198.51.100.2:443")),
    );
    assert_eq!(header.command, Command::Local);
    assert_eq!(header.format().unwrap(), b"PROXY UNKNOWN\r\n");

    // v2 TCP4 exact bytes.
    let header = Header::from_addrs(
        2,
        Some(tcp("192.0.2.1:1234")),
        Some(tcp("198.51.100.2:443")),
    );
    let mut want = Vec::new();
    want.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    want.extend_from_slice(&[0x21, 0x11, 0, 12]);
    want.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2, 0x04, 0xd2, 0x01, 0xbb]);
    assert_eq!(header.format().unwrap(), want);

    // v2 UNSPEC/LOCAL with TLVs, and version coercion like Go.
    let mut header = Header::from_addrs(0, None, None);
    assert_eq!(header.version, 2);
    header.set_raw_tlvs(vec![0x02, 0x00, 0x03, b'a', b'b', b'c']);
    let bytes = header.format().unwrap();
    assert_eq!(&bytes[12..16], &[0x20, 0x00, 0, 6]);
    assert_eq!(&bytes[16..], &[0x02, 0x00, 0x03, b'a', b'b', b'c']);
    assert_eq!(Header::from_addrs(3, None, None).version, 2);

    // v2 unix stream: 108-byte zero-padded names, no ports.
    let header = Header::from_addrs(
        2,
        Some(Addr::Unix {
            datagram: false,
            name: "/tmp/src.sock".into(),
        }),
        Some(Addr::Unix {
            datagram: false,
            name: "/tmp/dst.sock".into(),
        }),
    );
    assert_eq!(header.transport, Transport::UnixStream);
    let bytes = header.format().unwrap();
    assert_eq!(&bytes[12..16], &[0x21, 0x31, 0, 216]);
    assert_eq!(&bytes[16..29], b"/tmp/src.sock");
    assert!(bytes[29..124].iter().all(|&b| b == 0));
}

async fn parse_one(bytes: &[u8]) -> Result<(Header, Vec<u8>), String> {
    let (mut client, server) = tokio::io::duplex(8192);
    client.write_all(bytes).await.unwrap();
    drop(client);
    let config = Config { version: 2 };
    let mut conn = config.wrap_conn_server_addrs(server, None, None);
    let header = conn
        .proxy_header()
        .await
        .map_err(|e| e.to_string())?
        .expect("header")
        .clone();
    let mut rest = Vec::new();
    conn.read_to_end(&mut rest).await.unwrap();
    Ok((header, rest))
}

#[tokio::test]
async fn parse_headers() {
    // v1 with payload in the same write: leftover preserved.
    let (header, rest) = parse_one(b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\nhello")
        .await
        .unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(header.source.unwrap().go_string(), "192.0.2.1:1234");
    assert_eq!(rest, b"hello");

    // v1 UNKNOWN ignores the rest of the line, command LOCAL.
    let (header, rest) = parse_one(b"PROXY UNKNOWN whatever here\r\nhello")
        .await
        .unwrap();
    assert_eq!(header.command, Command::Local);
    assert_eq!(rest, b"hello");

    // v2 TCP6 + TLVs + payload.
    let mut wire = Header::from_addrs(
        2,
        Some(tcp("[2001:db8::7]:12345")),
        Some(tcp("[2001:db8::8]:443")),
    );
    wire.set_raw_tlvs(vec![0x01, 0x00, 0x01, 0x00]);
    let mut bytes = wire.format().unwrap();
    bytes.extend_from_slice(b"payload");
    let (header, rest) = parse_one(&bytes).await.unwrap();
    assert_eq!(header, wire);
    assert_eq!(rest, b"payload");

    // v2 LOCAL/UNSPEC length 0, and LOCAL with a non-fitting
    // length skipped whole and normalized to UNSPEC.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    bytes.extend_from_slice(&[0x20, 0x00, 0, 0]);
    bytes.extend_from_slice(b"hi");
    let (header, rest) = parse_one(&bytes).await.unwrap();
    assert_eq!(header.command, Command::Local);
    assert_eq!(rest, b"hi");

    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    bytes.extend_from_slice(&[0x20, 0x11, 0, 3, 1, 2, 3]);
    bytes.extend_from_slice(b"hi");
    let (header, rest) = parse_one(&bytes).await.unwrap();
    assert_eq!(header.transport, Transport::Unspec);
    assert_eq!(rest, b"hi");
}

#[tokio::test]
async fn parse_errors() {
    let cases: &[(&[u8], &str)] = &[
        (b"GET / HTTP/1.1\r\n\r\n", "signature not present"),
        (b"", "signature not present"),
        (
            b"PROXY TCP4 192.0.2.1 198.51.100.2 01234 443\r\n",
            "invalid port number",
        ),
        (
            b"PROXY TCP4 192.0.2.1 198.51.100.2 99999 443\r\n",
            "value out of range",
        ),
        (
            b"PROXY TCP6 192.0.2.1 198.51.100.2 1234 443\r\n",
            "invalid address",
        ),
        (
            b"PROXY TCP4 192.0.2.1 198.51.100.2 1234\r\n",
            "can't read address family",
        ),
        (
            b"PROXY UDP4 192.0.2.1 198.51.100.2 1234 443\r\n",
            "can't read address family",
        ),
        (
            b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\n",
            "must end with",
        ),
    ];
    for (wire, want) in cases {
        let err = parse_one(wire).await.unwrap_err();
        assert!(err.contains(want), "{wire:?}: {err} lacks {want}");
    }
    // v1 line over 107 bytes without LF.
    let mut wire = b"PROXY TCP6 ".to_vec();
    wire.extend(std::iter::repeat_n(b'a', 120));
    let err = parse_one(&wire).await.unwrap_err();
    assert!(err.contains("107 bytes or less"), "{err}");

    // v2 structural errors.
    let v2 = |cmd: u8, fam: u8, len: u16, body: &[u8]| {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        bytes.extend_from_slice(&[cmd, fam]);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    };
    for (wire, want) in [
        (
            v2(0x22, 0x11, 12, &[0; 12]),
            "unsupported proxy protocol version and command",
        ),
        (v2(0x21, 0x13, 12, &[0; 12]), "unsupported address family"),
        (v2(0x21, 0x00, 0, &[]), "unsupported address family"),
        (v2(0x21, 0x11, 5, &[0; 5]), "invalid length"),
        (v2(0x21, 0x11, 5000, &[0; 12]), "invalid length"),
        (v2(0x21, 0x11, 12, &[0; 5]), "invalid address"),
    ] {
        let err = parse_one(&wire).await.unwrap_err();
        assert!(err.contains(want), "{err} lacks {want}");
    }
}

/// A v1 header split across reads is rejected (go-proxyproto
/// single-buffer rule), and the error is sticky for read/write.
#[tokio::test]
async fn split_v1_header_rejected_and_sticky() {
    let (mut client, server) = tokio::io::duplex(8192);
    client.write_all(b"PROXY TCP4 192.0.2.1 ").await.unwrap();
    let config = Config { version: 1 };
    let mut conn = config.wrap_conn_server_addrs(server, None, None);
    let err = conn.proxy_header().await.unwrap_err().to_string();
    assert!(err.contains("can't read version 1 header"), "{err}");
    client
        .write_all(b"198.51.100.2 1234 443\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    assert!(conn.read(&mut buf).await.is_err());
    assert!(conn.write_all(b"x").await.is_err());
}

#[tokio::test]
async fn client_version_validation() {
    let (client, _server) = tokio::io::duplex(64);
    let config = Config { version: 3 };
    let err = config
        .wrap_conn_client_addrs(
            client,
            Some(tcp("192.0.2.1:1")),
            Some(tcp("198.51.100.2:443")),
        )
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "PROXY protocol version must be 1 or 2");
}

/// The increment-184 pairing: a filter listener over PROXY conns
/// judges the header source, not the socket peer.
#[tokio::test]
async fn filter_judges_header_source() {
    use crate::transport::internet::finalmask::filter::{Config as FilterConfig, Listener};
    let blocked =
        crate::common::geodata::rule_parser::parse_ip_rules(&["198.51.100.0/24".into()], None)
            .unwrap();
    let filter_config = FilterConfig {
        blocked_source_ips: blocked,
        allowed_source_ips: Vec::new(),
    };

    struct ProxyListener(tokio::net::TcpListener);
    #[async_trait::async_trait]
    impl Listener for ProxyListener {
        type Conn = super::config::ProxyConn<tokio::net::TcpStream>;
        async fn accept(&mut self) -> std::io::Result<Self::Conn> {
            let (stream, _) = self.0.accept().await?;
            let mut conn = Config { version: 2 }.wrap_conn_server(stream);
            // Go RemoteAddr drives header processing before the
            // filter judges it; async here, so drive it explicitly.
            conn.proxy_header()
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            Ok(conn)
        }
    }

    let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw.local_addr().unwrap();
    let mut listener = filter_config.listen(ProxyListener(raw)).unwrap().unwrap();

    // Blocked header source over an allowed loopback peer: dropped.
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut client = Config { version: 2 }
        .wrap_conn_client(client, Some(tcp("198.51.100.7:12345")))
        .await
        .unwrap();
    client.write_all(b"ping").await.unwrap();
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept()).await;
    assert!(accepted.is_err(), "blocked header source was accepted");
    drop(client);

    // Allowed header source: accepted, filter sees header IP.
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _client = Config { version: 2 }
        .wrap_conn_client(client, Some(tcp("192.0.2.7:12345")))
        .await
        .unwrap();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.remote_ip().unwrap().to_string(), "192.0.2.7");
}

fn spawn_driver(
    args: &[&str],
) -> (
    std::process::Child,
    std::io::BufReader<std::process::ChildStdout>,
) {
    let driver = std::env::var("XRAY_PROXYPROTOCOL_GO").expect("XRAY_PROXYPROTOCOL_GO");
    let mut child = std::process::Command::new(driver)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    (child, stdout)
}

fn read_line(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> String {
    use std::io::BufRead;
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line.trim().to_string()
}

/// Interop vs official Go proxyprotocol
/// (testing/interop/finalmask/proxyprotocol.go), both directions:
/// Rust client -> Go server (v0/1/2, source none/v4/v6, header
/// addresses reported by Go) and Go client -> Rust server, plus
/// REQUIRE rejection of a plain client on both sides.
#[ignore = "needs XRAY_PROXYPROTOCOL_GO driver"]
#[tokio::test]
async fn proxyprotocol_interop_go() {
    // Rust client -> Go server.
    for version in [0u32, 1, 2] {
        for source_ip in ["", "198.51.100.7", "2001:db8::7"] {
            let (mut server, mut lines) = spawn_driver(&["server", &version.to_string()]);
            let addr = read_line(&mut lines);
            let client = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let client_local = client.local_addr().unwrap();
            let source = if source_ip.is_empty() {
                None
            } else {
                Some(Addr::Tcp(SocketAddr::new(
                    source_ip.parse().unwrap(),
                    12345,
                )))
            };
            let mut client = Config { version }
                .wrap_conn_client(client, source)
                .await
                .unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"ping", "v{version}/{source_ip}");
            // Driver prints SRC/DST before echoing; already in pipe.
            let report = read_line(&mut lines);
            let want_source = if source_ip.is_empty() {
                client_local.to_string()
            } else if source_ip.contains(':') {
                format!("[{source_ip}]:12345")
            } else {
                format!("{source_ip}:12345")
            };
            assert_eq!(
                report,
                format!("SRC {want_source} DST {addr}"),
                "v{version}/{source_ip}"
            );
            server.kill().unwrap();
        }
    }
    // Go client -> Rust server.
    for version in [1u32, 2] {
        for source_ip in ["-", "198.51.100.7", "2001:db8::7"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut conn = Config { version: 2 }.wrap_conn_server(stream);
                let header = conn.proxy_header().await.unwrap().unwrap().clone();
                let remote = normalized(conn.remote_addr().unwrap());
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).await.unwrap();
                conn.write_all(&buf).await.unwrap();
                (header.version, remote)
            });
            let addr_text = addr.to_string();
            let out = tokio::task::spawn_blocking(move || {
                let (mut client, mut lines) =
                    spawn_driver(&["client", &addr_text, &version.to_string(), source_ip]);
                let out = read_line(&mut lines);
                client.kill().unwrap();
                out
            })
            .await
            .unwrap();
            assert_eq!(out, "ping", "v{version}/{source_ip}");
            let (header_version, remote) = echo.await.unwrap();
            assert_eq!(header_version, version as u8);
            if source_ip != "-" {
                let want = if source_ip.contains(':') {
                    format!("[{source_ip}]:12345")
                } else {
                    format!("{source_ip}:12345")
                };
                assert_eq!(remote, want);
            }
        }
    }
    // REQUIRE: plain client rejected by Go server and Rust server.
    let (mut server, mut lines) = spawn_driver(&["server", "2"]);
    let addr = read_line(&mut lines);
    let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "go server echoed plain client: {read:?}"
    );
    server.kill().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let reject = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut conn = Config { version: 2 }.wrap_conn_server(stream);
        let err = conn.proxy_header().await.unwrap_err().to_string();
        assert!(err.contains("signature not present"), "{err}");
        drop(conn);
    });
    let out = tokio::task::spawn_blocking(move || {
        let (mut client, mut lines) = spawn_driver(&["plain-client", &addr]);
        let out = read_line(&mut lines);
        client.kill().unwrap();
        out
    })
    .await
    .unwrap();
    assert_eq!(out, "EOF");
    reject.await.unwrap();
}
