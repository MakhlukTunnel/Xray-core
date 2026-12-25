use super::raw_request::client_handshake;
use crate::{common::net::BoxStream, transport::internet::httpupgrade::raw_request::RawRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const ENHANCED: &str = "GET /front HTTP/1.1[crlf]Host: front.example[crlf][crlf]PATCH [path] HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Sec-WebSocket-Protocol: old[crlf][crlf][split]HTTP/ 200 OK[crlf][crlf]";
const ORDINARY: &str = "GET /front HTTP/1.1[crlf]Host: front.example[crlf][crlf]";
fn config(template: &str) -> RawRequest {
    RawRequest {
        template: template.into(),
        response_timeout_ms: 100,
    }
}
async fn head(peer: &mut tokio::io::DuplexStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        buf.push(peer.read_u8().await.unwrap());
    }
    String::from_utf8(buf).unwrap()
}
#[tokio::test]
async fn websocket_raw_request_enhanced_consumes_camouflage_response_and_preserves_frames() {
    let (client, mut peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        assert!(head(&mut peer).await.starts_with("GET /front "));
        peer.write_all(b"HTTP/1.1 302 Redirect\r\nContent-Length: 3\r\n\r\nabc")
            .await
            .unwrap();
        let patch = head(&mut peer).await;
        assert!(patch.starts_with("PATCH /tunnel?x=1 HTTP/1.1\r\n"));
        assert_eq!(
            patch.to_lowercase().matches("sec-websocket-key:").count(),
            1
        );
        assert_eq!(
            patch
                .to_lowercase()
                .matches("sec-websocket-protocol:")
                .count(),
            1
        );
        assert!(patch.contains("Sec-WebSocket-Protocol: ZWFybHk\r\n"));
        assert_eq!(head(&mut peer).await, "HTTP/ 200 OK\r\n\r\n");
        // The reference enhanced WS client hides this response from RFC6455.
        peer.write_all(b"HTTP/1.1 403 Camouflage\r\nContent-Length: 0\r\n\r\n\x82\x05hello")
            .await
            .unwrap();
    });
    let mut stream = client_handshake(
        "ws://server.example/tunnel?x=1",
        Some("server.example"),
        None,
        Box::pin(client),
        0,
        Some(b"early"),
        &config(ENHANCED),
    )
    .await
    .unwrap();
    let mut data = [0; 5];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"hello");
    server.await.unwrap();
}
#[tokio::test]
async fn websocket_raw_request_ordinary_skips_preludes_then_validates_accept_key() {
    for valid in [true, false] {
        let (client, mut peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            head(&mut peer).await;
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let get = head(&mut peer).await;
            assert!(get.starts_with("GET /tunnel?x=1 HTTP/1.1\r\n"));
            let key = get
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(n, _)| n.eq_ignore_ascii_case("sec-websocket-key"))
                        .map(|(_, v)| v.trim())
                })
                .unwrap();
            use crate::common::base64::Engine;
            use crate::common::crypto::hash::Sha1;
            let key = if valid {
                crate::common::base64::engine::general_purpose::STANDARD.encode(Sha1::digest(
                    format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
                ))
            } else {
                "wrong".into()
            };
            peer.write_all(format!("HTTP/1.1 301 Redirect\r\nContent-Length: 3\r\n\r\nabcHTTP/1.1 101 Tunnel\r\n\r\nHTTP/1.1 101 Arbitrary Reason\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {key}\r\n\r\n").as_bytes()).await.unwrap();
            peer.write_all(b"\x82\x05hello").await.unwrap();
        });
        let result = client_handshake(
            "ws://server.example/tunnel?x=1",
            None,
            None,
            Box::pin(client),
            0,
            None,
            &config(ORDINARY),
        )
        .await;
        if valid {
            let mut stream = result.unwrap();
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
        } else {
            assert!(result.is_err());
        }
        server.await.unwrap();
    }
}
#[tokio::test(start_paused = true)]
async fn websocket_raw_request_uses_fixed_eight_second_deadline_and_closes_socket() {
    let (client, mut peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        head(&mut peer).await;
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    });
    let start = tokio::time::Instant::now();
    let error = match client_handshake(
        "ws://server.example/tunnel",
        None,
        None,
        Box::pin(client),
        0,
        None,
        &config(ORDINARY),
    )
    .await
    {
        Ok(_) => panic!("unexpected success"),
        Err(e) => e.to_string(),
    };
    assert!(
        error.contains("raw response read: handshake timed out after 8 seconds"),
        "{error}"
    );
    assert_eq!(start.elapsed(), std::time::Duration::from_secs(8));
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "requires Go and read-only supplemental WebSocket/HTTPUpgrade baseline"]
async fn independent_go_websocket_raw_request_frames() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(std::time::Duration::from_secs(180), async {
        let dir = std::env::temp_dir().join(format!("xray-ws-raw-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let output = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&exe)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/transport/internet/websocket/testdata/raw_peer.go"
            ))
            .current_dir("/root/proyek/Xray-core")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let cert = rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();
        let certificate = dir.join("cert.pem");
        let key = dir.join("key.pem");
        std::fs::write(&certificate, cert.cert.pem()).unwrap();
        std::fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
        for tls in [false, true] {
            for enhanced in [false, true] {
                for ed in [false, true] {
                    let mut command = tokio::process::Command::new(&exe);
                    if tls {
                        command.arg(&certificate).arg(&key);
                    }
                    let mut child = command
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .kill_on_drop(true)
                        .spawn()
                        .unwrap();
                    let mut reader = BufReader::new(child.stdout.take().unwrap());
                    let mut address = String::new();
                    reader.read_line(&mut address).await.unwrap();
                    let tcp = tokio::net::TcpStream::connect(address.trim())
                        .await
                        .unwrap();
                    let mut stream: BoxStream = Box::pin(tcp);
                    if tls {
                        let tls =
                            crate::transport::internet::TlsClient::new_with_fingerprint_and_roots(
                                false,
                                vec![],
                                "",
                                &[cert.cert.pem().into_bytes()],
                            )
                            .unwrap();
                        stream = tls.connect("server.example", stream).await.unwrap();
                    }
                    let mut stream = client_handshake(
                        "ws://server.example/tunnel?x=1",
                        Some("server.example"),
                        None,
                        stream,
                        0,
                        ed.then_some(b"early".as_slice()),
                        &config(if enhanced { ENHANCED } else { ORDINARY }),
                    )
                    .await
                    .unwrap();
                    let mut hello = [0; 5];
                    stream.read_exact(&mut hello).await.unwrap();
                    assert_eq!(&hello, b"hello");
                    if ed {
                        let mut early = [0; 5];
                        stream.read_exact(&mut early).await.unwrap();
                        assert_eq!(&early, b"early");
                    }
                    stream.write_all(b"request").await.unwrap();
                    stream.flush().await.unwrap();
                    let mut echoed = [0; 7];
                    stream.read_exact(&mut echoed).await.unwrap();
                    assert_eq!(&echoed, b"request");
                    drop(stream);
                    let output = child.wait_with_output().await.unwrap();
                    assert!(
                        output.status.success(),
                        "TLS={tls} enhanced={enhanced} ed={ed}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
        // Exercise all four protocols through both inbound implementations.
        use crate::{common::{net::Destination, protocol::SessionContext}, features::outbound::OutboundHandler};
        let id = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
        for go_server in [true, false] { for protocol in ["vmess", "vless", "trojan", "shadowsocks", "socks"] { for tls in [false, true] { for enhanced in [false, true] { for ed in [false, true] {
            let inner_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let users = match protocol {
                "vmess" => serde_json::json!({"clients":[{"id":id}]}),
                "vless" => serde_json::json!({"clients":[{"id":id}],"decryption":"none"}),
                "socks" => serde_json::json!({"auth":"password","accounts":[{"user":"tester","pass":"secret"}]}),
                "shadowsocks" => serde_json::json!({"method":"aes-128-gcm","password":"secret","network":"tcp"}),
                _ => serde_json::json!({"clients":[{"password":"secret"}]}),
            };
            let mut server = serde_json::json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":inner_port,"protocol":protocol,"settings":users,"streamSettings":{"network":"ws","wsSettings":{"host":"server.example","path":"/tunnel"}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]});
            let go_log=dir.join("go-runtime.log");
            let _=std::fs::remove_file(&go_log);
            if go_server {server["log"]=serde_json::json!({"loglevel":"debug","access":"none","error":go_log});}
            if tls {server["inbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");server["inbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"certificates":[{"certificateFile":certificate,"keyFile":key}]});}
            let mut go_child = None;
            let mut rust_server = None;
            let address: std::net::SocketAddr = if go_server {
                let path = dir.join("server.json"); std::fs::write(&path, serde_json::to_vec(&server).unwrap()).unwrap();
                let mut command = tokio::process::Command::new(&exe);
                command.arg("protocol").arg(&path).arg(format!("127.0.0.1:{inner_port}"));
                let mut child = command.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
                let mut reader = BufReader::new(child.stdout.take().unwrap()); let mut line = String::new();
                let address = loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap() == 0 {
                        let output = child.wait_with_output().await.unwrap();
                        panic!("Go protocol startup: {}", String::from_utf8_lossy(&output.stderr));
                    }
                    if let Ok(address) = line.trim().parse() { break address; }
                };
                go_child = Some(child);
                address
            } else {
                let instance = crate::core::Instance::from_config(serde_json::from_value(server).unwrap()).unwrap();
                instance.start().await.unwrap(); rust_server = Some(instance);
                format!("127.0.0.1:{inner_port}").parse().unwrap()
            };
            let socks_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let settings = if protocol == "socks" { serde_json::json!({"address":"127.0.0.1","port":address.port(),"user":"tester","pass":"secret"}) } else if protocol == "shadowsocks" {serde_json::json!({"servers":[{"address":"127.0.0.1","port":address.port(),"method":"aes-128-gcm","password":"secret"}]})} else if protocol == "trojan" {serde_json::json!({"servers":[{"address":"127.0.0.1","port":address.port(),"password":"secret"}]})}else{serde_json::json!({"vnext":[{"address":"127.0.0.1","port":address.port(),"users":[{"id":id,"encryption":"none","security":"auto"}]}]})};
            let mut config = serde_json::json!({"inbounds":[{"listen":"127.0.0.1","port":socks_port,"protocol":"socks"}],"outbounds":[{"protocol":protocol,"settings":settings,"streamSettings":{"network":"ws","wsSettings":{"host":"server.example","path":if ed {"/tunnel?x=1&ed=64"}else{"/tunnel?x=1"},"rawRequest":if enhanced{ENHANCED}else{ORDINARY}}}}]});
            if tls {config["outbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");config["outbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"serverName":"server.example","certificates":[{"certificateFile":certificate,"usage":"verify"}]});}
            let instance = crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap(); instance.start().await.unwrap();
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let target_address = target.local_addr().unwrap();
            let client = crate::proxy::socks::Client::new("probe",Destination::tcp("127.0.0.1".parse().unwrap(),socks_port));
            let mut stream = client.connect(&SessionContext::new("test",Destination::tcp(target_address.ip().into(),target_address.port()))).await.unwrap();
            stream.write_all(b"request").await.unwrap();stream.flush().await.unwrap();
            let accepted = tokio::time::timeout(std::time::Duration::from_secs(3),target.accept()).await;
            let (mut endpoint, _) = match accepted {
                Ok(result) => result.unwrap(),
                Err(_) => {
                    let diagnostics = if let Some(mut child) = go_child.take() {
                        child.kill().await.unwrap();
                        let output = child.wait_with_output().await.unwrap();
                        String::from_utf8_lossy(&output.stderr).into_owned()
                    } else { String::new() };
                    panic!("Go server={go_server} {protocol} TLS={tls} enhanced={enhanced} ED={ed}\n{diagnostics}\n{}",std::fs::read_to_string(&go_log).unwrap_or_default());
                }
            };
            let mut request = [0;7];endpoint.read_exact(&mut request).await.unwrap();assert_eq!(&request,b"request");endpoint.write_all(b"response").await.unwrap();endpoint.flush().await.unwrap();
            let mut response = [0;8];stream.read_exact(&mut response).await.unwrap();assert_eq!(&response,b"response");
            drop(stream);drop(endpoint);instance.close().unwrap();
            if let Some(instance) = rust_server {instance.close().unwrap();}
            if let Some(mut child) = go_child {drop(child.stdin.take());let output = child.wait_with_output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));}
        }}}}}
        eprintln!("WebSocket rawRequest: 8 Go frame cases + 80 Rust-client protocol cases across Go/Rust servers passed");
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await
    .expect("WebSocket rawRequest interop timeout");
}
