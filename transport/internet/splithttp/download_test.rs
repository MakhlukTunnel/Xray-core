//! The Go primary client and server stay independent of the Rust transport.
use crate::{
    common::{net::Destination, protocol::SessionContext},
    features::outbound::OutboundHandler,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

// Isolate core port handoffs from concurrent wire peers on 127.0.0.1.
const CORE_LISTEN_IP: &str = "127.57.0.1";

struct Peer {
    child: tokio::process::Child,
    output: BufReader<tokio::process::ChildStdout>,
}
impl Peer {
    async fn start(exe: &Path, mode: Option<&str>, path: &Path) -> (Self, String) {
        let mut cmd = tokio::process::Command::new(exe);
        if let Some(mode) = mode {
            cmd.arg(mode);
        }
        cmd.arg(path);
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let stderr = child.stderr.take().unwrap();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("Go download peer: {line}");
            }
        });
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                output.read_line(&mut line).await.unwrap(),
                0,
                "Go peer exited before ready"
            );
            // The primary can log a Shadowsocks deprecation warning to stdout
            // during config construction, before StartInstance binds sockets.
            // Only its explicit marker acknowledges completion of startup.
            if mode != Some("instance") || line.trim() == "ready" {
                break;
            }
            eprintln!("Go startup: {}", line.trim_end());
        }
        (Self { child, output }, line)
    }
    async fn finish(mut self) -> String {
        drop(self.child.stdin.take());
        let mut tail = String::new();
        self.output.read_to_string(&mut tail).await.unwrap();
        let result = self.child.wait_with_output().await.unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        tail
    }
}
async fn build(source: &str, exe: &Path) {
    let result = tokio::process::Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(exe)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("transport/internet/splithttp/testdata")
                .join(source),
        )
        .current_dir("/root/Xray-core")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
fn save(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn security(kind: &str, role: &str, ca: &Path) -> Value {
    if kind == "plain" {
        return json!({"security":"none"});
    }
    json!({"security":"tls","tlsSettings":{"serverName":format!("{role}.example"),"alpn":[if kind=="tls-h2"{"h2"}else{"http/1.1"}],"certificates":[{"certificateFile":ca,"usage":"verify"}]}})
}
fn merge(mut value: Value, extra: Value) -> Value {
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    value
}
fn material(dir: &Path, role: &str) -> (PathBuf, PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec![format!("{role}.example")]).unwrap();
    let ca = dir.join(format!("{role}.pem"));
    let key = dir.join(format!("{role}.key"));
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    std::fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
    (ca, key)
}
async fn echo(socks: u16) {
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = target.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        for size in [8192, 32768] {
            let mut data = vec![0; size];
            stream.read_exact(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
        }
    });
    // core.StartInstance prints ready before its listener goroutine necessarily
    // runs. Wait only for the listening socket, before testing any SOCKS flow.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tokio::net::TcpStream::connect((CORE_LISTEN_IP, socks)).await {
                Ok(stream) => {
                    drop(stream);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("SOCKS readiness: {e}"),
            }
        }
    })
    .await
    .expect("SOCKS listener did not become ready");
    let probe = crate::proxy::socks::Client::new(
        "probe",
        Destination::tcp(CORE_LISTEN_IP.parse().unwrap(), socks),
    );
    let mut stream = probe
        .connect(&SessionContext::new(
            "test",
            Destination::tcp(addr.ip().into(), addr.port()),
        ))
        .await
        .unwrap();
    for size in [8192, 32768] {
        let data: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
        stream.write_all(&data).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = vec![0; size];
        let mut received = 0;
        while received < size {
            let n = stream.read(&mut response[received..]).await.unwrap();
            if n == 0 {
                panic!("echo closed after {received}/{size} bytes");
            }
            received += n;
        }
        assert_eq!(response, data);
    }
    server.await.unwrap();
}
#[tokio::test]
#[ignore = "requires primary Go core and independent HTTP/TLS bridges for separate XHTTP legs"]
async fn independent_go_xhttp_download_settings_all_protocols_and_transports() {
    if super::isolated_core_matrix("transport::internet::splithttp::download_test::independent_go_xhttp_download_settings_all_protocols_and_transports").await {
        return;
    }
    if std::env::var_os("XRAY_XHTTP_RUST_DEBUG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_test_writer()
            .try_init();
    }
    tokio::time::timeout(Duration::from_secs(300), download_matrix())
        .await
        .expect("downloadSettings interop matrix timed out");
}
async fn download_matrix() {
    let dir = std::env::temp_dir().join(format!("xray-inc56-download-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("peer");
    let bridge = dir.join("bridge");
    build("peer.go", &exe).await;
    build("download_bridge.go", &bridge).await;
    let (up_ca, up_key) = material(&dir, "up");
    let (down_ca, down_key) = material(&dir, "down");
    let id = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
    let mut count = 0;
    for protocol in ["shadowsocks", "vmess", "vless", "trojan"] {
        for mode in ["packet-up", "stream-up"] {
            for up_security in ["plain", "tls-h1", "tls-h2"] {
                for down_security in ["plain", "tls-h1", "tls-h2"] {
                    for go_server in [true, false] {
                        // Keep both ports reserved while the bridge binds its
                        // own ephemeral endpoints. Release each immediately
                        // before starting the core that owns that listener.
                        let backend_reservation =
                            std::net::TcpListener::bind((CORE_LISTEN_IP, 0)).unwrap();
                        let socks_reservation =
                            std::net::TcpListener::bind((CORE_LISTEN_IP, 0)).unwrap();
                        let backend = backend_reservation.local_addr().unwrap().port();
                        let socks = socks_reservation.local_addr().unwrap().port();
                        let inbound = match protocol {
                            "vmess" => json!({"clients":[{"id":id}]}),
                            "vless" => json!({"clients":[{"id":id}],"decryption":"none"}),
                            "shadowsocks" => {
                                json!({"method":"aes-128-gcm","password":"secret","network":"tcp"})
                            }
                            _ => json!({"clients":[{"password":"secret"}]}),
                        };
                        let server = json!({"log":{"loglevel":"none"},"inbounds":[{"listen":CORE_LISTEN_IP,"port":backend,"protocol":protocol,"settings":inbound,"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/backend","host":"backend.example","mode":mode}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]});
                        let bridge_path = dir.join("bridge.json");
                        save(
                            &bridge_path,
                            &json!({"Backend":format!("{CORE_LISTEN_IP}:{backend}"),"Endpoints":[{"Role":"up","Path":"/uplink/","Host":"up.example","Security":up_security,"Certificate":up_ca,"Key":up_key},{"Role":"down","Path":"/download/","Host":"down.example","Security":down_security,"Certificate":down_ca,"Key":down_key}]}),
                        );
                        let (proxy, addresses) = Peer::start(&bridge, None, &bridge_path).await;
                        let addresses: Vec<String> = serde_json::from_str(&addresses).unwrap();
                        let upload: std::net::SocketAddr = addresses[0].parse().unwrap();
                        let download: std::net::SocketAddr = addresses[1].parse().unwrap();
                        let download_settings = merge(
                            json!({"address":"127.0.0.1","port":download.port(),"network":"xhttp","xhttpSettings":{"host":if down_security=="plain"{"down.example"}else{""},"path":"/download?leg=down","sessionIDPlacement":"cookie","sessionIDKey":"down_session","headers":{"X-Leg":"down"},"xmux":{"maxConnections":1}}}),
                            security(down_security, "down", &down_ca),
                        );
                        let xhttp = json!({"host":if up_security=="plain"{"up.example"}else{""},"path":"/uplink?leg=up","mode":mode,"sessionIDPlacement":"header","sessionIDKey":"X-Up-Session","seqPlacement":"header","seqKey":"X-Up-Seq","headers":{"X-Leg":"up"},"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1},"downloadSettings":download_settings});
                        let transport = merge(
                            json!({"network":"xhttp","xhttpSettings":xhttp}),
                            security(up_security, "up", &up_ca),
                        );
                        let outbound = match protocol {
                            "vmess" | "vless" => {
                                json!({"vnext":[{"address":"127.0.0.1","port":upload.port(),"users":[{"id":id,"encryption":"none","security":"auto"}]}]})
                            }
                            "shadowsocks" => {
                                json!({"servers":[{"address":"127.0.0.1","port":upload.port(),"method":"aes-128-gcm","password":"secret"}]})
                            }
                            _ => {
                                json!({"servers":[{"address":"127.0.0.1","port":upload.port(),"password":"secret"}]})
                            }
                        };
                        let client = json!({"log":{"loglevel":"none"},"inbounds":[{"listen":CORE_LISTEN_IP,"port":socks,"protocol":"socks"}],"outbounds":[{"protocol":protocol,"settings":outbound,"streamSettings":transport}]});
                        let (go_cfg, rust_cfg) = if go_server {
                            (server, client)
                        } else {
                            (client, server)
                        };
                        let go_path = dir.join("core.json");
                        save(&go_path, &go_cfg);
                        let (go_reservation, rust_reservation) = if go_server {
                            (backend_reservation, socks_reservation)
                        } else {
                            (socks_reservation, backend_reservation)
                        };
                        drop(go_reservation);
                        let (go, _) = Peer::start(&exe, Some("instance"), &go_path).await;
                        let (rust, control) = if std::env::var_os("XRAY_XHTTP_GO_CONTROL").is_some()
                        {
                            let path = dir.join("control.json");
                            save(&path, &rust_cfg);
                            drop(rust_reservation);
                            let (control, _) = Peer::start(&exe, Some("instance"), &path).await;
                            (None, Some(control))
                        } else {
                            let rust = crate::core::Instance::from_config(
                                serde_json::from_value(rust_cfg).unwrap(),
                            )
                            .unwrap();
                            drop(rust_reservation);
                            rust.start().await.unwrap_or_else(|error| panic!("start Rust {protocol}/{mode} {up_security}->{down_security}, Go server={go_server}, backend={backend}, socks={socks}: {error}"));
                            (Some(rust), None)
                        };
                        eprintln!(
                            "downloadSettings {protocol}/{mode}: {up_security} -> {down_security}, Go server={go_server}"
                        );
                        tokio::time::timeout(Duration::from_secs(8), echo(socks))
                            .await
                            .expect("separate upload/download stalled");
                        if let Some(rust) = rust {
                            rust.close().unwrap();
                        }
                        if let Some(control) = control {
                            control.finish().await;
                        }
                        go.finish().await;
                        let events: Vec<Value> =
                            serde_json::from_str(&proxy.finish().await).unwrap();
                        let down: Vec<_> = events.iter().filter(|e| e["Role"] == "down").collect();
                        let up: Vec<_> = events.iter().filter(|e| e["Role"] == "up").collect();
                        assert_eq!(down.len(), 1);
                        assert!(!up.is_empty());
                        let session = &down[0]["Session"];
                        assert!(up.iter().all(|e| &e["Session"] == session));
                        assert_eq!(
                            down[0]["Version"],
                            if down_security == "tls-h2" { 2 } else { 1 }
                        );
                        assert!(
                            up.iter().all(
                                |e| e["Version"] == if up_security == "tls-h2" { 2 } else { 1 }
                            )
                        );
                        if mode == "stream-up" {
                            assert_eq!(up.len(), 1);
                            assert_eq!(up[0]["Sequence"], "");
                        } else {
                            let mut seq: Vec<usize> = up
                                .iter()
                                .map(|e| e["Sequence"].as_str().unwrap().parse().unwrap())
                                .collect();
                            seq.sort_unstable();
                            assert_eq!(seq, (0..up.len()).collect::<Vec<_>>());
                        }
                        count += 1;
                    }
                }
            }
        }
    }
    eprintln!(
        "Independent downloadSettings cases passed: {count}, Go control={}",
        std::env::var_os("XRAY_XHTTP_GO_CONTROL").is_some()
    );
    assert_eq!(count, 144);
    std::fs::remove_dir_all(dir).unwrap();
}

async fn empty_download_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut peers = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                         accepted=listener.accept()=>{let (tcp,_)=accepted.unwrap();peers.spawn(async move {let mut tcp=BufReader::new(tcp);loop {let mut line=String::new();if tcp.read_line(&mut line).await.unwrap_or(0)==0{return;}
            if line=="\r\n"{break;}}let _=tcp.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;});},
                         result=peers.join_next(),if !peers.is_empty()=>{result.unwrap().unwrap();}
                        }
        }
    });
    (port, task)
}
fn split_config(port: u16) -> super::config::SplitHttpConfig {
    serde_json::from_value(json!({"mode":"packet-up","xmux":{"maxConnections":1,"hMaxRequestTimes":5},"downloadSettings":{"address":"127.0.0.1","port":port,"network":"xhttp","xhttpSettings":{"xmux":{"maxConnections":1,"hMaxRequestTimes":1}}}})).unwrap()
}
#[tokio::test]
async fn download_pools_reserve_and_release_both_legs_and_retire_independently() {
    use std::sync::atomic::Ordering;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (port, server) = empty_download_server().await;
        let runtime = super::download::ClientRuntime::new(
            split_config(port),
            Destination::tcp("127.0.0.1".parse().unwrap(), 1),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let (upload, download) = runtime.managers();
        let download = download.unwrap();
        for index in 0..2 {
            let mut stream = runtime.dial().await.unwrap();
            assert_eq!(upload.lock().await.clients.len(), 1);
            assert_eq!(
                upload.lock().await.clients[0]
                    .running
                    .load(Ordering::SeqCst),
                1
            );
            let down = download.lock().await.clients.last().unwrap().clone();
            assert_eq!(down.id, index + 1);
            assert_eq!(down.running.load(Ordering::SeqCst), 1);
            assert_eq!(down.left_requests.load(Ordering::SeqCst), 0);
            stream.shutdown().await.unwrap();
            drop(stream);
            assert_eq!(
                upload.lock().await.clients[0]
                    .running
                    .load(Ordering::SeqCst),
                0
            );
            assert_eq!(down.running.load(Ordering::SeqCst), 0);
            assert_eq!(
                upload.lock().await.clients[0]
                    .left_requests
                    .load(Ordering::SeqCst),
                5,
                "download request must not consume upload budget"
            );
        }
        server.abort();
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn download_dial_failure_releases_both_pool_leases() {
    use std::sync::atomic::Ordering;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let runtime = super::download::ClientRuntime::new(
        split_config(port),
        Destination::tcp("127.0.0.1".parse().unwrap(), 1),
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(runtime.dial().await.is_err());
    let (upload, download) = runtime.managers();
    assert_eq!(
        upload.lock().await.clients[0]
            .running
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        download.unwrap().lock().await.clients[0]
            .running
            .load(Ordering::SeqCst),
        0
    );
}
#[tokio::test]
async fn custom_upload_client_still_resolves_download_endpoint() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (port, server) = empty_download_server().await;
        let config = split_config(port);
        let dest = Destination::tcp("127.0.0.1".parse().unwrap(), 1);
        let client = std::sync::Arc::new(super::client::DefaultDialerClient::new(
            config.clone(),
            dest.clone(),
            "1.1",
        ));
        let dialer = super::dialer::SplitHttpDialer::new(config);
        let stream = dialer.dial_with_client(client, &dest).await.unwrap();
        drop(stream);
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_downlink_shutdown_retains_response_and_upload_until_full_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let cfg = super::config::SplitHttpConfig::new("/lifecycle", "server.example");
        let hub = super::hub::SplitHttpHub::listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let destination = Destination::tcp(
            "127.0.0.1".parse().unwrap(),
            hub.local_addr().unwrap().port(),
        );
        let mut client =
            super::download::ClientRuntime::new(cfg, destination, None, None, None, None)
                .unwrap()
                .dial()
                .await
                .unwrap();
        let (mut server, _) = hub.accept().await.unwrap();
        server.write_all(b"down").await.unwrap();
        server.shutdown().await.unwrap();
        let mut data = [0; 4];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"down");
        assert!(
            tokio::time::timeout(Duration::from_millis(30), client.read(&mut data))
                .await
                .is_err(),
            "download EOF must wait for full connection close"
        );
        client.write_all(b"more").await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"more");
        drop(server);
        assert_eq!(client.read(&mut data).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn response_socket_failure_wakes_writer_waiting_for_flush() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let cfg = super::config::SplitHttpConfig::new("/disconnect", "server.example");
        let hub = std::sync::Arc::new(
            super::hub::SplitHttpHub::listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
                .await
                .unwrap(),
        );
        let destination = Destination::tcp(
            "127.0.0.1".parse().unwrap(),
            hub.local_addr().unwrap().port(),
        );
        let mut client =
            super::download::ClientRuntime::new(cfg, destination, None, None, None, None)
                .unwrap()
                .dial()
                .await
                .unwrap();
        let server = hub.clone();
        let writer = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            for _ in 0..2048 {
                if stream.write_all(&vec![7; 65536]).await.is_err() {
                    return;
                }
            }
            panic!("disconnected peer accepted 128 MiB without error");
        });
        let mut data = [0; 64];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(data, [7; 64]);
        drop(client);
        writer.await.unwrap();
    })
    .await
    .expect("disconnected socket left the response flush waiter asleep");
}
