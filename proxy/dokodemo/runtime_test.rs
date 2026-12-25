#![cfg(target_os = "linux")]
use super::*;
use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

async fn isolated(name: &str) -> bool {
    const MARKER: &str = "XRAY_DOKODEMO_CHILD";
    if std::env::var(MARKER).as_deref() == Ok(name) {
        return false;
    }
    let output = timeout(
        Duration::from_secs(180),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--include-ignored", "--nocapture"])
            .env(MARKER, name)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    true
}
async fn run_json(exe: &std::path::Path, mode: &str, cases: &Value) -> Value {
    let mut child = tokio::process::Command::new(exe)
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(cases).unwrap())
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires read-only primary Go baseline for dokodemo config and relay"]
async fn independent_go_dokodemo_config_fakeudp_and_live_relay() {
    if isolated(
        "proxy::dokodemo::runtime_test::independent_go_dokodemo_config_fakeudp_and_live_relay",
    )
    .await
    {
        return;
    }
    timeout(Duration::from_secs(150),async {
        use prost::Message;
        use crate::common::base64::{Engine,engine::general_purpose::STANDARD};
        let dir=std::env::temp_dir().join(format!("xray-inc66-dokodemo-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();
        let exe=dir.join("peer");
        let build=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"),"/proxy/dokodemo/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(build.status.success(),"{}",String::from_utf8_lossy(&build.stderr));
        let cases=json!([
            {},{"network":"tcp"},{"network":"udp"},{"network":"tcp,udp"},{"network":["tcp","UDP"]},
            {"allowedNetwork":"udp"},{"allowedNetwork":["udp"],"network":"tcp"},
            {"address":"8.8.8.8","port":53,"network":"tcp","followRedirect":true,"userLevel":1},
            {"rewriteAddress":"2001:db8::1","rewritePort":443,"allowedNetwork":"udp"},
            {"address":"localhost","rewriteAddress":"8.8.8.8","port":0,"rewritePort":8080},
            {"address":"::ffff:192.0.2.9","timeout":30},
            {"portMap":{"80":"127.0.0.1:81","443":"[::1]:8443"}},
            {"portMap":{"80":":81","81":"example.com:","82":"[::1]:"}},
            {"network":[]},{"network":"bad"},{"network":"tcp, udp"},{"network":null},
            {"network":12},{"network":[1]},{"portMap":{"1":"bad"}},{"portMap":{"1":"::1:80"}},
            {"portMap":{"1":"[::1]:80:81"}},{"port":65536},{"port":-1},{"followRedirect":"true"},
            {"rewritePort":53,"port":443},{"followRedirect":null,"userLevel":null}
        ]);
        let expected=run_json(&exe,"build",&cases).await;
        for (case,go) in cases.as_array().unwrap().iter().zip(expected.as_array().unwrap()) {
            let built=serde_json::from_value::<crate::infra::conf::dokodemo::DokodemoDoorConfig>(case.clone()).map_err(|e|e.to_string()).and_then(|c|c.build().map_err(|e|e.to_string()));
            assert_eq!(built.is_ok(),go["valid"],"{case}: {built:?}");
            if let Ok(built)=built {
                let wire=STANDARD.decode(go["wire"].as_str().unwrap()).unwrap();
                assert_eq!(built,config_pb::Config::decode(&*wire).unwrap(),"{case}");
            }
        }
        let mut fake=Vec::new();
        for address in ["127.0.0.1:0","[::1]:0","198.51.100.7:0","[2001:db8::7]:0"] {
            for mark in [0,63,-1] {fake.push(json!({"Address":address,"Mark":mark}));}
        }
        let expected=run_json(&exe,"fake",&json!(fake)).await;
        for (c,go) in fake.iter().zip(expected.as_array().unwrap()) {
            let socket=super::fakeudp_linux::fake_udp_linux(c["Address"].as_str().unwrap().parse().unwrap(),c["Mark"].as_i64().unwrap() as u32);
            assert_eq!(socket.is_err(),go["error"],"{c}");
            if let Ok(socket)=socket {
                let s=socket2::SockRef::from(&socket);
                assert_eq!(s.mark().unwrap() as u64,go["mark"]);
                assert_eq!(s.ip_transparent_v4().unwrap(),go["transparent"]);
                assert_eq!(s.reuse_address().unwrap(),go["reuseaddr"]);
                assert_eq!(s.reuse_port().unwrap(),go["reuseport"]);
                assert_eq!(socket.local_addr().unwrap().ip().to_string(),go["ip"]);
            }
        }
        let mut count=0;
        for ip in ["127.0.0.1","::1"] {
        for (network,mode) in [("tcp","rewrite"),("udp","rewrite"),("tcp,udp","rewrite"),("udp","portmap")] {
                for go in [false,true] {
                    live_case(&exe,&dir,ip,network,mode,go).await;
                    count+=1;
                }
            }
        }
        unix_live_case(&exe, &dir, true).await;
        unix_live_case(&exe, &dir, false).await;
        eprintln!("27 Go config comparisons, 12 FakeUDP socket comparisons, {count} TCP/UDP and 2 Unix Rust/Go live dokodemo instances passed");
        std::fs::remove_dir_all(dir).unwrap();
    }).await.unwrap();
}

async fn live_case(
    exe: &std::path::Path,
    dir: &std::path::Path,
    ip: &str,
    network: &str,
    mode: &str,
    go: bool,
) {
    let ip: std::net::IpAddr = ip.parse().unwrap();
    // The UDP and TCP echo servers share one port. Another parallel test
    // can grab that TCP port between the two binds, so retry with a fresh
    // ephemeral port instead of failing on AddrInUse.
    let (udp, tcp, target) = loop {
        let udp = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let target = udp.local_addr().unwrap();
        match TcpListener::bind(target).await {
            Ok(tcp) => break (udp, tcp, target),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("bind dokodemo echo TCP {target}: {e}"),
        }
    };
    let udp_echo = tokio::spawn(async move {
        let mut b = vec![0; 65535];
        loop {
            let (n, peer) = udp.recv_from(&mut b).await.unwrap();
            udp.send_to(&b[..n], peer).await.unwrap();
        }
    });
    let tcp_echo = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let reserve = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let local = reserve.local_addr().unwrap();
    drop(reserve);
    let settings = match mode {
        "portmap" => {
            json!({"network":network,"portMap":{local.port().to_string():target.to_string()}})
        }
        "follow" => {
            json!({"network":network,"address":ip.to_string(),"port":target.port(),"followRedirect":true})
        }
        _ => json!({"network":network,"address":ip.to_string(),"port":target.port(),"userLevel":7}),
    };
    let mut config = json!({"log":{"loglevel":"none"},"inbounds":[{"listen":ip.to_string(),"port":local.port(),"protocol":"dokodemo-door","tag":"in","settings":settings,
        "streamSettings":{"sockopt":{"mark":63}}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]});
    if mode == "follow" {
        config["outbounds"] = json!([{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct","settings":{"redirect":target.to_string()}}]);
        config["routing"] = json!({"rules":[{"type":"field","port":local.port().to_string(),"outboundTag":"direct"}]});
    }
    let mut child = None;
    let mut instance = None;
    if go {
        let path = dir.join("config.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut peer = tokio::process::Command::new(exe)
            .arg("instance")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        loop {
            let line = timeout(Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap();
            match line {
                Some(s) if s == "ready" => break,
                Some(_) => continue,
                None => {
                    let out = peer.wait_with_output().await.unwrap();
                    panic!("Go instance: {}", String::from_utf8_lossy(&out.stderr));
                }
            }
        }
        child = Some(peer);
    } else {
        let core =
            crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();
        core.start().await.unwrap();
        instance = Some(core);
    }
    if network.contains("tcp") {
        let mut s = TcpStream::connect(local).await.unwrap();
        s.write_all(b"dokodemo tcp").await.unwrap();
        let mut b = [0; 12];
        timeout(Duration::from_secs(4), s.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b, b"dokodemo tcp");
    } else {
        assert!(
            TcpStream::connect(local).await.is_err(),
            "UDP-only inbound opened TCP listener"
        );
    }
    if network.contains("udp") {
        let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
        for size in [1, 8192, 8193] {
            let payload: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            client.send_to(&payload, local).await.unwrap();
            let mut b = vec![0; 65535];
            let (n, source) = timeout(Duration::from_secs(4), client.recv_from(&mut b))
                .await
                .unwrap_or_else(|_| {
                    panic!("UDP reply timed out for {ip} {network} {mode} Go={go} size={size}")
                })
                .unwrap();
            assert_eq!(
                &b[..n],
                &payload[..size.min(8192)],
                "{ip} {network} {mode} Go={go}"
            );
            assert_eq!(source, local);
        }
    }
    if let Some(core) = instance {
        core.inbound_manager.close().await.unwrap();
        core.close().unwrap();
    }
    if let Some(mut peer) = child {
        peer.stdin.take();
        let output = timeout(Duration::from_secs(5), peer.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    udp_echo.abort();
    tcp_echo.abort();
    let _ = udp_echo.await;
    let _ = tcp_echo.await;
}

#[cfg(unix)]
async fn unix_live_case(exe: &std::path::Path, dir: &std::path::Path, go: bool) {
    use tokio::net::UnixStream;

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let path = std::env::temp_dir().join(format!(
        "dokodemo-unix-{}-{}.sock",
        if go { "go" } else { "rust" },
        crate::common::uuid::Uuid::new_v4()
    ));
    let config = json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": path,
            "protocol": "dokodemo-door",
            "tag": "unix-in",
            "settings": {
                "network": "tcp",
                "portMap": {"": target_addr.to_string()}
            }
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    });
    let mut child = None;
    let mut instance = None;
    if go {
        let config_path = dir.join(format!(
            "dokodemo-unix-{}.json",
            crate::common::uuid::Uuid::new_v4()
        ));
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut peer = tokio::process::Command::new(exe)
            .arg("instance")
            .arg(config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        loop {
            match timeout(Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
            {
                Some(line) if line == "ready" => break,
                Some(_) => continue,
                None => {
                    let output = peer.wait_with_output().await.unwrap();
                    panic!(
                        "Go Unix Dokodemo: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
        child = Some(peer);
    } else {
        let core =
            crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();
        core.start().await.unwrap();
        instance = Some(core);
    }

    let mut stream = timeout(Duration::from_secs(5), UnixStream::connect(&path))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"unix dokodemo").await.unwrap();
    let mut response = [0u8; 13];
    timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"unix dokodemo", "Go={go}");

    if let Some(core) = instance {
        core.inbound_manager.close().await.unwrap();
        core.close().unwrap();
    }
    if let Some(mut peer) = child {
        peer.stdin.take();
        let output = timeout(Duration::from_secs(5), peer.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(!path.exists(), "listener left Unix socket path behind");
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
async fn dokodemo_udp_only_and_tcp_port_forward() {
    if isolated("proxy::dokodemo::runtime_test::dokodemo_udp_only_and_tcp_port_forward").await {
        return;
    }
    let dir = std::env::temp_dir();
    for ip in ["127.0.0.1", "::1"] {
        for (n, m) in [
            ("tcp", "rewrite"),
            ("udp", "rewrite"),
            ("tcp,udp", "rewrite"),
            ("udp", "portmap"),
        ] {
            live_case(std::path::Path::new("unused"), &dir, ip, n, m, false).await;
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dokodemo_unix_listener_forwards_with_empty_port_map_key() {
    if isolated(
        "proxy::dokodemo::runtime_test::dokodemo_unix_listener_forwards_with_empty_port_map_key",
    )
    .await
    {
        return;
    }
    unix_live_case(std::path::Path::new("unused"), &std::env::temp_dir(), false).await;
}

#[test]
fn follow_redirect_uses_original_destination_metadata() {
    use crate::common::net::{Address, Destination, Network};
    use crate::core::wire::common::net::{IpOrDomain, ip_or_domain};

    let server = Server::from_protobuf(
        "follow",
        config_pb::Config {
            rewrite_address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![203, 0, 113, 7])),
            }),
            rewrite_port: 8443,
            allowed_networks: vec![2, 3],
            follow_redirect: true,
            ..Default::default()
        },
    )
    .unwrap();
    let local = "127.0.0.1:12345".parse().unwrap();
    for network in [Network::Tcp, Network::Udp] {
        let original = Destination {
            address: Address::from("192.0.2.19".parse::<std::net::IpAddr>().unwrap()),
            port: 5353,
            network,
        };
        let (actual, overridden) = server
            .destination(network, local, Some(original.clone()))
            .unwrap();
        assert_eq!(actual, original);
        assert!(overridden);

        let (fallback, overridden) = server.destination(network, local, None).unwrap();
        assert_eq!(
            fallback.address,
            Address::from("203.0.113.7".parse::<std::net::IpAddr>().unwrap())
        );
        assert_eq!(fallback.port, 8443);
        assert_eq!(fallback.network, network);
        assert!(!overridden);
    }
}
