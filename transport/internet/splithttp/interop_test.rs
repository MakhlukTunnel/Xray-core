use super::{
    client::DefaultDialerClient, config::SplitHttpConfig, dialer::SplitHttpDialer,
    hub::SplitHttpServer,
};
use crate::{
    common::net::{BoxStream, Destination},
    transport::internet::{TlsClient, TlsServer},
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

async fn rust_server(
    cfg: SplitHttpConfig,
    tls: Option<Arc<TlsServer>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(SplitHttpServer::new(cfg));
    let task = tokio::spawn(async move {
        loop {
            let (tcp, remote) = listener.accept().await.unwrap();
            let server = server.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut stream: BoxStream = Box::pin(tcp);
                if let Some(tls) = tls {
                    stream = tls.accept(stream).await.unwrap();
                }
                let mut requests = server.requests(stream, remote);
                while let Some(request) = requests.recv().await {
                    if let Some(mut stream) = request {
                        tokio::spawn(async move {
                            let (mut reader, mut writer) = tokio::io::split(&mut stream);
                            let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        });
                    }
                }
            });
        }
    });
    (addr, task)
}
async fn rust_client(
    cfg: SplitHttpConfig,
    address: SocketAddr,
    tls: Option<Arc<TlsClient>>,
    version: &str,
) {
    let dest = Destination::tcp(address.ip().into(), address.port());
    let mut client = DefaultDialerClient::new(cfg.clone(), dest.clone(), version);
    if let Some(tls) = tls {
        client = client.with_tls(tls, "server.example");
    }
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        SplitHttpDialer::new(cfg).dial_with_client(Arc::new(client), &dest),
    )
    .await
    .expect("dial must not await streaming response")
    .unwrap();
    let payload: Vec<u8> = (0..32768).map(|i| (i * 31 + 7) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut echo = vec![0; payload.len()];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, payload);
}
#[tokio::test]
async fn xhttp_all_modes_use_streaming_bodies_and_padding() {
    tokio::time::timeout(Duration::from_secs(30),async {
        for mode in ["packet-up","stream-up","stream-one"] {for version in ["1.1","2"] {
            let cfg:SplitHttpConfig=serde_json::from_value(serde_json::json!({"host":"server.example","path":"/tunnel?keep=yes","mode":mode,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1})).unwrap();
            let (addr,task)=rust_server(cfg.clone(),None).await;rust_client(cfg,addr,None,version).await;task.abort();let _=task.await;
        }}
    }).await.unwrap();
}
async fn peer(exe: &Path, mode: &str, path: &Path, address: &str) -> tokio::process::Child {
    let mut child = tokio::process::Command::new(exe)
        .arg(mode)
        .arg(path)
        .arg(address)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.unwrap() == 0 {
            let output = child.wait_with_output().await.unwrap();
            panic!("Go startup: {}", String::from_utf8_lossy(&output.stderr));
        }
        if line.trim().parse::<SocketAddr>().is_ok() || line.trim() == "ready" {
            break;
        }
    }
    child.stdout = Some(reader.into_inner());
    child
}
#[tokio::test]
#[ignore = "requires primary read-only Go XHTTP baseline"]
async fn independent_go_xhttp_modes_metadata_padding_and_http_versions() {
    tokio::time::timeout(Duration::from_secs(240),async {
    let dir=std::env::temp_dir().join(format!("xray-xhttp-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
    let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    let cert=rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();let certificate=dir.join("cert.pem");let key=dir.join("key.pem");std::fs::write(&certificate,cert.cert.pem()).unwrap();std::fs::write(&key,cert.signing_key.serialize_pem()).unwrap();
    let mut total=0;
    for variant in ["base","query","header","cookie","padding-header","padding-query","padding-cookie","padding-tokenish","data-header","data-cookie"] {
     for mode in ["packet-up","stream-up","stream-one"] {
      if variant!="base"&&mode!="packet-up" {continue;}
      for transport in ["plain","tls-h1","tls-h2"] {
       let mut settings=serde_json::json!({"host":"server.example","path":"/tunnel?keep=yes","mode":mode,"xPaddingBytes":"128-128","scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1});
       match variant {
        "query"|"header"|"cookie"=>{settings["sessionIDPlacement"]=serde_json::json!(variant);settings["seqPlacement"]=serde_json::json!(variant);},
        "padding-header"|"padding-query"|"padding-cookie"|"padding-tokenish"=>{settings["xPaddingObfsMode"]=serde_json::json!(true);settings["xPaddingPlacement"]=serde_json::json!(variant.strip_prefix("padding-").filter(|v|*v!="tokenish").unwrap_or("queryInHeader"));settings["xPaddingMethod"]=serde_json::json!(if variant=="padding-tokenish"{"tokenish"}else{"repeat-x"});},
        "data-header"|"data-cookie"=>{settings["uplinkDataPlacement"]=serde_json::json!(variant.strip_prefix("data-").unwrap());settings["uplinkChunkSize"]=serde_json::json!(1024);},_=>{}
       }
       let cfg:SplitHttpConfig=serde_json::from_value(settings.clone()).unwrap();let alpn=if transport=="tls-h2"{"h2"}else{"http/1.1"};
       let server_tls=if transport=="plain"{None}else{Some(Arc::new(TlsServer::from_pem(cert.cert.pem().as_bytes(),cert.signing_key.serialize_pem().as_bytes(),vec![alpn.as_bytes().to_vec()]).unwrap()))};
       let client_tls=if transport=="plain"{None}else{Some(Arc::new(TlsClient::new_with_fingerprint_and_roots(false,vec![alpn.as_bytes().to_vec()],"",&[cert.cert.pem().into_bytes()]).unwrap()))};
       let mut server_json=serde_json::json!({"xhttpSettings":settings});let mut client_json=server_json.clone();
       if transport!="plain"{server_json["tlsSettings"]=serde_json::json!({"alpn":[alpn],"certificates":[{"certificateFile":certificate,"keyFile":key}]});client_json["tlsSettings"]=serde_json::json!({"serverName":"server.example","alpn":[alpn],"certificates":[{"certificateFile":certificate,"usage":"verify"}]});}
       let server_path=dir.join("server.json");let client_path=dir.join("client.json");std::fs::write(&server_path,serde_json::to_vec(&server_json).unwrap()).unwrap();std::fs::write(&client_path,serde_json::to_vec(&client_json).unwrap()).unwrap();
       let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();let address:SocketAddr=format!("127.0.0.1:{port}").parse().unwrap();
       let mut go_server=peer(&exe,"server",&server_path,&port.to_string()).await;
       eprintln!("Rust -> Go: {variant} {mode} {transport}");rust_client(cfg.clone(),address,client_tls,"1.1").await;total+=1;
       drop(go_server.stdin.take());let output=go_server.wait_with_output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
       let (address,task)=rust_server(cfg,server_tls).await;
       eprintln!("Go -> Rust: {variant} {mode} {transport}");let output=tokio::process::Command::new(&exe).arg("client").arg(&client_path).arg(address.to_string()).kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));total+=1;
       task.abort();let _=task.await;
      }
     }
    }
    eprintln!("XHTTP independent Go/Rust transport cases passed: {total}");std::fs::remove_dir_all(dir).unwrap();
 }).await.expect("XHTTP independent baseline timeout");
}

#[tokio::test]
#[ignore = "requires primary read-only Go core protocol peers"]
async fn independent_go_xhttp_protocols_both_directions() {
    if super::isolated_core_matrix("transport::internet::splithttp::interop_test::independent_go_xhttp_protocols_both_directions").await {
        return;
    }
    use crate::{common::protocol::SessionContext, features::outbound::OutboundHandler};
    tokio::time::timeout(Duration::from_secs(240), async {
        let dir = std::env::temp_dir().join(format!("xray-xhttp-protocols-{}", crate::common::uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("peer");
        let output = tokio::process::Command::new("go").args(["build", "-mod=readonly", "-o"]).arg(&exe)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/transport/internet/splithttp/testdata/peer.go"))
            .current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let cert = rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();
        let certificate = dir.join("cert.pem"); let key = dir.join("key.pem");
        std::fs::write(&certificate, cert.cert.pem()).unwrap(); std::fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
        let id = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
        let mut total = 0;
        for protocol in ["vmess", "vless", "trojan", "shadowsocks", "socks"] {
            for mode in ["packet-up", "stream-up", "stream-one"] {
                for security in ["plain", "tls-h1", "tls-h2"] {
                    for go_server in [true, false] {
                        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                        let socks = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                        let inbound = match protocol {
                            "vmess" => serde_json::json!({"clients":[{"id":id}]}),
                            "vless" => serde_json::json!({"clients":[{"id":id}], "decryption":"none"}),
                            "socks" => serde_json::json!({"auth":"password","accounts":[{"user":"tester","pass":"secret"}]}),
                            "shadowsocks" => serde_json::json!({"method":"aes-128-gcm", "password":"secret", "network":"tcp"}),
                            _ => serde_json::json!({"clients":[{"password":"secret"}]}),
                        };
                        let outbound = match protocol {
                            "vmess" | "vless" => serde_json::json!({"vnext":[{"address":"127.0.0.1", "port":port, "users":[{"id":id, "encryption":"none", "security":"auto"}]}]}),
                            "socks" => serde_json::json!({"address":"127.0.0.1","port":port,"user":"tester","pass":"secret"}),
                            "shadowsocks" => serde_json::json!({"servers":[{"address":"127.0.0.1", "port":port, "method":"aes-128-gcm", "password":"secret"}]}),
                            _ => serde_json::json!({"servers":[{"address":"127.0.0.1", "port":port, "password":"secret"}]}),
                        };
                        let mut server = serde_json::json!({"log":{"loglevel":"none"}, "inbounds":[{"listen":"127.0.0.1", "port":port, "protocol":protocol, "settings":inbound, "streamSettings":{"network":"xhttp", "xhttpSettings":{"host":"server.example", "path":"/protocol", "mode":mode}}}], "outbounds":[{"protocol":"freedom", "settings":{"firewall":[{"action":"allow"}]}}]});
                        let mut client = serde_json::json!({"log":{"loglevel":"none"}, "inbounds":[{"listen":"127.0.0.1", "port":socks, "protocol":"socks"}], "outbounds":[{"protocol":protocol, "settings":outbound, "streamSettings":{"network":"xhttp", "xhttpSettings":{"host":"server.example", "path":"/protocol", "mode":mode}}}]});
                        if security != "plain" {
                            let alpn = if security == "tls-h2" {"h2"} else {"http/1.1"};
                            server["inbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");
                            server["inbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"alpn":[alpn], "certificates":[{"certificateFile":certificate, "keyFile":key}]});
                            client["outbounds"][0]["streamSettings"]["security"] = serde_json::json!("tls");
                            client["outbounds"][0]["streamSettings"]["tlsSettings"] = serde_json::json!({"serverName":"server.example", "alpn":[alpn], "certificates":[{"certificateFile":certificate, "usage":"verify"}]});
                        }
                        let (go_config, rust_config) = if go_server {(&server, client)} else {(&client, server.clone())};
                        let path = dir.join("core.json"); std::fs::write(&path, serde_json::to_vec(go_config).unwrap()).unwrap();
                        let mut go = peer(&exe, "instance", &path, "unused").await;
                        let rust = crate::core::Instance::from_config(serde_json::from_value(rust_config).unwrap()).unwrap();
                        rust.start().await.unwrap();
                        eprintln!("XHTTP protocols: {protocol} {mode} {security} Go server={go_server}");
                        tokio::time::timeout(Duration::from_secs(6), async {
                            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); let address = target.local_addr().unwrap();
                            let probe = crate::proxy::socks::Client::new("probe", Destination::tcp("127.0.0.1".parse().unwrap(), socks));
                            let mut stream = probe.connect(&SessionContext::new("test", Destination::tcp(address.ip().into(), address.port()))).await.unwrap();
                            let payload: Vec<u8> = (0..32768).map(|i| (i*31+7) as u8).collect();
                            stream.write_all(&payload).await.unwrap(); stream.flush().await.unwrap();
                            let (mut endpoint, _) = target.accept().await.unwrap();
                            let mut request = vec![0;payload.len()]; endpoint.read_exact(&mut request).await.unwrap(); assert_eq!(request,payload);
                            endpoint.write_all(&payload).await.unwrap(); endpoint.flush().await.unwrap();
                            let mut response = vec![0;payload.len()]; stream.read_exact(&mut response).await.unwrap(); assert_eq!(response,payload);
                        }).await.unwrap_or_else(|_| panic!("XHTTP protocol timeout {protocol} {mode} {security} Go server={go_server}"));
                        rust.close().unwrap(); drop(go.stdin.take()); let output=go.wait_with_output().await.unwrap(); assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr)); total+=1;
                    }
                }
            }
        }
        eprintln!("XHTTP independent protocol cases passed: {total}"); std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("XHTTP protocol interop timeout");
}

#[tokio::test]
#[ignore = "requires primary read-only Go XHTTP JSON builder"]
async fn independent_go_xhttp_config_ranges_defaults_and_rejections() {
    let mut cases = serde_json::json!([
        {"extra":null},
        {"extra":null,"xPaddingBytes":128,"uplinkChunkSize":5,"xmux":{"maxConnections":1}},
        {"extra":null,"headers":{"Host":"ignored"},"uplinkHTTPMethod":"GET"},
        {"extra":null,"mode":"stream-one","xPaddingBytes":0},
        {"extra":{},"xPaddingBytes":128}, {"extra":[]}, {"extra":true},
        {}, {"path":"abc?foo=1"}, {"path":"/abc", "sessionIDPlacement":"header", "seqPlacement":"cookie"},
        {"xPaddingBytes":128}, {"xPaddingBytes":"150-100"}, {"xPaddingBytes":""},
        {"xPaddingBytes":"-4--1"}, {"xPaddingBytes":"-4-100"}, {"xPaddingBytes":"100-0"},
        {"xPaddingBytes":{"from":100,"to":200}}, {"xPaddingBytes":2147483648i64},
        {"scMaxEachPostBytes":"8192-4096"}, {"uplinkChunkSize":1}, {"uplinkChunkSize":"-100--1"},
        {"mode":"packet-up","uplinkDataPlacement":"header"}, {"mode":"packet-up","uplinkDataPlacement":"cookie"},
        {"mode":"packet-up","uplinkHTTPMethod":"gEt"}, {"uplinkHTTPMethod":"GET"}, {"mode":"stream-up","uplinkDataPlacement":"cookie"},
        {"sessionIDPlacement":"bad"}, {"seqPlacement":"bad"}, {"xPaddingPlacement":"bad"}, {"xPaddingMethod":"bad"},
        {"mode":"bad"}, {"headers":{"Host":"example.org"}}, {"serverMaxHeaderBytes":-1},
        {"xmux":{"maxConnections":3,"maxConcurrency":2}}, {"xmux":{"maxConnections":3}}, {"xmux":{}}, {"xmux":{"maxConnections":0}}, {"xmux":{"maxConcurrency":0,"hMaxRequestTimes":"0"}},
        {"sessionIDTable":"hex","sessionIDLength":16}, {"sessionIDTable":"hex","sessionIDLength":"16-17"}, {"sessionIDTable":"hex","sessionIDLength":2},
        {"sessionIDTable":"ä","sessionIDLength":64}, {"sessionIDTable":"number","sessionIDLength":"12-16"},
        {"host":"outer","path":"/outer","mode":"packet-up","extra":{"host":"inner","path":"/inner","mode":"bad","xPaddingBytes":256,"uplinkDataPlacement":"header"}}
    ]);
    cases.as_array_mut().unwrap().extend(serde_json::json!([
        {"mode":"stream-one","downloadSettings":{}},
        {"downloadSettings":null}, {"downloadSettings":{}},
        {"downloadSettings":{"network":"xhttp","address":"127.0.0.1","port":1234}},
        {"downloadSettings":{"method":"xhttp","network":"bad","address":"127.0.0.1","port":1234}},
        {"downloadSettings":{"network":"bad"}}, {"downloadSettings":{"security":"bad"}},
        {"downloadSettings":{"network":"xhttp","xhttpSettings":{"mode":"bad"}}},
        {"downloadSettings":{"network":"xhttp","xhttpSettings":{"mode":"stream-one","downloadSettings":{}}}},
        {"downloadSettings":{"port":65536}}, {"downloadSettings":{"port":-1}},
        {"downloadSettings":{"port":"443"}}, {"downloadSettings":{"port":null}},
        {"downloadSettings":{"network":"xhttp","security":"TLS"}},
        {"extra":{"downloadSettings":{"network":"xhttp"}}},
    ]).as_array().unwrap().iter().cloned());
    let dir = std::env::temp_dir().join(format!(
        "xray-xhttp-config-{}",
        crate::common::uuid::Uuid::new_v4()
    ));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("peer");
    let path = dir.join("cases.json");
    std::fs::write(&path, serde_json::to_vec(&cases).unwrap()).unwrap();
    let output = tokio::process::Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(&exe)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/transport/internet/splithttp/testdata/peer.go"
        ))
        .current_dir("/root/Xray-core")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = tokio::process::Command::new(&exe)
        .arg("config")
        .arg(&path)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    for (case, go) in cases.as_array().unwrap().iter().zip(&expected) {
        let rust = serde_json::from_value::<SplitHttpConfig>(case.clone())
            .map_err(|e| e.to_string())
            .and_then(|c| c.normalized().map_err(|e| e.to_string()));
        assert_eq!(
            rust.is_ok(),
            go["valid"].as_bool().unwrap(),
            "config {case}: {rust:?}"
        );
        if let Ok(cfg) = rust {
            assert_eq!(cfg.get_normalized_path(), go["path"], "{case}");
            assert_eq!(
                cfg.get_normalized_uplink_http_method(),
                go["method"],
                "{case}"
            );
            assert_eq!(
                cfg.get_normalized_uplink_data_placement(),
                go["placement"],
                "{case}"
            );
            assert_eq!(
                cfg.padding_range().from as i64,
                go["padding"]["from"].as_i64().unwrap_or(0),
                "{case}"
            );
            assert_eq!(
                cfg.padding_range().to as i64,
                go["padding"]["to"].as_i64().unwrap_or(0),
                "{case}"
            );
            assert_eq!(
                cfg.chunk_range().from as i64,
                go["chunks"]["from"].as_i64().unwrap_or(0),
                "{case}"
            );
            assert_eq!(
                cfg.chunk_range().to as i64,
                go["chunks"]["to"].as_i64().unwrap_or(0),
                "{case}"
            );
            assert_eq!(cfg.session_id_table, go["table"], "{case}");
            for (r, key) in [
                (
                    cfg.xmux.as_ref().unwrap().max_connections,
                    "xmuxConnections",
                ),
                (
                    cfg.xmux.as_ref().unwrap().h_max_request_times,
                    "xmuxRequests",
                ),
            ] {
                let r = r.unwrap_or_default();
                assert_eq!(
                    i64::from(r.from),
                    go[key]["from"].as_i64().unwrap_or(0),
                    "{case}"
                );
                assert_eq!(
                    i64::from(r.to),
                    go[key]["to"].as_i64().unwrap_or(0),
                    "{case}"
                );
            }
            if let Some(length) = cfg.session_id_length {
                for _ in 0..64 {
                    let id = cfg.generate_session_id();
                    assert!(
                        id.bytes()
                            .all(|b| cfg.session_id_table.as_bytes().contains(&b))
                    );
                    if length.to - length.from <= 1 {
                        assert_eq!(id.len(), go["session"].as_str().unwrap().len(), "{case}");
                    } else {
                        assert!((length.from as usize..length.to as usize).contains(&id.len()));
                    }
                }
            }
        }
    }
    eprintln!(
        "XHTTP independent Go config cases passed: {}",
        expected.len()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
#[ignore = "requires primary read-only Go XHTTP inbound"]
async fn independent_go_xhttp_inbound_rejections_and_preflight() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let dir=std::env::temp_dir().join(format!("xray-xhttp-inbound-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let mut count=0;
        for (mode, placement) in [("packet-up","auto"),("stream-up","auto"),("stream-one","auto"),("packet-up","header"),("packet-up","cookie")] {
            let settings=serde_json::json!({"host":"server.example","path":"/tunnel","mode":mode,"xPaddingBytes":128,"scMaxEachPostBytes":64,"uplinkDataPlacement":placement});
            let cfg=serde_json::from_value(settings.clone()).unwrap();
            let path=dir.join("server.json");std::fs::write(&path,serde_json::to_vec(&serde_json::json!({"xhttpSettings":settings})).unwrap()).unwrap();
            let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();let go_addr:SocketAddr=format!("127.0.0.1:{port}").parse().unwrap();
            let mut go=peer(&exe,"server",&path,&port.to_string()).await;let (rust_addr,task)=rust_server(cfg,None).await;
            for case in ["host","path","padding-absent","padding-short","padding-long","preflight","preflight-empty","invalid-seq","oversize","bad-header","bad-cookie","get-seq","options-upload","sessionless","wrong-mode"] {
                let method=match case {"preflight"|"preflight-empty"|"options-upload"=>"OPTIONS","sessionless"=>"POST",_=>"GET"};
                let uri=match case {"path"=>"/wrong", "invalid-seq"=>"/tunnel/id/invalid", "oversize"|"bad-header"|"bad-cookie"|"get-seq"|"options-upload"|"preflight-empty"=>"/tunnel/id/0", "wrong-mode" if mode != "packet-up"=>"/tunnel/id/0", "sessionless"=>"/tunnel/",_=>"/tunnel/id"};
                let method=if matches!(case,"oversize"|"bad-header"|"bad-cookie"|"wrong-mode"){"POST"}else{method};
                let host=if case=="host"{"wrong.example"}else{"server.example"};
                let length=match case {"padding-short"=>127,"padding-long"=>129,_=>128};
                let padding=if case=="padding-absent"{String::new()}else{format!("Referer: http://server.example/tunnel/?x_padding={}\r\n","X".repeat(length))};
                let extra=match case {"preflight"=>"Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Content-Type\r\nOrigin: https://front.example\r\n","preflight-empty"=>"Access-Control-Request-Method:\r\n","bad-header"=>"X-Data-0: !!!\r\n","bad-cookie"=>"Cookie: X-Data_0=!!!; x_data_0=!!!\r\n",_=>""};
                let body=if case=="oversize"{"A".repeat(65)}else{String::new()};
                let request=format!("{method} {uri} HTTP/1.1\r\nHost: {host}\r\n{padding}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                let mut results=Vec::new();
                for address in [go_addr,rust_addr] {
                    let mut stream=tokio::net::TcpStream::connect(address).await.unwrap();stream.write_all(request.as_bytes()).await.unwrap();stream.flush().await.unwrap();
                    let mut reader=BufReader::new(stream);let mut line=String::new();let mut status=String::new();let mut headers=std::collections::BTreeMap::new();
                    loop {line.clear();tokio::time::timeout(Duration::from_secs(3),reader.read_line(&mut line)).await.unwrap_or_else(|_|panic!("response timeout {mode}/{placement}/{case} {address}")).unwrap();
                        if status.is_empty(){status=line.split_whitespace().nth(1).unwrap_or("").to_owned();}else if line=="\r\n"{break;}else if let Some((key,value))=line.split_once(':'){let key=key.to_ascii_lowercase();if key.starts_with("access-control-"){headers.insert(key,value.trim().to_owned());}}
                    }
                    results.push((status,headers));
                }
                assert_eq!(results[0],results[1],"XHTTP inbound {mode}/{placement}/{case}");count+=1;
            }
            drop(go.stdin.take());let output=go.wait_with_output().await.unwrap();assert!(output.status.success());task.abort();let _=task.await;
        }
        eprintln!("XHTTP independent inbound cases passed per server: {count}");std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("XHTTP inbound differential timeout");
}

#[tokio::test]
#[ignore = "requires primary Go XHTTP peers for physical connection reuse"]
async fn independent_go_xhttp_physical_reuse_and_concurrent_flows() {
    use super::mux::XmuxManager;
    use std::sync::atomic::{AtomicUsize, Ordering};
    async fn proxy(
        destination: SocketAddr,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listen.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut incoming, _) = listen.accept().await.unwrap();
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut outgoing = tokio::net::TcpStream::connect(destination).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                });
            }
        });
        (addr, count, task)
    }
    tokio::time::timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-inc52-reuse-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let cert=rcgen::generate_simple_self_signed(vec!["server.example".into()]).unwrap();let certificate=dir.join("cert.pem");let key=dir.join("key.pem");std::fs::write(&certificate,cert.cert.pem()).unwrap();std::fs::write(&key,cert.signing_key.serialize_pem()).unwrap();
        let mut total=0;
        for transport in ["plain","tls-h2"] {for mode in ["packet-up","stream-up","stream-one"] {for variant in ["one","default","concurrency","reuse","requests"] {
            let xmux=match variant {"one"=>serde_json::json!({"maxConnections":1}),"default"=>serde_json::json!({}),"concurrency"=>serde_json::json!({"maxConcurrency":2}),"reuse"=>serde_json::json!({"cMaxReuseTimes":2}),_=>serde_json::json!({"maxConnections":1,"hMaxRequestTimes":2})};
            let settings=serde_json::json!({"host":"server.example","path":"/reuse","mode":mode,"scMinPostsIntervalMs":1,"xmux":xmux});let cfg:SplitHttpConfig=serde_json::from_value::<SplitHttpConfig>(settings.clone()).unwrap().normalized().unwrap();
            let mut server_json=serde_json::json!({"xhttpSettings":settings});let mut client_json=server_json.clone();
            let (server_tls,client_tls)=if transport=="plain" {(None,None)}else{
                server_json["tlsSettings"]=serde_json::json!({"alpn":["h2"],"certificates":[{"certificateFile":certificate,"keyFile":key}]});client_json["tlsSettings"]=serde_json::json!({"alpn":["h2"],"serverName":"server.example","certificates":[{"certificateFile":certificate,"usage":"verify"}]});
                (Some(Arc::new(TlsServer::from_pem(cert.cert.pem().as_bytes(),cert.signing_key.serialize_pem().as_bytes(),vec![b"h2".to_vec()]).unwrap())),Some(Arc::new(TlsClient::new_with_fingerprint_and_roots(false,vec![b"h2".to_vec()],"",&[cert.cert.pem().into_bytes()]).unwrap())))
            };
            let server_path=dir.join("server.json");let client_path=dir.join("client.json");std::fs::write(&server_path,serde_json::to_vec(&server_json).unwrap()).unwrap();std::fs::write(&client_path,serde_json::to_vec(&client_json).unwrap()).unwrap();
            let mut observed=Vec::new();
            // Go -> Rust counts actual TCP connections outside TLS/HTTP.
            let (rust_addr,server_task)=rust_server(cfg.clone(),server_tls).await;let (addr,count,proxy_task)=proxy(rust_addr).await;
            let output=tokio::process::Command::new(&exe).arg("client-many").arg(&client_path).arg(addr.to_string()).kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"Go client {transport}/{mode}/{variant}: {}",String::from_utf8_lossy(&output.stderr));observed.push(count.load(Ordering::SeqCst));server_task.abort();proxy_task.abort();
            // Rust -> Go uses the same six held-open flows and second writes.
            let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();let mut go=peer(&exe,"server",&server_path,&port.to_string()).await;
            let (addr,count,proxy_task)=proxy(format!("127.0.0.1:{port}").parse().unwrap()).await;
            let dest=Destination::tcp(addr.ip().into(),addr.port());let (factory_cfg,factory_dest)=(cfg.clone(),dest.clone());
            let manager=Arc::new(tokio::sync::Mutex::new(XmuxManager::new(cfg.xmux.clone().unwrap(),Arc::new(move || {let mut client=DefaultDialerClient::new(factory_cfg.clone(),factory_dest.clone(),"1.1");if let Some(tls)=&client_tls {client=client.with_tls(tls.clone(),"server.example");}Arc::new(client)}))));
            let dialer=SplitHttpDialer::new(cfg);let mut held=Vec::new();
            for _ in 0..6 {
                let mut stream=dialer.dial_with_manager(manager.clone(),&dest).await.unwrap();stream.write_all(b"first-upload").await.unwrap();stream.flush().await.unwrap();let mut data=[0;12];stream.read_exact(&mut data).await.unwrap();assert_eq!(&data,b"first-upload");held.push(stream);
            }
            drop(held.remove(0));
            for stream in &mut held {stream.write_all(b"after-other-flows").await.unwrap();stream.flush().await.unwrap();let mut data=[0;17];stream.read_exact(&mut data).await.unwrap();assert_eq!(&data,b"after-other-flows");}
            observed.push(count.load(Ordering::SeqCst));if transport=="tls-h2" {assert_eq!(observed[0],observed[1],"connection counts {transport}/{mode}/{variant}: Go, Rust");}
            else if mode=="packet-up" { assert!(observed.iter().all(|count|*count>=7&&*count<18),"H1 reuse counts Go/Rust: {observed:?}"); }
            else {assert_eq!(observed[0],observed[1],"H1 streaming counts {mode}/{variant}");}
            eprintln!("XHTTP physical reuse {transport}/{mode}/{variant}: Go/Rust {observed:?} TCP connections, six live flows");total+=1;drop(held);drop(manager);proxy_task.abort();drop(go.stdin.take());assert!(go.wait().await.unwrap().success());
        }}}
        eprintln!("XHTTP independent physical reuse scenarios passed: {total}");std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("XHTTP physical reuse timeout");
}

#[tokio::test]
#[ignore = "requires primary Go stream-up admission"]
async fn independent_go_xhttp_stream_up_rejects_later_uploads() {
    async fn request(
        address: SocketAddr,
        path: &str,
    ) -> (String, tokio::io::BufReader<tokio::net::TcpStream>) {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: server.example\r\nReferer: http://server.example/?x_padding={}\r\nContent-Length: 1\r\n\r\na","X".repeat(128)).as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let status = line.split_whitespace().nth(1).unwrap().to_owned();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        (status, reader)
    }
    tokio::time::timeout(Duration::from_secs(30),async {
        let dir=std::env::temp_dir().join(format!("xray-inc52-stream-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let exe=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&exe).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/transport/internet/splithttp/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let settings=serde_json::json!({"host":"server.example","path":"/stream","mode":"auto","xPaddingBytes":128,"scStreamUpServerSecs":1});let cfg=serde_json::from_value(settings.clone()).unwrap();let file=dir.join("server.json");std::fs::write(&file,serde_json::to_vec(&serde_json::json!({"xhttpSettings":settings})).unwrap()).unwrap();
        let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();let mut go=peer(&exe,"server",&file,&port.to_string()).await;let (addr,task)=rust_server(cfg,None).await;
        let mut observations=Vec::new();
        for address in [format!("127.0.0.1:{port}").parse().unwrap(),addr] {
            let (first,hold)=request(address,"/stream/session").await;
            let (duplicate,_)=request(address,"/stream/session").await;
            let (packet,_)=request(address,"/stream/session/0").await;
            observations.push(vec![first,duplicate,packet]);drop(hold);
        }
        assert_eq!(observations[0],vec!["200","409","500"]);assert_eq!(observations[0],observations[1]);
        drop(go.stdin.take());assert!(go.wait().await.unwrap().success());task.abort();std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("stream admission timeout");
}
