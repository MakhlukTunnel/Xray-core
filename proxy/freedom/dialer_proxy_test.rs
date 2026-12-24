use crate::{
    common::{
        net::{Address, Destination},
        protocol::SessionContext,
    },
    features::outbound::OutboundHandler,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[tokio::test]
#[ignore = "requires Go and read-only primary Xray baseline"]
async fn independent_go_dialer_proxy_firewall_and_udp_target() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-dialer-proxy-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();
        let executable=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&executable).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/proxy/shadowsocks/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        for go in [true,false] { for allow in [false,true] {
            let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let socks_port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let tcp=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let tcp_address=tcp.local_addr().unwrap();
            let udp=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();let udp_address=udp.local_addr().unwrap();
            let settings=if allow {serde_json::json!({"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]})}else{serde_json::json!({})};
            let config=serde_json::json!({"log":{"loglevel":"none"},"inbounds":[
                {"tag":"arbitrary-ss-tag","listen":"127.0.0.1","port":port,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"interop-password","network":"tcp,udp"}},
                {"tag":"shadowsocks","listen":"127.0.0.1","port":socks_port,"protocol":"socks","settings":{"auth":"noauth"}}
            ],"outbounds":[
                {"tag":"entry","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"exit"}},"settings":{"firewall":[{"action":"block","delay":0,"reply":{"type":"custom","customResponseData":"YmFk"}}]}},
                {"tag":"exit","protocol":"freedom","settings":settings}
            ]});
            let mut process=None;let mut instance=None;let mut stdout=None;
            if go {
                let path=dir.join("config.json");std::fs::write(&path,serde_json::to_vec(&config).unwrap()).unwrap();
                let mut peer=tokio::process::Command::new(&executable).arg("instance").arg(path).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
                let mut lines=BufReader::new(peer.stdout.take().unwrap()).lines();loop {if lines.next_line().await.unwrap().expect("Go ready")=="ready" {break;}}
                stdout=Some(lines);process=Some(peer);
            }else{let runtime=crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();runtime.start().await.unwrap();instance=Some(runtime);}
            let client=crate::proxy::shadowsocks::Client::try_new("client",Destination::tcp("127.0.0.1".parse().unwrap(),port),"aes-128-gcm","interop-password").unwrap();
            for address in [Address::from(tcp_address.ip()),Address::Domain("localhost".into())] {
                let mut stream=client.connect(&SessionContext::new("test",Destination::tcp(address,tcp_address.port()))).await.unwrap();
                stream.write_all(b"probe").await.unwrap();stream.flush().await.unwrap();
                if allow {
                    let (mut target,_)=tokio::time::timeout(Duration::from_secs(2),tcp.accept()).await.unwrap().unwrap();let mut bytes=[0;5];target.read_exact(&mut bytes).await.unwrap();assert_eq!(&bytes,b"probe");target.write_all(b"reply").await.unwrap();target.flush().await.unwrap();stream.read_exact(&mut bytes).await.unwrap();assert_eq!(&bytes,b"reply");
                }else{assert!(tokio::time::timeout(Duration::from_millis(120),tcp.accept()).await.is_err(),"default TCP Go={go}");}
            }
            let packet=client.connect_packet(&SessionContext::new("test",Destination::udp(udp_address.ip().into(),udp_address.port()))).await.unwrap();packet.send(b"udp").await.unwrap();
            let mut bytes=[0;32];
            if allow {let(n,source)=tokio::time::timeout(Duration::from_secs(2),udp.recv_from(&mut bytes)).await.unwrap().unwrap();assert_eq!(&bytes[..n],b"udp");udp.send_to(b"reply",source).await.unwrap();assert_eq!(packet.recv().await.unwrap(),b"reply");}
            else{assert!(tokio::time::timeout(Duration::from_millis(120),udp.recv_from(&mut bytes)).await.is_err(),"default UDP Go={go}");}
            if allow {
                // Redirect uses a sequential writer: later packet destinations are discarded.
                let alternate=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address=alternate.local_addr().unwrap();
                packet.send_to(b"pinned", &Destination::udp(address.ip().into(),address.port())).await.unwrap();
                let(n,_)=tokio::time::timeout(Duration::from_secs(2),udp.recv_from(&mut bytes)).await.unwrap().unwrap();
                assert_eq!(&bytes[..n],b"pinned");
                assert!(tokio::time::timeout(Duration::from_millis(100),alternate.recv_from(&mut bytes)).await.is_err());
            }
            packet.close();
            // A SOCKS inbound with a misleading tag still has no default private block.
            let socks=crate::proxy::socks::Client::new("client",Destination::tcp("127.0.0.1".parse().unwrap(),socks_port));
            let _stream=socks.connect(&SessionContext::new("test",Destination::tcp(tcp_address.ip().into(),tcp_address.port()))).await.unwrap();tokio::time::timeout(Duration::from_secs(2),tcp.accept()).await.unwrap().unwrap();
            if let Some(instance)=instance {instance.close().unwrap();}
            if let Some(mut process)=process {drop(process.stdin.take());let output=process.wait_with_output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));}drop(stdout);
        }}
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("default firewall interoperability timeout");
}

#[tokio::test]
async fn dialer_proxy_api_manager_updates_context_and_cycles() {
    use crate::{
        app::proxyman::outbound::DefaultOutboundManager, core::wire,
        features::outbound::OutboundManager,
    };
    use prost::Message;
    use std::sync::Arc;
    let sender = wire::app::proxyman::SenderConfig {
        stream_settings: Some(wire::transport::internet::StreamConfig {
            socket_settings: Some(wire::transport::internet::SocketConfig {
                dialer_proxy: "exit".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let entry = crate::app::proxyman::command::builder::outbound(
        crate::core::config_pb::OutboundHandlerConfig {
            tag: "entry".into(),
            sender_settings: Some(crate::common::serial::TypedMessage::new(
                "xray.app.proxyman.SenderConfig",
                sender.encode_to_vec(),
            )),
            proxy_settings: Some(crate::common::serial::TypedMessage::new(
                "xray.proxy.freedom.Config",
                wire::proxy::freedom::Config::default().encode_to_vec(),
            )),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = SessionContext::new(
        "test",
        Destination::tcp(
            listener.local_addr().unwrap().ip().into(),
            listener.local_addr().unwrap().port(),
        ),
    )
    .with_inbound_name("vless-reverse");
    assert!(entry.connect(&session).await.is_err()); // no manager
    let manager = Arc::new(DefaultOutboundManager::new());
    manager.bind();
    manager.add_handler(entry.clone()).await.unwrap();
    assert!(entry.connect(&session).await.is_err()); // missing tag
    // Allow must be in the final handler: the entry retains authenticated inbound identity.
    let exit = Arc::new(crate::proxy::freedom::Handler::new("exit"));
    manager.add_handler(exit).await.unwrap();
    let mut blocked = entry.connect(&session).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), blocked.read_u8())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    manager.remove_handler("exit").await.unwrap();
    let exit = crate::proxy::freedom::Handler::new("exit")
        .with_firewall(&[wire::proxy::freedom::FirewallConfig::default()])
        .unwrap();
    manager.add_handler(Arc::new(exit)).await.unwrap();
    let mut stream = entry.connect(&session).await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    stream.write_all(b"context").await.unwrap();
    let mut bytes = [0; 7];
    target.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"context");
    manager.remove_handler("exit").await.unwrap();
    manager
        .add_handler(Arc::new(
            crate::proxy::freedom::Handler::new("exit").with_dialer_proxy("entry"),
        ))
        .await
        .unwrap();
    assert!(
        matches!(entry.connect(&session).await,Err(crate::common::errors::Error::Config(message)) if message.contains("cycle"))
    );
    manager.remove_handler("exit").await.unwrap();
    assert!(entry.connect(&session).await.is_err());
    drop(manager);
    assert!(entry.connect(&session).await.is_err()); // weak references do not retain registry
}

#[test]
fn dialer_proxy_json_rejects_unimplemented_combinations() {
    for socket in [
        serde_json::json!({"dialerProxy":12}),
        serde_json::json!([]),
        serde_json::json!({"dialerProxy":"exit","mark":1}),
    ] {
        let config: crate::infra::conf::Config=serde_json::from_value(serde_json::json!({"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":socket}}]})).unwrap();
        assert!(config.build().is_err());
    }
}

#[tokio::test]
#[ignore = "requires Go and read-only primary Xray baseline"]
async fn independent_go_protocol_clients_use_dialer_proxy() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    async fn start(
        executable: &std::path::Path,
        path: &std::path::Path,
        config: &serde_json::Value,
    ) -> tokio::process::Child {
        std::fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
        let mut child = tokio::process::Command::new(executable)
            .arg("instance")
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        loop {
            match lines.next_line().await.unwrap() {
                Some(line) if line == "ready" => break,
                Some(_) => continue,
                None => {
                    let output = child.wait_with_output().await.unwrap();
                    panic!(
                        "Go startup {:?}: {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
        child.stdout = Some(lines.into_inner().into_inner());
        child
    }
    tokio::time::timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-client-chain-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();let executable=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&executable).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/proxy/shadowsocks/testdata/peer.go")).current_dir("/root/Xray-core").kill_on_drop(true).output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate=dir.join("cert.pem");let key=dir.join("key.pem");
        std::fs::write(&certificate,cert.cert.pem()).unwrap();std::fs::write(&key,cert.signing_key.serialize_pem()).unwrap();
        let user_id="b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
        for (protocol,tls,network) in [
            ("shadowsocks",true,"raw"),
            ("shadowsocks",false,"ws"),("shadowsocks",true,"ws"),("shadowsocks",false,"ws-ed"),("shadowsocks",true,"ws-ed"),
            ("shadowsocks",false,"httpupgrade"),("shadowsocks",true,"httpupgrade"),
            ("shadowsocks",false,"raw"),("socks",false,"raw"),("http",false,"raw"),
            ("vmess",false,"raw"),("vless",false,"raw"),("trojan",false,"raw"),
            ("vmess",true,"raw"),("vless",true,"raw"),("trojan",true,"raw"),
            ("vmess",false,"ws"),("vmess",true,"ws"),("vmess",false,"ws-ed"),("vmess",true,"ws-ed"),
            ("vmess",false,"httpupgrade"),("vmess",true,"httpupgrade"),
            ("trojan",false,"ws"),("trojan",true,"ws"),("trojan",false,"ws-ed"),("trojan",true,"ws-ed"),
            ("trojan",false,"httpupgrade"),("trojan",true,"httpupgrade"),
            ("vless",false,"ws"),("vless",true,"ws"),("vless",false,"ws-ed"),("vless",true,"ws-ed"),
            ("vless",false,"httpupgrade"),("vless",true,"httpupgrade")
        ] {
            let server_port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let settings=match protocol {"shadowsocks"=>serde_json::json!({"method":"aes-128-gcm","password":"interop-password","network":"tcp,udp"}),
                "vmess"=>serde_json::json!({"clients":[{"id":user_id,"alterId":0}]}),
                "vless"=>serde_json::json!({"clients":[{"id":user_id}],"decryption":"none"}),
                "trojan"=>serde_json::json!({"clients":[{"password":"interop-password"}]}),_=>serde_json::json!({"auth":"noauth"})};
            let mut server_config=serde_json::json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":server_port,"protocol":protocol,"settings":settings}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]});
            if tls { server_config["inbounds"][0]["streamSettings"]=serde_json::json!({"security":"tls","tlsSettings":{"certificates":[{"certificateFile":certificate,"keyFile":key}]}}); }
            if network != "raw" {
                let transport=if network=="ws-ed" {"ws"}else{network};
                server_config["inbounds"][0]["streamSettings"]["network"]=serde_json::json!(transport);
                server_config["inbounds"][0]["streamSettings"][if transport=="ws" {"wsSettings"}else{"httpupgradeSettings"}]=serde_json::json!({"path":"/chain","host":"localhost"});
            }
            let mut server=start(&executable,&dir.join("server.json"),&server_config).await;
            for go in [true,false] {
                let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                let udp_port=std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                let settings=if protocol=="shadowsocks" {serde_json::json!({"servers":[{"address":"must-not-resolve.invalid","port":9,"method":"aes-128-gcm","password":"interop-password"}]})}else if matches!(protocol,"vmess"|"vless") {serde_json::json!({"vnext":[{"address":"must-not-resolve.invalid","port":9,"users":[{"id":user_id,"encryption":"none","security":"auto"}]}]})}else if protocol=="trojan" {serde_json::json!({"servers":[{"address":"must-not-resolve.invalid","port":9,"password":"interop-password"}]})}else{serde_json::json!({"servers":[{"address":"must-not-resolve.invalid","port":9}]})};
                let mut config=serde_json::json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}},
                    {"listen":"127.0.0.1","port":udp_port,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"interop-password","network":"udp"}}
                ],"outbounds":[ 
                    {"tag":"entry","protocol":protocol,"settings":settings,"streamSettings":{"sockopt":{"dialerProxy":"exit"}}},
                    {"tag":"exit","protocol":"freedom","settings":{"redirect":format!("127.0.0.1:{server_port}"),"firewall":[{"action":"allow"}]}}
                ]});
                if tls {
                    config["outbounds"][0]["streamSettings"]["security"]=serde_json::json!("tls");
                    config["outbounds"][0]["streamSettings"]["tlsSettings"]=serde_json::json!({"serverName":"localhost","certificates":[{"certificateFile":certificate,"usage":"verify"}]});
                }
                if network != "raw" {
                    let transport=if network=="ws-ed" {"ws"}else{network};
                    config["outbounds"][0]["streamSettings"]["network"]=serde_json::json!(transport);
                    config["outbounds"][0]["streamSettings"][if transport=="ws" {"wsSettings"}else{"httpupgradeSettings"}]=serde_json::json!({"path":if network=="ws-ed" {"/chain?ed=64"}else{"/chain"},"host":"localhost","headers":{"X-Chain-Test":"enabled"}});
                }
                let mut process=None;let mut instance=None;
                if go {process=Some(start(&executable,&dir.join("client.json"),&config).await);}else{let runtime=crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();runtime.start().await.unwrap();instance=Some(runtime);}
                let target=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let address=target.local_addr().unwrap();
                let client=crate::proxy::socks::Client::new("probe",Destination::tcp("127.0.0.1".parse().unwrap(),port));
                let mut stream=client.connect(&SessionContext::new("test",Destination::tcp(address.ip().into(),address.port()))).await.unwrap();
                stream.write_all(b"request").await.unwrap();stream.flush().await.unwrap();
                let(mut endpoint,_)=tokio::time::timeout(Duration::from_secs(3),target.accept()).await.unwrap().unwrap();
                let mut bytes=[0;7];endpoint.read_exact(&mut bytes).await.unwrap();assert_eq!(&bytes,b"request","protocol={protocol} Go={go}");endpoint.write_all(b"response").await.unwrap();endpoint.flush().await.unwrap();let mut response=[0;8];stream.read_exact(&mut response).await.unwrap();assert_eq!(&response,b"response");
                if protocol=="shadowsocks" && network=="raw" && !tls {
                    let udp=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();let address=udp.local_addr().unwrap();
                    let client=crate::proxy::shadowsocks::Client::try_new("probe",Destination::tcp("127.0.0.1".parse().unwrap(),udp_port),"aes-128-gcm","interop-password").unwrap();
                    let packet=client.connect_packet(&SessionContext::new("test",Destination::udp(address.ip().into(),address.port()))).await.unwrap();
                    packet.send(b"datagram").await.unwrap();let mut bytes=[0;128];
                    let(n,source)=tokio::time::timeout(Duration::from_secs(3),udp.recv_from(&mut bytes)).await.unwrap().unwrap();assert_eq!(&bytes[..n],b"datagram");
                    udp.send_to(b"return",source).await.unwrap();assert_eq!(tokio::time::timeout(Duration::from_secs(3),packet.recv()).await.unwrap().unwrap(),b"return");packet.close();
                }
                if let Some(runtime)=instance {runtime.close().unwrap();}
                if let Some(mut child)=process {drop(child.stdin.take());assert!(child.wait().await.unwrap().success());}
            }
            drop(server.stdin.take());assert!(server.wait().await.unwrap().success());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("client chain interoperability timeout");
}

#[tokio::test]
async fn dialer_proxy_shadowsocks_api_preserves_transport_target_and_identity() {
    use crate::{
        core::wire,
        features::outbound::{OutboundHandler, OutboundManager},
    };
    use prost::Message;
    use std::sync::{Arc, Mutex};
    struct Capture(Arc<Mutex<Option<SessionContext>>>);
    #[async_trait::async_trait]
    impl OutboundHandler for Capture {
        fn tag(&self) -> &str {
            "capture"
        }
        async fn connect(
            &self,
            session: &SessionContext,
        ) -> crate::common::errors::Result<crate::common::net::BoxStream> {
            *self.0.lock().unwrap() = Some(session.clone());
            let (stream, mut peer) = tokio::io::duplex(65536);
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let _ = peer.read_to_end(&mut bytes).await;
            });
            Ok(Box::pin(stream))
        }
    }
    let client:crate::infra::conf::shadowsocks::ShadowsocksClientConfig=serde_json::from_value(serde_json::json!({"servers":[{"address":"transport.invalid","port":8443,"method":"aes-128-gcm","password":"secret"}]})).unwrap();
    let sender = wire::app::proxyman::SenderConfig {
        stream_settings: Some(wire::transport::internet::StreamConfig {
            socket_settings: Some(wire::transport::internet::SocketConfig {
                dialer_proxy: "capture".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let handler = crate::app::proxyman::command::builder::outbound(
        crate::core::config_pb::OutboundHandlerConfig {
            tag: "entry".into(),
            sender_settings: Some(crate::common::serial::TypedMessage::new(
                "xray.app.proxyman.SenderConfig",
                sender.encode_to_vec(),
            )),
            proxy_settings: Some(crate::common::serial::TypedMessage::new(
                "xray.proxy.shadowsocks.ClientConfig",
                client.build().unwrap().encode_to_vec(),
            )),
            ..Default::default()
        },
    )
    .unwrap();
    let captured = Arc::new(Mutex::new(None));
    let manager = Arc::new(crate::app::proxyman::outbound::DefaultOutboundManager::new());
    manager.bind();
    manager
        .add_handler(Arc::new(Capture(captured.clone())))
        .await
        .unwrap();
    manager.add_handler(handler.clone()).await.unwrap();
    let request = SessionContext::new(
        "inbound-tag",
        Destination::tcp(Address::Domain("request.invalid".into()), 443),
    )
    .with_inbound_name("shadowsocks");
    let stream = handler.connect(&request).await.unwrap();
    drop(stream);
    let session = captured.lock().unwrap().take().unwrap();
    assert_eq!(
        session.destination,
        Destination::tcp(Address::Domain("transport.invalid".into()), 8443)
    );
    assert_eq!(session.inbound_name, request.inbound_name);
    assert_eq!(session.inbound_tag, request.inbound_tag);
    assert_eq!(session.outbound_tag.as_deref(), Some("capture"));
    assert_eq!(session.dialer_proxy_path, ["entry"]);
}

#[test]
fn dialer_proxy_rejects_vless_prepool_and_transport_that_loses_session() {
    let base = serde_json::json!({"outbounds":[{"tag":"entry","protocol":"vless","settings":{"vnext":[{"address":"transport.invalid","port":443,"users":[{"id":"b80fb645-a097-4c29-b4c9-4cfe37e4bd64","encryption":"none"}]}]},"streamSettings":{"sockopt":{"dialerProxy":"exit"}}}]});
    for field in ["testpre", "xhttpSettings", "slowdnsSettings", "wsSettings"] {
        let mut config = base.clone();
        if field == "testpre" {
            config["outbounds"][0]["settings"]["vnext"][0]["users"][0][field] =
                serde_json::json!(1);
        } else {
            config["outbounds"][0]["streamSettings"][field] = if field == "slowdnsSettings" {
                serde_json::json!({"domain":"example.test"})
            } else {
                serde_json::json!({})
            };
        }
        let config: crate::infra::conf::Config = serde_json::from_value(config).unwrap();
        assert!(config.build().is_err(), "{field}");
    }
}

#[tokio::test]
async fn tls_configured_ca_still_verifies_peer_identity_and_rejects_untrusted_certificate() {
    use crate::transport::internet::{TlsClient, TlsServer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    for (trust, name, insecure, success) in [
        (true, "localhost", false, true),
        (true, "wrong.invalid", false, false),
        (false, "localhost", false, false),
        (false, "wrong.invalid", true, true),
    ] {
        let server =
            TlsServer::new(cert.cert.der().to_vec(), cert.signing_key.serialize_der()).unwrap();
        let roots = if trust {
            vec![cert.cert.pem().into_bytes()]
        } else {
            vec![]
        };
        let client =
            TlsClient::new_with_fingerprint_and_roots(insecure, vec![], "", &roots).unwrap();
        let (up, down) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move { server.accept(Box::pin(down)).await });
        let result = client.connect(name, Box::pin(up)).await;
        assert_eq!(result.is_ok(), success, "trust={trust} name={name}");
        let server_result = task.await.unwrap();
        assert_eq!(server_result.is_ok(), success);
        drop(result);
    }
    assert!(
        TlsClient::new_with_fingerprint_and_roots(false, vec![], "", &[b"invalid PEM".to_vec()])
            .is_err()
    );
}

#[tokio::test]
async fn vless_dialer_proxy_websocket_early_data_defers_lookup_and_retains_session() {
    use crate::{
        common::errors::{Error, Result},
        features::outbound::{OutboundHandler, OutboundManager},
    };
    use std::sync::{Arc, Mutex};
    struct Capture(Arc<Mutex<Option<SessionContext>>>);
    #[async_trait::async_trait]
    impl OutboundHandler for Capture {
        fn tag(&self) -> &str {
            "capture"
        }
        async fn connect(&self, session: &SessionContext) -> Result<crate::common::net::BoxStream> {
            *self.0.lock().unwrap() = Some(session.clone());
            Err(Error::Protocol("capture reached before upgrade".into()))
        }
    }
    let manager = Arc::new(crate::app::proxyman::outbound::DefaultOutboundManager::new());
    manager.bind();
    let destination = Destination::tcp(Address::Domain("transport.invalid".into()), 8443);
    let client = Arc::new(
        crate::proxy::vless::OutboundClient::new(
            "entry",
            destination.clone(),
            crate::common::uuid::Uuid::nil(),
            None,
            None,
            Some("/chain?ed=64".into()),
            Some("localhost".into()),
        )
        .with_dialer_proxy("capture"),
    );
    manager.add_handler(client.clone()).await.unwrap();
    let mut request = SessionContext::new(
        "inbound-tag",
        Destination::tcp(Address::Domain("request.invalid".into()), 443),
    )
    .with_inbound_name("vless-reverse");
    request.source = Some("127.0.0.1:12345".parse().unwrap());
    // The tag does not exist yet: lookup must wait until the first write.
    let mut stream = client.connect(&request).await.unwrap();
    let captured = Arc::new(Mutex::new(None));
    manager
        .add_handler(Arc::new(Capture(captured.clone())))
        .await
        .unwrap();
    assert!(captured.lock().unwrap().is_none());
    stream.write_all(b"probe").await.unwrap();
    // Go dial retry ExponentialBackoff(5, 200) delays the final
    // error by ~2s of backoff; allow for it.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), stream.flush())
            .await
            .unwrap()
            .is_err()
    );
    let session = captured.lock().unwrap().take().unwrap();
    assert_eq!(session.destination, destination);
    assert_eq!(session.inbound_tag, request.inbound_tag);
    assert_eq!(session.inbound_name, request.inbound_name);
    assert_eq!(session.source, request.source);
    assert_eq!(session.outbound_tag.as_deref(), Some("capture"));
    assert_eq!(session.dialer_proxy_path, ["entry"]);
}
