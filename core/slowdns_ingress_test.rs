//! Configured ingress must authenticate/decode using the regular proxy handler.
use crate::{
    common::{
        net::{Address, Destination},
        protocol::SessionContext,
    },
    core::Instance,
    infra::conf::Config,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(v: Value) -> Config {
    serde_json::from_value(v).unwrap()
}
fn outbound(protocol: &str, id: &str) -> Value {
    match protocol {
        "ssh" => {
            json!({"address":"127.0.0.1","username":"tester@example.com","password":id,"connectTimeout":15})
        }
        "socks" | "http" => json!({"servers":[{"address":"127.0.0.1","port":443}]}),
        "trojan" => json!({"servers":[{"address":"127.0.0.1","port":443,"password":id}]}),
        "shadowsocks" => {
            json!({"servers":[{"address":"127.0.0.1","port":443,"method":"aes-128-gcm","password":id}]})
        }
        _ => {
            json!({"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":id,"encryption":"none"}]}]})
        }
    }
}
fn inbound(protocol: &str, id: &str) -> Value {
    match protocol {
        "ssh" => {
            json!({"clients":[{"email":"tester@example.com","password":id}]})
        }
        "trojan" => json!({"clients":[{"password":id}]}),
        "shadowsocks" => {
            json!({"clients":[{"method":"aes-128-gcm","password":id}],"network":"tcp"})
        }
        "socks" | "http" => json!({}),
        _ => json!({"clients":[{"id":id}],"decryption":"none"}),
    }
}
#[tokio::test]
async fn configured_slowdns_seven_protocols_relay_authentication_routing_and_shutdown() {
    run_matrix(false).await;
}
#[tokio::test]
#[ignore = "requires XRAY_SLOWDNS_CARRIER_PEER built from the independent Go baseline"]
async fn configured_slowdns_five_protocols_from_go_clients() {
    run_matrix(true).await;
}
async fn run_matrix(go: bool) {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let echoes = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=echo.accept()=>{let (mut s,_)=accepted.unwrap();tasks.spawn(async move{let (mut r,mut w)=s.split();let _=tokio::io::copy(&mut r,&mut w).await;});},
                _=tasks.join_next(),if !tasks.is_empty()=>{},
            }
        }
    });
    let private = [42; 32];
    let public = crate::common::crypto::x25519::PublicKey::from(
        &crate::common::crypto::x25519::StaticSecret::from(private),
    );
    let public: String = public
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let private: String = private.iter().map(|b| format!("{b:02x}")).collect();
    let good = "00000000-0000-0000-0000-000000000001";
    let bad = "00000000-0000-0000-0000-000000000002";
    let mut failed = Vec::new();
    for protocol in [
        "ssh",
        "socks",
        "http",
        "vmess",
        "vless",
        "trojan",
        "shadowsocks",
    ] {
        if go && matches!(protocol, "ssh" | "shadowsocks") {
            continue;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let server=Arc::new(Instance::from_config(config(json!({
            "inbounds":[{"tag":"dns-in","listen":"127.0.0.1","port":port,"protocol":protocol,"settings":inbound(protocol,good),
                "streamSettings":{"network":"slowdns","slowdnsSettings":{"domain":"t.example","privateKey":private}}}],
            "outbounds":[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]},"tag":"allowed"}],
            "routing":{"rules":[{"type":"field","inboundTag":["dns-in"],"outboundTag":"allowed"}]}
        }))).unwrap());
        server.start().await.unwrap();
        // The configured listener is UDP only, even when the protocol is SSH.
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
        );
        if go {
            let binary = std::env::var_os("XRAY_SLOWDNS_CARRIER_PEER")
                .expect("set XRAY_SLOWDNS_CARRIER_PEER");
            let path = std::env::temp_dir().join(format!(
                "xray-go-slowdns-{protocol}-{}.json",
                rand::random::<u64>()
            ));
            let mut settings = outbound(protocol, good);
            if protocol == "vmess" {
                settings["vnext"][0]["users"][0]["security"] = json!("aes-128-gcm");
            }
            let go_config = json!({"log":{"loglevel":"error"},"outbounds":[{"protocol":protocol,"settings":settings,
                "streamSettings":{"network":"slowdns","slowdnsSettings":{"domain":"t.example","pubkey":public,"server":format!("127.0.0.1:{port}"),"qtype":"TXT"}}}]});
            std::fs::write(&path, serde_json::to_vec(&go_config).unwrap()).unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(65),
                tokio::process::Command::new(binary)
                    .args([
                        "-mode",
                        "proxy",
                        "-target",
                        &target.to_string(),
                        "-config",
                        path.to_str().unwrap(),
                    ])
                    .kill_on_drop(true)
                    .output(),
            )
            .await;
            std::fs::remove_file(path).unwrap();
            let output = result
                .unwrap_or_else(|_| panic!("Go {protocol} proxy timeout"))
                .unwrap();
            let succeeded = output.status.success();
            if !succeeded {
                failed.push(protocol);
                eprintln!(
                    "Go {protocol} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            server.inbound_manager.close().await.unwrap();
            server.close().unwrap();
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .expect("Go matrix: UDP port retained");
            if succeeded {
                eprintln!(
                    "Go {protocol} -> configured Rust SlowDNS: 3 x 224 KiB relay/routing/shutdown verified"
                );
            }
            continue;
        }
        let build_client = |id| {
            config(json!({"outbounds":[{"tag":"tunnel","protocol":protocol,"settings":outbound(protocol,id),
            "streamSettings":{"network":"slowdns","slowdnsSettings":{"domain":"t.example","publicKey":public,"resolver":format!("udp://127.0.0.1:{port}"),"qtype":"TXT"}}}]})).build().unwrap().outbounds.remove("tunnel").unwrap()
        };
        let client = build_client(good);
        let context = SessionContext::new(
            "matrix",
            Destination::tcp(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), target.port()),
        );
        tokio::time::timeout(Duration::from_secs(25), async {
            let (a, b) = tokio::join!(client.connect(&context), client.connect(&context));
            async fn roundtrip(mut stream: crate::common::net::BoxStream, salt: u8) {
                let want: Vec<_> = (0..16385).map(|i| (i as u8).wrapping_add(salt)).collect();
                let mut got = vec![0; want.len()];
                let (mut r, mut w) = tokio::io::split(&mut stream);
                let (sent, read) = tokio::join!(w.write_all(&want), r.read_exact(&mut got));
                sent.unwrap();
                read.unwrap();
                assert_eq!(want, got);
            }
            tokio::join!(roundtrip(a.unwrap(), 1), roundtrip(b.unwrap(), 2));
        })
        .await
        .unwrap_or_else(|_| panic!("{protocol} relay timed out"));
        if matches!(
            protocol,
            "ssh" | "vmess" | "vless" | "trojan" | "shadowsocks"
        ) {
            let invalid = build_client(bad);
            let result = tokio::time::timeout(Duration::from_secs(4), async {
                let mut stream = invalid.connect(&context).await?;
                stream.write_all(b"unauthorized").await?;
                let mut byte = [0];
                let n = stream.read(&mut byte).await?;
                Ok::<_, crate::common::errors::Error>(n)
            })
            .await;
            assert!(
                !matches!(result,Ok(Ok(n)) if n>0),
                "{protocol}: invalid account relayed payload"
            );
            invalid.close().await.unwrap();
        }
        client.close().await.unwrap();
        server.inbound_manager.close().await.unwrap();
        server.close().unwrap();
        tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("configured listener leaked UDP port");
        eprintln!("configured {protocol}: relay/routing/shutdown verified");
    }
    echoes.abort();
    let _ = echoes.await;
    assert!(
        failed.is_empty(),
        "Independent Go proxy failures: {failed:?}"
    );
}

#[test]
fn slowdns_directional_config_rejects_ambiguous_keys_and_transport_mix() {
    let valid = json!({"domain":"t.example","privateKey":"2a".repeat(32)});
    let inbound_config = |settings: Value| {
        config(
            json!({"inbounds":[{"tag":"test","listen":"127.0.0.1","port":5353,"protocol":"socks","streamSettings":{"network":"slowdns","slowdnsSettings":settings}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}}]}),
        )
    };
    for invalid in [
        json!({"domain":"t.example","privateKey":"xyz"}),
        json!({"domain":"t.example","privateKey":"2a".repeat(32),"privateKeyFile":"unused"}),
        json!({"domain":"t.example","privateKey":"2a".repeat(32),"publicKey":"2a".repeat(32)}),
        json!({"domain":"t.example","privateKey":"2a".repeat(32),"resolver":"127.0.0.1:53"}),
        json!({"domain":"t.example","privateKey":"2a".repeat(32),"mtu":1232,"udpLimit":1232}),
        json!({"domain":"t.example","privateKey":"2a".repeat(32),"maxSessions":0}),
    ] {
        assert!(
            inbound_config(invalid.clone()).build().is_err(),
            "invalid config accepted: {invalid}"
        );
    }
    assert!(inbound_config(valid.clone()).build().is_ok());
    // No key is the default now (Noise NN).
    assert!(
        inbound_config(json!({"domain":"t.example"}))
            .build()
            .is_ok()
    );
    let path = std::env::temp_dir().join(format!(
        "xray-slowdns-private-{}.key",
        rand::random::<u64>()
    ));
    std::fs::write(&path, "2a".repeat(32)).unwrap();
    let result = inbound_config(json!({"domain":"t.example","privateKeyFile":path})).build();
    std::fs::remove_file(&path).unwrap();
    assert!(result.is_ok());
    for property in ["tlsSettings", "wsSettings", "httpcustomSettings"] {
        let mut v = serde_json::to_value(inbound_config(valid.clone())).unwrap();
        v["inbounds"][0]["streamSettings"][property] = if property == "httpcustomSettings" {
            json!({"rawRequest":"PAYL"})
        } else {
            json!({})
        };
        assert!(config(v).build().is_err(), "SlowDNS accepted {property}");
    }
}
