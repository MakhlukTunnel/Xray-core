//! Xray envelopes from the official Go generated client, with extension schemas
//! encoded by Go dynamicpb/protoc independently of the Rust message structs.
use crate::{
    core::Instance,
    features::{inbound::InboundManager, outbound::OutboundManager},
};
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
#[ignore = "requires XRAY_EXTENSION_API_CLIENT built against /root/Xray-core and protoc"]
async fn official_go_handler_api_adds_ssh_shadowsocks_trojan_over_slowdns() {
    let binary =
        std::env::var_os("XRAY_EXTENSION_API_CLIENT").expect("set XRAY_EXTENSION_API_CLIENT");
    let path = std::env::temp_dir().join(format!(
        "xray-extension-api-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&path).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(path.clone());
    let descriptor = path.join("extensions.pb");
    assert!(
        std::process::Command::new("protoc")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["-I.", "--include_imports"])
            .arg(format!("--descriptor_set_out={}", descriptor.display()))
            .args([
                "proxy/ssh/config.proto",
                "transport/internet/slowdns/config.proto"
            ])
            .status()
            .unwrap()
            .success()
    );
    let key = russh::keys::PrivateKey::new(
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[17; 32]).into(),
        "api test",
    )
    .unwrap();
    let keyfile = path.join("hostkey");
    std::fs::write(
        &keyfile,
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let private = [42; 32];
    let public = crate::common::crypto::x25519::PublicKey::from(
        &crate::common::crypto::x25519::StaticSecret::from(private),
    );
    for protocol in ["shadowsocks", "ssh", "trojan", "socks"] {
        tokio::time::timeout(Duration::from_secs(45),async {
            let config=serde_json::from_value(serde_json::json!({"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8"]}]}}]})).unwrap();
            let instance=Instance::new(config).unwrap();
            instance.inbound_manager.start().await.unwrap();instance.outbound_manager.start().await.unwrap();
            let api=instance.start_handler_api("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let reserved=std::net::UdpSocket::bind("127.0.0.1:0").unwrap();let address=reserved.local_addr().unwrap();drop(reserved);
            let mut child=tokio::process::Command::new(&binary).arg(api.local_addr().to_string()).arg(&descriptor)
                .arg(address.port().to_string()).arg(crate::common::hex::encode(private)).arg(crate::common::hex::encode(public.as_bytes()))
                .arg(protocol).arg(&keyfile).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
                .kill_on_drop(true).spawn().unwrap();
            let mut stdout=BufReader::new(child.stdout.take().unwrap());let mut line=String::new();
            stdout.read_line(&mut line).await.unwrap();assert_eq!(line,"ready\n");
            assert!(tokio::net::TcpStream::connect(address).await.is_err(),"SlowDNS bound TCP instead of UDP");
            let echo=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let target=echo.local_addr().unwrap();
            let server=tokio::spawn(async move {
                let mut tasks=tokio::task::JoinSet::new();
                for _ in 0..2 {let (mut stream,_)=echo.accept().await.unwrap();tasks.spawn(async move {let (mut r,mut w)=stream.split();tokio::io::copy(&mut r,&mut w).await.unwrap();});}
                while let Some(result)=tasks.join_next().await {result.unwrap();}
            });
            let client=instance.outbound_manager.get_handler("extension-out").await.unwrap();
            if protocol == "socks" {assert_eq!(client.policy_level(), Some(7));}
            let context=crate::common::protocol::SessionContext::new("api",target.into());
            let roundtrip=||async {
                let mut stream=client.connect(&context).await.unwrap();
                let want=vec![71;65537];let mut got=vec![0;want.len()];
                let (mut r,mut w)=tokio::io::split(&mut stream);
                let (a,b)=tokio::join!(w.write_all(&want),r.read_exact(&mut got));a.unwrap();b.unwrap();assert_eq!(want,got);
            };
            tokio::join!(roundtrip(),roundtrip());server.await.unwrap();
            child.stdin.take().unwrap().write_all(b"remove\n").await.unwrap();
            line.clear();stdout.read_to_string(&mut line).await.unwrap();
            assert!(child.wait().await.unwrap().success());
            assert!(line.contains("Add/List/Remove passed"));
            assert!(instance.inbound_manager.list_handlers().await.is_empty());
            assert!(instance.outbound_manager.get_handler("extension-out").await.is_none());
            tokio::net::UdpSocket::bind(address).await.expect("API removal retained UDP listener");
            api.close().await;instance.outbound_manager.close().await.unwrap();instance.close().unwrap();
            eprintln!("{protocol}/SlowDNS: official Go API Add/List, two concurrent 64 KiB relays, Remove/UDP release passed");
        }).await.unwrap_or_else(|_|panic!("{protocol} extension API timeout"));
    }
}
