use crate::{
    common::{
        net::{Address, Destination},
        protocol::SessionContext,
    },
    features::outbound::OutboundHandler,
    proxy::freedom::Handler,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn firewall_tcp_and_packet_blackhole_deadlines() {
    let rules = crate::infra::conf::freedom::FreedomFirewallConfig {
        action: "block".into(),
        delay: Some(serde_json::json!(0)),
        reply: Some(crate::infra::conf::freedom::FreedomReplyConfig {
            reply_type: "custom".into(),
            custom_response_data: "eA==".into(),
        }),
        ..Default::default()
    }
    .build(None)
    .unwrap();
    let handler = Handler::new("blocked").with_firewall(&[rules]).unwrap();
    let session = SessionContext::new(
        "test",
        Destination::tcp(Address::Domain("no-dns.invalid".into()), 443),
    );
    let mut stream = handler.connect(&session).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stream.read(&mut byte))
            .await
            .is_err()
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut session = session;
    session.destination.network = crate::common::net::Network::Udp;
    let packet = handler.connect_packet(&session).await.unwrap();
    packet.send(b"discard").await.unwrap();
    assert_eq!(packet.recv().await.unwrap(), b"x");
    assert!(
        tokio::time::timeout(Duration::from_secs(2), packet.recv())
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn firewall_api_and_domain_predial_block_without_opening_target() {
    use prost::Message;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rule = crate::infra::conf::freedom::FreedomFirewallConfig {
        action: "block".into(),
        ip: Some(serde_json::json!(["127.0.0.0/8", "::1/128"])),
        delay: Some(serde_json::json!(0)),
        ..Default::default()
    }
    .build(None)
    .unwrap();
    let wire = crate::core::wire::proxy::freedom::Config {
        firewall: vec![rule],
        ..Default::default()
    };
    let handler = crate::app::proxyman::command::builder::outbound(
        crate::core::config_pb::OutboundHandlerConfig {
            tag: "api-firewall".into(),
            proxy_settings: Some(crate::common::serial::TypedMessage::new(
                "xray.proxy.freedom.Config",
                wire.encode_to_vec(),
            )),
            ..Default::default()
        },
    )
    .unwrap();
    let mut stream = handler
        .connect(&SessionContext::new(
            "test",
            Destination::tcp(
                Address::Domain("localhost".into()),
                listener.local_addr().unwrap().port(),
            ),
        ))
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires Go and read-only primary Xray baseline"]
async fn independent_go_freedom_firewall_live_tcp_and_udp() {
    tokio::time::timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-firewall-live-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();
        let executable=dir.join("peer");
        let output=tokio::process::Command::new("go").args(["build","-mod=readonly","-o"]).arg(&executable).arg(concat!(env!("CARGO_MANIFEST_DIR"),"/proxy/shadowsocks/testdata/peer.go")).current_dir("/root/Xray-core").output().await.unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        for go in [true,false] {
            let port=std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let ss_port=std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let echo=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();let echo_addr=echo.local_addr().unwrap();
            let blocked=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();let blocked_addr=blocked.local_addr().unwrap();
            let tcp_target=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let config=serde_json::json!({"log":{"loglevel":"none"},"inbounds":[
                {"tag":"socks","listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}},
                {"tag":"ss","listen":"127.0.0.1","port":ss_port,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"interop-password","network":"udp"}}
            ],"outbounds":[{"protocol":"freedom","settings":{"firewall":[
                {"action":"block","network":"tcp","delay":0,"reply":{"type":"custom","customResponseData":"ZmlyZXdhbGw="}},
                {"action":"block","network":"udp","port":blocked_addr.port()},
                {"action":"allow","ip":["127.0.0.0/8"]}
            ]}}]});
            let mut process=None;let mut instance=None;let mut stdout=None;
            if go {
                use tokio::io::{AsyncBufReadExt,BufReader};
                let file=dir.join("config.json");std::fs::write(&file,serde_json::to_vec(&config).unwrap()).unwrap();
                let mut peer=tokio::process::Command::new(&executable).arg("instance").arg(file).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
                let mut lines=BufReader::new(peer.stdout.take().unwrap()).lines();
                loop {if lines.next_line().await.unwrap().expect("Go ready")=="ready" {break;}}
                stdout=Some(lines);process=Some(peer);
            } else {
                let runtime=crate::core::Instance::from_config(serde_json::from_value(config).unwrap()).unwrap();runtime.start().await.unwrap();instance=Some(runtime);
            }
            let socks=crate::proxy::socks::Client::new("client",Destination::tcp("127.0.0.1".parse().unwrap(),port));
            let mut stream=socks.connect(&SessionContext::new("test",Destination::tcp("127.0.0.1".parse().unwrap(),tcp_target.local_addr().unwrap().port()))).await.unwrap();
            stream.write_all(b"discard me").await.unwrap();
            let mut reply=Vec::new();
            if let Err(error)=stream.read_to_end(&mut reply).await {assert_eq!(error.kind(),std::io::ErrorKind::ConnectionReset,"Go={go}: {error}");}
            assert_eq!(reply,b"firewall","Go={go}");
            assert!(tokio::time::timeout(Duration::from_millis(50),tcp_target.accept()).await.is_err(),"blocked TCP was dialed Go={go}");
            let client=crate::proxy::shadowsocks::Client::try_new("ss",Destination::tcp("127.0.0.1".parse().unwrap(),ss_port),"aes-128-gcm","interop-password").unwrap();
            let first=Destination::udp(echo_addr.ip().into(),echo_addr.port());
            let packet=client.connect_packet(&SessionContext::new("test",first.clone())).await.unwrap();
            let second=Destination::udp(blocked_addr.ip().into(),blocked_addr.port());
            packet.send_to(b"first",&first).await.unwrap();
            let mut data=[0;1024];let (n,source)=echo.recv_from(&mut data).await.unwrap();assert_eq!(&data[..n],b"first");
            echo.send_to(b"ok",source).await.unwrap();assert_eq!(packet.recv().await.unwrap(),b"ok");
            packet.send_to(b"drop",&second).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(80),blocked.recv_from(&mut data)).await.is_err(),"uplink filter Go={go}");
            blocked.send_to(b"spoof",source).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(80),packet.recv()).await.is_err(),"downlink filter Go={go}");
            packet.send_to(b"after-drop",&first).await.unwrap();let (n,next)=echo.recv_from(&mut data).await.unwrap();assert_eq!(&data[..n],b"after-drop");assert_eq!(next,source,"same ray Go={go}");
            echo.send_to(b"alive",source).await.unwrap();assert_eq!(packet.recv().await.unwrap(),b"alive");packet.close();
            if let Some(instance)=instance {instance.close().unwrap();}
            if let Some(mut process)=process {drop(process.stdin.take());let output=process.wait_with_output().await.unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));}
            drop(stdout);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }).await.expect("Freedom live baseline test timed out");
}

#[tokio::test(start_paused = true)]
async fn firewall_defaults_use_protocol_identity_and_explicit_allow_precedes_default() {
    use crate::core::wire::proxy::freedom::FirewallConfig;
    for name in [
        "shadowsocks",
        "shadowsocks-custom",
        "vless",
        "vmess",
        "trojan",
        "hysteria",
        "masque",
        "vless-reverse",
    ] {
        let handler = Handler::new("direct");
        let session =
            SessionContext::new("socks", Destination::tcp("127.0.0.1".parse().unwrap(), 9))
                .with_inbound_name(name);
        let mut stream = handler.connect(&session).await.unwrap();
        // Default blackhole holds input; it must not attempt to dial port 9.
        stream.write_all(b"discard").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty());
        let mut udp = session.clone();
        udp.destination.network = crate::common::net::Network::Udp;
        let packet = handler.connect_packet(&udp).await.unwrap();
        packet.send(b"discard").await.unwrap();
        packet.close();
        assert!(packet.recv().await.is_err());
    }
    // No protocol identity means no default, regardless of the user-selected tag.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = Destination::tcp(
        "127.0.0.1".parse().unwrap(),
        listener.local_addr().unwrap().port(),
    );
    let no_name = SessionContext::new("shadowsocks", dest.clone());
    let _stream = Handler::new("direct").connect(&no_name).await.unwrap();
    listener.accept().await.unwrap();
    let allowed = Handler::new("allow")
        .with_firewall(&[FirewallConfig::default()])
        .unwrap();
    let _stream = allowed
        .connect(&no_name.with_inbound_name("vless-reverse"))
        .await
        .unwrap();
    listener.accept().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Go and read-only primary Xray baseline"]
async fn independent_go_default_firewall_and_explicit_override() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(Duration::from_secs(120),async {
        let dir=std::env::temp_dir().join(format!("xray-default-firewall-{}",crate::common::uuid::Uuid::new_v4()));std::fs::create_dir(&dir).unwrap();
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
            ],"outbounds":[{"protocol":"freedom","settings":settings}]});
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
