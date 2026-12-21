use super::{
    config_pb::Config,
    tun_linux::{SystemDns, system_dns_addrs},
    tun_system_dns::verify_dns_routing,
};
use crate::{
    common::errors::{Error, Result},
    core::Instance,
    infra::conf::xray::ConfigLoader,
};
use serde_json::{Value, json};
use std::net::IpAddr;

fn config() -> Config {
    Config {
        gateway: vec!["192.168.100.1/30".into()],
        auto_system_dns_to_gateway: true,
        ..Default::default()
    }
}
fn probe(src: IpAddr, dst: IpAddr) -> Result<()> {
    assert_eq!(src.to_string(), "192.168.100.1");
    assert_eq!(dst.to_string(), "192.168.100.2");
    Ok(())
}
#[test]
fn gateway_addresses_use_the_first_ipv4_else_first_ipv6() {
    for (gateways, src, dst) in [
        ("192.168.100.1/30", "192.168.100.1", "192.168.100.2"),
        ("10.0.0.1/16", "10.0.0.1", "10.0.0.2"),
        (
            "fc00::1/64 172.18.0.1/30 10.0.0.1/16",
            "172.18.0.1",
            "172.18.0.2",
        ),
        ("bad fc00::1/64 fd00::1/64", "fc00::1", "fc00::2"),
        ("fd00::ffff/64", "fd00::ffff", "fd00::1:0"),
    ] {
        let gw = gateways
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            system_dns_addrs(&gw),
            Some((src.parse().unwrap(), dst.parse().unwrap()))
        );
    }
    assert_eq!(system_dns_addrs(&[]), None);
    assert_eq!(system_dns_addrs(&["255.255.255.255/32".into()]), None);
}
#[test]
fn verify_before_changes_and_apply_only_once() {
    let mut state = SystemDns::default();
    let mut cfg = config();
    cfg.auto_system_dns_to_gateway = false;
    state
        .configure(&cfg, "dev", |_, _| panic!(), |_, _| panic!())
        .unwrap();
    cfg.auto_system_dns_to_gateway = true;
    assert!(
        state
            .configure(&cfg, "", |_, _| panic!(), |_, _| panic!())
            .is_err()
    );
    let err = state
        .configure(
            &cfg,
            "dev",
            |_, _| Err(Error::Config("no route".into())),
            |_, _| panic!(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("no DNS path"));
    let mut events = vec![];
    let mut run = |name: &str, args: &[&str]| {
        assert_eq!(name, "resolvectl");
        events.push(args.join(" "));
        Ok(())
    };
    state.configure(&cfg, "dev", probe, &mut run).unwrap();
    state
        .configure(&cfg, "dev", |_, _| panic!(), |_, _| panic!())
        .unwrap();
    state.unset("dev", &mut run).unwrap();
    state.unset("dev", |_, _| panic!()).unwrap();
    assert_eq!(
        events,
        [
            "dns dev 192.168.100.2",
            "domain dev ~.",
            "default-route dev true",
            "revert dev"
        ]
    );
    cfg.gateway.clear();
    assert!(
        state
            .configure(&cfg, "dev", |_, _| panic!(), |_, _| panic!())
            .is_err()
    );
}
#[test]
fn partial_failure_rollback_dirty_retry_and_disappearing_link() {
    for (failure, order) in [
        ("dns", "dns"),
        ("domain", "dns domain revert"),
        ("default-route", "dns domain default-route revert"),
    ] {
        let mut state = SystemDns::default();
        let mut calls = vec![];
        let err = state
            .configure(&config(), "dev", probe, |_, args| {
                calls.push(args[0].to_string());
                if args[0] == failure || args[0] == "revert" {
                    Err(Error::Message(format!("{} broken", args[0])))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(calls.join(" "), order);
        assert!(
            err.to_string().contains(&format!("{failure} broken")),
            "{err}"
        );
        if failure == "dns" {
            state.unset("dev", |_, _| panic!()).unwrap();
            continue;
        }
        assert!(err.to_string().contains("revert broken"));
        assert!(
            state
                .configure(
                    &config(),
                    "dev",
                    |_, _| panic!(),
                    |_, args| {
                        assert_eq!(args, ["revert", "dev"]);
                        Err(Error::Closed)
                    }
                )
                .is_err()
        );
        calls.clear();
        state
            .configure(&config(), "dev", probe, |_, args| {
                calls.push(args[0].to_string());
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, ["revert", "dns", "domain", "default-route"]);
        assert!(state.unset("dev", |_, _| Err(Error::Closed)).is_err());
        state
            .unset("dev", |_, args| {
                assert_eq!(args, ["revert", "dev"]);
                Ok(())
            })
            .unwrap();
        state
            .configure(&config(), "dev", probe, |_, _| Ok(()))
            .unwrap();
        state.unset("", |_, _| panic!()).unwrap();
        state.unset("dev", |_, _| panic!()).unwrap();
    }
}
fn instance(gateway: &str, dns: Value, rules: Value) -> Instance {
    let cfg=ConfigLoader::load_from_json_value(json!({
        "dns":dns,"routing":{"rules":rules},
        "inbounds":[{"tag":"office","protocol":"tun","settings":{"name":"xray0","gateway":[gateway],"autoSystemDnsToGateway":true}}],
        "outbounds":[{"protocol":"blackhole","tag":"reject"},{"protocol":"dns","tag":"answer"}]
    })).unwrap();
    Instance::new(cfg).unwrap()
}
fn dns() -> Value {
    json!({"servers":["192.0.2.50"],"hosts":{"tun.test":["192.0.2.44","2001:db8::44"]}})
}
fn rule() -> Value {
    json!({"type":"field","inboundTag":["office"],"network":"udp","port":53,"sourcePort":49152,"outboundTag":"answer"})
}
#[tokio::test]
async fn verify_dns_routing_decisions() {
    let rule = rule();
    let rules = json!([rule]);
    for (dns, rules, expected) in [
        (dns(), rules.clone(), ""),
        (Value::Null, rules.clone(), "system resolver"),
        (json!({}), rules.clone(), "system resolver"),
        (
            json!({"servers":["192.0.2.50","localhost"]}),
            rules.clone(),
            "system resolver",
        ),
        (
            dns(),
            json!([{"type":"field","sourceIP":["192.168.100.1"],"outboundTag":"reject"},rule]),
            "does not handle DNS",
        ),
        (
            dns(),
            json!([{"type":"field","sourceIP":["10.0.0.1"],"outboundTag":"reject"},rule]),
            "",
        ),
        (dns(), json!([]), "no route"),
        (
            dns(),
            json!([{"type":"field","port":53,"outboundTag":"absent"}]),
            "does not exist",
        ),
    ] {
        let core = instance("192.168.100.1/30", dns, rules);
        let tun = &core.tun_devices[0].cfg;
        assert!(tun.settings.auto_system_dns_to_gateway);
        let (src, dst) = system_dns_addrs(&tun.settings.gateway).unwrap();
        let answer = verify_dns_routing(&core, &tun.inbound_tag, src, dst);
        if expected.is_empty() {
            answer.unwrap()
        } else {
            let e = answer.unwrap_err();
            assert!(e.to_string().contains(expected), "{e} expected {expected}");
        }
    }
    let core = instance("fc00::1/64", dns(), rules);
    let (src, dst) = system_dns_addrs(&core.tun_devices[0].cfg.settings.gateway).unwrap();
    verify_dns_routing(&core, "office", src, dst).unwrap();
    assert!(verify_dns_routing(&core, "tun", src, dst).is_err());
    assert!(verify_dns_routing(&core, "office", "10.0.0.1".parse().unwrap(), dst).is_err());
}

fn go_probe(args: &[&str], input: Value) -> String {
    use std::process::{Command, Stdio};
    let mut peer = Command::new(std::env::var_os("XRAY_TUN_GO").unwrap())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(peer.stdin.take().unwrap(), &input).unwrap();
    let output = peer.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires XRAY_TUN_GO built inside official Go module"]
async fn independent_go_tun_config_and_dns_packets() {
    use super::{
        ipstack::{IpStack, IpStackConfig},
        runner::dispatch_tagged_stream,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use prost::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cases = vec![
        json!({"name":"xray0"}),
        json!({"name":"xray0","mtu":0}),
        json!({"name":"xray0","autoSystemDnsToGateway":true}),
        json!({"name":"xray0","autoSystemDnsToGateway":true,"gateway":["fc00::1/64","10.0.0.1/24"],"userLevel":7,"desc":"dev","dns":["192.0.2.44"],"mtu":1440,"autoSystemRoutingTable":["0.0.0.0/0"],"guid":"6BA7B810-9DAD-11D1-80B4-00C04FD430C8"}),
        json!({"name":"xray0","autoOutboundsInterface":"","autoSystemRoutingTable":["::/0"]}),
        json!({"name":"xray0","guid":"short"}),
        json!({"name":"xray0","gateway":"10.0.0.1/24"}),
    ];
    for prefix in ["", "192.0.2.5/24:", "[2001:db8::1/32]:"] {
        for rule in [
            "DNS",
            "AllExceptLAN",
            "ALL",
            "tcp",
            "TCP/0853",
            "udp/1-65535",
            "UDP/52-54",
            "53",
            "1-50",
            "icmp",
            "misconfigtun",
            "windnsclient",
            "0",
            "65536",
            "tcp/+53",
            "udp/5-1",
            "dns/53",
            "",
            "unknown",
        ] {
            cases.push(json!({"name":"dev","autoSystemWfpBlockLeak":[format!("{prefix}{rule}"),"tcp/853"]}));
        }
    }
    assert_eq!(cases.len(), 64);
    let data = go_probe(&[], json!(cases));
    let mut lines = data.lines();
    let mut accepted = 0;
    for value in cases {
        let go: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        let rust = serde_json::from_value::<crate::infra::conf::tun::TunConfig>(value.clone())
            .ok()
            .and_then(|cfg| cfg.build().ok());
        let actual = if let Some(cfg) = rust {
            accepted += 1;
            json!([
                STANDARD.encode(cfg.encode_to_vec()),
                super::wfp_block::blocks_system_dns(&cfg.auto_system_wfp_block_leak)
            ])
        } else {
            Value::Null
        };
        assert_eq!(actual, go, "{value}");
    }
    assert_eq!(accepted, 40);
    let queries = lines
        .map(|line| {
            STANDARD
                .decode(serde_json::from_str::<String>(line).unwrap())
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(queries.len(), 2);
    let mut responses = vec![];
    for gw in ["192.168.100.1/30", "fc00::1/64"] {
        let core = instance(gw, dns(), json!([rule()]));
        let cfg = &core.tun_devices[0].cfg;
        let (src, dst) = system_dns_addrs(&cfg.settings.gateway).unwrap();
        verify_dns_routing(&core, &cfg.inbound_tag, src, dst).unwrap();
        let (device, mut application) = tokio::io::duplex(65536);
        let stack = IpStack::new(IpStackConfig::default(), device);
        let mut relay = None;
        for query in &queries {
            let builder = match (src, dst) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    etherparse::PacketBuilder::ipv4(a.octets(), b.octets(), 64)
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    etherparse::PacketBuilder::ipv6(a.octets(), b.octets(), 64)
                }
                _ => unreachable!(),
            }
            .udp(49152, 53);
            let mut bytes = vec![];
            builder.write(&mut bytes, query).unwrap();
            application.write_all(&bytes).await.unwrap();
            let deadline = std::time::Duration::from_secs(3);
            if relay.is_none() {
                let stream = tokio::time::timeout(deadline, stack.accept())
                    .await
                    .unwrap()
                    .unwrap();
                relay = Some(tokio::spawn(dispatch_tagged_stream(
                    stream,
                    core.dispatcher.clone(),
                    None,
                    cfg.inbound_tag.clone(),
                )));
            }
            let mut reply = [0; 2048];
            let n = tokio::time::timeout(deadline, application.read(&mut reply))
                .await
                .unwrap()
                .unwrap();
            let packet = etherparse::SlicedPacket::from_ip(&reply[..n]).unwrap();
            let Some(etherparse::TransportSlice::Udp(udp)) = packet.transport else {
                panic!("expected UDP")
            };
            assert_eq!((udp.source_port(), udp.destination_port()), (53, 49152));
            responses.push(STANDARD.encode(udp.payload()));
        }
        let relay = relay.unwrap();
        relay.abort();
        let _ = relay.await;
    }
    assert_eq!(
        go_probe(&["check"], json!(responses)).trim(),
        "4 verified replies"
    );
}

#[test]
fn default_route_interface_skips_tun_and_loopback() {
    let route = "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
xtun230 00000000 00000000 0001 0 0 1 00000000 0 0 0
lo 00000000 00000000 0001 0 0 0 00000000 0 0 0
eth1 00000000 0101A8C0 0003 0 0 200 00000000 0 0 0
eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0
eth0 0001A8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0
";
    assert_eq!(
        super::net::default_route_interface(route, "xtun230").as_deref(),
        Some("eth0")
    );
    assert_eq!(
        super::net::default_route_interface(route, "eth0").as_deref(),
        Some("xtun230")
    );
    let v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000000 00000000 00000003 xtun230
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000000 00000000 00000003 eth0
";
    assert_eq!(
        super::net::default_route_interface_v6(v6, "xtun230").as_deref(),
        Some("eth0")
    );
}
