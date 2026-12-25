#[cfg(test)]
mod tests {
    use super::super::dns::DnsClient;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn test_dns_client_lookup_hosts() {
        let client = DnsClient::new();
        let target_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        client.add_host("custom.internal", vec![target_ip]);

        let ips = client.lookup_ip("custom.internal").await.unwrap();
        assert_eq!(ips, vec![target_ip]);
    }

    #[tokio::test]
    async fn test_dns_client_fakedns_and_domain_matching() {
        use super::super::dns::DnsServerConfig;

        let mut client = DnsClient::new();
        client
            .add_server(DnsServerConfig {
                address: "fakedns".into(),
                domains: vec!["domain:google.com".into()],
                skip_fallback: true,
                ..Default::default()
            })
            .unwrap();

        use crate::features::dns::IPOption;
        let fake_opt = IPOption {
            ipv4_enable: true,
            ipv6_enable: true,
            fake_enable: true,
        };
        let (ips, _) = client
            .lookup_ip_with_option("www.google.com", fake_opt)
            .await
            .unwrap();
        assert_eq!(ips.len(), 1);
        match ips[0] {
            IpAddr::V4(v4) => {
                assert_eq!(v4.octets()[0], 198);
                assert!(v4.octets()[1] == 18 || v4.octets()[1] == 19);
            }
            _ => panic!("expected IPv4 from FakeDNS"),
        }
    }

    #[tokio::test]
    async fn test_dns_client_expect_ips_fallback() {
        use super::super::dns::DnsServerConfig;

        let mut client = DnsClient::new();
        client.set_disable_fallback(false);
        client
            .add_server(DnsServerConfig {
                address: "fakedns".into(),
                domains: vec!["domain:example.org".into()],
                expect_ips: vec!["10.0.0.0/8".into()],
                ..Default::default()
            })
            .unwrap();
        client
            .add_server(DnsServerConfig {
                address: "fakedns".into(),
                ..Default::default()
            })
            .unwrap();

        use crate::features::dns::IPOption;
        let fake_opt = IPOption {
            ipv4_enable: true,
            ipv6_enable: true,
            fake_enable: true,
        };
        let (ips, _) = client
            .lookup_ip_with_option("sub.example.org", fake_opt)
            .await
            .unwrap();
        assert_eq!(ips.len(), 1);
    }

    #[tokio::test]
    async fn test_dns_client_disable_fallback_if_match() {
        use super::super::dns::DnsServerConfig;

        let mut client = DnsClient::new();
        client.set_disable_fallback_if_match(true);
        client
            .add_server(DnsServerConfig {
                address: "fakedns".into(),
                domains: vec!["domain:blocked.test".into()],
                expect_ips: vec!["10.0.0.0/8".into()],
                ..Default::default()
            })
            .unwrap();
        client
            .add_server(DnsServerConfig {
                address: "fakedns".into(),
                ..Default::default()
            })
            .unwrap();

        let res = client.lookup_ip("a.blocked.test").await;
        assert!(res.is_err());
    }
}

// Remote/local selection follows Xray-core nameserver_tcp.go, nameserver_udp.go
// and nameserver_doh.go; wire results follow dns_test.go's staticHandler.
#[cfg(test)]
mod runtime {
    use crate::{
        common::{
            errors::{Error, Result},
            net::{BoxPacketConn, BoxStream},
            protocol::SessionContext,
        },
        core::Instance,
        features::{
            dns::IPOption,
            outbound::{OutboundHandler, OutboundManager},
        },
    };
    use async_trait::async_trait;
    use std::{
        net::{IpAddr, SocketAddr},
        sync::{Arc, Mutex},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Task(tokio::task::JoinHandle<()>);
    impl Drop for Task {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    fn reply(query: &[u8]) -> Vec<u8> {
        let mut end = 12;
        while query[end] != 0 {
            end += 1 + usize::from(query[end]);
        }
        end += 5;
        let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
        let mut response = query[..end].to_vec();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        response[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 37]);
        let ip: Vec<u8> = if qtype == 1 {
            vec![192, 0, 2, 5]
        } else {
            "2001:db8::5"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        };
        response.extend_from_slice(&(ip.len() as u16).to_be_bytes());
        response.extend_from_slice(&ip);
        response
    }

    struct Recorder {
        inner: crate::proxy::freedom::Handler,
        seen: Arc<Mutex<Vec<SessionContext>>>,
    }
    #[async_trait]
    impl OutboundHandler for Recorder {
        fn tag(&self) -> &str {
            self.inner.tag()
        }
        async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
            self.seen.lock().unwrap().push(session.clone());
            self.inner.connect(session).await
        }
        async fn connect_packet(&self, session: &SessionContext) -> Result<BoxPacketConn> {
            self.seen.lock().unwrap().push(session.clone());
            self.inner.connect_packet(session).await
        }
    }

    async fn server(tcp: bool) -> (SocketAddr, Task) {
        if tcp {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            (
                address,
                Task(tokio::spawn(async move {
                    loop {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let size = stream.read_u16().await.unwrap();
                        let mut query = vec![0; usize::from(size)];
                        stream.read_exact(&mut query).await.unwrap();
                        let response = reply(&query);
                        stream.write_u16(response.len() as u16).await.unwrap();
                        for fragment in response.chunks(3) {
                            stream.write_all(fragment).await.unwrap();
                        }
                    }
                })),
            )
        } else {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            (
                address,
                Task(tokio::spawn(async move {
                    let mut data = [0; 4096];
                    loop {
                        let (n, peer) = socket.recv_from(&mut data).await.unwrap();
                        socket.send_to(&reply(&data[..n]), peer).await.unwrap();
                    }
                })),
            )
        }
    }

    #[tokio::test]
    async fn json_cache_flags_override_root_and_keep_server_filter_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        async fn counted_server() -> (SocketAddr, Arc<AtomicUsize>, Task) {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let task = Task(tokio::spawn(async move {
                let mut wire = [0; 4096];
                loop {
                    let (n, remote) = socket.recv_from(&mut wire).await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    socket.send_to(&reply(&wire[..n]), remote).await.unwrap();
                }
            }));
            (address, calls, task)
        }
        for root_disabled in [false, true] {
            let (address, calls, _task) = counted_server().await;
            let instance=Instance::new(serde_json::from_value(serde_json::json!({"dns":{
                "disableCache":root_disabled,"serveStale":true,"serveExpiredTTL":20,
                "servers":[{"address":format!("udp+local://{address}"),"disableCache":!root_disabled,"serveStale":false,"serveExpiredTTL":0}]
            }})).unwrap()).unwrap();
            for _ in 0..3 {
                assert_eq!(
                    instance
                        .dns_client
                        .lookup_ip_with_option("override.test", option())
                        .await
                        .unwrap()
                        .1,
                    37
                );
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                if root_disabled { 1 } else { 3 }
            );
            instance.dns_client.shutdown();
        }
        let (first, first_calls, _first) = counted_server().await;
        let (fallback, fallback_calls, _fallback) = counted_server().await;
        let instance=Instance::new(serde_json::from_value(serde_json::json!({"dns":{"servers":[
            {"address":format!("udp+local://{first}"),"domains":["domain:test"],"expectIPs":["10.0.0.0/8"],"disableCache":true},
            {"address":format!("udp+local://{fallback}")}
        ]}})).unwrap()).unwrap();
        for _ in 0..2 {
            assert_eq!(
                instance
                    .dns_client
                    .lookup_ip_with_option("ordered.test", option())
                    .await
                    .unwrap()
                    .0
                    .len(),
                1
            );
        }
        assert_eq!(
            first_calls.load(Ordering::SeqCst),
            2,
            "fallback cache must not bypass preferred-server filtering"
        );
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
        instance.dns_client.shutdown();
    }

    #[tokio::test]
    async fn json_dns_filters_final_query_and_rcode_follow_serial_flow() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        async fn peer(negative: bool) -> (SocketAddr, Arc<AtomicUsize>, Task) {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let task = Task(tokio::spawn(async move {
                let mut wire = [0; 4096];
                loop {
                    let (n, remote) = socket.recv_from(&mut wire).await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    let mut response = reply(&wire[..n]);
                    if negative {
                        let question_end = response.len() - 16;
                        response.truncate(question_end);
                        response[3] = 0x83;
                        response[6..8].copy_from_slice(&[0, 0]);
                    } else {
                        response[6..8].copy_from_slice(&[0, 2]);
                        response.extend_from_slice(&[
                            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 37, 0, 4, 198, 51, 100, 9,
                        ]);
                    }
                    socket.send_to(&response, remote).await.unwrap();
                }
            }));
            (address, calls, task)
        }
        let (address, calls, _server) = peer(false).await;
        let cases = [
            (
                serde_json::json!({"expectIPs":["192.0.2.5"]}),
                Some(vec!["192.0.2.5"]),
            ),
            (serde_json::json!({"expectIPs":["203.0.113.20"]}), None),
            (
                serde_json::json!({"expectedIPs":["198.51.100.9"],"expectIPs":["192.0.2.5"]}),
                Some(vec!["198.51.100.9"]),
            ),
            (
                serde_json::json!({"expectedIPs":[],"expectIPs":"!192.0.2.0/24"}),
                Some(vec!["198.51.100.9"]),
            ),
            (
                serde_json::json!({"expectedIPs":["203.0.113.20"],"actPrior":true}),
                None,
            ),
            (
                serde_json::json!({"unexpectedIPs":"0.0.0.0/0,*"}),
                Some(vec!["192.0.2.5", "198.51.100.9"]),
            ),
            (
                serde_json::json!({"expectedIPs":"203.0.113.20,*"}),
                Some(vec!["192.0.2.5", "198.51.100.9"]),
            ),
            (
                serde_json::json!({"expectIPs":["198.51.100.9","*"],"unexpectedIPs":["198.51.100.9"]}),
                Some(vec!["192.0.2.5"]),
            ),
            (
                serde_json::json!({"expectIPs":["198.51.100.9","*"],"unexpectedIPs":["198.51.100.9","*"]}),
                Some(vec!["198.51.100.9"]),
            ),
        ];
        let num_cases = cases.len();
        for (mut settings, expected) in cases {
            settings["address"] = serde_json::json!(format!("udp+local://{address}"));
            let instance = Instance::new(
                serde_json::from_value(
                    serde_json::json!({"dns":{"disableCache":true,"servers":[settings]}}),
                )
                .unwrap(),
            )
            .unwrap();
            let result = instance
                .dns_client
                .lookup_ip_with_option("filters.test", option())
                .await;
            if let Some(ips) = expected {
                let (actual, ttl) = result.unwrap();
                assert_eq!(ttl, 37);
                assert_eq!(
                    actual,
                    ips.into_iter()
                        .map(|ip| ip.parse::<IpAddr>().unwrap())
                        .collect::<Vec<_>>()
                );
            } else {
                assert!(matches!(result, Err(Error::DnsEmptyResponse)));
            }
            instance.dns_client.shutdown();
        }
        assert_eq!(calls.load(Ordering::SeqCst), num_cases);
        let (negative, negative_calls, _negative) = peer(true).await;
        for final_query in [true, false] {
            let before = calls.load(Ordering::SeqCst);
            let instance = Instance::new(
                serde_json::from_value(serde_json::json!({"dns":{"disableCache":true,"servers":[
                    {"address":format!("udp+local://{negative}"),"finalQuery":final_query},
                    {"address":format!("udp+local://{address}")}
                ]}}))
                .unwrap(),
            )
            .unwrap();
            let result = instance
                .dns_client
                .lookup_ip_with_option("final.test", option())
                .await;
            if final_query {
                let error = result.unwrap_err();
                assert_eq!(crate::features::dns::rcode_from_error(Some(&error)), 3);
                assert_eq!(calls.load(Ordering::SeqCst), before);
            } else {
                assert_eq!(result.unwrap().0.len(), 2);
                assert_eq!(calls.load(Ordering::SeqCst), before + 1);
            }
            instance.dns_client.shutdown();
        }
        assert_eq!(negative_calls.load(Ordering::SeqCst), 2);
        for (root, server) in [("UseIPv4", "UseIPv6"), ("UseIPv6", "UseIPv4")] {
            let config =
                serde_json::from_value(serde_json::json!({"dns":{"queryStrategy":root,"servers":[
                    {"address":format!("udp+local://{address}"),"queryStrategy":server}
                ]}}))
                .unwrap();
            assert!(matches!(Instance::new(config), Err(Error::Config(_))));
        }
    }

    fn option() -> IPOption {
        IPOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        }
    }

    #[tokio::test]
    async fn remote_dns_uses_live_defaults_and_outbound_metadata() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for tcp in [true, false] {
                let (address, _server) = server(tcp).await;
                let instance = Instance::new(serde_json::from_value(serde_json::json!({
                    "dns": {"servers": [format!("{}://{}", if tcp {"tcp"} else {"udp"}, address)], "disableCache": true, "tag": "dns-in"}
                })).unwrap()).unwrap();
                let seen = Arc::new(Mutex::new(Vec::new()));
                // A tag called 'direct' is ordinary metadata, not a bypass.
                for tag in ["direct", "replacement"] {
                    instance.outbound_manager.add_handler(Arc::new(Recorder {
                        inner: crate::proxy::freedom::Handler::new(tag), seen: seen.clone(),
                    })).await.unwrap();
                    let (ips, ttl) = instance.dns_client.lookup_ip_with_option("test.invalid", option()).await.unwrap();
                    assert_eq!(ips, vec!["192.0.2.5".parse::<IpAddr>().unwrap()]);
                    assert_eq!(ttl, 37);
                    let sessions = seen.lock().unwrap();
                    let session = sessions.last().unwrap();
                    assert_eq!(session.inbound_tag, "dns-in");
                    assert_eq!(session.outbound_tag.as_deref(), Some(if tcp { tag } else { "direct" }));
                    assert_eq!(session.destination.port, address.port());
                    assert_eq!(session.sniffed_protocol.as_deref(), if tcp { Some("dns") } else { None });
                    assert_eq!(session.skip_dns_resolve, tcp);
                    drop(sessions);
                    instance.outbound_manager.remove_handler(tag).await.unwrap();
                    // UDP keeps its already accepted ray across manager removal
                    // (transport/internet/udp/dispatcher.go), unlike a new TCP dial.
                    assert_eq!(instance.dns_client.lookup_ip_with_option("missing.invalid", option()).await.is_err(), tcp);
                }
                assert_eq!(seen.lock().unwrap().len(), if tcp { 2 } else { 1 });
            }
        }).await.expect("live DNS dispatch timed out");
    }

    #[tokio::test]
    async fn remote_dns_missing_rule_tag_fails_and_local_dns_bypasses_manager() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for tcp in [true, false] {
                let (address, _server) = server(tcp).await;
                for local in [false, true] {
                    let instance = Instance::new(serde_json::from_value(serde_json::json!({
                        "dns": {"servers": [format!("{}{}://{}", if tcp {"tcp"} else {"udp"}, if local {"+local"} else {""}, address)], "disableCache": true},
                        "outbounds": [{"tag":"fallback","protocol":"freedom"}],
                        "routing": {"rules":[{"type":"field","port":address.port().to_string(),"outboundTag":"absent"}]}
                    })).unwrap()).unwrap();
                    let result = instance.dns_client.lookup_ip_with_option("local.invalid", option()).await;
                    assert_eq!(result.is_ok(), local);
                    if let Ok((ips, _)) = result { assert_eq!(ips, vec!["192.0.2.5".parse::<IpAddr>().unwrap()]); }
                }
            }
        }).await.expect("DNS local/remote selection timed out");
    }

    #[tokio::test]
    async fn remote_dns_requires_a_live_dispatcher() {
        use crate::app::dns::{
            nameserver::NameServer,
            nameserver_doh::{DohNameServer, DohRoutingCtx},
            nameserver_tcp::TcpNameServer,
            nameserver_udp::UdpNameServer,
        };
        let routing = Arc::new(std::sync::OnceLock::new());
        let tcp =
            TcpNameServer::new_routed("127.0.0.1:1".parse().unwrap(), None, routing.clone(), None);
        let udp =
            UdpNameServer::new_routed("127.0.0.1:1".parse().unwrap(), None, routing.clone(), None);
        let doh =
            DohNameServer::new_routed("http://127.0.0.1:1/dns-query", None, routing.clone(), None);
        assert!(matches!(
            tcp.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Config(_))
        ));
        assert!(matches!(
            udp.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Config(_))
        ));
        assert!(matches!(
            doh.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Config(_))
        ));
        let dispatcher = Arc::new(crate::app::dispatcher::DefaultDispatcher::new(
            Default::default(),
            Arc::new(crate::features::routing::DefaultRouter),
        ));
        assert!(
            routing
                .set(DohRoutingCtx {
                    dispatcher: Arc::downgrade(&dispatcher)
                })
                .is_ok()
        );
        drop(dispatcher);
        assert!(matches!(
            tcp.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Closed)
        ));
        assert!(matches!(
            udp.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Closed)
        ));
        assert!(matches!(
            doh.query_ip_with_opt("test.invalid", true, false).await,
            Err(Error::Closed)
        ));
    }
    #[tokio::test]
    #[ignore = "requires Go and the /root/Xray-core reference checkout"]
    async fn independent_go_dns_peer_checks_tcp_udp_http2_and_local_modes() {
        const ENDPOINTS: &str = "XRAY_TEST_DNS_PEER_ENDPOINTS";
        if let Ok(ready) = std::env::var(ENDPOINTS) {
            return check_dns_matrix(&serde_json::from_str(&ready).unwrap()).await;
        }
        use std::process::Stdio;
        use tokio::io::{AsyncBufReadExt, BufReader};
        let executable = std::env::temp_dir().join(format!(
            "xray-dns-peer-{}-{}",
            std::process::id(),
            crate::common::uuid::Uuid::new_v4()
        ));
        struct Executable(std::path::PathBuf);
        impl Drop for Executable {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _executable = Executable(executable.clone());
        let build = tokio::process::Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&executable)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testing/interop/dns/peer.go"
            ))
            .current_dir("/root/Xray-core")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let mut peer = tokio::process::Command::new(&executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut output = BufReader::new(peer.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(std::time::Duration::from_secs(10), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let endpoints: std::collections::HashMap<String, String> =
            serde_json::from_str(&ready).unwrap();
        // Isolate the process-wide X.509 root cache and SSL_CERT_FILE from
        // every other test, even if the harness runs them concurrently.
        let ca = Executable(executable.with_extension("pem"));
        std::fs::write(&ca.0, &endpoints["ca"]).unwrap();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--ignored", "--exact", "--nocapture",
            "app::dns::dns_test::runtime::independent_go_dns_peer_checks_tcp_udp_http2_and_local_modes"])
            .env(ENDPOINTS, ready)
            .env("SSL_CERT_FILE", &ca.0)
            .kill_on_drop(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(30), child.status())
            .await
            .unwrap()
            .unwrap();
        peer.stdin.take();
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), peer.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
        assert!(result.success());
    }

    async fn check_dns_matrix(endpoints: &std::collections::HashMap<String, String>) {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            for transport in ["tcp", "udp", "doh", "h2c"] {
                for local in [false, true] {
                    for subnet in [false, true] {
                        let mut url = endpoints[transport].clone();
                        if local {
                            url = url.replacen("://", "+local://", 1);
                        }
                        let mut dns = serde_json::json!({"servers": [url], "disableCache":true});
                        if subnet {
                            dns["clientIp"] = "7.8.9.10".into();
                        }
                        let instance = Instance::new(
                            serde_json::from_value(serde_json::json!({
                                "dns": dns, "outbounds":[{"tag":"direct","protocol":"freedom"}],
                                "stats": {}, "policy":{"system":{"statsOutboundUplink":true}}
                            }))
                            .unwrap(),
                        )
                        .unwrap();
                        let seen = Arc::new(Mutex::new(Vec::new()));
                        instance
                            .outbound_manager
                            .remove_handler("direct")
                            .await
                            .unwrap();
                        instance
                            .outbound_manager
                            .add_handler(Arc::new(Recorder {
                                inner: crate::proxy::freedom::Handler::new("direct"),
                                seen: seen.clone(),
                            }))
                            .await
                            .unwrap();
                        for (v4, v6) in [(true, false), (false, true), (true, true)] {
                            let (ips, ttl) = instance
                                .dns_client
                                .lookup_ip_with_option(
                                    "google.com",
                                    IPOption {
                                        ipv4_enable: v4,
                                        ipv6_enable: v6,
                                        fake_enable: false,
                                    },
                                )
                                .await
                                .unwrap_or_else(|error| {
                                    panic!("{transport} local={local} ECS={subnet}: {error}")
                                });
                            let mut expected = Vec::<IpAddr>::new();
                            if v4 {
                                expected.push(
                                    if subnet { "8.8.4.4" } else { "8.8.8.8" }.parse().unwrap(),
                                );
                            }
                            if v6 {
                                expected.push("2001:4860:4860::8888".parse().unwrap());
                            }
                            assert_eq!(ips, expected, "{transport} local={local} ECS={subnet}");
                            assert_eq!(ttl, 37);
                        }
                        {
                            let sessions = seen.lock().unwrap();
                            if local {
                                assert!(sessions.is_empty());
                            } else {
                                assert!(!sessions.is_empty());
                                if matches!(transport, "h2c" | "doh") {
                                    assert_eq!(sessions.len(), 1, "expected HTTP/2 reuse");
                                }
                                for session in sessions.iter() {
                                    assert_eq!(
                                        session.mitm_server_name.as_deref(),
                                        (transport == "h2c").then_some("127.0.0.1")
                                    );
                                    assert!(!session.mitm_alpn_11);
                                    assert!(session.inbound_tag.starts_with("xray.system."));
                                    assert!(instance.dns_client.is_own_link(&session.inbound_tag));
                                    assert_eq!(session.outbound_tag.as_deref(), Some("direct"));
                                    assert_eq!(session.skip_dns_resolve, transport != "udp");
                                    assert_eq!(
                                        session.sniffed_protocol.as_deref(),
                                        match transport {
                                            "tcp" => Some("dns"),
                                            "doh" | "h2c" => Some("https"),
                                            _ => None,
                                        }
                                    );
                                }
                            }
                        }
                        let counter = instance
                            .stats_manager
                            .get_counter("outbound>>>direct>>>traffic>>>uplink");
                        if local {
                            assert_eq!(counter.unwrap().value(), 0);
                        } else {
                            assert!(counter.unwrap().value() > 0);
                        }
                        // HTTP/2 connection shutdown must release the dispatched
                        // stream and its reference to the instance dispatcher.
                        let weak = Arc::downgrade(&instance.dispatcher);
                        drop(instance);
                        for _ in 0..100 {
                            if weak.upgrade().is_none() {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                        assert!(
                            weak.upgrade().is_none(),
                            "{transport} dispatcher retained after instance drop"
                        );
                    }
                }
            }
        })
        .await
        .expect("independent DNS interop timed out");
    }
}

#[test]
fn dns_server_tags_follow_upstream_default_override_and_own_link_rules() {
    use super::{DnsClient, DnsServerConfig};
    let mut client = DnsClient::new();
    client.set_tag("parent");
    for tag in [None, Some("".into()), Some("override".into())] {
        client
            .add_server(DnsServerConfig {
                address: "127.0.0.1".into(),
                tag,
                ..Default::default()
            })
            .unwrap();
    }
    assert!(client.is_own_link("parent"));
    assert!(client.is_own_link("override"));
    assert!(!client.is_own_link(""));
    assert!(!client.is_own_link("unrelated"));
}

#[cfg(test)]
mod udp_runtime {
    use super::super::{nameserver::NameServer, nameserver_udp::UdpNameServer};
    use crate::common::errors::Error;
    use std::{collections::HashSet, sync::Arc, time::Duration};
    use tokio::net::UdpSocket;

    struct Task(tokio::task::JoinHandle<()>);
    impl Drop for Task {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    fn answer(query: &[u8], last_octet: u8) -> Vec<u8> {
        let mut end = 12;
        while query[end] != 0 {
            end += usize::from(query[end]) + 1;
        }
        end += 5;
        let mut response = query[..end].to_vec();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        response[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&[
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, last_octet,
        ]);
        response
    }

    #[tokio::test]
    async fn udp_dns_multiplexes_reverse_order_replies_on_one_socket_and_ignores_unknown_ids() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut requests = Vec::new();
                let mut peers = HashSet::new();
                let mut ids = HashSet::new();
                for _ in 0..32 {
                    let mut data = vec![0; 4096];
                    let (n, peer) = socket.recv_from(&mut data).await.unwrap();
                    data.truncate(n);
                    peers.insert(peer);
                    assert!(ids.insert(u16::from_be_bytes(data[..2].try_into().unwrap())));
                    requests.push((data, peer));
                }
                assert_eq!(peers.len(), 1);
                for (request, peer) in requests.into_iter().rev() {
                    socket.send_to(&[0xff, 0xff, 0], peer).await.unwrap();
                    let mut wrong = answer(&request, 250);
                    wrong[..2].copy_from_slice(&0u16.to_be_bytes());
                    socket.send_to(&wrong, peer).await.unwrap();
                    let label =
                        std::str::from_utf8(&request[13..13 + usize::from(request[12])]).unwrap();
                    let suffix: u8 = label.strip_prefix('q').unwrap().parse().unwrap();
                    socket
                        .send_to(&answer(&request, suffix), peer)
                        .await
                        .unwrap();
                }
            });
            let ns = Arc::new(UdpNameServer::new(address));
            let mut queries = Vec::new();
            for n in 0..32u8 {
                let ns = ns.clone();
                queries.push(tokio::spawn(async move {
                    let (ips, ttl) = ns
                        .query_ip_with_opt(&format!("q{n}.invalid"), true, false)
                        .await
                        .unwrap();
                    assert_eq!(ips, vec![std::net::IpAddr::from([192, 0, 2, n])]);
                    assert_eq!(ttl, 30);
                }));
            }
            for query in queries {
                query.await.unwrap();
            }
            server.await.unwrap();
        })
        .await
        .expect("multiplexed UDP DNS timed out");
    }

    #[tokio::test]
    async fn udp_dns_truncation_retries_once_with_new_id_and_upstream_edns() {
        tokio::time::timeout(Duration::from_secs(3), async {
            for client in [None, Some("7.8.9.10".parse().unwrap())] {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address = socket.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let mut data = [0; 4096];
                    let (n, peer) = socket.recv_from(&mut data).await.unwrap();
                    let first = data[..n].to_vec();
                    let mut truncated = answer(&first, 1);
                    truncated[2] |= 2;
                    if client.is_none() {
                        // The TC reply has no answers and still requires EDNS retry.
                        truncated[6..8].copy_from_slice(&[0, 0]);
                        truncated.truncate(n);
                    }
                    socket.send_to(&truncated, peer).await.unwrap();
                    if client.is_none() {
                        let (n, next_peer) = socket.recv_from(&mut data).await.unwrap();
                        assert_eq!(next_peer, peer);
                        assert_ne!(&data[..2], &first[..2]);
                        assert_eq!(&data[10..12], &[0, 1]);
                        assert_eq!(&data[n - 11..n], &[0, 0, 41, 5, 70, 0xe0, 0, 0x80, 0, 0, 0]);
                        let mut response = answer(&data[..n], 2);
                        response[2] |= 2;
                        socket.send_to(&response, peer).await.unwrap();
                    }
                });
                let ns = UdpNameServer::new_local_with_ecs(address, client);
                let (ips, _) = ns
                    .query_ip_with_opt("tc.invalid", true, false)
                    .await
                    .unwrap();
                assert_eq!(
                    ips,
                    vec![std::net::IpAddr::from([
                        192,
                        0,
                        2,
                        if client.is_none() { 2 } else { 1 }
                    ])]
                );
                server.await.unwrap();
            }
        })
        .await
        .expect("UDP truncation retry timed out");
    }

    #[tokio::test]
    async fn udp_dns_wrong_ids_do_not_extend_deadline_and_shutdown_wakes_pending_queries() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let ns = Arc::new(UdpNameServer::with_timeout(
            socket.local_addr().unwrap(),
            Duration::from_millis(100),
        ));
        let peer = socket.clone();
        let _server = Task(tokio::spawn(async move {
            let mut data = [0; 4096];
            loop {
                let (n, remote) = peer.recv_from(&mut data).await.unwrap();
                let mut response = answer(&data[..n], 1);
                response[..2].copy_from_slice(&[0, 0]);
                peer.send_to(&response, remote).await.unwrap();
            }
        }));
        assert!(matches!(
            ns.query_ip_with_opt("timeout.invalid", true, false).await,
            Err(Error::Timeout)
        ));
        let query_ns = ns.clone();
        let pending = tokio::spawn(async move {
            query_ns
                .query_ip_with_opt("shutdown.invalid", true, false)
                .await
        });
        tokio::task::yield_now().await;
        ns.shutdown();
        assert!(matches!(pending.await.unwrap(), Err(Error::Closed)));
        assert!(matches!(
            ns.query_ip_with_opt("closed.invalid", true, false).await,
            Err(Error::Closed)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn udp_dns_idle_ray_retires_and_next_query_rechecks_live_default() {
        use crate::{
            app::{
                dispatcher::DefaultDispatcher, dns::nameserver_doh::DohRoutingCtx,
                proxyman::DefaultOutboundManager,
            },
            common::{
                errors::Result,
                net::{BoxPacketConn, BoxStream, PacketConn},
                protocol::SessionContext,
            },
            features::{
                outbound::{OutboundHandler, OutboundManager},
                routing::DefaultRouter,
            },
        };
        use async_trait::async_trait;
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::sync::mpsc;
        struct Echo {
            receive: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
            send: mpsc::UnboundedSender<Vec<u8>>,
            closed: tokio_util::sync::CancellationToken,
        }
        #[async_trait]
        impl PacketConn for Echo {
            async fn send(&self, bytes: &[u8]) -> Result<()> {
                self.send.send(answer(bytes, 5)).map_err(|_| Error::Closed)
            }
            async fn recv(&self) -> Result<Vec<u8>> {
                tokio::select! {
                    _ = self.closed.cancelled() => Err(Error::Closed),
                    result = async { self.receive.lock().await.recv().await } => result.ok_or(Error::Closed),
                }
            }
            fn close(&self) {
                self.closed.cancel();
            }
        }
        struct Handler {
            tag: &'static str,
            calls: Arc<AtomicUsize>,
            closed: Arc<Mutex<Vec<tokio_util::sync::CancellationToken>>>,
        }
        #[async_trait]
        impl OutboundHandler for Handler {
            fn tag(&self) -> &str {
                self.tag
            }
            async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
                Err(Error::Unsupported("packets only".into()))
            }
            async fn connect_packet(&self, _: &SessionContext) -> Result<BoxPacketConn> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let (send, receive) = mpsc::unbounded_channel();
                let closed = tokio_util::sync::CancellationToken::new();
                self.closed.lock().unwrap().push(closed.clone());
                Ok(Arc::new(Echo {
                    receive: tokio::sync::Mutex::new(receive),
                    send,
                    closed,
                }))
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(Mutex::new(Vec::new()));
        let manager = Arc::new(DefaultOutboundManager::new());
        manager
            .add_handler(Arc::new(Handler {
                tag: "first",
                calls: calls.clone(),
                closed: closed.clone(),
            }))
            .await
            .unwrap();
        let dispatcher = Arc::new(
            DefaultDispatcher::new(Default::default(), Arc::new(DefaultRouter))
                .with_outbound_manager(manager.clone()),
        );
        let routing = Arc::new(std::sync::OnceLock::new());
        assert!(
            routing
                .set(DohRoutingCtx {
                    dispatcher: Arc::downgrade(&dispatcher)
                })
                .is_ok()
        );
        let ns = UdpNameServer::new_routed("127.0.0.1:53".parse().unwrap(), None, routing, None);
        ns.query_ip_with_opt("first.invalid", true, false)
            .await
            .unwrap();
        manager.remove_handler("first").await.unwrap();
        ns.query_ip_with_opt("accepted-ray.invalid", true, false)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert!(closed.lock().unwrap()[0].is_cancelled());
        assert!(matches!(
            ns.query_ip_with_opt("no-default.invalid", true, false)
                .await,
            Err(Error::NotFound(_))
        ));
        manager
            .add_handler(Arc::new(Handler {
                tag: "replacement",
                calls: calls.clone(),
                closed: closed.clone(),
            }))
            .await
            .unwrap();
        ns.query_ip_with_opt("replacement.invalid", true, false)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        ns.shutdown();
        tokio::task::yield_now().await;
        assert!(closed.lock().unwrap()[1].is_cancelled());
    }
}

#[tokio::test(start_paused = true)]
async fn tcp_dns_uses_one_deadline_across_response_length_and_body() {
    use crate::{
        app::{
            dispatcher::DefaultDispatcher,
            dns::{
                nameserver::NameServer, nameserver_doh::DohRoutingCtx,
                nameserver_tcp::TcpNameServer,
            },
        },
        common::{
            errors::{Error, Result},
            net::{BoxStream, CncConnection},
            protocol::SessionContext,
        },
        features::{outbound::OutboundHandler, routing::DefaultRouter},
    };
    use async_trait::async_trait;
    use std::{
        collections::HashMap,
        sync::{Arc, OnceLock},
        time::Duration,
    };
    struct SlowResponse;
    #[async_trait]
    impl OutboundHandler for SlowResponse {
        fn tag(&self) -> &str {
            "slow"
        }
        async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
            let header = vec![0, 12];
            let response = vec![0; 12];
            let chunks = crate::common::stream_ext::unfold(
                vec![response, header],
                |mut remaining| async move {
                    let next = remaining.pop()?;
                    tokio::time::sleep(Duration::from_millis(70)).await;
                    Some((Ok::<_, std::io::Error>(bytes::Bytes::from(next)), remaining))
                },
            );
            let reader = tokio_util::io::StreamReader::new(Box::pin(chunks));
            Ok(Box::pin(CncConnection::new(
                reader,
                tokio::io::sink(),
                None,
                None,
            )))
        }
    }
    let dispatcher = Arc::new(
        DefaultDispatcher::new(
            HashMap::from([(
                "slow".into(),
                Arc::new(SlowResponse) as Arc<dyn OutboundHandler>,
            )]),
            Arc::new(DefaultRouter),
        )
        .with_default_outbound("slow"),
    );
    let routing = Arc::new(OnceLock::new());
    assert!(
        routing
            .set(DohRoutingCtx {
                dispatcher: Arc::downgrade(&dispatcher)
            })
            .is_ok()
    );
    let mut ns = TcpNameServer::new_routed("127.0.0.1:53".parse().unwrap(), None, routing, None);
    ns.timeout = Duration::from_millis(100);
    assert!(matches!(
        ns.query_ip_with_opt("deadline.invalid", true, false).await,
        Err(Error::Timeout)
    ));
}
