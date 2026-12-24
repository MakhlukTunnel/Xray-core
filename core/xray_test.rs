#[cfg(test)]
mod tests {
    use crate::common::errors::{Error, Result};
    use crate::common::net::{Address, BoxStream, Destination};
    use crate::common::protocol::SessionContext;
    use crate::core::annotations::{Annotation, ApiStability};
    use crate::core::config::{ConfigSource, get_extension, get_format, get_format_by_extension};
    use crate::core::config_pb::{Config as PbConfig, InboundHandlerConfig, OutboundHandlerConfig};
    use crate::core::core::{VERSION_X, VERSION_Y, VERSION_Z, version, version_statement};
    use crate::core::xray::{Instance, server_type};
    use crate::features::outbound::{OutboundHandler, OutboundManager};
    use crate::infra::conf::Config;
    use async_trait::async_trait;
    use prost::Message;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct ProbeOutbound {
        tag: String,
        tcp: AtomicUsize,
        udp: AtomicUsize,
        shutdowns: AtomicUsize,
    }

    #[async_trait]
    impl OutboundHandler for ProbeOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
            self.tcp.fetch_add(1, Ordering::SeqCst);
            Err(Error::Closed)
        }
        async fn connect_packet(
            &self,
            _: &SessionContext,
        ) -> Result<crate::common::net::BoxPacketConn> {
            self.udp.fetch_add(1, Ordering::SeqCst);
            Err(Error::Closed)
        }
        fn shutdown(&self) {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn probe(tag: &str) -> Arc<ProbeOutbound> {
        Arc::new(ProbeOutbound {
            tag: tag.into(),
            tcp: AtomicUsize::new(0),
            udp: AtomicUsize::new(0),
            shutdowns: AtomicUsize::new(0),
        })
    }

    #[tokio::test]
    async fn configured_route_miss_uses_replacement_default_after_removal() {
        let instance = Instance::new(serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "configured", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "domain": ["full:explicit.invalid"], "outboundTag": "configured"}]}
        })).unwrap()).unwrap();
        instance
            .outbound_manager
            .remove_handler("configured")
            .await
            .unwrap();
        let replacement = probe("replacement");
        instance
            .outbound_manager
            .add_handler(replacement.clone())
            .await
            .unwrap();
        for network in [
            crate::common::net::Network::Tcp,
            crate::common::net::Network::Udp,
        ] {
            for (domain, matched) in [("unmatched.invalid", false), ("explicit.invalid", true)] {
                let session = SessionContext::new(
                    "test",
                    Destination {
                        address: Address::Domain(domain.into()),
                        port: 443,
                        network,
                    },
                );
                let error = if network == crate::common::net::Network::Udp {
                    instance
                        .dispatcher
                        .connect_packet(session)
                        .await
                        .err()
                        .unwrap()
                } else {
                    let (stream, _peer) = tokio::io::duplex(64);
                    instance
                        .dispatcher
                        .dispatch(Box::pin(stream), session)
                        .await
                        .unwrap_err()
                };
                if matched {
                    assert!(matches!(error, Error::NotFound(_)));
                } else {
                    assert!(matches!(error, Error::Closed));
                }
            }
        }
        assert_eq!(replacement.tcp.load(Ordering::SeqCst), 1);
        assert_eq!(replacement.udp.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn runtime_outbound_registry_mutations_reach_tcp_and_udp_dispatch() {
        let instance = Instance::new(Config::default()).unwrap();
        let first = probe("dynamic");
        instance
            .outbound_manager
            .add_handler(first.clone())
            .await
            .unwrap();
        assert!(instance.dispatcher.get_handler("dynamic").is_some());
        let tcp = || {
            let mut session = SessionContext::new(
                "test",
                Destination::tcp(Address::Domain("registry.test".into()), 443),
            );
            session.forced_outbound_tag = Some("dynamic".into());
            session
        };
        let udp = || {
            let mut session = tcp();
            session.destination.network = crate::common::net::Network::Udp;
            session
        };
        let (stream, _peer) = tokio::io::duplex(64);
        assert!(matches!(
            instance.dispatcher.dispatch(Box::pin(stream), tcp()).await,
            Err(Error::Closed)
        ));
        assert!(matches!(
            instance.dispatcher.connect_packet(udp()).await,
            Err(Error::Closed)
        ));
        assert_eq!(first.tcp.load(Ordering::SeqCst), 1);
        assert_eq!(first.udp.load(Ordering::SeqCst), 1);

        instance
            .outbound_manager
            .remove_handler("dynamic")
            .await
            .unwrap();
        assert!(instance.dispatcher.get_handler("dynamic").is_none());
        let (stream, _peer) = tokio::io::duplex(64);
        assert!(matches!(
            instance.dispatcher.dispatch(Box::pin(stream), tcp()).await,
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            instance.dispatcher.connect_packet(udp()).await,
            Err(Error::NotFound(_))
        ));
        assert_eq!(first.tcp.load(Ordering::SeqCst), 1);
        assert_eq!(first.udp.load(Ordering::SeqCst), 1);
        assert_eq!(first.shutdowns.load(Ordering::SeqCst), 0);

        let replacement = probe("dynamic");
        instance
            .outbound_manager
            .add_handler(replacement.clone())
            .await
            .unwrap();
        assert!(matches!(
            instance.dispatcher.connect_packet(udp()).await,
            Err(Error::Closed)
        ));
        assert_eq!(replacement.udp.load(Ordering::SeqCst), 1);
        instance.close().unwrap();
        assert_eq!(replacement.shutdowns.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn removing_configured_outbound_keeps_existing_tcp_flow_alive() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut read, mut write) = stream.split();
                tokio::io::copy(&mut read, &mut write).await.unwrap();
            });
            let config: Config = serde_json::from_value(serde_json::json!({
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }))
            .unwrap();
            let instance = Instance::new(config).unwrap();
            let dispatcher = instance.dispatcher.clone();
            let session = || {
                let mut s = SessionContext::new(
                    "test",
                    Destination::tcp(Address::ip(addr.ip()), addr.port()),
                );
                s.forced_outbound_tag = Some("direct".into());
                s
            };
            let (mut client, inbound) = tokio::io::duplex(64);
            let initial_session = session();
            let flow = tokio::spawn(async move {
                dispatcher
                    .dispatch(Box::pin(inbound), initial_session)
                    .await
            });
            for round in 0..2 {
                if round == 1 {
                    instance
                        .outbound_manager
                        .remove_handler("direct")
                        .await
                        .unwrap();
                }
                client.write_all(b"still-alive").await.unwrap();
                let mut received = [0; 11];
                client.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"still-alive");
            }
            assert!(instance.dispatcher.get_handler("direct").is_none());
            let (new_inbound, _peer) = tokio::io::duplex(64);
            assert!(matches!(
                instance
                    .dispatcher
                    .dispatch(Box::pin(new_inbound), session())
                    .await,
                Err(Error::NotFound(_))
            ));
            drop(client);
            flow.await.unwrap().unwrap();
            echo.await.unwrap();
        })
        .await
        .expect("outbound mutation/relay timed out");
    }

    #[test]
    fn test_version_info() {
        assert_eq!(VERSION_X, 26);
        assert_eq!(VERSION_Y, 12);
        assert_eq!(VERSION_Z, 22);
        assert_eq!(version(), "26.12.22");
        let stmt = version_statement();
        assert_eq!(stmt.len(), 2);
        assert!(stmt[0].starts_with("Xray 26.12.22"));
        assert_eq!(stmt[1], "A unified platform for anti-censorship.");
    }

    #[test]
    fn test_xray_instance_lifecycle() {
        let config: Config = serde_json::from_str(
            r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "protocol": "freedom"
                }
            ]
        }"#,
        )
        .unwrap();

        let instance = Instance::new(config).unwrap();
        assert_eq!(instance.type_name(), server_type());
        assert!(!instance.is_running());
        assert!(instance.close().is_ok());
        assert!(!instance.is_running());
    }

    #[test]
    fn test_config_source_and_format_resolution() {
        let src = ConfigSource::new("config.json", "json");
        assert_eq!(src.name, "config.json");
        assert_eq!(src.format, "json");

        assert_eq!(get_extension("foo/bar.json"), "json");
        assert_eq!(get_extension("baz.pb"), "pb");
        assert_eq!(get_extension("noext"), "");

        assert_eq!(get_format_by_extension("json"), "json");
        assert_eq!(get_format_by_extension("JSONC"), "json");
        assert_eq!(get_format_by_extension("yaml"), "yaml");
        assert_eq!(get_format_by_extension("yml"), "yaml");
        assert_eq!(get_format_by_extension("toml"), "toml");
        assert_eq!(get_format_by_extension("pb"), "protobuf");
        assert_eq!(get_format_by_extension("protobuf"), "protobuf");
        assert_eq!(get_format_by_extension("unknown"), "");

        assert_eq!(get_format("config.json"), "json");
        assert_eq!(get_format("config.yaml"), "yaml");
        assert_eq!(get_format("config.toml"), "toml");
        assert_eq!(get_format("config.pb"), "protobuf");
    }

    #[test]
    fn test_annotations_metadata() {
        let anno_stable = Annotation::from_stability(ApiStability::Stable);
        assert_eq!(anno_stable.api, "xray:api:stable");

        let anno_beta = Annotation::from_stability(ApiStability::Beta);
        assert_eq!(anno_beta.api, "xray:api:beta");

        let anno_custom = Annotation::new("xray:api:custom");
        assert_eq!(anno_custom.api, "xray:api:custom");
    }

    #[test]
    fn test_config_pb_structs() {
        let in_cfg = InboundHandlerConfig::new("inbound-1");
        assert_eq!(in_cfg.get_tag(), "inbound-1");
        assert!(in_cfg.get_receiver_settings().is_none());
        assert!(in_cfg.get_proxy_settings().is_none());

        let out_cfg = OutboundHandlerConfig::new("outbound-1");
        assert_eq!(out_cfg.get_tag(), "outbound-1");
        assert!(out_cfg.get_sender_settings().is_none());
        assert!(out_cfg.get_proxy_settings().is_none());

        let mut cfg = PbConfig::new();
        cfg.inbound.push(in_cfg);
        cfg.outbound.push(out_cfg);

        assert_eq!(cfg.get_inbound().len(), 1);
        assert_eq!(cfg.get_outbound().len(), 1);
        assert_eq!(cfg.get_app().len(), 0);
        assert_eq!(cfg.get_extension().len(), 0);

        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: PbConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.inbound.len(), 1);
        assert_eq!(decoded.outbound.len(), 1);
    }

    #[test]
    fn test_config_pb_wire_roundtrip() {
        let mut config = PbConfig::new();
        config.inbound.push(InboundHandlerConfig::new("ssh-in"));
        config.outbound.push(OutboundHandlerConfig::new("direct"));

        let encoded = config.encode_to_vec();
        let decoded = crate::core::config::decode_protobuf_config(&encoded).unwrap();
        assert_eq!(decoded.inbound[0].tag, "ssh-in");
        assert_eq!(decoded.outbound[0].tag, "direct");
    }

    #[tokio::test]
    async fn test_observatory_balancer_end_to_end() {
        use crate::features::routing::RouterFeature;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Local probe target answering 204 like generate_204.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // Read the full request head before answering; replying
                    // mid-request can reset the Go probe connection.
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let config: Config = serde_json::from_value(serde_json::json!({
            "observatory": {
                "subjectSelector": ["out-"],
                "probeURL": format!("http://{probe_addr}/generate_204"),
                "probeInterval": "100ms",
                "enableConcurrency": true
            },
            "outbounds": [
                {"tag": "out-good", "protocol": "freedom"},
                {"tag": "out-bad", "protocol": "socks",
                 "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
                {"tag": "fallback", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [
                    {"tag": "ping-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastping"}},
                    {"tag": "load-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastload",
                                  "settings": {"expected": 1, "maxRTT": "2s",
                                               "baselines": ["500ms"], "tolerance": 0.5}}}
                ],
                "rules": [
                    {"type": "field", "port": "443", "balancerTag": "ping-pool"},
                    {"type": "field", "port": "80", "balancerTag": "load-pool"}
                ]
            }
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        instance.start().await.unwrap();
        let observatory = instance.observatory.clone().unwrap();
        let mut statuses = Vec::new();
        for _ in 0..100 {
            statuses = observatory.all_statuses();
            if statuses.len() == 2
                && observatory.get_status("out-good").is_some_and(|s| s.alive)
                && observatory.get_status("out-bad").is_some_and(|s| !s.alive)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(statuses.len(), 2, "{statuses:?}");
        assert!(observatory.get_status("out-good").unwrap().alive);
        let bad = observatory.get_status("out-bad").unwrap();
        assert!(!bad.alive);
        assert_eq!(bad.delay_ms, crate::app::observatory::DEAD_DELAY_MS);

        for port in [443u16, 80] {
            let session = SessionContext::new(
                "in",
                Destination::tcp(Address::Domain("example.com".into()), port),
            );
            assert_eq!(
                instance.router.pick_outbound(&session).as_deref(),
                Some("out-good"),
                "port {port}"
            );
        }
        instance.close().unwrap();
    }

    #[test]
    fn test_balancer_requires_observatory_like_go() {
        let base = |strategy: serde_json::Value, fallback: Option<&str>| {
            let mut balancer = serde_json::json!({
                "tag": "pool", "selector": ["out-"], "strategy": strategy
            });
            if let Some(fallback) = fallback {
                balancer["fallbackTag"] = fallback.into();
            }
            serde_json::from_value::<Config>(serde_json::json!({
                "outbounds": [
                    {"tag": "out-a", "protocol": "freedom"},
                    {"tag": "fallback", "protocol": "freedom"}
                ],
                "routing": {
                    "balancers": [balancer],
                    "rules": [{"type": "field", "port": "443", "balancerTag": "pool"}]
                }
            }))
            .unwrap()
        };
        // Go fails startup: leastping/leastload and random+fallback need
        // the observatory feature.
        assert!(
            Instance::new(base(
                serde_json::json!({"type": "leastping"}),
                Some("fallback")
            ))
            .is_err()
        );
        assert!(
            Instance::new(base(
                serde_json::json!({"type": "leastload", "settings": {"expected": 1}}),
                None
            ))
            .is_err()
        );
        assert!(
            Instance::new(base(
                serde_json::json!({"type": "random"}),
                Some("fallback")
            ))
            .is_err()
        );
        // Random without fallback never consults the observatory.
        assert!(Instance::new(base(serde_json::json!({"type": "random"}), None)).is_ok());
        // Unknown strategy is a config error.
        assert!(Instance::new(base(serde_json::json!({"type": "nope"}), None)).is_err());
    }

    #[tokio::test]
    async fn test_burst_observatory_end_to_end() {
        use crate::features::routing::RouterFeature;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let config: Config = serde_json::from_value(serde_json::json!({
            "burstObservatory": {
                "subjectSelector": ["out-"],
                "pingConfig": {
                    "destination": format!("http://{probe_addr}/generate_204"),
                    "interval": "10s",
                    "sampling": 3,
                    "timeout": "2s",
                    "httpMethod": "HEAD"
                }
            },
            "outbounds": [
                {"tag": "out-good", "protocol": "freedom"},
                {"tag": "out-bad", "protocol": "socks",
                 "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
                {"tag": "fallback", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [
                    {"tag": "ping-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastping"}},
                    {"tag": "load-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastload",
                                  "settings": {"expected": 1, "maxRTT": "2s",
                                               "tolerance": 0.5}}}
                ],
                "rules": [
                    {"type": "field", "port": "443", "balancerTag": "ping-pool"},
                    {"type": "field", "port": "80", "balancerTag": "load-pool"}
                ]
            }
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        instance.start().await.unwrap();
        let burst = instance.burst_observatory.clone().unwrap();
        assert!(burst.is_burst());
        for _ in 0..100 {
            if burst.all_statuses().len() == 2
                && burst.get_status("out-good").is_some_and(|s| s.alive)
                && burst.get_status("out-bad").is_some_and(|s| !s.alive)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let good = burst.get_status("out-good").unwrap();
        assert!(good.alive, "{good:?}");
        let good_ping = good.health_ping.expect("health ping measurement");
        assert!(good_ping.all >= 1 && good_ping.fail == 0, "{good_ping:?}");
        assert_eq!(good.last_seen_time, 0);
        assert_eq!(good.last_try_time, 0);
        let bad = burst.get_status("out-bad").unwrap();
        assert!(!bad.alive, "{bad:?}");
        let bad_ping = bad.health_ping.expect("health ping measurement");
        assert!(
            bad_ping.all >= 1 && bad_ping.all == bad_ping.fail,
            "{bad_ping:?}"
        );

        // One more immediate round via Check (Go BurstObservatory.Check).
        burst.check(vec!["out-good".to_string()]);
        for _ in 0..100 {
            if burst
                .get_status("out-good")
                .and_then(|s| s.health_ping)
                .is_some_and(|hp| hp.all >= 2)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            burst
                .get_status("out-good")
                .and_then(|s| s.health_ping)
                .is_some_and(|hp| hp.all >= 2)
        );

        for port in [443u16, 80] {
            let session = SessionContext::new(
                "in",
                Destination::tcp(Address::Domain("example.com".into()), port),
            );
            assert_eq!(
                instance.router.pick_outbound(&session).as_deref(),
                Some("out-good"),
                "port {port}"
            );
        }
        instance.close().unwrap();
    }

    #[tokio::test]
    async fn test_burst_connectivity_down_records_nothing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        // Connectivity URL is unreachable: Go treats failed pings as
        // "network down" and records no sample for the dead outbound.
        let config: Config = serde_json::from_value(serde_json::json!({
            "burstObservatory": {
                "subjectSelector": ["out-"],
                "pingConfig": {
                    "destination": format!("http://{probe_addr}/generate_204"),
                    "connectivity": "http://127.0.0.1:1/generate_204",
                    "interval": "10s",
                    "sampling": 2,
                    "timeout": "1s",
                    "httpMethod": "HEAD"
                }
            },
            "outbounds": [
                {"tag": "out-good", "protocol": "freedom"},
                {"tag": "out-bad", "protocol": "socks",
                 "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}}
            ]
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        instance.start().await.unwrap();
        let burst = instance.burst_observatory.clone().unwrap();
        for _ in 0..50 {
            if burst.get_status("out-good").is_some_and(|s| s.alive) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(burst.get_status("out-good").is_some_and(|s| s.alive));
        assert!(
            burst.get_status("out-bad").is_none(),
            "{:?}",
            burst.all_statuses()
        );
        instance.close().unwrap();
    }

    #[cfg(not(feature = "client-only"))]
    #[test]
    fn test_burst_observatory_config_errors() {
        // Missing pingConfig is a startup error, as Go.
        let config: Config = serde_json::from_value(serde_json::json!({
            "burstObservatory": {"subjectSelector": ["out-"]},
            "outbounds": [{"tag": "out-a", "protocol": "freedom"}]
        }))
        .unwrap();
        assert!(Instance::new(config).is_err());
        // ObservatoryService without any observatory cannot start.
        let config: Config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "api", "listen": "127.0.0.1:0",
                    "services": ["ObservatoryService"]},
            "outbounds": [{"tag": "out-a", "protocol": "freedom"}]
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        assert!(
            runtime
                .block_on(instance.start_handler_api("127.0.0.1:0".parse().unwrap()))
                .is_err()
        );
    }

    /// Independent Go peer: testing/interop/observatory/balancer.go runs
    /// the official core with the identical JSON config; alive/dead
    /// statuses, the dead-delay sentinel, and balancer picks must match.
    #[tokio::test]
    #[ignore = "needs XRAY_OBSERVATORY_GO driver built from the baseline"]
    async fn independent_go_observatory_balancer() {
        use crate::features::routing::RouterFeature;
        use std::io::Write;
        let driver = std::env::var("XRAY_OBSERVATORY_GO").expect("XRAY_OBSERVATORY_GO");
        // Std-thread probe server: the blocking Go driver wait below
        // would starve a tokio task server on this current-thread runtime.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ =
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                });
            }
        });
        let config_json = serde_json::json!({
            "observatory": {
                "subjectSelector": ["out-"],
                "probeURL": format!("http://{probe_addr}/generate_204"),
                "probeInterval": "100ms",
                "enableConcurrency": true
            },
            "outbounds": [
                {"tag": "out-good", "protocol": "freedom"},
                {"tag": "out-bad", "protocol": "socks",
                 "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
                {"tag": "fallback", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [
                    {"tag": "ping-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastping"}},
                    {"tag": "load-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastload",
                                  "settings": {"expected": 1, "maxRTT": "2s"}}},
                    {"tag": "random-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "random"}}
                ],
                "rules": [
                    {"type": "field", "port": "443", "balancerTag": "ping-pool"},
                    {"type": "field", "port": "80", "balancerTag": "load-pool"},
                    {"type": "field", "port": "53", "balancerTag": "random-pool"}
                ]
            }
        });

        // Rust side.
        let config: Config = serde_json::from_value(config_json.clone()).unwrap();
        let instance = Instance::new(config).unwrap();
        instance.start().await.unwrap();
        let observatory = instance.observatory.clone().unwrap();
        for _ in 0..100 {
            if observatory.all_statuses().len() == 2
                && observatory.get_status("out-good").is_some_and(|s| s.alive)
                && observatory.get_status("out-bad").is_some_and(|s| !s.alive)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let mut rust_statuses: Vec<serde_json::Value> = observatory
            .all_statuses()
            .iter()
            .map(|status| {
                serde_json::json!([
                    status.outbound_tag,
                    status.alive,
                    status.delay_ms == crate::app::observatory::DEAD_DELAY_MS
                ])
            })
            .collect();
        rust_statuses.sort_by_key(|status| status[0].as_str().unwrap_or_default().to_string());
        let rust_picks: Vec<String> = [443u16, 80, 53]
            .iter()
            .map(|port| {
                let session = SessionContext::new(
                    "in",
                    Destination::tcp(Address::Domain("example.com".into()), *port),
                );
                instance.router.pick_outbound(&session).unwrap_or_default()
            })
            .collect();
        instance.close().unwrap();

        // Go side, same config.
        let mut child = std::process::Command::new(&driver)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let input = serde_json::json!({"config": config_json, "ports": [443, 80, 53]});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "go driver failed: {output:?}");
        // The Go core may print a startup warning before the JSON line.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json_line = stdout
            .lines()
            .rev()
            .find(|line| line.trim_start().starts_with('{'))
            .expect("go driver JSON line");
        let go: serde_json::Value = serde_json::from_str(json_line).unwrap();
        assert_eq!(go["statuses"], serde_json::Value::Array(rust_statuses));
        assert_eq!(go["picks"], serde_json::json!(rust_picks));
        assert_eq!(rust_picks, vec!["out-good", "out-good", "out-good"]);
    }
    /// Independent Go peer: testing/interop/observatory/burst.go runs the
    /// official core with the identical burstObservatory JSON config;
    /// alive/dead, health-ping shape, ObservatoryService API statuses,
    /// and balancer picks must match.
    #[tokio::test]
    #[ignore = "needs XRAY_BURST_OBSERVATORY_GO driver built from the baseline"]
    async fn independent_go_burst_observatory() {
        use crate::features::routing::RouterFeature;
        use std::io::Write;
        let driver = std::env::var("XRAY_BURST_OBSERVATORY_GO").expect("XRAY_BURST_OBSERVATORY_GO");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ =
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                });
            }
        });
        // Free API port for the Go side; Rust uses its own ephemeral API.
        let api_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config_json = serde_json::json!({
            "api": {"tag": "api", "listen": format!("127.0.0.1:{api_port}"),
                    "services": ["ObservatoryService"]},
            "burstObservatory": {
                "subjectSelector": ["out-"],
                "pingConfig": {
                    "destination": format!("http://{probe_addr}/generate_204"),
                    "interval": "10s",
                    "sampling": 3,
                    "timeout": "2s",
                    "httpMethod": "HEAD"
                }
            },
            "outbounds": [
                {"tag": "out-good", "protocol": "freedom"},
                {"tag": "out-bad", "protocol": "socks",
                 "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
                {"tag": "fallback", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [
                    {"tag": "ping-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastping"}},
                    {"tag": "load-pool", "selector": ["out-"], "fallbackTag": "fallback",
                     "strategy": {"type": "leastload",
                                  "settings": {"expected": 1, "maxRTT": "2s",
                                               "tolerance": 0.5}}}
                ],
                "rules": [
                    {"type": "field", "port": "443", "balancerTag": "ping-pool"},
                    {"type": "field", "port": "80", "balancerTag": "load-pool"}
                ]
            }
        });

        // Rust side (API listen overridden to ephemeral by start()).
        let mut rust_config = config_json.clone();
        rust_config["api"]["listen"] = "127.0.0.1:0".into();
        let config: Config = serde_json::from_value(rust_config).unwrap();
        let instance = Instance::new(config).unwrap();
        instance.start().await.unwrap();
        let burst = instance.burst_observatory.clone().unwrap();
        for _ in 0..100 {
            if burst.all_statuses().len() == 2
                && burst.get_status("out-good").is_some_and(|s| s.alive)
                && burst.get_status("out-bad").is_some_and(|s| !s.alive)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let summarize = |statuses: Vec<crate::app::observatory::OutboundStatus>| {
            let mut rows: Vec<serde_json::Value> = statuses
                .iter()
                .map(|status| {
                    let (all, fail) = status
                        .health_ping
                        .map(|hp| (hp.all, hp.fail))
                        .unwrap_or((0, 0));
                    serde_json::json!([
                        status.outbound_tag,
                        status.alive,
                        all >= 1,
                        all >= 1 && fail == all,
                        status.last_seen_time,
                        status.last_try_time,
                        status.last_error_reason.clone().unwrap_or_default()
                    ])
                })
                .collect();
            rows.sort_by_key(|row| row[0].as_str().unwrap_or_default().to_string());
            rows
        };
        let rust_statuses = summarize(burst.all_statuses());
        let rust_picks: Vec<String> = [443u16, 80]
            .iter()
            .map(|port| {
                let session = SessionContext::new(
                    "in",
                    Destination::tcp(Address::Domain("example.com".into()), *port),
                );
                instance.router.pick_outbound(&session).unwrap_or_default()
            })
            .collect();
        instance.close().unwrap();

        // Go side, same config (its API listen is the reserved port).
        let mut child = std::process::Command::new(&driver)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let input = serde_json::json!({
            "config": config_json,
            "ports": [443, 80],
            "apiAddr": format!("127.0.0.1:{api_port}")
        });
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "go driver failed: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json_line = stdout
            .lines()
            .rev()
            .find(|line| line.trim_start().starts_with('{'))
            .expect("go driver JSON line");
        let go: serde_json::Value = serde_json::from_str(json_line).unwrap();
        assert_eq!(
            go["statuses"],
            serde_json::Value::Array(rust_statuses.clone())
        );
        assert_eq!(go["apiStatuses"], serde_json::Value::Array(rust_statuses));
        assert_eq!(go["picks"], serde_json::json!(rust_picks));
        assert_eq!(rust_picks, vec!["out-good", "out-good"]);
    }
}
