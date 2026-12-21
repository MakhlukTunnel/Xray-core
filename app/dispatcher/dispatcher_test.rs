#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    use crate::app::dispatcher::default::DefaultDispatcher;
    use crate::app::dispatcher::sniffer::{SniffResult, Sniffer};
    use crate::app::dns::fakedns::FakeDnsHolder;
    use crate::common::errors::Result;
    use crate::common::net::{Address, BoxStream, Destination, Network};
    use crate::common::protocol::{SessionContext, User};
    use crate::common::session::SniffingRequest;
    use crate::features::feature::Feature;
    use crate::features::outbound::OutboundHandler;
    use crate::features::policy::{PolicyManager, SessionPolicy, SystemPolicy};
    use crate::features::routing::RouterFeature;
    use crate::features::stats::DefaultStatsManager;

    struct MockRouter {
        picked: String,
    }

    impl RouterFeature for MockRouter {
        fn pick_outbound(&self, _session: &SessionContext) -> Option<String> {
            Some(self.picked.clone())
        }
    }

    struct MockEchoOutbound {
        tag: String,
    }

    #[async_trait]
    impl OutboundHandler for MockEchoOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }

        async fn connect(&self, _session: &SessionContext) -> Result<BoxStream> {
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut server, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if server.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::pin(client))
        }
    }

    struct MockPolicyManager;

    #[tokio::test]
    async fn accepted_connections_keep_independent_local_metadata() {
        struct Observe(std::sync::Mutex<Vec<Option<std::net::SocketAddr>>>);
        impl RouterFeature for Observe {
            fn pick_outbound(&self, session: &SessionContext) -> Option<String> {
                self.0.lock().unwrap().push(session.local);
                Some("echo".into())
            }
        }
        let observer = Arc::new(Observe(Default::default()));
        let dispatcher = DefaultDispatcher::new(
            HashMap::from([(
                "echo".into(),
                Arc::new(MockEchoOutbound { tag: "echo".into() }) as Arc<dyn OutboundHandler>,
            )]),
            observer.clone(),
        );
        let first: std::net::SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let second = "127.0.0.2:10002".parse().unwrap();
        let supplied = "127.0.0.3:10003".parse().unwrap();
        let make = || {
            SessionContext::new(
                "test",
                Destination::tcp(Address::Domain("test.invalid".into()), 80),
            )
        };
        let run = |dispatcher: Arc<DefaultDispatcher>, session| async move {
            let mut stream = dispatcher.dispatch_link(session);
            stream.write_all(b"metadata").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut reply)
                .await
                .unwrap();
            assert_eq!(reply, b"metadata");
        };
        let one = Arc::new(dispatcher.with_inbound_local(first));
        let two = Arc::new(dispatcher.with_inbound_local(second));
        let mut explicit = make();
        explicit.local = Some(supplied);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(
                run(one.clone(), make()),
                run(two, make()),
                run(one, explicit),
                run(Arc::new(dispatcher), make())
            );
        })
        .await
        .unwrap();
        let mut observed = observer.0.lock().unwrap().clone();
        observed.sort();
        let mut expected = vec![None, Some(first), Some(second), Some(supplied)];
        expected.sort();
        assert_eq!(observed, expected);
    }

    #[tokio::test]
    async fn dispatched_link_preserves_half_close_and_drop_interrupts_pending_connect() {
        use crate::features::routing::DefaultRouter;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let session = || {
                SessionContext::new(
                    "test",
                    Destination::tcp(Address::Domain("test.invalid".into()), 443),
                )
            };
            let echo = Arc::new(
                DefaultDispatcher::new(
                    HashMap::from([(
                        "echo".into(),
                        Arc::new(MockEchoOutbound { tag: "echo".into() })
                            as Arc<dyn OutboundHandler>,
                    )]),
                    Arc::new(DefaultRouter),
                )
                .with_default_outbound("echo"),
            );
            let mut connection = echo.dispatch_link(session());
            connection.write_all(b"half close").await.unwrap();
            connection.shutdown().await.unwrap();
            let mut reply = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut connection, &mut reply)
                .await
                .unwrap();
            assert_eq!(reply, b"half close");
            drop(connection);

            struct PendingConnect {
                started: Arc<tokio::sync::Notify>,
                cancelled: Arc<tokio::sync::Notify>,
            }
            struct Cancelled(Arc<tokio::sync::Notify>);
            impl Drop for Cancelled {
                fn drop(&mut self) {
                    self.0.notify_one();
                }
            }
            #[async_trait]
            impl OutboundHandler for PendingConnect {
                fn tag(&self) -> &str {
                    "pending"
                }
                async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
                    let _cancelled = Cancelled(self.cancelled.clone());
                    self.started.notify_one();
                    std::future::pending().await
                }
            }
            let started = Arc::new(tokio::sync::Notify::new());
            let cancelled = Arc::new(tokio::sync::Notify::new());
            let dispatcher = Arc::new(
                DefaultDispatcher::new(
                    HashMap::from([(
                        "pending".into(),
                        Arc::new(PendingConnect {
                            started: started.clone(),
                            cancelled: cancelled.clone(),
                        }) as Arc<dyn OutboundHandler>,
                    )]),
                    Arc::new(DefaultRouter),
                )
                .with_default_outbound("pending"),
            );
            let connection = dispatcher.dispatch_link(session());
            started.notified().await;
            drop(connection);
            cancelled.notified().await;
        })
        .await
        .expect("dispatched connection lifecycle timed out");
    }

    #[tokio::test]
    async fn accepted_dispatch_distinguishes_missing_route_from_backend_and_relay_errors() {
        use crate::common::errors::Error;
        use crate::features::routing::DefaultRouter;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct ResetStream;
        impl AsyncRead for ResetStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "relay reset",
                )))
            }
        }
        impl AsyncWrite for ResetStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(data.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        struct Backend {
            connect_fails: bool,
        }
        #[async_trait]
        impl OutboundHandler for Backend {
            fn tag(&self) -> &str {
                "backend"
            }
            async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
                if self.connect_fails {
                    // A chained backend can report NotFound too. Only handler
                    // selection's NotFound is a normal route completion.
                    Err(Error::NotFound("backend hop absent".into()))
                } else {
                    Ok(Box::pin(ResetStream))
                }
            }
        }
        let session = || {
            SessionContext::new(
                "native-link",
                Destination::tcp(Address::Domain("unused.invalid".into()), 443),
            )
        };
        let missing = DefaultDispatcher::new(HashMap::new(), Arc::new(DefaultRouter));
        let (stream, _peer) = tokio::io::duplex(4096);
        missing
            .dispatch_accepted(Box::pin(stream), session())
            .await
            .unwrap();
        for connect_fails in [false, true] {
            let dispatcher = DefaultDispatcher::new(
                HashMap::from([(
                    "backend".into(),
                    Arc::new(Backend { connect_fails }) as Arc<dyn OutboundHandler>,
                )]),
                Arc::new(DefaultRouter),
            )
            .with_default_outbound("backend");
            let (stream, _peer) = tokio::io::duplex(4096);
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                dispatcher.dispatch_accepted(Box::pin(stream), session()),
            )
            .await
            .unwrap()
            .unwrap_err();
            if connect_fails {
                assert!(
                    matches!(error, Error::NotFound(message) if message == "backend hop absent")
                );
            } else {
                assert!(
                    matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::ConnectionReset)
                );
            }
        }
    }

    struct SelectedOutbound(&'static str);

    #[async_trait]
    impl OutboundHandler for SelectedOutbound {
        fn tag(&self) -> &str {
            self.0
        }
        async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
            assert!(session.forced_outbound_tag.is_none());
            assert_eq!(session.outbound_tag.as_deref(), Some(self.0));
            Err(crate::common::errors::Error::Unsupported(self.0.into()))
        }
        async fn connect_packet(
            &self,
            session: &SessionContext,
        ) -> Result<crate::common::net::BoxPacketConn> {
            assert!(session.forced_outbound_tag.is_none());
            assert_eq!(session.outbound_tag.as_deref(), Some(self.0));
            Err(crate::common::errors::Error::Unsupported(self.0.into()))
        }
    }

    #[tokio::test]
    async fn routed_dispatch_matches_upstream_precedence_and_untagged_default() {
        use crate::app::proxyman::DefaultOutboundManager;
        use crate::common::errors::Error;
        use crate::features::{outbound::OutboundManager, routing::DefaultRouter};

        // Xray-core app/dispatcher/default.go routedDispatch: forced > route >
        // live default. Missing explicit tags terminate; empty forced tags are
        // absent. Untagged defaults cannot be found by GetHandler("").
        let manager = Arc::new(DefaultOutboundManager::new());
        manager
            .add_handler(Arc::new(SelectedOutbound("")))
            .await
            .unwrap();
        manager
            .add_handler(Arc::new(SelectedOutbound("route")))
            .await
            .unwrap();
        manager
            .add_handler(Arc::new(SelectedOutbound("forced")))
            .await
            .unwrap();
        let cases = [
            (None, None, Some("")),
            (None, Some(""), Some("")),
            (Some("route"), None, Some("route")),
            (Some("route"), Some(""), Some("route")),
            (Some("route"), Some("forced"), Some("forced")),
            (Some("missing"), Some("forced"), Some("forced")),
            (Some("missing"), None, None),
            (Some("route"), Some("missing"), None),
            (None, Some("missing"), None),
        ];
        for network in [Network::Tcp, Network::Udp] {
            for (route, forced, expected) in cases {
                let router: Arc<dyn RouterFeature> = match route {
                    Some(tag) => Arc::new(MockRouter { picked: tag.into() }),
                    None => Arc::new(DefaultRouter),
                };
                let dispatcher = DefaultDispatcher::new(HashMap::new(), router)
                    .with_default_outbound("stale-config-default")
                    .with_outbound_manager(manager.clone());
                let mut session = SessionContext::new(
                    "test",
                    Destination {
                        address: Address::Domain("unused.invalid".into()),
                        port: 443,
                        network,
                    },
                );
                session.forced_outbound_tag = forced.map(str::to_owned);
                let error = if network == Network::Udp {
                    dispatcher.connect_packet(session).await.err().unwrap()
                } else {
                    let (stream, _peer) = tokio::io::duplex(64);
                    dispatcher
                        .dispatch(Box::pin(stream), session)
                        .await
                        .unwrap_err()
                };
                match expected {
                    Some(tag) => {
                        assert!(matches!(error, Error::Unsupported(actual) if actual == tag))
                    }
                    None => assert!(matches!(error, Error::NotFound(_))),
                }
            }
        }
    }

    struct PacketDestinationProbe;
    #[async_trait]
    impl OutboundHandler for PacketDestinationProbe {
        fn tag(&self) -> &str {
            "packet-probe"
        }
        async fn connect(&self, _: &SessionContext) -> Result<BoxStream> {
            panic!("packet dispatch must not call the byte-stream connector");
        }
        async fn connect_packet(
            &self,
            session: &SessionContext,
        ) -> Result<crate::common::net::BoxPacketConn> {
            assert_eq!(session.destination.network, Network::Udp);
            assert_eq!(
                session.destination.address,
                Address::Domain("test.invalid".into())
            );
            assert_eq!(session.destination.port, 443);
            assert_eq!(session.source, Some("10.0.0.2:12345".parse().unwrap()));
            assert_eq!(session.inbound_tag, "tun");
            assert_eq!(session.sniffed_protocol.as_deref(), Some("fakedns"));
            Err(crate::common::errors::Error::Unsupported(
                "probe reached".into(),
            ))
        }
    }

    #[tokio::test]
    async fn packet_fakedns_restores_domain_without_changing_udp_network() {
        let holder = Arc::new(FakeDnsHolder::new("198.18.0.0/15").unwrap());
        let ip = holder.get_fake_ip_for_domain("test.invalid");
        let mut outbounds = HashMap::new();
        outbounds.insert(
            "packet-probe".into(),
            Arc::new(PacketDestinationProbe) as Arc<dyn OutboundHandler>,
        );
        let dispatcher = DefaultDispatcher::new(
            outbounds,
            Arc::new(MockRouter {
                picked: "packet-probe".into(),
            }),
        )
        .with_fakedns(holder);
        let mut session = SessionContext::new("tun", Destination::udp(Address::Ipv4(ip), 443));
        session.source = Some("10.0.0.2:12345".parse().unwrap());
        session.sniffing_request = Some(SniffingRequest {
            enabled: true,
            metadata_only: true,
            override_destination_for_protocol: vec!["fakedns".into()],
            ..Default::default()
        });
        assert!(matches!(dispatcher.connect_packet(session).await,
            Err(crate::common::errors::Error::Unsupported(message)) if message == "probe reached"));
    }
    impl Feature for MockPolicyManager {
        fn feature_type(&self) -> &'static str {
            "policy_manager"
        }
    }
    impl PolicyManager for MockPolicyManager {
        fn for_level(&self, _level: u32) -> SessionPolicy {
            let mut p = SessionPolicy::default();
            p.stats.user_uplink = true;
            p.stats.user_downlink = true;
            p.stats.user_online = true;
            p
        }
        fn for_system(&self) -> SystemPolicy {
            SystemPolicy::default()
        }
    }

    #[test]
    fn test_sniffer_tls_client_hello() {
        let domain = b"xray.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&[0x00, 0x00]);
        let sni_list_len = (domain.len() + 3) as u16;
        let ext_len = (domain.len() + 5) as u16;
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&sni_list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(domain.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(domain);

        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        payload.push(0x01);
        payload.extend_from_slice(&[0x00, 0x00, 0x00]);
        payload.extend_from_slice(&[0x03, 0x03]);
        payload.extend_from_slice(&[0u8; 32]);
        payload.push(0x00);
        payload.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        payload.extend_from_slice(&[0x01, 0x00]);
        payload.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        payload.extend_from_slice(&sni_ext);

        let sniffer = Sniffer::new(None);
        let res = sniffer
            .sniff(&payload, Network::Tcp)
            .expect("Sniff should succeed");
        assert_eq!(res.protocol, "tls");
        assert_eq!(res.domain, "xray.com");
    }

    #[test]
    fn test_sniffer_http_host() {
        let http_req =
            b"GET /index.html HTTP/1.1\r\nHost: api.xray.io\r\nUser-Agent: curl/7.68.0\r\n\r\n";
        let sniffer = Sniffer::new(None);
        let res = sniffer
            .sniff(http_req, Network::Tcp)
            .expect("HTTP sniff should succeed");
        assert_eq!(res.protocol, "http");
        assert_eq!(res.domain, "api.xray.io");
    }

    #[test]
    fn test_sniffer_bittorrent() {
        let mut bt_req = Vec::new();
        bt_req.push(19);
        bt_req.extend_from_slice(b"BitTorrent protocol");
        bt_req.extend_from_slice(&[0u8; 8]);
        bt_req.extend_from_slice(&[1u8; 20]);
        bt_req.extend_from_slice(&[2u8; 20]);

        let sniffer = Sniffer::new(None);
        let res = sniffer
            .sniff(&bt_req, Network::Tcp)
            .expect("BitTorrent sniff should succeed");
        assert_eq!(res.protocol, "bittorrent");
    }

    #[test]
    fn test_should_override_logic() {
        let fake_holder = Arc::new(FakeDnsHolder::new("198.18.0.0/15").unwrap());
        let mut outbounds = HashMap::new();
        outbounds.insert(
            "proxy".into(),
            Arc::new(MockEchoOutbound {
                tag: "proxy".into(),
            }) as Arc<dyn OutboundHandler>,
        );
        let router = Arc::new(MockRouter {
            picked: "proxy".into(),
        });
        let dispatcher =
            DefaultDispatcher::new(outbounds, router).with_fakedns(fake_holder.clone());

        // Go domainsExcluded semantics: regexp:, bare = keyword
        // (substring), domain: = suffix, full: = exact.
        let req = crate::app::proxyman::config::build_sniffing_request(
            true,
            vec!["tls".into(), "http".into(), "fakedns".into()],
            &crate::common::geodata::rule_parser::parse_domain_rules(
                &[
                    "regexp:^.*\\.apple\\.com$".into(),
                    "blocked.com".into(),
                    "domain:suffix.example".into(),
                    "full:exact.example".into(),
                    "keyword:kw".into(),
                ],
                None,
            )
            .unwrap(),
            &crate::common::geodata::rule_parser::parse_ip_rules(
                &["203.0.113.0/24".into()],
                None,
            )
            .unwrap(),
            false,
            false,
        )
        .unwrap();

        let dest_ip = Destination::new(Address::ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10))), 443);

        let res_tls = SniffResult {
            protocol: "tls".into(),
            domain: "google.com".into(),
        };
        assert!(dispatcher.should_override(&res_tls, &req, &dest_ip));

        let res_apple = SniffResult {
            protocol: "tls".into(),
            domain: "service.apple.com".into(),
        };
        assert!(!dispatcher.should_override(&res_apple, &req, &dest_ip));

        let res_blocked = SniffResult {
            protocol: "http".into(),
            domain: "blocked.com".into(),
        };
        assert!(!dispatcher.should_override(&res_blocked, &req, &dest_ip));

        // bare keyword matches as substring, domain: as suffix,
        // full: only exact, keyword: substring.
        for (domain, excluded) in [
            ("www.blocked.com.evil.example", true),
            ("a.suffix.example", true),
            ("suffix.example", true),
            ("notsuffix.example", false),
            ("exact.example", true),
            ("a.exact.example", false),
            ("xkwy.example", true),
        ] {
            let res = SniffResult {
                protocol: "tls".into(),
                domain: domain.into(),
            };
            assert_eq!(
                dispatcher.should_override(&res, &req, &dest_ip),
                !excluded,
                "{domain}"
            );
        }
        // ipsExcluded blocks override for that destination IP.
        let dest_excluded =
            Destination::new(Address::ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))), 443);
        assert!(!dispatcher.should_override(&res_tls, &req, &dest_excluded));

        let res_fakedns = SniffResult {
            protocol: "fakedns".into(),
            domain: "example.org".into(),
        };
        assert!(dispatcher.should_override(&res_fakedns, &req, &dest_ip));

        let dest_outside =
            Destination::new(Address::ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 443);
        let req_fake_only = SniffingRequest {
            enabled: true,
            override_destination_for_protocol: vec!["fakedns".into()],
            ..Default::default()
        };
        let res_unknown = SniffResult {
            protocol: "unknown".into(),
            domain: "example.org".into(),
        };
        assert!(!dispatcher.should_override(&res_unknown, &req_fake_only, &dest_outside));
    }

    #[tokio::test]
    async fn test_dispatcher_routing_and_stats() {
        let mut outbounds = HashMap::new();
        outbounds.insert(
            "direct".into(),
            Arc::new(MockEchoOutbound {
                tag: "direct".into(),
            }) as Arc<dyn OutboundHandler>,
        );
        let router = Arc::new(MockRouter {
            picked: "direct".into(),
        });
        let stats_mgr = Arc::new(DefaultStatsManager::new());
        let policy_mgr = Arc::new(MockPolicyManager);

        let dispatcher = DefaultDispatcher::new(outbounds, router)
            .with_stats(stats_mgr.clone())
            .with_policy(policy_mgr);

        let (client_stream, server_stream) = tokio::io::duplex(4096);

        let dest = Destination::new(Address::Domain("echo.service".into()), 80);
        let user = User {
            id: uuid::Uuid::new_v4(),
            email: "alice@example.com".into(),
            level: 0,
        };
        let mut session = SessionContext::new("inbound-http", dest).with_user(user);
        session.source = Some("127.0.0.1:54321".parse().unwrap());

        let disp_handle =
            tokio::spawn(
                async move { dispatcher.dispatch(Box::pin(server_stream), session).await },
            );

        let mut client_pinned = Box::pin(client_stream);
        let msg = b"Hello, Xray Dispatcher!";
        client_pinned.write_all(msg).await.unwrap();

        let mut buf = vec![0u8; msg.len()];
        tokio::io::AsyncReadExt::read_exact(&mut client_pinned, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, msg);

        drop(client_pinned);
        let res = disp_handle.await.unwrap();
        assert!(res.is_ok());

        let up_counter = stats_mgr
            .get_counter("user>>>alice@example.com>>>traffic>>>uplink")
            .expect("Uplink counter exists");
        let down_counter = stats_mgr
            .get_counter("user>>>alice@example.com>>>traffic>>>downlink")
            .expect("Downlink counter exists");
        assert_eq!(up_counter.value(), msg.len() as i64);
        assert_eq!(down_counter.value(), msg.len() as i64);
    }
}

#[tokio::test]
async fn noop_statistics_do_not_prevent_tcp_or_udp_relay() {
    use crate::app::dispatcher::DefaultDispatcher;
    use crate::common::{
        net::{Address, Destination},
        protocol::SessionContext,
    };
    use crate::features::{
        outbound::OutboundHandler, routing::DefaultRouter, stats::NoopStatsManager,
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_address = tcp.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
        });
        let dispatcher = Arc::new(
            DefaultDispatcher::new(
                std::collections::HashMap::from([(
                    "direct".into(),
                    Arc::new(crate::proxy::freedom::Handler::new("direct"))
                        as Arc<dyn OutboundHandler>,
                )]),
                Arc::new(DefaultRouter),
            )
            .with_default_outbound("direct")
            .with_stats(Arc::new(NoopStatsManager)),
        );
        let mut connection = dispatcher.dispatch_link(SessionContext::new(
            "test",
            Destination::tcp(Address::ip(tcp_address.ip()), tcp_address.port()),
        ));
        connection.write_all(b"statistics-disabled").await.unwrap();
        connection.shutdown().await.unwrap();
        let mut reply = Vec::new();
        connection.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"statistics-disabled");
        echo.await.unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut data = [0; 64];
            let (size, peer) = udp.recv_from(&mut data).await.unwrap();
            udp.send_to(&data[..size], peer).await.unwrap();
        });
        let session = SessionContext::new(
            "test",
            Destination::udp(Address::ip(address.ip()), address.port()),
        );
        let packet = dispatcher.connect_packet(session).await.unwrap();
        packet.send(b"udp-statistics-disabled").await.unwrap();
        assert_eq!(packet.recv().await.unwrap(), b"udp-statistics-disabled");
        packet.close();
        echo.await.unwrap();
    })
    .await
    .unwrap();
}
