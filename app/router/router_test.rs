#[cfg(test)]
mod tests {
    use super::super::condition::{DomainMatcher, Rule};
    use super::super::router::Router;
    use crate::app::observatory::Observatory;
    use crate::app::router::balancing::{
        Balancer, BalancingStrategy, LeastPingStrategy, RandomStrategy, RoundRobinStrategy,
    };
    use crate::app::router::balancing_override::BalancingOverride;
    use crate::app::router::config::RouterConfig;
    use crate::app::router::geosite_compact::GeoSiteCompactList;
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::SessionContext;
    use crate::features::routing::RouterFeature;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn test_router_dispatch_rule_matching() {
        let mut rule = Rule::new("direct_out");
        rule.domain_matchers
            .push(DomainMatcher::Suffix("local-host.net".into()));

        let router = Router::new(vec![rule], Some("default_out".into()));

        let dest = Destination::tcp(Address::Domain("my.local-host.net".into()), 80);
        let session = SessionContext::new("test", dest);
        let tag = router.pick_outbound(&session);
        assert_eq!(tag.as_deref(), Some("direct_out"));

        let dest_ext = Destination::tcp(Address::Domain("remote.google.com".into()), 80);
        let session_ext = SessionContext::new("test", dest_ext);
        let tag_ext = router.pick_outbound(&session_ext);
        assert_eq!(tag_ext.as_deref(), Some("default_out"));
    }

    #[cfg(not(feature = "client-only"))]
    #[tokio::test]
    async fn compiled_conditions_match_primary_go_fixtures() {
        use crate::app::router::command::command_pb::RoutingContext as WireContext;
        use crate::app::router::config::CompiledCondition;
        use crate::app::router::config_pb::RoutingRule;
        use crate::common::base64::Engine;
        use crate::features::routing::context::RoutingContext;
        use prost::Message;
        use serde::Deserialize;
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Outcome {
            context: String,
            r#match: bool,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Fixture {
            name: String,
            rule: Option<String>,
            error: bool,
            outcomes: Option<Vec<Outcome>>,
        }
        let fixtures: Vec<Fixture> = serde_json::from_str(include_str!(
            "../../testing/interop/routing_api/conditions.json"
        ))
        .unwrap();
        let decode = |value: &str| {
            crate::common::base64::engine::general_purpose::STANDARD
                .decode(value)
                .unwrap()
        };
        fn ip(raw: &[u8]) -> std::net::IpAddr {
            match raw {
                [a, b, c, d] => [*a, *b, *c, *d].into(),
                value => <[u8; 16]>::try_from(value).unwrap().into(),
            }
        }
        struct Context(WireContext);
        impl RoutingContext for Context {
            fn get_inbound_tag(&self) -> &str {
                &self.0.inbound_tag
            }
            fn get_source_ips(&self) -> Vec<std::net::IpAddr> {
                self.0.source_i_ps.iter().map(|v| ip(v)).collect()
            }
            fn get_target_ips(&self) -> Vec<std::net::IpAddr> {
                self.0.target_i_ps.iter().map(|v| ip(v)).collect()
            }
            fn get_local_ips(&self) -> Vec<std::net::IpAddr> {
                self.0.local_i_ps.iter().map(|v| ip(v)).collect()
            }
            fn get_local_port(&self) -> u16 {
                self.0.local_port as u16
            }
            fn get_vless_route(&self) -> u16 {
                self.0.vless_route as u16
            }
            fn get_source_port(&self) -> u16 {
                self.0.source_port as u16
            }
            fn get_target_port(&self) -> u16 {
                self.0.target_port as u16
            }
            fn get_target_domain(&self) -> Option<&str> {
                Some(&self.0.target_domain)
            }
            fn get_network(&self) -> crate::common::net::Network {
                if self.0.network == 2 {
                    crate::common::net::Network::Tcp
                } else {
                    crate::common::net::Network::Udp
                }
            }
            fn get_protocol(&self) -> Option<&str> {
                Some(&self.0.protocol)
            }
            fn get_user(&self) -> Option<&str> {
                Some(&self.0.user)
            }
            fn get_attributes(&self) -> &std::collections::HashMap<String, String> {
                &self.0.attributes
            }
        }
        let mut cases = 0;
        for fixture in fixtures {
            let raw = decode(fixture.rule.as_deref().unwrap_or(""));
            let rule = RoutingRule::decode(raw.as_slice()).unwrap();
            let condition = CompiledCondition::build(&rule);
            assert_eq!(condition.is_err(), fixture.error, "{}", fixture.name);
            if let Ok(condition) = condition {
                for outcome in fixture.outcomes.unwrap() {
                    let raw = decode(&outcome.context);
                    let c = WireContext::decode(raw.as_slice()).unwrap();
                    let context = Context(c);
                    assert_eq!(
                        condition.matches(&context, &[]),
                        outcome.r#match,
                        "{}: {}",
                        fixture.name,
                        outcome.context
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 2400);
    }

    #[tokio::test]
    async fn canonical_reload_is_transactional_and_updates_both_interfaces() {
        use crate::app::router::config_pb::{Config, RoutingRule, routing_rule::TargetTag};
        use crate::features::routing::{Router as CoreRouter, SessionRouteContext};
        let router = Router::new(Vec::new(), Some("fallback".into()));
        let rule = |label: &str, tag: &str| RoutingRule {
            rule_tag: label.into(),
            target_tag: Some(TargetTag::Tag(tag.into())),
            networks: vec![2, 3],
            ..Default::default()
        };
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::Domain("test.invalid".into()), 80),
        );
        router
            .reload_rules(
                Config {
                    rule: vec![rule("first", "direct")],
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        let context = SessionRouteContext::new(session.clone());
        assert_eq!(router.pick_outbound(&session).as_deref(), Some("direct"));
        assert_eq!(router.pick_route(&context).await.unwrap(), "direct");
        assert!(
            router
                .reload_rules(
                    Config {
                        rule: vec![rule("new", "blocked"), rule("first", "blocked")],
                        ..Default::default()
                    },
                    true
                )
                .is_err()
        );
        assert_eq!(router.list_rule().len(), 1);
        assert!(
            router
                .reload_rules(
                    Config {
                        rule: vec![rule("valid", "blocked"), RoutingRule::default()],
                        ..Default::default()
                    },
                    false
                )
                .is_err()
        );
        assert_eq!(router.pick_outbound(&session).as_deref(), Some("direct"));
        router
            .reload_rules(
                Config {
                    rule: vec![rule("", "blocked"), rule("", "direct")],
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        assert_eq!(router.pick_route(&context).await.unwrap(), "blocked");
        router.reload_rules(Config::default(), false).unwrap();
        assert_eq!(router.pick_outbound(&session).as_deref(), Some("fallback"));
    }

    #[test]
    fn removal_during_dns_resolution_preserves_inflight_snapshot() {
        use crate::app::router::{condition::IpMatcher, router::DomainStrategy};
        use std::sync::{Barrier, mpsc};
        let mut rule = Rule::new("blocked");
        rule.rule_tag = "remove-me".into();
        rule.ip_matchers
            .push(IpMatcher::parse("203.0.113.5").unwrap());
        let mut router = Router::new(vec![rule], Some("direct".into()));
        router.set_domain_strategy(DomainStrategy::IpOnDemand);
        let (started, waiting) = mpsc::channel();
        let resume = Arc::new(Barrier::new(2));
        let resolver_resume = resume.clone();
        router.set_ip_resolver(Arc::new(move |_| {
            started.send(()).unwrap();
            resolver_resume.wait();
            vec!["203.0.113.5".parse().unwrap()]
        }));
        let session = SessionContext::new(
            "test",
            Destination::tcp(Address::Domain("test.invalid".into()), 80),
        );
        let reader = router.clone();
        let inflight_session = session.clone();
        let task = std::thread::spawn(move || reader.pick_outbound(&inflight_session));
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        router.remove_rule("remove-me").unwrap();
        assert!(router.list_rule().is_empty());
        resume.wait();
        assert_eq!(task.join().unwrap().as_deref(), Some("blocked"));
        assert_eq!(router.pick_outbound(&session).as_deref(), Some("direct"));
    }

    #[tokio::test]
    async fn skip_dns_resolve_prevents_recursive_resolution_in_both_router_interfaces() {
        use crate::app::router::{condition::IpMatcher, router::DomainStrategy};
        use crate::features::routing::{Router as CoreRouter, session::SessionRouteContext};
        use std::sync::atomic::{AtomicUsize, Ordering};
        for strategy in [DomainStrategy::IpOnDemand, DomainStrategy::IpIfNonMatch] {
            let mut rule = Rule::new("resolved");
            rule.ip_matchers
                .push(IpMatcher::parse("203.0.113.5/32").unwrap());
            let mut router = Router::new(vec![rule], None);
            router.set_domain_strategy(strategy);
            let calls = Arc::new(AtomicUsize::new(0));
            let counted = calls.clone();
            router.set_ip_resolver(Arc::new(move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
                vec!["203.0.113.5".parse().unwrap()]
            }));
            for skip in [true, false] {
                let mut session = SessionContext::new(
                    "dns",
                    Destination::tcp(Address::Domain("test.invalid".into()), 443),
                );
                session.skip_dns_resolve = skip;
                let previous = calls.load(Ordering::SeqCst);
                assert_eq!(
                    router.pick_outbound(&session).as_deref(),
                    (!skip).then_some("resolved")
                );
                let context = SessionRouteContext::new(session);
                assert_eq!(
                    router.pick_route(&context).await.ok().as_deref(),
                    (!skip).then_some("resolved")
                );
                assert_eq!(
                    calls.load(Ordering::SeqCst) - previous,
                    if skip { 0 } else { 2 }
                );
            }
        }
    }

    #[test]
    fn test_router_balancer_and_strategies() {
        let obs = Arc::new(Observatory::new(
            "http://example.com",
            Duration::from_secs(10),
            vec![],
        ));
        obs.record_status("out-1", true, 30, None);
        obs.record_status("out-2", true, 10, None);

        let lp = Arc::new(LeastPingStrategy::new(obs.clone(), Some("fallback".into())));
        assert_eq!(lp.name(), "leastPing");
        let picked = lp.pick_outbound(&["out-1".into(), "out-2".into()]);
        assert_eq!(picked, Some("out-2".into()));

        let rr = Arc::new(RoundRobinStrategy::new(Some("fallback".into())));
        assert_eq!(rr.name(), "roundRobin");
        let tags = vec!["out-1".to_string(), "out-2".to_string()];
        let pick1 = rr.pick_outbound(&tags);
        let pick2 = rr.pick_outbound(&tags);
        assert_ne!(pick1, pick2);

        let rand_strat = Arc::new(RandomStrategy::with_fallback(
            Some("fallback".into()),
            Some(obs),
        ));
        assert_eq!(rand_strat.name(), "random");
        let rand_pick = rand_strat.pick_outbound(&tags);
        assert!(rand_pick.is_some());

        let balancer = Balancer::new("b1", vec!["out-".into()], lp, Some("fallback".into()));
        assert_eq!(balancer.pick_outbound(&tags), Some("out-2".into()));
    }

    #[test]
    fn test_geosite_compact_list() {
        let mut compact = GeoSiteCompactList::new();
        compact.add_site("CN", vec!["baidu.com".into(), "qq.com".into()]);
        compact.add_site("GEOSITE:CN", vec!["taobao.com".into()]);
        compact.add_dep("CN", "GEOSITE:CN");

        let domains = compact.get_all_domains("CN");
        assert_eq!(domains.len(), 3);
        assert!(domains.contains(&"baidu.com".to_string()));
        assert!(domains.contains(&"taobao.com".to_string()));
    }

    #[test]
    fn test_balancing_override_and_router_config() {
        let ov = BalancingOverride::new("balancer-1", "out-direct");
        assert_eq!(ov.tag, "balancer-1");
        assert_eq!(ov.target, "out-direct");

        let mut rc = RouterConfig::new();
        rc.domain_strategy = "AsIs".to_string();
        rc.domain_matcher = "mph".to_string();
        assert_eq!(rc.domain_strategy, "AsIs");
        assert_eq!(rc.domain_matcher, "mph");
    }

    #[test]
    fn test_router_ip_if_non_match_and_sniffed_original_ip() {
        use super::super::condition::IpMatcher;
        use super::super::router::DomainStrategy;

        let mut dom_rule = Rule::new("proxy");
        dom_rule
            .domain_matchers
            .push(DomainMatcher::parse("regexp:^.*\\.openai\\.com$"));

        let mut ip_rule = Rule::new("direct");
        ip_rule
            .ip_matchers
            .push(IpMatcher::parse("223.5.5.0/24").unwrap());

        let mut router = Router::new(vec![dom_rule, ip_rule], Some("fallback".into()));
        router.set_domain_strategy(DomainStrategy::IpIfNonMatch);
        router.set_ip_resolver(Arc::new(|d: &str| {
            if d == "alidns.com" {
                vec!["223.5.5.5".parse().unwrap()]
            } else {
                Vec::new()
            }
        }));

        let s1 = SessionContext::new(
            "in",
            Destination::tcp(Address::Domain("api.openai.com".into()), 443),
        );
        assert_eq!(router.pick_outbound(&s1).as_deref(), Some("proxy"));

        let s2 = SessionContext::new(
            "in",
            Destination::tcp(Address::Domain("alidns.com".into()), 443),
        );
        assert_eq!(router.pick_outbound(&s2).as_deref(), Some("direct"));

        let mut s3 = SessionContext::new(
            "tun-in",
            Destination::tcp(Address::ip("223.5.5.6".parse().unwrap()), 443),
        );
        s3.sniffed_domain = Some("unknown-cn-site.example".into());
        s3.destination = Destination::tcp(Address::Domain("unknown-cn-site.example".into()), 443);
        assert_eq!(router.pick_outbound(&s3).as_deref(), Some("direct"));

        let inv_geoip = IpMatcher::parse("geoip:!private").unwrap();
        assert!(inv_geoip.matches(&"8.8.8.8".parse().unwrap()));
        assert!(!inv_geoip.matches(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn test_observatory_balancer_filtering_and_reload() {
        let observatory = Arc::new(Observatory::new("", Duration::from_secs(10), vec![]));
        observatory.record_status("node-a", false, 0, Some("down".into()));
        observatory.record_status("node-b", true, 80, None);
        let tags = vec!["node-a".to_string(), "node-b".to_string()];

        // Random/roundrobin filter known-dead candidates only when the
        // observatory is attached (fallback configured); unknown tags
        // count as alive.
        let random = RandomStrategy::with_fallback(Some("fb".into()), Some(observatory.clone()));
        for _ in 0..20 {
            assert_eq!(random.pick_outbound(&tags), Some("node-b".into()));
        }
        let round_robin =
            RoundRobinStrategy::with_observatory(Some("fb".into()), Some(observatory.clone()));
        assert_eq!(round_robin.pick_outbound(&tags), Some("node-b".into()));
        assert_eq!(
            round_robin.pick_outbound(&["node-a".into(), "node-c".into()]),
            Some("node-c".into())
        );

        // All candidates dead: strategy returns nothing, balancer falls back.
        let balancer = Balancer::new(
            "pool",
            vec!["node-".into()],
            Arc::new(LeastPingStrategy::new(
                observatory.clone(),
                Some("fb".into()),
            )),
            Some("fb".into()),
        );
        assert_eq!(
            balancer.pick_outbound(&["node-a".into()]),
            Some("fb".into())
        );
        assert_eq!(balancer.pick_outbound(&tags), Some("node-b".into()));

        // Dynamic reload builds leastping/leastload with the attached
        // observatory and rejects them without one.
        let router = Router::new(Vec::new(), None);
        struct Selector;
        impl crate::features::outbound::HandlerSelector for Selector {
            fn select(&self, selectors: &[String]) -> Vec<String> {
                ["node-a", "node-b", "fb"]
                    .iter()
                    .filter(|tag| selectors.iter().any(|prefix| tag.starts_with(prefix)))
                    .map(|tag| tag.to_string())
                    .collect()
            }
        }
        let selector: Arc<dyn crate::features::outbound::HandlerSelector> = Arc::new(Selector);
        router.attach_outbound_selector(Arc::downgrade(&selector));
        let config = |balancing_rule| crate::app::router::config_pb::Config {
            rule: vec![crate::app::router::config_pb::RoutingRule {
                port_list: Some(crate::core::wire::common::net::PortList {
                    range: vec![crate::core::wire::common::net::PortRange { from: 1, to: 65535 }],
                }),
                target_tag: Some(
                    crate::app::router::config_pb::routing_rule::TargetTag::BalancingTag(
                        "pool".into(),
                    ),
                ),
                ..Default::default()
            }],
            balancing_rule,
            ..Default::default()
        };
        let leastping = vec![crate::app::router::config_pb::BalancingRule {
            tag: "pool".into(),
            outbound_selector: vec!["node-".into()],
            strategy: "leastping".into(),
            fallback_tag: "fb".into(),
            ..Default::default()
        }];
        assert!(
            router
                .reload_rules(config(leastping.clone()), false)
                .is_err()
        );
        router.set_observatory(observatory);
        router.reload_rules(config(leastping), false).unwrap();
        let leastload = vec![crate::app::router::config_pb::BalancingRule {
            tag: "pool".into(),
            outbound_selector: vec!["node-".into()],
            strategy: "leastload".into(),
            strategy_settings: crate::infra::conf::router::build_strategy_settings(
                "leastload",
                Some(&serde_json::json!({"expected": 1, "maxRTT": "1s"})),
            )
            .unwrap(),
            fallback_tag: "fb".into(),
            ..Default::default()
        }];
        router.reload_rules(config(leastload), false).unwrap();
    }
}
