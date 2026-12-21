#[cfg(test)]
mod tests {
    use super::super::command::RoutingService;
    use crate::app::commander::Service;
    use crate::app::router::Router;
    use std::sync::Arc;

    #[test]
    fn test_routing_service_registration() {
        let router = Arc::new(Router::new(Vec::new(), None));
        let service = RoutingService::new(router);
        assert_eq!(
            service.service_name(),
            "xray.app.router.command.RoutingService"
        );
    }

    #[test]
    fn list_rules_returns_outbound_and_rule_tags() {
        use crate::app::router::Rule;
        let mut rule = Rule::new("blocked");
        rule.rule_tag = "sourceIpBlock".into();
        let service = RoutingService::new(Arc::new(Router::new(vec![rule], None)));
        let response = service.list_rules();
        assert_eq!(response.rules.len(), 1);
        assert_eq!(response.rules[0].tag, "blocked");
        assert_eq!(response.rules[0].rule_tag, "sourceIpBlock");
    }
}

#[tokio::test]
async fn balancer_overrides_dynamic_selection_and_atomic_batches_share_runtime_state() {
    use crate::app::router::config_pb::{
        BalancingRule, Config, RoutingRule, routing_rule::TargetTag,
    };
    use crate::common::{
        net::{Address, Destination},
        protocol::SessionContext,
    };
    use crate::core::Instance;
    use crate::features::{outbound::OutboundManager, routing::RouterFeature};
    let instance = Instance::new(serde_json::from_value(serde_json::json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"backup","protocol":"blackhole"}],
        "routing":{"rules":[{"inboundTag":"socks","balancerTag":"pool"}],"balancers":[{"tag":"pool","selector":["direct"],"strategy":{"type":"roundrobin"}}]}
    })).unwrap()).unwrap();
    let service = super::command::RoutingService::new(instance.router.clone());
    let session = SessionContext::new(
        "socks",
        Destination::tcp(Address::Domain("test.invalid".into()), 80),
    );
    assert_eq!(
        instance.router.pick_outbound(&session).as_deref(),
        Some("direct")
    );
    instance
        .router
        .set_override_target("pool", "unregistered")
        .unwrap();
    assert_eq!(
        instance.router.pick_outbound(&session).as_deref(),
        Some("unregistered")
    );
    instance.router.set_override_target("pool", "").unwrap();
    instance
        .outbound_manager
        .remove_handler("direct")
        .await
        .unwrap();
    let info = service.get_balancer_info("pool").unwrap().balancer.unwrap();
    assert_eq!(info.r#override.unwrap().target, "");
    assert!(info.principle_target.unwrap().tag.is_empty());
    // Empty candidates must not be synthesized from selector strings.
    assert!(instance.router.pick_outbound(&session).is_none());
    assert_eq!(
        service
            .get_balancer_info("missing")
            .unwrap_err()
            .to_string(),
        "app/router: cannot find tag"
    );
    let config = Config {
        balancing_rule: vec![BalancingRule {
            tag: "new".into(),
            outbound_selector: vec!["backup".into()],
            strategy: "random".into(),
            ..Default::default()
        }],
        rule: vec![RoutingRule {
            rule_tag: "new-rule".into(),
            inbound_tag: vec!["socks".into()],
            target_tag: Some(TargetTag::BalancingTag("new".into())),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut invalid = config.clone();
    invalid.rule.push(RoutingRule::default());
    assert!(instance.router.reload_rules(invalid, true).is_err());
    assert!(service.get_balancer_info("new").is_err());
    instance.router.reload_rules(config, false).unwrap();
    assert!(service.get_balancer_info("pool").is_err());
    assert_eq!(
        instance.router.pick_outbound(&session).as_deref(),
        Some("backup")
    );
    let clone = instance.router.as_ref().clone();
    clone.set_override_target("new", "other").unwrap();
    assert_eq!(instance.router.get_override_target("new").unwrap(), "other");
    instance
        .router
        .reload_rules(Config::default(), true)
        .unwrap();
    assert_eq!(instance.router.get_override_target("new").unwrap(), "other");
    instance
        .router
        .reload_rules(Config::default(), false)
        .unwrap();
    assert!(instance.router.get_override_target("new").is_err());
}

#[tokio::test]
async fn test_route_protobuf_projection_and_lazy_dns_share_router_state() {
    use crate::app::router::{
        Router,
        command::{
            RoutingService,
            command_pb::{RoutingContext, TestRouteRequest},
        },
        config_pb::{Config, RoutingRule, routing_rule::TargetTag},
        router::DomainStrategy,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mut router = Router::new(Vec::new(), None);
    router.set_domain_strategy(DomainStrategy::IpOnDemand);
    router.set_ip_resolver(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        vec!["203.0.113.42".parse().unwrap()]
    }));
    router
        .reload_rules(
            Config {
                rule: vec![RoutingRule {
                    inbound_tag: vec!["test".into()],
                    target_tag: Some(TargetTag::Tag("selected".into())),
                    ..Default::default()
                }],
                ..Default::default()
            },
            false,
        )
        .unwrap();
    let router = Arc::new(router);
    let service = RoutingService::new(router.clone());
    let original = RoutingContext {
        inbound_tag: "test".into(),
        network: 4,
        target_domain: "test-route.invalid".into(),
        target_i_ps: vec![vec![192, 0, 2, 1]],
        source_i_ps: vec![vec![1, 2, 3]],
        local_i_ps: vec![vec![127, 0, 0, 1]],
        source_port: 65536 + 1234,
        target_port: 65536 + 443,
        local_port: 65536 + 1080,
        vless_route: 1234,
        outbound_tag: "ignored".into(),
        outbound_group_tags: vec!["ignored".into()],
        ..Default::default()
    };
    let response = service
        .test_route_request(TestRouteRequest {
            routing_context: Some(original.clone()),
            field_selectors: vec!["outbound".into()],
            publish_result: true,
        })
        .await
        .unwrap();
    assert_eq!(response.outbound_tag, "selected");
    assert!(response.outbound_group_tags.is_empty());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "outbound-only projection must not trigger DNS"
    );
    let response = service
        .test_route_request(TestRouteRequest {
            routing_context: Some(original.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(response.target_i_ps, [vec![203, 0, 113, 42]]);
    assert_eq!(response.source_i_ps, original.source_i_ps);
    assert_eq!(
        (
            response.source_port,
            response.target_port,
            response.local_port
        ),
        (1234, 443, 1080)
    );
    assert_eq!(response.network, 4);
    assert_eq!(response.vless_route, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let channel = Arc::new(super::command::RoutingStatsChannel::new(16, 1));
    let mut subscriber = channel.subscribe_runnable().unwrap();
    let publishing = RoutingService::with_stats(router.clone(), channel.clone());
    let result = publishing
        .test_route_request(TestRouteRequest {
            routing_context: Some(original.clone()),
            field_selectors: vec!["outbound".into()],
            publish_result: true,
        })
        .await
        .unwrap();
    assert_eq!(result.outbound_tag, "selected");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "publishing must retain lazy DNS"
    );
    let event = subscriber.recv().await.unwrap();
    let super::command::RoutingStatsEvent::DeferredRoute(route) = event
        .downcast_ref::<super::command::RoutingStatsEvent>()
        .unwrap()
    else {
        panic!("published route lost lazy routing context");
    };
    assert_eq!(route.project(&["outbound".into()]).outbound_tag, "selected");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        route.project(&["ip_target".into()]).target_i_ps,
        [vec![203, 0, 113, 42]]
    );
    assert_eq!(route.project(&[]).target_i_ps, [vec![203, 0, 113, 42]]);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "subscribers share a single DNS cache"
    );
    drop(subscriber);
    router.reload_rules(Config::default(), false).unwrap();
    assert_eq!(
        service
            .test_route_request(TestRouteRequest {
                routing_context: Some(original),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .to_string(),
        "common: not enough information for making a decision"
    );
    assert_eq!(
        service
            .test_route_request(TestRouteRequest::default())
            .await
            .unwrap_err()
            .to_string(),
        "app/router/command: Invalid routing request."
    );
}

#[tokio::test]
#[ignore = "requires XRAY_ROUTING_STATS_PEER built from read-only primary Go baseline"]
async fn independent_go_client_subscribes_publishes_and_cancels_routing_stats() {
    run_routing_stats_peer(false).await;
}

#[tokio::test]
#[ignore = "requires XRAY_ROUTING_STATS_PEER built from read-only primary Go baseline"]
async fn independent_go_client_streams_from_runtime_manager_channel() {
    run_routing_stats_peer(true).await;
}

async fn run_routing_stats_peer(managed: bool) {
    use super::command::{RoutingService, RoutingStatsChannel, RoutingStatsEvent};
    use crate::app::{
        commander::grpc::HandlerApi,
        router::{
            Router,
            command::command_pb::RoutingContext,
            config_pb::{Config, RoutingRule, routing_rule::TargetTag},
        },
        stats::ChannelConfig,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let router = Router::new(Vec::new(), None);
    router
        .reload_rules(
            Config {
                rule: vec![RoutingRule {
                    inbound_tag: vec!["test".into()],
                    target_tag: Some(TargetTag::Tag("selected".into())),
                    ..Default::default()
                }],
                ..Default::default()
            },
            false,
        )
        .unwrap();
    use crate::features::stats::{Channel, DefaultStatsManager};
    let manager = DefaultStatsManager::new();
    let channel: Arc<dyn Channel> = if managed {
        manager.register_channel("routing").unwrap()
    } else {
        Arc::new(RoutingStatsChannel::from_config(&ChannelConfig::new(
            true, 1, 16,
        )))
    };
    let service = Arc::new(RoutingService::with_stats(
        Arc::new(router),
        channel.clone(),
    ));
    let api =
        HandlerApi::bind_with_routing_service("127.0.0.1:0".parse().unwrap(), None, Some(service))
            .await
            .unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin.local_addr().unwrap();
    let control_channel = channel.clone();
    let control = tokio::spawn(async move {
        loop {
            let (socket, _) = admin.accept().await.unwrap();
            let channel = control_channel.clone();
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut line = String::new();
                tokio::io::BufReader::new(read)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                match line.trim() {
                    "close" => channel.close(),
                    "bad" => {
                        channel
                            .publish_with_cancel(
                                Arc::new("malformed statistics".to_string()),
                                tokio_util::sync::CancellationToken::new(),
                            )
                            .await
                    }
                    "external" => {
                        channel
                            .publish_with_cancel(
                                Arc::new(RoutingStatsEvent::Route(RoutingContext {
                                    inbound_tag: "external".into(),
                                    outbound_tag: "out".into(),
                                    outbound_group_tags: vec!["outer".into(), "inner".into()],
                                    ..Default::default()
                                })),
                                tokio_util::sync::CancellationToken::new(),
                            )
                            .await
                    }
                    _ => {}
                }
                let value = serde_json::json!({"subscribers":channel.subscriber_count(),"running":channel.is_running()});
                write
                    .write_all(format!("{value}\n").as_bytes())
                    .await
                    .unwrap();
            });
        }
    });
    let output = tokio::time::timeout(
        Duration::from_secs(35),
        tokio::process::Command::new(
            std::env::var_os("XRAY_ROUTING_STATS_PEER").expect("set XRAY_ROUTING_STATS_PEER"),
        )
        .arg(format!("-api={}", api.local_addr()))
        .arg(format!("-control={admin_addr}"))
        .arg(format!("-limit={}", !managed))
        .kill_on_drop(true)
        .output(),
    )
    .await
    .unwrap()
    .unwrap();
    control.abort();
    let _ = control.await;
    api.close().await;
    channel.close();
    assert!(
        output.status.success(),
        "Go routing stats peer failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    eprintln!("{}", String::from_utf8_lossy(&output.stdout));
    assert_eq!(channel.subscriber_count(), 0);
}
