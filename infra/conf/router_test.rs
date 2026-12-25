#[cfg(test)]
mod tests {
    use super::super::router::RouterConfig;

    #[test]
    fn test_router_config_parsing() {
        let json = r#"{"domain_strategy": "IPIfNonMatch", "rules": [{"outbound_tag": "direct", "domain": ["geosite:cn"]}]}"#;
        let cfg: RouterConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.domain_strategy, Some("IPIfNonMatch".into()));
        assert_eq!(cfg.rules.len(), 1);
    }
}

#[test]
fn startup_json_rule_builder_matches_primary_fixtures() {
    use crate::common::base64::Engine;
    use prost::Message;
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Fixture {
        #[serde(rename = "JSON")]
        json: serde_json::Value,
        rule: Option<String>,
        error: bool,
    }
    let fixtures: Vec<Fixture> =
        serde_json::from_str(include_str!("../../testing/interop/routing_api/json.json")).unwrap();
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testing/interop/routing_api/testdata");
    for fixture in &fixtures {
        let result = serde_json::from_value::<super::conf::RuleConfig>(fixture.json.clone())
            .map_err(|error| error.to_string())
            .and_then(|rule| {
                rule.build_with_asset_dir(Some(&assets))
                    .map_err(|error| error.to_string())
            });
        assert_eq!(
            result.is_err(),
            fixture.error,
            "JSON {}: {result:?}",
            fixture.json
        );
        if let Ok(actual) = result {
            let wire = crate::common::base64::engine::general_purpose::STANDARD
                .decode(fixture.rule.as_ref().unwrap())
                .unwrap();
            let expected =
                crate::app::router::config_pb::RoutingRule::decode(wire.as_slice()).unwrap();
            assert_eq!(actual, expected, "JSON {}", fixture.json);
        }
    }
    assert_eq!(fixtures.len(), 42);
}

#[test]
fn geosite_compiled_conditions_filter_attribute_keys_and_keep_empty_results_false() {
    use crate::app::router::{config::CompiledCondition, config_pb::RoutingRule};
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::SessionContext;
    use crate::core::wire::common::geodata::{DomainRule, GeoSiteRule, domain_rule::Value};
    use crate::features::routing::SessionRouteContext;
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testing/interop/routing_api/testdata");
    let registry =
        crate::common::geodata::domain_registry::DomainRegistry::new(move |site, emit| {
            crate::common::geodata::geodat_loader::load_site(site, Some(&assets), emit)
        });
    for (attrs, matched) in [
        ("ads", vec!["allowed.example", "a.sub.example"]),
        ("ads@cn", vec!["a.sub.example"]),
        ("absent", vec![]),
        (
            "",
            vec!["allowed.example", "a.sub.example", "unfiltered.example"],
        ),
    ] {
        let condition = CompiledCondition::build_with_registry(
            &RoutingRule {
                domain: vec![DomainRule {
                    value: Some(Value::Geosite(GeoSiteRule {
                        file: "routing-geosite.dat".into(),
                        code: "TEST".into(),
                        attrs: attrs.into(),
                    })),
                }],
                ..Default::default()
            },
            &registry,
        )
        .unwrap();
        for domain in [
            "allowed.example",
            "a.sub.example",
            "unfiltered.example",
            "other.example",
            "ALLOWED.EXAMPLE",
            "allowed.example.",
        ] {
            let owned =
                SessionContext::new("in", Destination::tcp(Address::Domain(domain.into()), 80));
            let context = SessionRouteContext::new(&owned);
            assert_eq!(
                condition.matches(&context, &[]),
                matched.contains(&domain.to_lowercase().as_str()),
                "{attrs} {domain}"
            );
        }
    }
}

#[test]
fn startup_routes_use_compiled_conditions_and_reject_invalid_batches() {
    use crate::common::net::{Address, Destination};
    use crate::common::protocol::SessionContext;
    use crate::features::routing::RouterFeature;
    let build =
        |rules: serde_json::Value| -> crate::common::errors::Result<super::conf::BuiltConfig> {
            serde_json::from_value::<super::conf::Config>(serde_json::json!({"routing":{"rules":rules},"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]})).unwrap().build()
        };
    let built = build(serde_json::json!([{"outboundTag":"blocked", "localIP":"127.0.0.1", "localPort":"1080", "vlessRoute":"1234", "attrs":{"X-Token":"^secret$"}, "network":["tcp","udp"]}])).unwrap();
    let mut session = SessionContext::new(
        "in",
        Destination::tcp(Address::Domain("example.test".into()), 80),
    );
    session.local = Some("127.0.0.1:1080".parse().unwrap());
    session.vless_route = 1234;
    session.attributes.insert("x-token".into(), "secret".into());
    assert_eq!(
        built.router.pick_outbound(&session).as_deref(),
        Some("blocked")
    );
    session.local = Some("127.0.0.1:1081".parse().unwrap());
    assert!(built.router.pick_outbound(&session).is_none());
    for rules in [
        serde_json::json!([{"inboundTag":"in"}]),
        serde_json::json!([{"outboundTag":"direct"}]),
        serde_json::json!([{"outboundTag":"direct","port":"invalid"}]),
        serde_json::json!([{"outboundTag":"direct","ip":["invalid"]}]),
        serde_json::json!([{"outboundTag":"direct","domain":["regexp:["]}]),
        serde_json::json!([{"balancerTag":"absent","inboundTag":"in"}]),
        serde_json::json!([{"outboundTag":"direct","ruleTag":"dup","inboundTag":"in"},{"outboundTag":"direct","ruleTag":"dup","inboundTag":"in"}]),
    ] {
        assert!(build(rules.clone()).is_err(), "{rules}");
    }
}
