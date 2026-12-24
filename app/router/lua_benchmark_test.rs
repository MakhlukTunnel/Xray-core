//! Mirrors Go `app/router/lua_benchmark_test.go` as correctness loops
//! (Rust has no bench harness in this suite): the fixed-return hook of
//! `BenchmarkLuaRouteHook`, and `BenchmarkLuaRoute`'s equivalent ordered
//! rules on the same session — native rules, the same rules as a Lua
//! hook, and full pick-route on both sides — for the scalar, ip, domain
//! and domain_32_last fixtures. Compilation and pool startup stay
//! outside the loops, as in Go.
use super::{
    Router,
    condition::{DomainMatcher, IpMatcher, Rule},
    lua::{RouteSnapshot, call_route, read_route_result, register},
};
use crate::{
    common::net::{Address, Destination, Network},
    common::protocol::SessionContext,
    features::routing::{RouterFeature as _, SessionRouteContext},
};
use mlua::Lua;
use std::sync::Arc;

fn benchmark_route_snapshot(target_domain: &str) -> RouteSnapshot {
    RouteSnapshot {
        inbound_tag: "in".into(),
        source_ips: vec!["127.0.0.1".parse().unwrap()],
        source_port: 1234,
        target_ips: if target_domain.is_empty() {
            vec!["127.0.0.1".parse().unwrap()]
        } else {
            Vec::new()
        },
        target_port: 443,
        local_ips: vec!["127.0.0.1".parse().unwrap()],
        local_port: 5678,
        target_domain: target_domain.into(),
        network_value: 2, // NetworkTCP
        protocol: "tls".into(),
        ..Default::default()
    }
}

fn benchmark_route_session(target_domain: &str) -> SessionContext {
    let destination = if target_domain.is_empty() {
        Destination::tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 443)
    } else {
        Destination::tcp(Address::Domain(target_domain.into()), 443)
    };
    let mut session = SessionContext::new("in", destination);
    session.source = Some("127.0.0.1:1234".parse().unwrap());
    session.local = Some("127.0.0.1:5678".parse().unwrap());
    session.sniffed_protocol = Some("tls".into());
    session
}

/// Go `benchmarkRouteState`: router and geodata modules registered,
/// then the script loaded.
fn benchmark_route_state(script: &str) -> Lua {
    let lua = Lua::new();
    let modules = lua.create_table().unwrap();
    register(&lua, &modules, Arc::new(|_| None)).unwrap();
    crate::common::geodata::lua::register(&lua, &modules).unwrap();
    let registry = modules.clone();
    lua.globals()
        .set(
            "require",
            lua.create_function(move |_, key: String| registry.get::<mlua::Table>(key.as_str()))
                .unwrap(),
        )
        .unwrap();
    lua.load(script).exec().unwrap();
    lua
}

/// Go `BenchmarkLuaRouteHook`: argument bridging and a fixed-return
/// hook, excluding rules, the state pool and route construction.
#[test]
fn benchmark_lua_route_hook() {
    let lua = benchmark_route_state(
        r#"
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)
    return "out", "rule"
end
"#,
    );
    let snapshot = benchmark_route_snapshot("");
    for _ in 0..100 {
        let values = call_route(&lua, &snapshot).unwrap();
        assert_eq!(
            read_route_result(values).unwrap(),
            ("out".to_string(), "rule".to_string())
        );
    }
}

struct Fixture {
    rules: Vec<Rule>,
    script: String,
    target_domain: String,
    want_tag: String,
    want_rule: String,
}

/// Go `benchmarkRouteFixture`.
fn benchmark_route_fixture(name: &str) -> Fixture {
    let prelude =
        "local router = require(\"xray.router\")\nlocal geodata = require(\"xray.geodata\")\n";
    let handler = |prelude: &str, body: &str| {
        format!(
            "{prelude}function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,\n    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)\n    {body}\nend\n"
        )
    };
    match name {
        "scalar" | "ip" => {
            let mut rule = Rule::new("out");
            rule.rule_tag = "rule".into();
            rule.inbound_tags = vec!["in".into()];
            rule.network = Some(Network::Tcp);
            let (prelude, body) = if name == "ip" {
                rule.ip_matchers = vec![IpMatcher::parse("127.0.0.0/8").unwrap()];
                (
                    format!("{prelude}local matcher = geodata.BuildIPMatcher(\"127.0.0.0/8\")\n"),
                    "if inboundTag == \"in\" and network == router.NetworkTCP and matcher:AnyMatch(ctx:GetTargetIPs()) then return \"out\", \"rule\" end",
                )
            } else {
                (
                    prelude.to_string(),
                    "if inboundTag == \"in\" and network == router.NetworkTCP then return \"out\", \"rule\" end",
                )
            };
            Fixture {
                rules: vec![rule],
                script: handler(&prelude, body),
                target_domain: String::new(),
                want_tag: "out".into(),
                want_rule: "rule".into(),
            }
        }
        "domain" | "domain_32_last" => {
            let count = if name == "domain_32_last" { 32 } else { 1 };
            let mut rules = Vec::new();
            let mut table = String::from("local rules = {\n");
            let mut target_domain = String::new();
            let (mut want_tag, mut want_rule) = (String::new(), String::new());
            for i in 0..count {
                let domain = format!("route-{i}.example.com");
                let (tag, rule_tag) = (format!("out-{i}"), format!("rule-{i}"));
                let mut rule = Rule::new(&tag);
                rule.rule_tag = rule_tag.clone();
                rule.domain_matchers = vec![DomainMatcher::parse(&format!("full:{domain}"))];
                rules.push(rule);
                table.push_str(&format!(
                    "{{geodata.BuildDomainMatcher(\"full:{domain}\"), \"{tag}\", \"{rule_tag}\"}},\n"
                ));
                if i == count - 1 {
                    target_domain = domain;
                    want_tag = tag;
                    want_rule = rule_tag;
                }
            }
            table.push_str("}\n");
            let body = "for i = 1, #rules do\n        local rule = rules[i]\n        if rule[1]:MatchAny(targetDomain) then return rule[2], rule[3] end\n    end";
            Fixture {
                rules,
                script: handler(&format!("{prelude}{table}"), body),
                target_domain,
                want_tag,
                want_rule,
            }
        }
        _ => unreachable!("unknown fixture {name}"),
    }
}

/// Go `BenchmarkLuaRoute`: for each fixture, `rules/native`,
/// `rules/lua`, `pick_route/native` and `pick_route/lua` must all
/// select the same outbound and rule tags on every iteration.
#[test]
fn benchmark_lua_route() {
    for name in ["scalar", "ip", "domain", "domain_32_last"] {
        let fixture = benchmark_route_fixture(name);
        let want = (fixture.want_tag.clone(), fixture.want_rule.clone());
        let session = benchmark_route_session(&fixture.target_domain);
        let snapshot = RouteSnapshot::from_context(&SessionRouteContext::new(session.clone()));
        let expected = benchmark_route_snapshot(&fixture.target_domain);
        assert_eq!(snapshot.inbound_tag, expected.inbound_tag, "{name}");
        assert_eq!(snapshot.target_ips, expected.target_ips, "{name}");
        assert_eq!(snapshot.target_domain, expected.target_domain, "{name}");
        assert_eq!(snapshot.network_value, expected.network_value, "{name}");

        let native = Router::new(fixture.rules, None);
        let lua = benchmark_route_state(&fixture.script);

        let path = std::env::temp_dir().join(format!(
            "xray-router-bench-{}.lua",
            crate::common::uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, &fixture.script).unwrap();
        let mut scripted = Router::new(Vec::new(), None);
        scripted.set_script(path.to_str().unwrap(), None).unwrap();
        scripted.start().unwrap();

        for _ in 0..50 {
            // rules/native and pick_route/native share the detailed
            // pick, which returns the rule tag Go's pickRouteInternal
            // and PickRoute both expose.
            let (tag, rule) = native.pick_outbound_detailed(&session).unwrap();
            assert_eq!((tag, rule.unwrap_or_default()), want, "{name} rules/native");

            // rules/lua
            let values = call_route(&lua, &snapshot).unwrap();
            assert_eq!(read_route_result(values).unwrap(), want, "{name} rules/lua");

            // pick_route/lua through the production script pool.
            let (tag, rule) = scripted.pick_outbound_detailed(&session).unwrap();
            assert_eq!(
                (tag, rule.unwrap_or_default()),
                want,
                "{name} pick_route/lua"
            );
        }
        scripted.close().unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
