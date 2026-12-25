use super::{Router, balancing};
use crate::{
    common::{
        errors::Result,
        net::{Address, Destination},
        protocol::SessionContext,
    },
    features::routing::{RouterFeature as _, SessionRouteContext},
    infra::conf::xray::ConfigLoader,
};
use std::{fs, path::PathBuf, sync::Arc};

struct Script(PathBuf);
impl Script {
    fn new(body: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "xray-router-{}.lua",
            crate::common::uuid::Uuid::new_v4()
        ));
        fs::write(&path, body).unwrap();
        Self(path)
    }
    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
    fn router(&self) -> Router {
        let mut router = Router::new(Vec::new(), None);
        router.set_script(&self.path(), None).unwrap();
        router
    }
    fn started(&self) -> Router {
        let router = self.router();
        router.start().unwrap();
        router
    }
}
impl Drop for Script {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn session(domain: &str) -> SessionContext {
    let mut session =
        SessionContext::new("in", Destination::tcp(Address::Domain(domain.into()), 443));
    session.source = Some("192.0.2.1:1234".parse().unwrap());
    session.local = Some("127.0.0.1:1080".parse().unwrap());
    session
}

fn pick(router: &Router, domain: &str) -> Result<(String, String)> {
    let owned = session(domain);
    let ctx = SessionRouteContext::new(&owned);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(router.pick_route_tagged(&ctx))
}

const MAIN: &str = r#"
local router = require('xray.router')
local dns = require('xray.dns')
local geo = require('xray.geodata')
local log = require('xray.log')
assert(router.NetworkTCP == 2 and router.NetworkUDP == 3)
assert(type(dns.Query) == 'function' and type(dns.Servers) == 'table')
assert(geo.BuildDomainMatcher ~= nil and log.Info ~= nil)
local count = 0
function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, route, skip)
    count = count + 1
    assert(inbound == 'in' and sport == 1234 and tport == 443 and lport == 1080)
    assert(domain == string.lower(domain), domain)
    assert(network == router.NetworkTCP)
    assert(#ctx:GetSourceIPs() == 1 and ctx:GetSourceIPs()[1]:String() == '192.0.2.1')
    assert(#ctx:GetLocalIPs() == 1)
    local attrs = ctx:GetAttributes()
    assert(attrs.missing == nil)
    assert(not pcall(function() attrs.x = 'y' end))
    if domain == 'nomatch.test' then return nil end
    if domain == 'empty.test' then return '', 'ignored' end
    if domain == 'error.test' then return nil, nil, 'route blocked' end
    if domain == 'raise.test' then error('execution failed') end
    if domain == 'invalid.test' then return 42 end
    if domain == 'count.test' then return 'out', tostring(count) end
    if domain == 'dns.test' then
        local ips, ttl, err = dns.Query('static.test', true, true, false)
        if err then return nil, nil, err end
        assert(#ips == 1 and ips[1]:String() == '192.0.2.42')
        return 'dns-out', tostring(ttl)
    end
    if domain == 'balancer.test' then
        local tag, err = router.PickOutbound('pool')
        if err then return nil, nil, err end
        return tag, 'via-balancer'
    end
    return 'out', 'main-rule'
end
"#;

#[test]
fn script_routes_with_arguments_and_context() {
    let router = Script::new(MAIN).started();
    assert_eq!(
        pick(&router, "Example.TEST").unwrap(),
        ("out".into(), "main-rule".into())
    );
    router.close().unwrap();
}

#[test]
fn no_match_and_errors() {
    let router = Script::new(MAIN).started();
    for domain in ["nomatch.test", "empty.test"] {
        let err = pick(&router, domain).unwrap_err();
        assert!(
            err.to_string()
                .contains("not enough information for making a decision"),
            "{domain}: {err}"
        );
        // Dispatcher mapping: no clue falls through to the default handler.
        assert_eq!(router.pick_outbound(&session(domain)), None);
    }
    let err = pick(&router, "error.test").unwrap_err();
    assert!(err.to_string().contains("route blocked"), "{err}");
    // Other script errors are terminal for the dispatcher.
    assert_eq!(
        router.pick_outbound(&session("error.test")).as_deref(),
        Some("")
    );
    let err = pick(&router, "invalid.test").unwrap_err();
    assert!(err.to_string().contains("outboundTag"), "{err}");
    router.close().unwrap();
}

#[test]
fn state_reused_after_result_error_discarded_after_execution_error() {
    let router = Script::new(MAIN).started();
    assert_eq!(pick(&router, "count.test").unwrap().1, "1");
    assert!(pick(&router, "invalid.test").is_err());
    // Result validation error preserves the state: count keeps rising.
    assert_eq!(pick(&router, "count.test").unwrap().1, "3");
    assert!(pick(&router, "raise.test").is_err());
    // Execution error discards the state: count restarts.
    assert_eq!(pick(&router, "count.test").unwrap().1, "1");
    router.close().unwrap();
}

#[test]
fn startup_errors_distinguish_prepare_and_initialize() {
    // Syntax error fails at compile (prepare) time, like Go's Init.
    let mut router = Router::new(Vec::new(), None);
    let err = router
        .set_script(&Script::new("function HandleRoute(").path(), None)
        .unwrap_err();
    assert!(
        err.to_string().contains("failed to prepare routing script"),
        "{err}"
    );
    // Missing file also fails at prepare time.
    let err = router
        .set_script("/nonexistent/xray-router.lua", None)
        .unwrap_err();
    assert!(
        err.to_string().contains("failed to prepare routing script"),
        "{err}"
    );
    // Missing HandleRoute fails when the pool initializes at start.
    let router = Script::new("local x = 1").router();
    let err = router.start().unwrap_err();
    assert!(
        err.to_string()
            .contains("failed to initialize routing script"),
        "{err}"
    );
    assert!(err.to_string().contains("must define HandleRoute"), "{err}");
    // Top-level execution error also fails initialization.
    let router = Script::new("error('init boom')\nfunction HandleRoute() end").router();
    let err = router.start().unwrap_err();
    assert!(
        err.to_string()
            .contains("failed to initialize routing script"),
        "{err}"
    );
}

#[test]
fn program_snapshot_survives_file_removal() {
    let script = Script::new(MAIN);
    let router = script.router();
    drop(script);
    router.start().unwrap();
    assert_eq!(pick(&router, "example.test").unwrap().0, "out");
    router.close().unwrap();
}

#[test]
fn balancer_pick_outbound_and_override() {
    let script = Script::new(MAIN);
    let mut router = Router::new(Vec::new(), None);
    router.add_balancer(
        "pool".to_string(),
        Arc::new(balancing::Balancer::with_candidates(
            "pool",
            vec!["out-".into()],
            vec!["out-a".into(), "out-b".into()],
            Arc::new(balancing::RoundRobinStrategy::new(None)),
            None,
        )),
    );
    router.set_script(&script.path(), None).unwrap();
    router.start().unwrap();
    let (tag, rule) = pick(&router, "balancer.test").unwrap();
    assert!(tag == "out-a" || tag == "out-b", "{tag}");
    assert_eq!(rule, "via-balancer");
    router.set_override_target("pool", "out-b").unwrap();
    assert_eq!(pick(&router, "balancer.test").unwrap().0, "out-b");
    router.close().unwrap();
}

#[test]
fn dns_query_through_client() {
    let script = Script::new(MAIN);
    let dns = crate::app::dns::DnsClient::from_protobuf(
        crate::infra::conf::dns::build(&serde_json::json!({
            "servers": [{"id": "primary", "address": "localhost"}],
            "hosts": {"static.test": "192.0.2.42"}
        }))
        .unwrap(),
    )
    .unwrap();
    let mut router = Router::new(Vec::new(), None);
    router
        .set_script(&script.path(), Some(Arc::new(dns)))
        .unwrap();
    router.start().unwrap();
    let (tag, _ttl) = pick(&router, "dns.test").unwrap();
    assert_eq!(tag, "dns-out");
    router.close().unwrap();
}

#[tokio::test]
async fn json_config_builds_starts_and_routes() {
    let script = Script::new(MAIN);
    let config = serde_json::json!({
        "dns": {"hosts": {"static.test": "192.0.2.42"}},
        "routing": {"script": script.path()},
        "outbounds": [{"tag": "out", "protocol": "freedom"}]
    });
    let instance =
        crate::core::Instance::new(ConfigLoader::load_from_json_value(config).unwrap()).unwrap();
    instance.start().await.unwrap();
    assert_eq!(
        instance
            .router
            .pick_outbound(&session("example.test"))
            .as_deref(),
        Some("out")
    );
    assert_eq!(
        instance
            .router
            .pick_outbound(&session("dns.test"))
            .as_deref(),
        Some("dns-out")
    );
    assert_eq!(
        instance.router.pick_outbound(&session("nomatch.test")),
        None
    );
    instance.close().unwrap();
}

#[test]
fn json_config_rejects_script_with_rules_or_domain_strategy() {
    let script = Script::new(MAIN);
    for routing in [
        serde_json::json!({"script": script.path(), "domainStrategy": "IPIfNonMatch"}),
        serde_json::json!({"script": script.path(), "rules": [{"outboundTag": "out"}]}),
    ] {
        let config = serde_json::json!({
            "routing": routing,
            "outbounds": [{"tag": "out", "protocol": "freedom"}]
        });
        let config = ConfigLoader::load_from_json_value(config).unwrap();
        assert!(crate::core::Instance::new(config).is_err());
    }
}

#[tokio::test]
#[ignore = "requires XRAY_ROUTER_SCRIPT_GO built in the official Go checkout"]
async fn independent_go_routing_script() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let exe = std::env::var("XRAY_ROUTER_SCRIPT_GO").unwrap();
    let script = Script::new(MAIN);
    let config = serde_json::json!({
        "log": {"loglevel": "none"},
        "dns": {"hosts": {"static.test": "192.0.2.42"}},
        "routing": {
            "script": script.path(),
            "balancers": [{"tag": "pool", "selector": ["out-a"],
                           "strategy": {"type": "roundRobin"}}]
        },
        "outbounds": [
            {"tag": "out", "protocol": "freedom"},
            {"tag": "out-a", "protocol": "freedom"},
            {"tag": "dns-out", "protocol": "freedom"}
        ]
    });
    let domains = [
        "count.test",
        "invalid.test",
        "count.test",
        "raise.test",
        "count.test",
        "Example.TEST",
        "nomatch.test",
        "empty.test",
        "error.test",
        "dns.test",
        "balancer.test",
    ];
    let requests: Vec<_> = domains
        .iter()
        .map(|domain| {
            serde_json::json!({
                "InboundTag": "in", "SourceIPs": ["192.0.2.1"], "SourcePort": 1234,
                "TargetPort": 443, "LocalIPs": ["127.0.0.1"], "LocalPort": 1080,
                "TargetDomain": domain, "Network": 2
            })
        })
        .collect();
    let mut go = Command::new(&exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    go.stdin
        .take()
        .unwrap()
        .write_all(
            serde_json::json!({"config": config, "requests": requests})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let output = go.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();

    let instance =
        crate::core::Instance::new(ConfigLoader::load_from_json_value(config).unwrap()).unwrap();
    instance.start().await.unwrap();
    let mut got = Vec::new();
    for domain in domains {
        let owned = session(domain);
        let ctx = SessionRouteContext::new(&owned);
        got.push(match instance.router.pick_route_tagged(&ctx).await {
            Ok((tag, rule)) => {
                // TTL rule tag for dns.test may differ; normalize it.
                let rule = if domain == "dns.test" {
                    "ttl".to_string()
                } else {
                    rule
                };
                serde_json::json!([tag, rule])
            }
            Err(err) => {
                let message = err.to_string();
                let category = [
                    "not enough information for making a decision",
                    "route blocked",
                    "execution failed",
                    "outboundTag",
                ]
                .into_iter()
                .find(|key| message.contains(key))
                .unwrap_or_else(|| panic!("{domain}: {message}"));
                if category.starts_with("not enough") {
                    serde_json::json!("no-clue")
                } else {
                    serde_json::json!(category)
                }
            }
        });
    }
    instance.close().unwrap();
    let expected: Vec<_> = expected
        .into_iter()
        .map(|value| {
            if value[0] == "dns-out" {
                serde_json::json!(["dns-out", "ttl"])
            } else {
                value
            }
        })
        .collect();
    assert_eq!(got, expected);
}
