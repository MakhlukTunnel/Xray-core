//! Mirrors Go `app/dns/lua_benchmark_test.go` as correctness loops (Rust
//! has no bench harness in this suite): the scalar hook bridging of
//! `BenchmarkLuaDNSHook`, and the native / direct-Lua / script-engine
//! query paths of `BenchmarkLuaDNSQuery` against the same preselected,
//! in-memory upstream. Go's fake upstream answers `127.0.0.1` with TTL
//! 60 for any domain; the Rust preselected upstream is the localhost
//! nameserver answering the IP literal in memory, with the local
//! resolver's default TTL. Neither measures server selection or network
//! latency.
use super::{DnsClient, lua};
use crate::{
    common::lua::pool::Context,
    features::{dns::IPOption, feature::Feature as _},
    infra::conf::dns::build,
};
use mlua::{Function, Lua, MultiValue, Value};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

const SCRIPT: &str = r#"
local server = require("xray.dns").Servers[1]
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    return server:Query(domain, ipv4, ipv6, fake)
end
"#;

fn option() -> IPOption {
    IPOption {
        ipv4_enable: true,
        ipv6_enable: false,
        fake_enable: false,
    }
}

fn client(script: Option<&std::path::Path>) -> DnsClient {
    let mut config = serde_json::json!({
        "servers": [{"id": "primary", "address": "localhost"}],
    });
    if let Some(path) = script {
        config["script"] = serde_json::json!(path);
    }
    DnsClient::from_protobuf(build(&config).unwrap()).unwrap()
}

/// Go `BenchmarkLuaDNSHook`: scalar argument bridging and a fixed
/// return, excluding upstream queries and result decoding.
#[test]
fn benchmark_lua_dns_hook() {
    let lua = Lua::new();
    lua.load(
        r#"
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    return true
end
"#,
    )
    .exec()
    .unwrap();
    let handler = lua::handler(&lua).unwrap();
    for _ in 0..100 {
        let values: MultiValue = handler.call(("example.com", true, false, false)).unwrap();
        assert_eq!(values.front(), Some(&Value::Boolean(true)));
    }
}

/// Go `BenchmarkLuaDNSQuery`: `client_query/native` is the client
/// querying the preselected upstream, `client_query/lua` is the same
/// query through a preloaded `server:Query` hook, and
/// `script_query/lua` additionally goes through the production script
/// pool. Every iteration must return the upstream's answer.
#[tokio::test]
async fn benchmark_lua_dns_query() {
    let want_ip: IpAddr = "127.0.0.1".parse().unwrap();
    // Localhost upstream TTL for an in-memory IP-literal answer.
    let want_ttl = 300;
    let check = |(ips, ttl): (Vec<IpAddr>, u32)| {
        assert_eq!(ips, [want_ip]);
        assert_eq!(ttl, want_ttl);
    };

    // client_query/native
    let native = client(None);
    for _ in 0..50 {
        check(
            native
                .lookup_ip_with_option("127.0.0.1", option())
                .await
                .unwrap(),
        );
    }

    // script_query/lua
    let path = std::env::temp_dir().join(format!(
        "xray-dns-bench-{}.lua",
        crate::common::uuid::Uuid::new_v4()
    ));
    std::fs::write(&path, SCRIPT).unwrap();
    let scripted = client(Some(&path));
    scripted.start().unwrap();
    for _ in 0..50 {
        check(
            scripted
                .lookup_ip_with_option("127.0.0.1", option())
                .await
                .unwrap(),
        );
    }
    scripted.shutdown();

    // client_query/lua: a preloaded state, no pool. It runs on a
    // blocking thread like the script pool states, so `server:Query`
    // can block on the upstream query.
    let (servers, strategy) = scripted.lua_servers();
    let answers = tokio::task::spawn_blocking(move || {
        let lua = Lua::new();
        let modules = lua.create_table().unwrap();
        lua::register(&lua, &modules, &servers, strategy).unwrap();
        let registry = modules.clone();
        lua.globals()
            .set(
                "require",
                lua.create_function(move |_, key: String| {
                    registry.get::<mlua::Table>(key.as_str())
                })
                .unwrap(),
            )
            .unwrap();
        lua.load(SCRIPT).exec().unwrap();
        Context {
            cancel: tokio_util::sync::CancellationToken::new(),
            deadline: Instant::now() + Duration::from_secs(60),
        }
        .install(&lua)
        .unwrap();
        let handler: Function = lua::handler(&lua).unwrap();
        (0..50)
            .map(|_| {
                let values: (Value, Value, Value) =
                    handler.call(("127.0.0.1", true, false, false)).unwrap();
                lua::read_query_result(values).unwrap()
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    for answer in answers {
        check(answer);
    }
    let _ = std::fs::remove_file(&path);
}
