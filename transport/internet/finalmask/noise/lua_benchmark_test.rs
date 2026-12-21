//! Mirrors Go lua_benchmark_test.go scenarios as a correctness loop
//! (Rust has no bench harness in this suite): hook, Add, AddRandom
//! and static packet building, each producing the expected count.
use super::config_pb::{Config, Item};
use super::conn_test::FakePacketConn;
use super::script::new_script_engine;
use std::sync::Arc;

fn benchmark_packets(script: &str, want: usize) {
    let path = super::script_test::write_script(script);
    let engine = new_script_engine(path.to_str().unwrap()).unwrap();
    let mut buf = Vec::new();
    for _ in 0..100 {
        let packets = engine.packets("192.0.2.1:443", buf).unwrap();
        assert_eq!(packets.len(), want);
        buf = packets;
    }
}

#[test]
fn benchmark_lua_noise_hook() {
    benchmark_packets("function HandleNoise(plan, address) end", 0);
}

#[test]
fn benchmark_lua_noise_packets() {
    benchmark_packets(
        r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(noise.Random(64))
    plan:Add(noise.Random(64), 0)
end
"#,
        2,
    );
    benchmark_packets(
        r#"
function HandleNoise(plan, address)
    plan:AddRandom(64)
    plan:AddRandom(64, 0)
end
"#,
        2,
    );

    // Static items, like the Go "static" benchmark.
    let raw = Arc::new(FakePacketConn::default());
    let conn = super::conn::new_conn_client_with_sink(
        Arc::new(Config {
            items: vec![
                Item {
                    rand_min: 64,
                    rand_max: 64,
                    rand_range_max: 255,
                    ..Default::default()
                },
                Item {
                    rand_min: 64,
                    rand_max: 64,
                    rand_range_max: 255,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        raw,
    )
    .unwrap();
    for _ in 0..100 {
        for item in &conn.config_items() {
            assert_eq!(conn.build_packet(item).len(), 64);
        }
    }
}
