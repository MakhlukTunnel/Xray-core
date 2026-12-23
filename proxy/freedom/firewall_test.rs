use super::firewall::*;
use crate::{common::net::Address, core::wire::proxy::freedom::Config};
use prost::Message;

#[test]
fn firewall_json_wire_and_selection_match_primary_go() {
    let data: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/freedom-firewall/testdata/xray_firewall.json"
    ))
    .unwrap();
    let queries: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/freedom-firewall/testdata/queries.json"
    ))
    .unwrap();
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testing/interop/freedom-firewall/testdata");
    for (i, row) in data.as_array().unwrap().iter().enumerate() {
        let rules = serde_json::from_value::<crate::infra::conf::freedom::FreedomConfig>(
            row["input"].clone(),
        )
        .map_err(|e| e.to_string())
        .and_then(|config| {
            config
                .build_firewall(Some(&assets))
                .map_err(|e| e.to_string())
        });
        assert_eq!(
            rules.is_err(),
            row["error"].as_bool().unwrap(),
            "config {i}: {:?}",
            rules.as_ref().err()
        );
        let Ok(rules) = rules else { continue };
        let config = Config {
            firewall: rules,
            ..Default::default()
        };
        assert_eq!(
            crate::common::hex::encode(config.encode_to_vec()),
            row["wire"].as_str().unwrap(),
            "wire config {i}"
        );
        let engine: Vec<_> = config
            .firewall
            .iter()
            .map(|r| Firewall::build(r, Some(&assets)).unwrap())
            .collect();
        let replies: Vec<_> = engine
            .iter()
            .map(|r| crate::common::hex::encode(&r.reply))
            .collect();
        let expected_replies = row["replies"].as_array().cloned().unwrap_or_default();
        assert_eq!(
            serde_json::json!(replies),
            serde_json::json!(expected_replies),
            "reply config {i}"
        );
        let delays: Vec<_> = engine.iter().map(Firewall::delay_bounds).collect();
        let expected_delays = row["delays"].as_array().cloned().unwrap_or_default();
        assert_eq!(
            serde_json::json!(delays),
            serde_json::json!(expected_delays),
            "delay config {i}"
        );
        for (j, query) in queries.as_array().unwrap().iter().enumerate() {
            let address: Address = query["address"].as_str().unwrap().parse().unwrap();
            let matched = match_rule(
                &engine,
                query["network"].as_i64().unwrap() as i32,
                &address,
                query["port"].as_u64().unwrap() as u16,
            );
            let name = query["name"].as_str().unwrap();
            let result = matched
                .map(|r| {
                    engine
                        .iter()
                        .position(|candidate| std::ptr::eq(candidate, r))
                        .unwrap() as i64
                })
                .unwrap_or_else(|| {
                    if default_blocks(
                        default_rule(if name == "<nil>" { None } else { Some(name) }),
                        &address,
                    ) {
                        -2
                    } else {
                        -1
                    }
                });
            assert_eq!(
                result,
                row["decisions"][j].as_i64().unwrap(),
                "config {i}, query {j}: {query}"
            );
            let block = blocking_rule(
                &engine,
                default_rule(if name == "<nil>" { None } else { Some(name) }),
                query["network"].as_i64().unwrap() as i32,
                &address,
                query["port"].as_u64().unwrap() as u16,
            );
            let expected_block =
                result == -2 || (result >= 0 && engine[result as usize].action == 1);
            assert_eq!(
                block.is_some(),
                expected_block,
                "runtime rule config {i}, query {j}"
            );
        }
    }
}
