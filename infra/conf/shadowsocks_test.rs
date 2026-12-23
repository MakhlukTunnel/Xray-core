use super::shadowsocks::*;
use crate::proxy::shadowsocks::config_pb;
use prost::Message;

#[test]
fn test_shadowsocks_server_config_parsing() {
    // Exact input and expected message from upstream TestShadowsocksServerConfigParsing.
    let config: ShadowsocksServerConfig =
        serde_json::from_str(r#"{"method":"aes-256-GCM","password":"xray-password"}"#).unwrap();
    let built = config.build().unwrap();
    assert_eq!(built.network, vec![2]);
    assert_eq!(built.users.len(), 1);
    assert_eq!(built.users[0].level, 0);
    assert_eq!(built.users[0].email, "");
    let account = built.users[0].account.as_ref().unwrap();
    assert_eq!(account.type_name(), "xray.proxy.shadowsocks.Account");
    assert_eq!(
        config_pb::Account::decode(account.value.as_slice()).unwrap(),
        config_pb::Account {
            password: "xray-password".into(),
            cipher_type: 6,
            iv_check: false
        }
    );
}
#[test]
fn test_shadowsocks_outbound_config_parsing() {
    let config: ShadowsocksClientConfig = serde_json::from_str(r#"{"servers":[{"address":"127.0.0.1","port":8388,"method":"chacha20-ietf-poly1305","password":"outbound_password","level":5,"email":"u@x","uot":true}]}"#).unwrap();
    let server = config.build().unwrap().server.unwrap();
    assert_eq!(server.port, 8388);
    assert_eq!(server.user.as_ref().unwrap().email, "u@x");
    assert_eq!(server.user.as_ref().unwrap().level, 5);
    assert_eq!(
        server.address.unwrap().address,
        Some(crate::core::wire::common::net::ip_or_domain::Address::Ip(
            vec![127, 0, 0, 1]
        ))
    );
}
#[test]
fn server_user_presence_precedence_and_network_values_follow_go_builder() {
    for (raw, count) in [
        (serde_json::json!({"users":[]}), 0),
        (
            serde_json::json!({"users":[{"method":"aes-128-gcm","password":"p"}],"clients":[]}),
            0,
        ),
        (
            serde_json::json!({"method":"invalid","password":"ignored","clients":[{"method":"aes-128-gcm","password":"p","level":255,"email":"a"}]}),
            1,
        ),
    ] {
        let config: ShadowsocksServerConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(config.build().unwrap().users.len(), count);
    }
    for (network, expected) in [
        (serde_json::Value::Null, vec![2]),
        (serde_json::json!("tcp,udp"), vec![2, 3]),
        (
            serde_json::json!(["UDP", "unix", "invalid", " tcp"]),
            vec![3, 4, 0, 0],
        ),
        (serde_json::json!([]), vec![]),
        (serde_json::json!(""), vec![0]),
    ] {
        let config: ShadowsocksServerConfig =
            serde_json::from_value(serde_json::json!({"users":[],"network":network})).unwrap();
        assert_eq!(config.build().unwrap().network, expected);
    }
    assert!(
        serde_json::from_value::<ShadowsocksServerConfig>(serde_json::json!({"level":256}))
            .is_err()
    );
}
#[test]
fn outbound_flat_address_overrides_servers_and_multiple_endpoints_fail() {
    let config: ShadowsocksClientConfig = serde_json::from_value(serde_json::json!({
        "address":"example.com","port":1234,"method":"aes-128-gcm","password":"flat",
        "servers":[{},{}]
    }))
    .unwrap();
    assert_eq!(config.build().unwrap().server.unwrap().port, 1234);
    for raw in [
        serde_json::json!({}),
        serde_json::json!({"servers":[{},{}]}),
        serde_json::json!({"servers":[{"port":1234,"method":"aes-128-gcm","password":"p"}]}),
        serde_json::json!({"address":"host","port":0,"method":"aes-128-gcm","password":"p"}),
        serde_json::json!({"address":"host","port":1,"method":"unknown","password":"p"}),
        serde_json::json!({"address":"host","port":1,"method":"aes-128-gcm","password":""}),
    ] {
        assert!(
            serde_json::from_value::<ShadowsocksClientConfig>(raw)
                .unwrap()
                .build()
                .is_err()
        );
    }
}
#[test]
fn ss2022_methods_are_excluded_in_flat_server_and_user_configs() {
    for method in [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ] {
        for raw in [
            serde_json::json!({"method":method,"password":"p"}),
            serde_json::json!({"clients":[{"method":method,"password":"p"}]}),
        ] {
            assert!(matches!(
                serde_json::from_value::<ShadowsocksServerConfig>(raw)
                    .unwrap()
                    .build(),
                Err(crate::common::errors::Error::Unsupported(_))
            ));
        }
        let raw = serde_json::json!({"address":"host","port":1,"method":method,"password":"p"});
        assert!(matches!(
            serde_json::from_value::<ShadowsocksClientConfig>(raw)
                .unwrap()
                .build(),
            Err(crate::common::errors::Error::Unsupported(_))
        ));
    }
}

#[test]
fn root_builder_wires_regular_shadowsocks_and_rejects_excluded_methods() {
    let raw = serde_json::json!({
        "inbounds":[{"protocol":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","port":12345,
            "settings":{"clients":[{"method":"aes-128-gcm","password":"p","email":"a","level":3}]}}],
        "outbounds":[{"protocol":"shadowsocks","tag":"ss-out","settings":{
            "address":"127.0.0.1","port":12346,"method":"aes-256-gcm","password":"p"}}]
    });
    let built = serde_json::from_value::<crate::infra::conf::Config>(raw)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.inbounds.len(), 1);
    assert!(built.outbounds.contains_key("ss-out"));
    for settings in [
        serde_json::json!({"method":"2022-blake3-aes-128-gcm","password":"p"}),
        serde_json::json!({"clients":[{"method":"2022-blake3-aes-128-gcm","password":"p"}]}),
    ] {
        let config =
            serde_json::json!({"inbounds":[{"protocol":"shadowsocks","settings":settings}]});
        assert!(matches!(
            serde_json::from_value::<crate::infra::conf::Config>(config)
                .unwrap()
                .build(),
            Err(crate::common::errors::Error::Unsupported(_))
        ));
    }
    let config = serde_json::json!({"inbounds":[{"protocol":"shadowsocks","port":12345,"settings":{
        "method":"aes-128-gcm","password":"p","network":"tcp,udp"}}]});
    let built = serde_json::from_value::<crate::infra::conf::Config>(config)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.inbounds.len(), 1);
}

#[test]
fn json_builders_match_independent_go_protobuf_fixtures() {
    let fixtures: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../proxy/shadowsocks/testdata/xray_config.json"
    ))
    .unwrap();
    assert_eq!(fixtures.len(), 35);
    for row in fixtures {
        let expected_error = row["error"].as_bool().unwrap_or(false);
        if row["direction"] == "server" {
            let actual = serde_json::from_value::<ShadowsocksServerConfig>(row["input"].clone())
                .map_err(|e| e.to_string())
                .and_then(|v| v.build().map_err(|e| e.to_string()));
            if expected_error {
                assert!(actual.is_err(), "{}", row["input"]);
            } else {
                let wire =
                    crate::common::hex::decode(row["wire"].as_str().unwrap_or_default()).unwrap();
                assert_eq!(
                    actual.unwrap(),
                    config_pb::ServerConfig::decode(wire.as_slice()).unwrap(),
                    "{}",
                    row["input"]
                );
            }
        } else {
            let actual = serde_json::from_value::<ShadowsocksClientConfig>(row["input"].clone())
                .map_err(|e| e.to_string())
                .and_then(|v| v.build().map_err(|e| e.to_string()));
            if expected_error {
                assert!(actual.is_err(), "{}", row["input"]);
            } else {
                let wire =
                    crate::common::hex::decode(row["wire"].as_str().unwrap_or_default()).unwrap();
                assert_eq!(
                    actual.unwrap(),
                    config_pb::ClientConfig::decode(wire.as_slice()).unwrap(),
                    "{}",
                    row["input"]
                );
            }
        }
    }
}
