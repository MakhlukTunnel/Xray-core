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
fn ss2022_methods_build_in_flat_server_and_user_configs() {
    // 16-byte and 32-byte base64 keys.
    let key16 = "AAAAAAAAAAAAAAAAAAAAAA==";
    let key32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    for (method, key) in [
        ("2022-blake3-aes-128-gcm", key16),
        ("2022-blake3-aes-256-gcm", key32),
        ("2022-blake3-chacha20-poly1305", key32),
    ] {
        let single: ShadowsocksServerConfig =
            serde_json::from_value(serde_json::json!({"method":method,"password":key})).unwrap();
        assert!(single.is_2022());
        single.build_2022().unwrap();
        if method != "2022-blake3-chacha20-poly1305" {
            let multi: ShadowsocksServerConfig = serde_json::from_value(serde_json::json!({
                "method":method,"password":key,
                "clients":[{"password":key,"email":"u@example.test"}]
            }))
            .unwrap();
            assert_eq!(multi.build_2022().unwrap().users.len(), 1);
        }
        // Bad key length is a config error, not Unsupported.
        let bad: ShadowsocksServerConfig =
            serde_json::from_value(serde_json::json!({"method":method,"password":"p"})).unwrap();
        assert!(bad.build_2022().is_err());
    }
}

#[test]
fn root_builder_wires_shadowsocks_and_ss2022() {
    let key16 = "AAAAAAAAAAAAAAAAAAAAAA==";
    let raw = serde_json::json!({
        "inbounds":[
            {"protocol":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","port":12345,
                "settings":{"clients":[{"method":"aes-128-gcm","password":"p","email":"a","level":3}]}},
            {"protocol":"shadowsocks","tag":"ss2022-in","listen":"127.0.0.1","port":12347,
                "settings":{"method":"2022-blake3-aes-128-gcm","password":key16,"network":"tcp,udp"}}
        ],
        "outbounds":[
            {"protocol":"shadowsocks","tag":"ss-out","settings":{
                "address":"127.0.0.1","port":12346,"method":"aes-256-gcm","password":"p"}},
            {"protocol":"shadowsocks","tag":"ss2022-out","settings":{
                "address":"127.0.0.1","port":12347,"method":"2022-blake3-aes-128-gcm","password":key16}}
        ]
    });
    let built = serde_json::from_value::<crate::infra::conf::Config>(raw)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.inbounds.len(), 2);
    assert!(built.outbounds.contains_key("ss-out"));
    assert!(built.outbounds.contains_key("ss2022-out"));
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
