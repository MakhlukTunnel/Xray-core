//! Mirrors Go `infra/conf/masque_test.go` build cases and errors.

use super::masque::{MasqueClientConfig, MasqueServerConfig};

fn client(json: serde_json::Value) -> MasqueClientConfig {
    serde_json::from_value(json).unwrap()
}
fn server(json: serde_json::Value) -> MasqueServerConfig {
    serde_json::from_value(json).unwrap()
}

#[test]
fn client_build_and_errors() {
    let config = client(serde_json::json!({
        "address": "example.com", "port": 443,
        "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"]
    }))
    .build()
    .unwrap();
    assert_eq!(config.server.as_ref().unwrap().port, 443);
    assert_eq!(config.remote_dns.len(), 2);

    for (json, want) in [
        (serde_json::json!({"port": 443}), "\"address\" is not set"),
        (
            serde_json::json!({"address": "example.com"}),
            "\"port\" is not set",
        ),
        (
            serde_json::json!({"address": "example.com", "port": 443, "remoteDNS": ["nope"]}),
            "invalid \"remoteDNS\" nope",
        ),
    ] {
        let err = client(json).build().unwrap_err().to_string();
        assert!(err.contains(want), "{err} !~ {want}");
    }
}

#[test]
fn server_build_clients_alias_and_colon_pass() {
    let config = server(serde_json::json!({
        "users": [{"email": "old@example.com", "pass": "x"}],
        "clients": [{"email": "a@example.com", "pass": "p:ss", "level": 2}],
        "address": ["10.14.0.1/24", "fd14::1/64"],
        "mtu": 1400
    }))
    .build()
    .unwrap();
    assert_eq!(config.users.len(), 1);
    assert_eq!(config.users[0].email, "a@example.com");
    assert_eq!(config.users[0].level, 2);
    assert_eq!(config.mtu, 1400);
    assert_eq!(config.address.len(), 2);
}

#[test]
fn server_errors() {
    for (json, want) in [
        (
            serde_json::json!({"users": [{"pass": "x"}], "address": ["10.0.0.1/24"]}),
            "\"email\" is empty",
        ),
        (
            serde_json::json!({"users": [{"email": "a:b", "pass": "x"}], "address": ["10.0.0.1/24"]}),
            "invalid \"email\" a:b",
        ),
        (
            serde_json::json!({"users": [{"email": "a@example.com"}], "address": ["10.0.0.1/24"]}),
            "\"pass\" of a@example.com is empty",
        ),
        (
            serde_json::json!({"users": [
                {"email": "A@example.com", "pass": "x"},
                {"email": "a@example.com", "pass": "y"}], "address": ["10.0.0.1/24"]}),
            "duplicate \"email\" a@example.com",
        ),
        (serde_json::json!({"users": []}), "\"address\" is not set"),
        (
            serde_json::json!({"address": ["10.0.0.1"]}),
            "invalid \"address\" 10.0.0.1",
        ),
        (
            serde_json::json!({"address": ["10.0.0.1/24", "10.1.0.1/24"]}),
            "at most one IPv4 and one IPv6",
        ),
        (
            serde_json::json!({"address": ["10.0.0.1/24"], "mtu": 1000}),
            "\"mtu\" must be between 1280 and 65535",
        ),
        (
            serde_json::json!({"address": ["10.0.0.1/24"], "mtu": 70000}),
            "\"mtu\" must be between 1280 and 65535",
        ),
    ] {
        let err = server(json).build().unwrap_err().to_string();
        assert!(err.contains(want), "{err} !~ {want}");
    }
}
