use super::config::{DEFAULT_PATH, KeepAlive, MasqueSettings};
use super::config_pb::Config;
use prost::Message;
use std::collections::HashMap;

fn settings(json: serde_json::Value) -> MasqueSettings {
    serde_json::from_value(json).unwrap()
}

#[test]
fn test_masque_settings_defaults() {
    let config = settings(serde_json::json!({})).build().unwrap();
    assert_eq!(config.path, DEFAULT_PATH);
    assert_eq!(config.host, "");
    let xmux = config.xmux.unwrap();
    assert_eq!(xmux.max_connections.as_ref().unwrap().from, 1);
    assert_eq!(xmux.max_connections.as_ref().unwrap().to, 1);
    assert_eq!(xmux.h_max_reusable_secs.as_ref().unwrap().from, 1800);
    assert_eq!(xmux.h_max_reusable_secs.as_ref().unwrap().to, 3000);
    assert_eq!(Config::default_config().path, DEFAULT_PATH);
}

#[test]
fn test_masque_settings_path_and_auth() {
    let config = settings(serde_json::json!({
        "host": "proxy.example:8443",
        "path": "/masque/{target}/{ipproto}/",
        "user": "alice",
        "pass": "secret",
        "headers": {"X-Test": "1"}
    }))
    .build()
    .unwrap();
    assert_eq!(config.host, "proxy.example:8443");
    assert_eq!(config.path, "/masque/*/*/");
    assert_eq!(config.headers["X-Test"], "1");
    // Basic alice:secret
    assert_eq!(config.headers["Authorization"], "Basic YWxpY2U6c2VjcmV0");

    let config = settings(serde_json::json!({"path": "/masque{?target,ipproto}"}))
        .build()
        .unwrap();
    assert_eq!(config.path, "/masque?target=*&ipproto=*");
}

#[test]
fn test_masque_settings_invalid() {
    for (json, expected) in [
        (serde_json::json!({"path": "masque"}), "invalid \"path\""),
        (serde_json::json!({"path": "/{foo}"}), "invalid \"path\""),
        (
            serde_json::json!({"host": "exa mple.com"}),
            "invalid \"host\"",
        ),
        (
            serde_json::json!({"host": "example.com/path"}),
            "invalid \"host\"",
        ),
        (
            serde_json::json!({"headers": {"Host": "x"}}),
            "can't contain \"Host\"",
        ),
        (
            serde_json::json!({"headers": {"Capsule-Protocol": "?1"}}),
            "can't contain",
        ),
        (
            serde_json::json!({"user": "a", "headers": {"Authorization": "Basic x"}}),
            "when \"user\" or \"pass\" is set",
        ),
        (serde_json::json!({"user": "a:b"}), "invalid \"user\""),
        (
            serde_json::json!({"headers": {"Bad Header": "x"}}),
            "invalid header in \"headers\"",
        ),
        (
            serde_json::json!({"xmux": {"maxConnections": 2, "maxConcurrency": 2}}),
            "maxConnections cannot be specified together with maxConcurrency",
        ),
        (
            serde_json::json!({"user": "a", "warp": {"privateKey": "", "publicKey": "", "address": []}}),
            "can't be used with \"warp\"",
        ),
    ] {
        let err = settings(json).build().unwrap_err();
        assert!(err.to_string().contains(expected), "{expected}: {err}");
    }
}

const WARP_PRIVATE_KEY_PKCS8: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkHPXSf0zlByV/daLxwlk02v7A+A/kRczKX7vRSAuGp2hRANCAATq8LxvNI3uw017ZpK2O3OoECw6C3gAEOBAO1XmnEuA7OSTsXIOr/NDni7n88Jn5CPhV8p0uacR9Prd+hcFh7/d";
const WARP_PRIVATE_KEY_SEC1: &str = "MHcCAQEEIJBz10n9M5Qclf3Wi8cJZNNr+wPgP5EXMyl+70UgLhqdoAoGCCqGSM49AwEHoUQDQgAE6vC8bzSN7sNNe2aStjtzqBAsOgt4ABDgQDtV5pxLgOzkk7FyDq/zQ54u5/PCZ+Qj4VfKdLmnEfT63foXBYe/3Q==";
const WARP_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6vC8bzSN7sNNe2aStjtzqBAsOgt4ABDgQDtV5pxLgOzkk7FyDq/zQ54u5/PCZ+Qj4VfKdLmnEfT63foXBYe/3Q==";

#[test]
fn test_masque_settings_warp() {
    let config = settings(serde_json::json!({
        "warp": {
            "privateKey": WARP_PRIVATE_KEY_PKCS8,
            "publicKey": WARP_PUBLIC_KEY,
            "address": ["172.16.0.2/32", "2606:4700:110::2"]
        }
    }))
    .build()
    .unwrap();
    assert_eq!(config.host, "cloudflareaccess.com");
    assert_eq!(config.path, "/");
    let warp = config.warp.unwrap();
    assert_eq!(warp.address, ["172.16.0.2/32", "2606:4700:110::2/128"]);
    assert!(!warp.private_key.is_empty());
    assert!(!warp.public_key.is_empty());

    // SEC 1 private keys are re-marshaled as PKCS#8, like Go.
    let config = settings(serde_json::json!({
        "warp": {
            "privateKey": WARP_PRIVATE_KEY_SEC1,
            "publicKey": WARP_PUBLIC_KEY,
            "address": ["172.16.0.2"]
        }
    }))
    .build()
    .unwrap();
    let warp = config.warp.unwrap();
    assert_eq!(warp.address, ["172.16.0.2/32"]);
    // PKCS#8 of the same key starts with the same header as the input.
    assert_eq!(
        &warp.private_key[..8],
        &[0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13]
    );
}

#[test]
fn test_masque_settings_warp_invalid() {
    for (json, expected) in [
        (
            serde_json::json!({"warp": {"privateKey": "!!!", "publicKey": WARP_PUBLIC_KEY, "address": ["172.16.0.2"]}}),
            "invalid \"privateKey\" in \"warp\"",
        ),
        (
            serde_json::json!({"warp": {"privateKey": WARP_PRIVATE_KEY_PKCS8, "publicKey": "AAAA", "address": ["172.16.0.2"]}}),
            "invalid \"publicKey\" in \"warp\"",
        ),
        (
            serde_json::json!({"warp": {"privateKey": WARP_PRIVATE_KEY_PKCS8, "publicKey": WARP_PUBLIC_KEY, "address": []}}),
            "\"address\" in \"warp\" is not set",
        ),
        (
            serde_json::json!({"warp": {"privateKey": WARP_PRIVATE_KEY_PKCS8, "publicKey": WARP_PUBLIC_KEY, "address": ["bogus"]}}),
            "invalid \"address\" in \"warp\": bogus",
        ),
        (
            serde_json::json!({"warp": {"privateKey": WARP_PRIVATE_KEY_PKCS8, "publicKey": WARP_PUBLIC_KEY, "address": ["172.16.0.2", "172.16.0.3"]}}),
            "at most one IPv4 and one IPv6",
        ),
    ] {
        let err = settings(json).build().unwrap_err();
        assert!(err.to_string().contains(expected), "{expected}: {err}");
    }
}

#[test]
fn test_masque_config_proto_roundtrip() {
    let mut headers = HashMap::new();
    headers.insert("X-Test".to_string(), "1".to_string());
    let config = Config {
        host: "proxy.example".into(),
        path: DEFAULT_PATH.into(),
        headers,
        warp: None,
        xmux: None,
    };
    let decoded = Config::decode(config.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, config);
    assert_eq!(config.keep_alive_period(), KeepAlive::Default);
}

#[test]
#[ignore = "needs the independent Go peer (XRAY_MASQUE_GO)"]
fn independent_go_masque_config() {
    let driver = std::env::var("XRAY_MASQUE_GO").expect("XRAY_MASQUE_GO");
    let output = std::process::Command::new(driver)
        .env("WARP_PRIVATE_KEY", WARP_PRIVATE_KEY_PKCS8)
        .env("WARP_PUBLIC_KEY", WARP_PUBLIC_KEY)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let cases: Vec<(&str, serde_json::Value)> = vec![
        ("defaults", serde_json::json!({})),
        (
            "auth",
            serde_json::json!({"host":"proxy.example:8443","path":"/masque/{target}/{ipproto}/","user":"alice","pass":"secret","headers":{"X-Test":"1"}}),
        ),
        (
            "template",
            serde_json::json!({"path":"/masque{?target,ipproto}"}),
        ),
        (
            "warp",
            serde_json::json!({"warp":{"privateKey":WARP_PRIVATE_KEY_PKCS8,"publicKey":WARP_PUBLIC_KEY,"address":["172.16.0.2/32","2606:4700:110::2"]}}),
        ),
        ("badpath", serde_json::json!({"path":"/{foo}"})),
        ("badhost", serde_json::json!({"host":"exa mple.com"})),
        ("badheader", serde_json::json!({"headers":{"Host":"x"}})),
        (
            "badxmux",
            serde_json::json!({"xmux":{"maxConnections":2,"maxConcurrency":2}}),
        ),
    ];
    for (name, json) in cases {
        let line = stdout
            .lines()
            .find(|line| line.starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("missing case {name} in:\n{stdout}"));
        match settings(json).build() {
            Ok(config) => {
                let hex: String = config
                    .encode_to_vec()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                assert_eq!(line, format!("{name} OK {hex}"), "case {name}");
            }
            Err(err) => {
                let message = err
                    .to_string()
                    .strip_prefix("Configuration error: ")
                    .unwrap()
                    .to_string();
                assert_eq!(
                    line,
                    format!("{name} ERROR infra/conf: {message}"),
                    "case {name}"
                );
            }
        }
    }
    assert!(stdout.contains("proxy OK-case OK"));
    assert!(stdout.contains("proxy GET ERROR 405 expected CONNECT request, got GET"));
    assert!(
        stdout.contains("route prefixes [192.0.2.1/32 192.0.2.2/31 192.0.2.4/31 192.0.2.6/32]")
    );
}
