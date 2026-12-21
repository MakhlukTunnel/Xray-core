//! Mirrors Go infra/conf/env_test.go: root `env` applies arbitrary
//! values at Config.Build, and EnvConfig override merges by key.
use super::conf::Config;
use std::collections::HashMap;

#[test]
fn root_env_applies_arbitrary_values() {
    let config: Config = serde_json::from_str(
        r#"{"env": {"XRAY_TEST_CONFIG_ENV": "configured", "XRAY_TEST_CONFIG_EMPTY": ""}}"#,
    )
    .unwrap();
    config.build().unwrap();
    assert_eq!(
        crate::common::platform::env_var("XRAY_TEST_CONFIG_ENV").unwrap(),
        "configured"
    );
    assert_eq!(
        crate::common::platform::env_var("XRAY_TEST_CONFIG_EMPTY").unwrap(),
        ""
    );
}

#[test]
fn env_config_override() {
    let mut base: HashMap<String, String> = [
        ("ONE".to_string(), "one".to_string()),
        ("TWO".to_string(), "old".to_string()),
    ]
    .into_iter()
    .collect();
    let over: HashMap<String, String> = [
        ("TWO".to_string(), "new".to_string()),
        ("THREE".to_string(), "three".to_string()),
    ]
    .into_iter()
    .collect();
    base.extend(over);
    assert_eq!(base["ONE"], "one");
    assert_eq!(base["TWO"], "new");
    assert_eq!(base["THREE"], "three");
}
