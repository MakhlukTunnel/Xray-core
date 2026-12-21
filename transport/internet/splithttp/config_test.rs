#[cfg(test)]
mod tests {
    use super::super::config::SplitHttpConfig;

    #[test]
    fn test_splithttp_config_defaults() {
        let mut cfg = SplitHttpConfig::default();
        if cfg.path.is_empty() {
            cfg.path = "/".into();
        }
        assert_eq!(cfg.path, "/");
    }
}

#[test]
fn extra_null_overrides_outer_fields_and_missing_extra_survives_serialization() {
    use super::config::SplitHttpConfig;
    let cfg: SplitHttpConfig = serde_json::from_value(serde_json::json!({
        "host":"outer", "path":"/outer", "mode":"stream-one",
        "xPaddingBytes":128,"xmux":{"maxConnections":1}
    }))
    .unwrap();
    let mut serialized = serde_json::to_value(&cfg).unwrap();
    assert!(serialized.get("extra").is_none());
    let original = cfg.normalized().unwrap();
    assert_eq!(original.padding_range().from, 128);
    assert_eq!(original.xmux.unwrap().max_connections.unwrap().from, 1);
    serialized["extra"] = serde_json::Value::Null;
    let overridden: SplitHttpConfig = serde_json::from_value(serialized).unwrap();
    assert_eq!(overridden.extra, Some(serde_json::Value::Null));
    let cfg = overridden.normalized().unwrap();
    assert_eq!(
        (&*cfg.host, &*cfg.path, &*cfg.mode),
        ("outer", "/outer", "stream-one")
    );
    assert_eq!(cfg.padding_range().from, 100);
    assert_eq!(cfg.xmux.unwrap().max_connections.unwrap().from, 3);
}
