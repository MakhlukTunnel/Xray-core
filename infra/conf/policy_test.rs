#[cfg(test)]
mod tests {
    use super::super::policy::PolicyConfig;

    #[test]
    fn test_policy_config_parsing() {
        let json = r#"{"levels": {"0": {"connIdle": 300}}}"#;
        let cfg: PolicyConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.levels.unwrap().contains_key(&0));
    }
}

#[test]
fn policy_json_preserves_zero_overrides_null_levels_and_buffer_conversion() {
    use super::policy::PolicyConfig;
    let config:PolicyConfig=serde_json::from_value(serde_json::json!({
        "levels":{"0":null,"7":{"connIdle":0,"handshake":3,"uplinkOnly":8,"downlinkOnly":9,"statsUserOnline":true,"bufferSize":-2},"8":{"bufferSize":0},"9":{"bufferSize":2097152}},
        "system":{"statsOutboundUplink":true}
    })).unwrap();
    let built = config.build().unwrap();
    assert!(!built.level.contains_key(&0));
    assert_eq!(built.level[&7].buffer.as_ref().unwrap().connection, -1);
    assert_eq!(built.level[&8].buffer.as_ref().unwrap().connection, 0);
    assert_eq!(
        built.level[&9].buffer.as_ref().unwrap().connection,
        i32::MIN
    );
    let manager = crate::app::policy::Instance::new(&built).unwrap();
    let level = manager.for_level(7);
    assert!(level.timeouts.connection_idle.is_zero());
    assert_eq!(level.timeouts.handshake.as_secs(), 3);
    assert_eq!(level.timeouts.uplink_only.as_secs(), 8);
    assert!(level.stats.user_online);
    assert_eq!(
        manager.for_level(99).timeouts.connection_idle.as_secs(),
        300
    );
    assert!(manager.for_system().stats.outbound_uplink);
}
