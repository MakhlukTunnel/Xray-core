#[cfg(test)]
mod tests {
    use super::super::config::LoopbackConfig;

    #[test]
    fn test_loopback_config() {
        let cfg: LoopbackConfig = serde_json::from_value(serde_json::json!({
            "inboundTag": "in-1",
            "sniffing": {"enabled": true, "destOverride": ["tls"], "routeOnly": true}
        }))
        .unwrap();
        assert_eq!(cfg.inbound_tag, "in-1");
        assert_eq!(cfg.sniffing.unwrap()["routeOnly"], true);
    }
}
