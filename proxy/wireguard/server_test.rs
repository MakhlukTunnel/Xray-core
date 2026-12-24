#[cfg(test)]
mod tests {
    use super::super::config::{WireGuardConfig, WireGuardPeer};
    use super::super::wireguard::DEFAULT_MTU;

    #[test]
    fn test_wireguard_config_construction() {
        let peer = WireGuardPeer {
            public_key: [3; 32],
            endpoint: "1.2.3.4:51820".into(),
            keep_alive: 25,
            ..Default::default()
        };
        let cfg = WireGuardConfig {
            secret_key: [4; 32],
            address: vec!["10.0.0.2".parse().unwrap()],
            peers: vec![peer],
            mtu: DEFAULT_MTU as i32,
            ..Default::default()
        };
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.mtu, 1420);
    }
}
