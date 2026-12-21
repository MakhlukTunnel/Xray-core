#[cfg(test)]
mod tests {
    fn validator(
        cfg: TrojanServerConfig,
    ) -> crate::common::errors::Result<crate::proxy::trojan::PasswordValidator> {
        crate::proxy::trojan::PasswordValidator::from_config(&cfg.build()?)
    }
    use super::super::trojan::{TrojanOutboundConfig, TrojanServerConfig};

    #[test]
    fn trojan_clients_override_users_and_preserve_identity() {
        use crate::proxy::trojan::hash_password;
        let cfg: TrojanServerConfig = serde_json::from_str(
            r#"{
            "users":[{"password":"old"}],
            "clients":[{"password":"active", "email":"A@example.test", "level":255}]
        }"#,
        )
        .unwrap();
        let users = validator(cfg).unwrap();
        assert!(users.get(&hash_password("old")).is_none());
        let user = users.get(&hash_password("active")).unwrap();
        assert_eq!(user.email, "A@example.test");
        assert_eq!(user.level, 255);
        let cfg: TrojanServerConfig =
            serde_json::from_str(r#"{"users":[{"password":"old"}],"clients":[]}"#).unwrap();
        assert!(validator(cfg).unwrap().get(&hash_password("old")).is_none());
        let duplicate: TrojanServerConfig =
            serde_json::from_str(r#"{"users":[{"email":"User"},{"email":"user"}]}"#).unwrap();
        assert!(validator(duplicate).is_err());
    }

    #[test]
    fn trojan_flat_target_overrides_servers_and_has_byte_level() {
        let cfg: TrojanOutboundConfig = serde_json::from_str(
            r#"{
            "address":"localhost", "port":443, "password":"active", "level":7,
            "servers":[{"address":"other", "level":1}]
        }"#,
        )
        .unwrap();
        assert_eq!(cfg.into_target().unwrap().level, Some(7));
        assert!(serde_json::from_str::<TrojanOutboundConfig>(r#"{"level":256}"#).is_err());
        assert!(
            serde_json::from_str::<TrojanServerConfig>(r#"{"clients":[{"level":256}]}"#).is_err()
        );
    }

    #[test]
    fn test_trojan_server_config_parsing() {
        let json = r#"{
            "clients": [
                {
                    "password": "secret_trojan_password",
                    "email": "user@trojan.net",
                    "level": 0
                }
            ],
            "fallbacks": [
                {
                    "dest": 80
                }
            ]
        }"#;

        let cfg: TrojanServerConfig = serde_json::from_str(json).unwrap();
        let clients = cfg.clients.unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].password, "secret_trojan_password");
        assert_eq!(cfg.fallbacks.unwrap().len(), 1);
    }

    #[test]
    fn trojan_fallback_build_matches_primary_json_dest_and_validates_fields() {
        let config: TrojanServerConfig = serde_json::from_str(
            r#"{"fallbacks":[
            {"dest":8080},
            {"path":"/api","dest":"127.0.0.1:8081","xver":1},
            {"type":"udp","dest":"127.0.0.1:53"},
            {"dest":"/tmp/fallback.sock"},
            {"dest":"serve-ws-none"}
        ]}"#,
        )
        .unwrap();
        let built = config.build().unwrap();
        assert_eq!(built.fallbacks[0].r#type, "tcp");
        assert_eq!(built.fallbacks[0].dest, "localhost:8080");
        assert_eq!(built.fallbacks[1].r#type, "tcp");
        assert_eq!(built.fallbacks[1].xver, 1);
        assert_eq!(built.fallbacks[2].r#type, "udp");
        assert_eq!(built.fallbacks[3].r#type, "unix");
        assert_eq!(built.fallbacks[4].r#type, "serve");
        for invalid in [
            r#"{"fallbacks":[{"path":"api","dest":80}]}"#,
            r#"{"fallbacks":[{"dest":80,"xver":3}]}"#,
            r#"{"fallbacks":[{"dest":null}]}"#,
        ] {
            assert!(
                serde_json::from_str::<TrojanServerConfig>(invalid)
                    .unwrap()
                    .build()
                    .is_err()
            );
        }
    }

    #[test]
    fn test_trojan_outbound_config_parsing() {
        let json = r#"{
            "servers": [
                {
                    "address": "trojan.server.com",
                    "port": 443,
                    "password": "client_password"
                }
            ]
        }"#;

        let cfg: TrojanOutboundConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.servers.len(), 1);
        assert_eq!(cfg.servers[0].address, Some("trojan.server.com".into()));
        assert_eq!(cfg.servers[0].port, Some(443));
        assert_eq!(cfg.servers[0].password, Some("client_password".into()));
    }
}
