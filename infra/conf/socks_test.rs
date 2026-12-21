#[cfg(test)]
mod tests {
    use super::super::socks::{SocksClientConfig, SocksServerConfig};
    use crate::core::wire::proxy::socks::Account;
    use prost::Message;

    #[test]
    fn test_socks_config_parsing() {
        let json = r#"{"auth": "noauth", "udp": true}"#;
        let cfg: SocksServerConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.udp);
    }

    #[test]
    fn socks_outbound_build_matches_go_endpoint_and_user_rules() {
        for (raw, expected_user, expected_level, expected_email) in [
            (
                serde_json::json!({
                    "address":"proxy.example", "port":1080, "user":"flat", "pass":"pw",
                    "level":7, "email":"flat@example.test",
                    "servers":[{"address":"ignored.example","port":9}]
                }),
                "flat",
                7,
                "flat@example.test",
            ),
            (
                serde_json::json!({
                    "servers":[{"address":"proxy.example","port":1080,"users":[{
                        "user":"nested","pass":"pw","level":9,"email":"nested@example.test"
                    }]}]
                }),
                "nested",
                9,
                "nested@example.test",
            ),
        ] {
            let config: SocksClientConfig = serde_json::from_value(raw).unwrap();
            let built = config.build().unwrap();
            let endpoint = built.server.as_ref().unwrap();
            assert_eq!(endpoint.port, 1080);
            let user = endpoint.user.as_ref().unwrap();
            assert_eq!(user.email, expected_email);
            assert_eq!(user.level, expected_level);
            let account = user.account.as_ref().unwrap();
            assert_eq!(account.type_name(), "xray.proxy.socks.Account");
            let account = Account::decode(account.value.as_slice()).unwrap();
            assert_eq!(account.username, expected_user);
            assert_eq!(account.password, "pw");
        }
        let flat: SocksClientConfig = serde_json::from_value(serde_json::json!({
            "address":"127.0.0.1", "port":1080, "user":"flat", "pass":"pw",
            "servers":[{"address":"ignored.example","port":99}]
        }))
        .unwrap();
        assert_eq!(flat.build().unwrap().server.unwrap().port, 1080);
        let multiple: SocksClientConfig = serde_json::from_value(serde_json::json!({
            "servers":[{"address":"a","port":1},{"address":"b","port":2}]
        }))
        .unwrap();
        assert!(multiple.build().is_err());
        let multiple_users: SocksClientConfig = serde_json::from_value(serde_json::json!({
            "servers":[{"address":"a","port":1,"users":[{},{}]}]
        }))
        .unwrap();
        assert!(multiple_users.build().is_err());
        let no_user: SocksClientConfig = serde_json::from_value(serde_json::json!({
            "servers":[{"address":"a","port":1,"users":[{}]}]
        }))
        .unwrap();
        assert!(no_user.build().unwrap().server.unwrap().user.is_some());
        let unauthenticated: SocksClientConfig = serde_json::from_value(serde_json::json!({
            "address":"a","port":1,"pass":"ignored"
        }))
        .unwrap();
        assert!(
            unauthenticated
                .build()
                .unwrap()
                .server
                .unwrap()
                .user
                .is_none()
        );
    }
}
