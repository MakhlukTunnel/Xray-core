#[cfg(test)]
mod tests {
    use super::super::http::{HttpClientConfig, HttpServerConfig};
    use prost::Message;

    #[test]
    fn test_http_config_parsing() {
        let json = r#"{"allow_transparent": true}"#;
        let cfg: HttpServerConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.allow_transparent);
    }

    #[test]
    fn http_server_accounts_match_go_json_shape_and_precedence() {
        let accounts: HttpServerConfig = serde_json::from_value(serde_json::json!({
            "accounts": [{"user": "account-user", "pass": "account-pass"}],
            "users": [{"user": "user-user", "pass": "user-pass"}],
            "allowTransparent": true,
            "userLevel": 9
        }))
        .unwrap();
        let built = accounts.build_accounts();
        assert_eq!(
            built.get("account-user").map(String::as_str),
            Some("account-pass")
        );
        assert!(!built.contains_key("user-user"));
        assert!(accounts.allow_transparent);
        assert_eq!(accounts.user_level, Some(9));

        let users: HttpServerConfig = serde_json::from_value(serde_json::json!({
            "users": [{"user": "user-user", "pass": "user-pass"}]
        }))
        .unwrap();
        assert_eq!(
            users.build_accounts().get("user-user").map(String::as_str),
            Some("user-pass")
        );

        let empty_accounts: HttpServerConfig = serde_json::from_value(serde_json::json!({
            "accounts": [],
            "users": [{"user": "ignored", "pass": "ignored"}]
        }))
        .unwrap();
        assert!(empty_accounts.build_accounts().is_empty());
    }

    #[test]
    fn test_http_client_config_builds_canonical_endpoint_and_headers() {
        let cfg: HttpClientConfig = serde_json::from_value(serde_json::json!({
            "address": "proxy.example",
            "port": 8080,
            "user": "alice",
            "pass": "secret",
            "level": 7,
            "email": "alice@example.test",
            "headers": {"X-Test": "{{.Target}}"}
        }))
        .unwrap();
        let built = cfg.build().unwrap();
        let endpoint = built.server.unwrap();
        assert_eq!(endpoint.port, 8080);
        let user = endpoint.user.unwrap();
        assert_eq!(user.level, 7);
        assert_eq!(user.email, "alice@example.test");
        let account = user.account.unwrap();
        assert_eq!(account.type_name(), "xray.proxy.http.Account");
        let account =
            crate::core::wire::proxy::http::Account::decode(account.value.as_slice()).unwrap();
        assert_eq!(account.username, "alice");
        assert_eq!(account.password, "secret");
        assert_eq!(built.header.len(), 1);
        assert_eq!(built.header[0].key, "X-Test");
    }

    #[test]
    fn nested_http_account_preserves_outbound_policy_and_email() {
        let nested: HttpClientConfig = serde_json::from_value(serde_json::json!({
            "level": 2, "email": "ignored",
            "servers": [{"address": "localhost", "port": 443, "users": [{
                "user": "alice", "pass": "secret", "level": 7, "email": "alice@example.test"
            }]}]
        }))
        .unwrap();
        let flat: HttpClientConfig = serde_json::from_value(serde_json::json!({
            "address": "localhost", "port": 443, "user": "alice", "pass": "secret",
            "level": 7, "email": "alice@example.test"
        }))
        .unwrap();
        assert_eq!(nested.build().unwrap(), flat.build().unwrap());
    }

    #[test]
    fn test_http_client_requires_one_server_and_one_user() {
        for raw in [
            serde_json::json!({}),
            serde_json::json!({"servers": []}),
            serde_json::json!({"servers": [{"address": "a", "port": 1}, {"address": "b", "port": 2}]}),
            serde_json::json!({"servers": [{"address": "a", "port": 1, "users": [{"user": "a"}, {"user": "b"}]}]}),
            serde_json::json!({"servers": [{"address": "a", "port": 0}]}),
        ] {
            let cfg: HttpClientConfig = serde_json::from_value(raw).unwrap();
            assert!(cfg.build().is_err());
        }
    }
}
