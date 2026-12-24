#[cfg(test)]
mod tests {
    use super::super::vless::{VlessOutboundConfig, VlessServerConfig};
    use prost::Message;

    #[test]
    fn test_vless_server_config_parsing() {
        let json = r#"{
            "clients": [
                {
                    "id": "a0000000-0000-0000-0000-000000000001",
                    "flow": "xtls-rprx-vision",
                    "email": "user@xray.com",
                    "level": 1
                }
            ],
            "decryption": "none",
            "fallbacks": [
                {
                    "dest": 80,
                    "xver": 1
                },
                {
                    "path": "/websocket",
                    "dest": 1234
                }
            ]
        }"#;

        let cfg: VlessServerConfig = serde_json::from_str(json).unwrap();
        let clients = cfg.clients.as_ref().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].flow, Some("xtls-rprx-vision".into()));
        assert_eq!(clients[0].email, Some("user@xray.com".into()));
        assert_eq!(cfg.decryption, Some("none".into()));

        let fallbacks = cfg.fallbacks.expect("Fallbacks should be parsed");
        assert_eq!(fallbacks.len(), 2);
        assert_eq!(fallbacks[0].xver, Some(1));
        assert_eq!(fallbacks[1].path, Some("/websocket".into()));
    }

    #[test]
    fn test_vless_build_users_preserves_identity_and_inherits_flow() {
        let cfg: VlessServerConfig = serde_json::from_value(serde_json::json!({
            "decryption": "none",
            "flow": "xtls-rprx-vision",
            "testseed": [1, 2, 3, 4],
            "users": [{
                "id": "66AD4540-B58C-4AD2-9926-EA63445A9B57",
                "email": "vision@example.test",
                "level": 11,
                "testseed": [8]
            }]
        }))
        .unwrap();
        assert!(cfg.clients.is_none());
        let users = cfg.build_users().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].email, "vision@example.test");
        assert_eq!(users[0].level, 11);
        let typed = users[0].account.as_ref().unwrap();
        let account =
            crate::proxy::vless::account::AccountProto::decode(typed.value.as_slice()).unwrap();
        assert_eq!(account.id, "66ad4540-b58c-4ad2-9926-ea63445a9b57");
        assert_eq!(account.flow, "xtls-rprx-vision");
        assert_eq!(account.testseed, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_vless_outbound_config_parsing() {
        let json = r#"{
            "vnext": [
                {
                    "address": "example.com",
                    "port": 443,
                    "users": [
                        {
                            "id": "b0000000-0000-0000-0000-000000000002",
                            "flow": "xtls-rprx-vision",
                            "encryption": "none"
                        }
                    ]
                }
            ],
            "multiplex": {
                "concurrency": 8,
                "xudpConcurrency": 0,
                "xudpProxyUDP443": "reject"
            }
        }"#;

        let cfg: VlessOutboundConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.vnext.len(), 1);
        assert_eq!(cfg.vnext[0].address, Some("example.com".into()));
        assert_eq!(cfg.vnext[0].port, Some(443));
        assert_eq!(cfg.vnext[0].users.len(), 1);
        assert_eq!(cfg.vnext[0].users[0].flow, Some("xtls-rprx-vision".into()));
        let multiplex = cfg.multiplex.unwrap();
        // Legacy names land in the *_legacy fields; normalize()
        // resolves them to the effective maxInnerConns values.
        assert_eq!(multiplex.concurrency_legacy, 8);
        assert_eq!(multiplex.normalize().unwrap().0, 8);
        assert_eq!(multiplex.xudp_concurrency, 0);
        assert_eq!(multiplex.xudp_proxy_udp443, "reject");
    }

    #[test]
    fn test_vless_reverse_users_and_validation() {
        let cfg: VlessServerConfig = serde_json::from_value(serde_json::json!({
            "decryption": "none",
            "clients": [{
                "id": "a0000000-0000-0000-0000-000000000001",
                "reverse": { "tag": "portal" }
            }]
        }))
        .unwrap();
        let users = cfg.build_users().unwrap();
        let account = crate::proxy::vless::account::AccountProto::decode(
            users[0].account.as_ref().unwrap().value.as_slice(),
        )
        .unwrap();
        assert_eq!(account.reverse.unwrap().tag, "portal");

        let empty: VlessServerConfig = serde_json::from_value(serde_json::json!({
            "decryption": "none",
            "clients": [{
                "id": "a0000000-0000-0000-0000-000000000001",
                "reverse": { "tag": "" }
            }]
        }))
        .unwrap();
        assert!(empty.build_users().is_err());

        let sniffing: VlessServerConfig = serde_json::from_value(serde_json::json!({
            "decryption": "none",
            "clients": [{
                "id": "a0000000-0000-0000-0000-000000000001",
                "reverse": { "tag": "portal", "sniffing": { "enabled": true } }
            }]
        }))
        .unwrap();
        assert!(sniffing.build_users().is_err());
    }
}
