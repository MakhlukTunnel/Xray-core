#[cfg(test)]
mod tests {
    use crate::infra::conf::xray::ConfigLoader;
    use prost::Message;

    fn build_config(
        json: &str,
    ) -> crate::common::errors::Result<crate::infra::conf::conf::BuiltConfig> {
        ConfigLoader::load_from_json_str(json)?.build()
    }

    fn build_error(json: &str) -> crate::common::errors::Error {
        match build_config(json) {
            Ok(_) => panic!("excluded configuration unexpectedly built"),
            Err(error) => error,
        }
    }

    #[test]
    fn socks_outbound_builds_xray_flat_and_nested_account_forms() {
        for (settings, level, email) in [
            (
                serde_json::json!({
                    "address": "127.0.0.1", "port": 1080,
                    "user": "alice", "pass": "secret", "level": 7, "email": "flat@example.test"
                }),
                7,
                "flat@example.test",
            ),
            (
                serde_json::json!({
                    "servers": [{
                        "address": "127.0.0.1", "port": 1080,
                        "users": [{"user": "alice", "pass": "secret", "level": 9, "email": "nested@example.test"}]
                    }]
                }),
                9,
                "nested@example.test",
            ),
        ] {
            let config = serde_json::json!({
                "outbounds": [{"tag":"socks-out", "protocol": "socks", "settings": settings}]
            });
            let built = build_config(&config.to_string()).unwrap();
            let outbound = built.outbounds.get("socks-out").unwrap();
            assert_eq!(outbound.policy_level(), Some(level));
            let typed = crate::common::serial::TypedMessage::decode(
                outbound.proxy_settings().unwrap().as_slice(),
            )
            .unwrap();
            assert_eq!(typed.type_name(), "xray.proxy.socks.ClientConfig");
            let settings =
                crate::core::wire::proxy::socks::ClientConfig::decode(typed.value.as_slice())
                    .unwrap();
            let user = settings.server.unwrap().user.unwrap();
            assert_eq!(user.email, email);
            assert_eq!(user.level, level);
            let account = user.account.unwrap();
            assert_eq!(account.type_name(), "xray.proxy.socks.Account");
            let account =
                crate::core::wire::proxy::socks::Account::decode(account.value.as_slice()).unwrap();
            assert_eq!(account.username, "alice");
            assert_eq!(account.password, "secret");
        }

        let multiple_servers = serde_json::json!({
            "outbounds": [{"protocol":"socks", "settings":{"servers":[
                {"address":"127.0.0.1","port":1080},
                {"address":"127.0.0.1","port":1081}
            ]}}]
        });
        assert!(build_config(&multiple_servers.to_string()).is_err());

        let multiple_users = serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"protocol": "socks", "settings": {
                "servers": [{"address": "127.0.0.1", "port": 1080, "users": [
                    {"user": "alice", "pass": "secret"},
                    {"user": "bob", "pass": "secret"}
                ]}]
            }}]
        });
        assert!(build_config(&multiple_users.to_string()).is_err());
    }

    #[test]
    fn inbound_port_lists_preserve_worker_order_and_empty_tags() {
        use crate::app::proxyman::inbound::ListenEndpoint;
        let json = serde_json::json!({"inbounds":[{"listen":"localhost","port":"12000, 11001-11002, 12000, 4-3","protocol":"http"},{"port":0,"protocol":"http"}]});
        let config = ConfigLoader::load_from_json_value(json).unwrap();
        let roundtrip = serde_json::to_value(&config).unwrap();
        assert_eq!(
            roundtrip["inbounds"][0]["port"],
            "12000,11001-11002,12000,4-3"
        );
        let built = config.build().unwrap();
        let ListenEndpoint::Group(addresses) = &built.inbounds[0].0 else {
            panic!("missing group")
        };
        assert!(addresses.iter().all(|a| a.ip().is_loopback()));
        assert_eq!(
            addresses.iter().map(|a| a.port()).collect::<Vec<_>>(),
            [12000, 11001, 11002, 12000]
        );
        assert_eq!(built.inbounds[1].0, ListenEndpoint::Group(Vec::new()));
        assert!(built.inbounds.iter().all(|(_, h)| h.tag().is_empty()));
        for listen in ["", "127.0.0.1"] {
            assert!(
                build_config(
                    &serde_json::json!({"inbounds":[{"protocol":"http","listen":listen}]})
                        .to_string()
                )
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_inbound_uses_path_without_a_port() {
        let path = format!("/tmp/xray-rs-config-unix-{}", std::process::id());
        let json = serde_json::json!({
            "inbounds": [{
                "tag": "unix-in",
                "listen": path,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "127.0.0.1",
                    "port": 80,
                    "network": "tcp"
                }
            }],
            "outbounds": [{"protocol": "freedom"}]
        });
        let built = build_config(&json.to_string()).unwrap();
        assert!(matches!(
            &built.inbounds[0].0,
            crate::app::proxyman::inbound::ListenEndpoint::Unix(value) if value == &path
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_inbound_rejects_protocols_without_baseline_unix_support() {
        let path = format!("/tmp/xray-rs-config-unix-socks-{}", std::process::id());
        let json = serde_json::json!({
            "inbounds": [{
                "tag": "unix-socks",
                "listen": path,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{"protocol": "freedom"}]
        });
        let error = build_error(&json.to_string());
        assert!(
            error
                .to_string()
                .contains("does not support Unix-domain listeners")
        );
    }

    #[test]
    fn httpupgrade_raw_request_client_rust_config_contract() {
        for protocol in ["vmess", "vless", "trojan", "shadowsocks", "socks"] {
            let settings = if protocol == "socks" {
                serde_json::json!({"address":"localhost","port":443,"user":"test","pass":"secret"})
            } else if protocol == "shadowsocks" {
                serde_json::json!({"servers":[{"address":"localhost","port":443,"method":"aes-128-gcm","password":"secret"}]})
            } else if protocol == "trojan" {
                serde_json::json!({"servers":[{"address":"localhost","port":443,"password":"secret"}]})
            } else {
                serde_json::json!({"vnext":[{"address":"localhost","port":443,"users":[{"id":"b80fb645-a097-4c29-b4c9-4cfe37e4bd64","encryption":"none"}]}]})
            };
            let config = serde_json::json!({"outbounds":[{"protocol":protocol,"settings":settings,"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"rawRequest":"A[split_delay=20]B[split]C"}}}]});
            assert!(build_config(&config.to_string()).is_ok(), "{protocol}");
            let mut object = config.clone();
            object["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["rawRequest"] =
                serde_json::json!({"template":"A[SPLIT_DELAY=2000]B", "responseTimeoutMs":3000});
            assert!(build_config(&object.to_string()).is_ok(), "{protocol}");
            for bad in [
                serde_json::json!({"template":"A", "splitDelayMs":60}),
                serde_json::json!("A[split_delay]"),
                serde_json::json!("A[delay_split=20]"),
                serde_json::json!("A[split_delay=2001]"),
            ] {
                let mut invalid = config.clone();
                invalid["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["rawRequest"] =
                    bad;
                assert!(build_config(&invalid.to_string()).is_err());
            }
            for field in ["splitDelayMs", "rawRequestSplitDelayMs"] {
                let mut invalid = config.clone();
                invalid["outbounds"][0]["streamSettings"]["httpupgradeSettings"][field] =
                    serde_json::json!(60);
                assert!(build_config(&invalid.to_string()).is_err());
            }
            let mut wrong_network = config.clone();
            wrong_network["outbounds"][0]["streamSettings"]["network"] = serde_json::json!("tcp");
            assert!(build_config(&wrong_network.to_string()).is_err());
        }
    }

    #[test]
    fn websocket_raw_request_client_rust_config_contract() {
        for protocol in ["vmess", "vless", "trojan", "shadowsocks", "socks"] {
            let settings = if protocol == "socks" {
                serde_json::json!({"address":"localhost","port":443,"user":"test","pass":"secret"})
            } else if protocol == "shadowsocks" {
                serde_json::json!({"servers":[{"address":"localhost","port":443,"method":"aes-128-gcm","password":"secret"}]})
            } else if protocol == "trojan" {
                serde_json::json!({"servers":[{"address":"localhost","port":443,"password":"secret"}]})
            } else {
                serde_json::json!({"vnext":[{"address":"localhost","port":443,"users":[{"id":"b80fb645-a097-4c29-b4c9-4cfe37e4bd64","encryption":"none"}]}]})
            };
            let config = serde_json::json!({"outbounds":[{"protocol":protocol,"settings":settings,"streamSettings":{"network":"ws","wsSettings":{"rawRequest":"A[split_delay=20]B[split]C"}}}]});
            assert!(build_config(&config.to_string()).is_ok(), "{protocol}");
            let mut object = config.clone();
            object["outbounds"][0]["streamSettings"]["wsSettings"]["rawRequest"] =
                serde_json::json!({"template":"A[SPLIT_DELAY=2000]B", "responseTimeoutMs":3000});
            assert!(build_config(&object.to_string()).is_ok(), "{protocol}");
            for bad in [
                serde_json::json!({"template":"A", "splitDelayMs":60}),
                serde_json::json!("A[split_delay]"),
                serde_json::json!("A[delay_split=20]"),
                serde_json::json!("A[split_delay=2001]"),
            ] {
                let mut invalid = config.clone();
                invalid["outbounds"][0]["streamSettings"]["wsSettings"]["rawRequest"] = bad;
                assert!(build_config(&invalid.to_string()).is_err());
            }
            for field in ["splitDelayMs", "rawRequestSplitDelayMs"] {
                let mut invalid = config.clone();
                invalid["outbounds"][0]["streamSettings"]["wsSettings"][field] =
                    serde_json::json!(60);
                assert!(build_config(&invalid.to_string()).is_err());
            }
            let mut wrong_network = config.clone();
            wrong_network["outbounds"][0]["streamSettings"]["network"] = serde_json::json!("tcp");
            assert!(build_config(&wrong_network.to_string()).is_err());
        }
    }

    #[test]
    fn test_config_loader_full_json() {
        let json_data = r#"{
            "log": {
                "loglevel": "warning"
            },
            "inbounds": [
                {
                    "tag": "socks-in",
                    "port": 10808,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": {
                        "auth": "noauth",
                        "udp": true
                    }
                }
            ],
            "outbounds": [
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {}
                },
                {
                    "tag": "blocked",
                    "protocol": "blackhole",
                    "settings": {}
                }
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                    {
                        "type": "field",
                        "outboundTag": "blocked",
                        "domain": ["geosite:category-ads-all"]
                    },
                    {
                        "type": "field",
                        "outboundTag": "direct",
                        "network": "tcp,udp"
                    }
                ]
            }
        }"#;

        let config = ConfigLoader::load_from_json_str(json_data).unwrap();
        assert_eq!(config.log.unwrap().loglevel, Some("warning".to_string()));
        assert_eq!(config.inbounds.len(), 1);
        assert_eq!(config.inbounds[0].tag, Some("socks-in".to_string()));
        assert_eq!(
            config.inbounds[0].port.as_ref().unwrap().range[0].from,
            10808
        );
        assert_eq!(config.outbounds.len(), 2);
        assert_eq!(config.outbounds[0].tag, Some("direct".to_string()));
        assert_eq!(config.outbounds[1].tag, Some("blocked".to_string()));

        let routing = config.routing.unwrap();
        let rules = routing.rules.unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].outbound_tag, "blocked");
    }

    #[test]
    fn formerly_excluded_protocols_build_in_core() {
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        // WireGuard outbound + inbound with valid settings.
        let config = serde_json::json!({
            "inbounds": [{
                "protocol": "wireguard", "tag": "wg-in", "listen": "127.0.0.1", "port": 51820,
                "settings": {"secretKey": wg_key, "peers": [{
                    "publicKey": wg_key, "allowedIPs": ["10.0.0.2/32"], "email": "u@example.test"
                }]},
                "streamSettings": {"network": "udp"}
            }],
            "outbounds": [{
                "protocol": "wireguard", "tag": "wg-out",
                "settings": {"secretKey": wg_key, "address": ["10.0.0.2/32"], "peers": [{
                    "publicKey": wg_key, "endpoint": "127.0.0.1:51820",
                    "allowedIPs": ["0.0.0.0/0", "::0/0"], "keepAlive": 25
                }]},
                "streamSettings": {"network": "udp"}
            }]
        })
        .to_string();
        #[cfg(not(feature = "client-only"))]
        build_config(&config).unwrap();
        #[cfg(feature = "client-only")]
        assert!(build_error(&config).to_string().contains("client-only"));
        // Unknown SS2022 protocol names are unknown protocols, as in Go
        // (SS2022 is protocol "shadowsocks" + 2022 method).
        for protocol in ["shadowsocks-2022", "shadowsocks_2022", "ss2022"] {
            let config = serde_json::json!({"outbounds": [{"protocol": protocol}]}).to_string();
            let error = build_error(&config);
            assert!(
                !error.to_string().contains("excluded from xray-rs"),
                "{protocol}: {error}"
            );
        }
    }

    #[test]
    fn xdrive_and_finalmasks_build_in_core() {
        let dir = std::env::temp_dir().join(format!("xdrive-conf-{}", rand::random::<u64>()));
        let stream = serde_json::json!({
            "method": "xdrive",
            "xdriveSettings": {"service": "local", "remoteFolder": dir.to_string_lossy()}
        });
        for (direction, protocol) in [("inbounds", "socks"), ("outbounds", "freedom")] {
            let mut entry = serde_json::json!({
                "protocol": protocol, "streamSettings": stream
            });
            if direction == "inbounds" {
                entry["port"] = serde_json::json!(18080);
                entry["listen"] = serde_json::json!("127.0.0.1");
            }
            let config = serde_json::json!({direction: [entry]}).to_string();
            #[cfg(not(feature = "client-only"))]
            build_config(&config).unwrap();
            #[cfg(feature = "client-only")]
            assert!(build_error(&config).to_string().contains("client-only"));
        }
        // Finalmasks with valid settings build; wrong network fails.
        let xmc = serde_json::json!({
            "password": "test-password",
            "profiles": [{"username": "Steve",
                "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5",
                "texturesValue": "dGV4dHVyZXM=", "texturesSignature": "c2ln"}]
        });
        for (network, mask, settings) in [
            ("tcp", "sudoku", serde_json::json!({"password": "pw"})),
            ("udp", "sudoku", serde_json::json!({"password": "pw"})),
            ("udp", "xicmp", serde_json::json!({"dgram": true})),
            ("tcp", "xmc", xmc.clone()),
            (
                "udp",
                "turn",
                serde_json::json!({"servers": [{
                "server": "turn:turn.example.com:3478",
                "username": "user", "password": "pass"}]}),
            ),
        ] {
            let config = serde_json::json!({"outbounds": [{
                "protocol": "freedom",
                "streamSettings": {"finalmask": {network: [{"type": mask, "settings": settings}]}}
            }]})
            .to_string();
            #[cfg(not(feature = "client-only"))]
            build_config(&config).unwrap();
            #[cfg(feature = "client-only")]
            assert!(build_error(&config).to_string().contains("client-only"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mkcp_legacy_finalmask_builds_like_go() {
        use super::super::conf::{FinalmaskSettingsJson, MkcpLegacyConfig, build_mkcp_legacy};
        let settings = |header: Option<&str>, value: Option<&str>| FinalmaskSettingsJson {
            header: header.map(str::to_string),
            value: value.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(
            build_mkcp_legacy(&settings(None, None)).unwrap(),
            MkcpLegacyConfig::Original
        );
        assert_eq!(
            build_mkcp_legacy(&settings(None, Some("secret"))).unwrap(),
            MkcpLegacyConfig::Aes128Gcm {
                password: "secret".into()
            }
        );
        // Go defaults the dns domain and lowercases the header name.
        match build_mkcp_legacy(&settings(Some("DNS"), None)).unwrap() {
            MkcpLegacyConfig::Header(config) => {
                assert_eq!(config.id, 0);
                assert_eq!(config.domain, "www.baidu.com");
            }
            other => panic!("{other:?}"),
        }
        for (header, id) in [
            ("dtls", 1),
            ("srtp", 2),
            ("utp", 3),
            ("wechat", 4),
            ("wireguard", 5),
        ] {
            match build_mkcp_legacy(&settings(Some(header), None)).unwrap() {
                MkcpLegacyConfig::Header(config) => assert_eq!(config.id, id),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            build_mkcp_legacy(&settings(Some("bogus"), None))
                .unwrap_err()
                .to_string(),
            "infra/conf: invalid header bogus"
        );
        // An unknown mkcp-legacy header fails config build, as in Go.
        let config = r#"{
            "outbounds": [{"protocol":"freedom", "streamSettings": {
                "network":"kcp", "finalmask":{"udp":[{"type":"mkcp-legacy",
                    "settings":{"header":"bogus"}}]}
            }}]
        }"#;
        assert!(
            build_error(config)
                .to_string()
                .contains("infra/conf: invalid header bogus")
        );
    }

    #[test]
    fn allowed_configurations_still_build_with_fragment() {
        let built = build_config(
            r#"{
            "inbounds": [{"tag":"local", "protocol":"socks", "listen":"127.0.0.1", "port":1080}],
            "outbounds": [{"tag":"direct", "protocol":"freedom", "streamSettings": {
                "network":"tcp", "finalmask":{"tcp":[{"type":"fragment", "settings": {
                    "packets":"tlshello", "length":"100-200", "interval":"10-20"
                }}]}
            }}]
        }"#,
        )
        .expect("allowed runtime configuration should build");
        assert_eq!(built.inbounds.len(), 1);
        assert!(built.outbounds.contains_key("direct"));
        assert_eq!(built.default_outbound_tag.as_deref(), Some("direct"));
    }

    #[test]
    fn transport_method_takes_precedence_over_network_like_xray_core() {
        for (settings, expected) in [
            (serde_json::json!({}), "tcp"),
            (serde_json::json!({"network":"ws"}), "ws"),
            (serde_json::json!({"method":"ws"}), "ws"),
            (
                serde_json::json!({"method":"tcp", "network":"xdrive"}),
                "tcp",
            ),
        ] {
            let stream: crate::infra::conf::conf::StreamSettingsConfig =
                serde_json::from_value(settings.clone()).unwrap();
            assert_eq!(stream.effective_network(), expected);
            let config = serde_json::json!({"outbounds":[{
                "protocol":"freedom", "streamSettings": settings
            }]})
            .to_string();
            assert!(
                build_config(&config).is_ok(),
                "allowed effective transport: {config}"
            );
        }
    }

    #[test]
    fn masque_settings_validate_and_proxy_builds() {
        // Valid masqueSettings on another network build like Go (the
        // settings are built whenever present).
        let config = serde_json::json!({"outbounds":[{
            "protocol":"freedom",
            "streamSettings":{"network":"tcp","masqueSettings":{"host":"proxy.example"}}
        }]})
        .to_string();
        assert!(build_config(&config).is_ok());
        // Invalid settings fail with Go's wrapper text.
        let config = serde_json::json!({"outbounds":[{
            "protocol":"freedom",
            "streamSettings":{"network":"tcp","masqueSettings":{"path":"/{foo}"}}
        }]})
        .to_string();
        let error = build_error(&config);
        assert!(
            error
                .to_string()
                .contains("Failed to build MASQUE config. > invalid \"path\""),
            "{error}"
        );
        // Go: the masque transport only serves the masque
        // inbound/outbound.
        let config = serde_json::json!({"outbounds":[{
            "protocol":"freedom",
            "streamSettings":{"network":"masque","security":"tls",
                "tlsSettings":{"serverName":"proxy.example"},
                "masqueSettings":{"host":"proxy.example"}}
        }]})
        .to_string();
        let error = build_error(&config);
        assert!(
            error
                .to_string()
                .contains("the masque transport can only be used by the masque outbound"),
            "{error}"
        );
        // The masque proxy builds end to end from configuration.
        let config = serde_json::json!({"outbounds":[{
            "protocol":"masque",
            "settings":{"address":"example.com","port":443},
            "streamSettings":{"network":"masque","security":"tls",
                "tlsSettings":{"serverName":"proxy.example"},
                "masqueSettings":{"host":"proxy.example","user":"a@example.com","pass":"secret"}}
        }]})
        .to_string();
        assert!(build_config(&config).is_ok());
        // Go NewClient order: transport first, then TLS.
        let config = serde_json::json!({"outbounds":[{
            "protocol":"masque",
            "settings":{"address":"example.com","port":443},
            "streamSettings":{"network":"tcp"}
        }]})
        .to_string();
        assert!(
            build_error(&config)
                .to_string()
                .contains("not masque transport")
        );
        let config = serde_json::json!({"outbounds":[{
            "protocol":"masque",
            "settings":{"address":"example.com","port":443},
            "streamSettings":{"network":"masque","masqueSettings":{}}
        }]})
        .to_string();
        assert!(
            build_error(&config)
                .to_string()
                .contains("MASQUE requires \"security\": \"tls\"")
        );
    }

    #[test]
    fn ssh_builds_with_raw_and_tls_and_validates_authentication() {
        let settings =
            serde_json::json!({"address":"127.0.0.1", "username":"user", "password":"secret"});
        for stream in [
            serde_json::json!({"network":"tcp"}),
            serde_json::json!({"method":"raw"}),
            serde_json::json!({"network":"tcp", "security":"tls", "tlsSettings":{"serverName":"localhost"}}),
        ] {
            let config = serde_json::json!({"outbounds":[{"tag":"ssh", "protocol":"ssh", "settings":settings, "streamSettings":stream}]}).to_string();
            let built = build_config(&config).unwrap();
            assert_eq!(built.outbounds.get("ssh").unwrap().tag(), "ssh");
        }
        for invalid in [
            serde_json::json!({"address":"host", "username":"user"}),
            serde_json::json!({"address":"bad host", "username":"user", "password":"secret"}),
            serde_json::json!({"address":"host", "username":"", "password":"secret"}),
            serde_json::json!({"address":"host", "username":"user", "password":""}),
            serde_json::json!({"address":"host", "username":"user", "password":"secret", "privateKey":"removed-field"}),
            serde_json::json!({"address":"host", "username":"user", "password":"secret", "hostKey":"SHA256:invalid"}),
            serde_json::json!({"address":"host", "username":"user", "password":"secret", "port":0}),
            serde_json::json!({"address":"host", "username":"user", "password":"secret", "connectTimeout":0}),
            serde_json::json!({"address":"host", "username":"user", "password":"secret", "connectTimeout":301}),
        ] {
            let config = serde_json::json!({"outbounds":[{"protocol":"ssh", "settings":invalid}]})
                .to_string();
            let error = build_error(&config);
            assert!(matches!(error, crate::common::errors::Error::Config(_)));
            assert!(!error.to_string().contains("removed-field"));
        }
        for stream in [
            serde_json::json!({"network":"xhttp"}),
            serde_json::json!({"network":"tcp", "security":"reality"}),
        ] {
            let config = serde_json::json!({"outbounds":[{"protocol":"ssh", "settings":settings, "streamSettings":stream}]}).to_string();
            assert!(matches!(
                build_error(&config),
                crate::common::errors::Error::Unsupported(_)
            ));
        }
    }

    #[test]
    fn slowdns_settings_are_bound_to_ssh_and_build_a_runtime_carrier() {
        let ssh = serde_json::json!({
            "address":"127.0.0.1",
            "username":"user",
            "password":"secret"
        });
        let slowdns = serde_json::json!({
            "domain":"t.example.com",
            "publicKey":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "resolver":"127.0.0.1:5353"
        });
        let config = serde_json::json!({"outbounds":[{
            "tag":"ssh-slowdns", "protocol":"ssh", "settings":ssh,
            "streamSettings":{"network":"slowdns", "slowdnsSettings":slowdns}
        }]})
        .to_string();
        let built = build_config(&config).expect("SSH SlowDNS config should construct");
        assert_eq!(
            built.outbounds.get("ssh-slowdns").unwrap().tag(),
            "ssh-slowdns"
        );

        for stream in [
            serde_json::json!({"network":"slowdns"}),
            serde_json::json!({"network":"slowdns", "security":"tls", "slowdnsSettings":slowdns}),
            serde_json::json!({"network":"slowdns", "slowdnsSettings":slowdns, "httpcustomSettings":{"rawRequest":"PAYL"}}),
        ] {
            let config = serde_json::json!({"outbounds":[{
                "protocol":"ssh", "settings":ssh, "streamSettings":stream
            }]})
            .to_string();
            assert!(
                matches!(
                    build_error(&config),
                    crate::common::errors::Error::Config(_)
                        | crate::common::errors::Error::Unsupported(_)
                ),
                "{config}"
            );
        }

        let cases = [
            (
                "socks",
                serde_json::json!({"servers":[{"address":"127.0.0.1", "port":1080}]}),
            ),
            (
                "http",
                serde_json::json!({"servers":[{"address":"127.0.0.1", "port":8080}]}),
            ),
            (
                "vmess",
                serde_json::json!({"vnext":[{"address":"127.0.0.1", "port":443, "users":[{"id":"00000000-0000-0000-0000-000000000001"}]}]}),
            ),
            (
                "vless",
                serde_json::json!({"vnext":[{"address":"127.0.0.1", "port":443, "users":[{"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}]}]}),
            ),
            (
                "trojan",
                serde_json::json!({"servers":[{"address":"127.0.0.1", "port":443, "password":"secret"}]}),
            ),
        ];
        for (protocol, settings) in cases {
            let config = serde_json::json!({"outbounds":[{
                "protocol":protocol,
                "settings":settings,
                "streamSettings":{"network":"slowdns", "slowdnsSettings":slowdns}
            }]})
            .to_string();
            assert!(build_config(&config).is_ok(), "{protocol}: {config}");
        }
    }

    #[test]
    fn ssh_inbound_builds_without_host_key_and_rejects_removed_fields() {
        let settings = serde_json::json!({
            "clients": [{"email": "alice@example.com", "password":"secret"}],
            "maxChannels": 32
        });
        let config = serde_json::json!({"inbounds":[{
            "tag":"ssh-in", "protocol":"ssh", "listen":"127.0.0.1", "port":2222,
            "settings": settings, "streamSettings":{"network":"tcp"}
        }]})
        .to_string();
        let built = build_config(&config).expect("SSH inbound config should build");
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.inbounds[0].1.tag(), "ssh-in");

        for bad_settings in [
            serde_json::json!({"clients":[]}),
            serde_json::json!({"clients":[{"email": "alice@example.com"}]}),
            // Removed fields are rejected as unknown (deny_unknown_fields).
            serde_json::json!({"hostKey":"invalid", "clients":[{"email": "alice@example.com", "password":"secret"}]}),
            serde_json::json!({"hostKeyPassphrase":"x", "clients":[{"email": "alice@example.com", "password":"secret"}]}),
            // Email + password only: username/publicKey clients are gone.
            serde_json::json!({"clients":[{"username":"alice", "password":"secret"}]}),
            serde_json::json!({"clients":[{"email":"alice@example.com", "password":"secret", "publicKey":"ssh-ed25519 AAAA"}]}),
            serde_json::json!({"clients":[{"email":"not-an-email", "password":"secret"}]}),
        ] {
            let invalid = serde_json::json!({"inbounds":[{
                "protocol":"ssh", "listen":"127.0.0.1", "port":2222,
                "settings":bad_settings
            }]})
            .to_string();
            assert!(matches!(
                build_error(&invalid),
                crate::common::errors::Error::Config(_)
            ));
        }

        let unsupported = serde_json::json!({"inbounds":[{
            "protocol":"ssh", "listen":"127.0.0.1", "port":2222,
            "settings": settings, "streamSettings":{"network":"xhttp"}
        }]})
        .to_string();
        assert!(matches!(
            build_error(&unsupported),
            crate::common::errors::Error::Unsupported(_)
        ));
    }

    #[test]
    fn httpcustom_inbound_all_stream_protocols_outbound_ssh_only() {
        // Outbound httpcustom stays SSH-only.
        for protocol in [
            "socks", "socks5", "http", "vmess", "vless", "trojan", "freedom",
        ] {
            for stream in [
                serde_json::json!({"network":"httpcustom"}),
                serde_json::json!({"method":"HttpCustom", "network":"tcp"}),
                serde_json::json!({"network":"tcp", "httpcustomSettings":{"rawRequest":"PAYL"}}),
            ] {
                let config = serde_json::json!({"outbounds":[{"protocol":protocol, "streamSettings":stream}]}).to_string();
                let error = build_error(&config);
                assert!(matches!(
                    error,
                    crate::common::errors::Error::Unsupported(_)
                ));
                assert!(
                    error
                        .to_string()
                        .contains("only supported on SSH outbounds"),
                    "{config}: {error}"
                );
            }
        }
        // Inbound httpcustom is a generic prelude layer for
        // every stream protocol; settings without the network
        // are still a config error, and datagram/hub
        // protocols reject it.
        for protocol in ["socks", "http", "vmess", "vless", "trojan"] {
            let config = serde_json::json!({"inbounds":[{
                "protocol": protocol, "port": 0,
                "streamSettings": {"network":"tcp", "httpcustomSettings":{"rawRequest":"PAYL"}}
            }]})
            .to_string();
            let error = build_error(&config);
            assert!(
                error.to_string().contains("requires network=httpcustom"),
                "{config}: {error}"
            );
        }
        for protocol in ["hysteria", "masque", "wireguard"] {
            let config = serde_json::json!({"inbounds":[{
                "protocol": protocol, "port": 0,
                "streamSettings": {"network":"httpcustom"}
            }]})
            .to_string();
            let error = build_error(&config);
            assert!(
                error.to_string().contains("requires a stream protocol"),
                "{config}: {error}"
            );
        }
    }

    #[test]
    fn httpcustom_ssh_configuration_requires_valid_payload_and_matching_transport() {
        let settings =
            serde_json::json!({"address":"127.0.0.1", "username":"user", "password":"secret"});
        for raw in [
            serde_json::json!("GET [path] [protocol][crlf*2]"),
            serde_json::json!({"template":"PAYL[split_delay=0]TAIL", "responseTimeoutMs":100}),
        ] {
            let config = serde_json::json!({"outbounds":[{"protocol":"ssh", "settings":settings, "streamSettings":{
                "method":"httpcustom", "network":"tcp", "httpcustomSettings":{"rawRequest":raw}
            }}]}).to_string();
            assert!(build_config(&config).is_ok(), "{config}");
        }
        for stream in [
            serde_json::json!({"network":"httpcustom"}),
            serde_json::json!({"network":"tcp", "httpcustomSettings":{"rawRequest":"PAYL"}}),
            serde_json::json!({"network":"httpcustom", "httpcustomSettings":{"rawRequest":""}}),
            serde_json::json!({"network":"httpcustom", "httpcustomSettings":{"rawRequest":"secret[split_delay=2001]"}}),
            serde_json::json!({"network":"httpcustom", "httpcustomSettings":{"rawRequest":{"template":"PAYL", "responseTimeoutMs":99}}}),
            serde_json::json!({"network":"httpcustom", "httpcustomSettings":{"path":"bad\r\npath", "rawRequest":"PAYL"}}),
        ] {
            let config = serde_json::json!({"outbounds":[{"protocol":"ssh", "settings":settings, "streamSettings":stream}]}).to_string();
            assert!(
                matches!(
                    build_error(&config),
                    crate::common::errors::Error::Config(_)
                ),
                "{config}"
            );
        }
        for custom in [
            serde_json::json!({"rawRequest":42}),
            serde_json::json!({"rawRequest":{"template":"PAYL", "splitDelayMs":10}}),
            serde_json::json!({"rawRequest":"PAYL", "unknownField":true}),
        ] {
            let config = serde_json::json!({"outbounds":[{"protocol":"ssh", "settings":settings, "streamSettings":{
                "network":"httpcustom", "httpcustomSettings":custom
            }}]}).to_string();
            assert!(build_config(&config).is_err());
        }
    }
    #[cfg(feature = "client-only")]
    #[test]
    fn compile_time_gated_protocols_and_masks_rejected_clearly() {
        // shadowsocks/shadowsocks2022/wireguard modules and the
        // xdns/sudoku finalmask modules are not compiled into
        // the client-only build; configs naming them must fail
        // with a clear gate error, never panic or silently pass.
        for protocol in ["shadowsocks", "shadowsocks2022", "wireguard"] {
            for config in [
                serde_json::json!({"outbounds": [{"protocol": protocol, "settings": {}}]}),
                serde_json::json!({"inbounds": [{"protocol": protocol, "port": 0, "settings": {}}],
                                    "outbounds": [{"protocol": "freedom"}]}),
            ] {
                let err = build_error(&config.to_string());
                assert!(
                    err.to_string()
                        .contains("is not available in the client-only build"),
                    "{protocol}: {err}"
                );
            }
        }
        for mask in ["xdns", "sudoku"] {
            let config = serde_json::json!({"outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{"address": "example.com", "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp",
                    "finalmask": {"udp": [{"type": mask, "settings": {}}]}}
            }]});
            let err = build_error(&config.to_string());
            assert!(
                err.to_string()
                    .contains("is not available in the client-only build"),
                "{mask}: {err}"
            );
        }
    }
}
