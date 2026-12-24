#[cfg(test)]
mod tests {
    use super::super::convert::cmd_convert;
    use super::super::json::{execute_convert_json, format_json, typed_message_to_json};
    use super::super::protobuf::{
        convert_configs_to_pb_json, encode_proto_config, execute_convert_pb,
    };
    use std::ffi::OsString;

    #[test]
    fn test_format_json() {
        let raw = r#"{"a":1}"#;
        let formatted = format_json(raw).unwrap();
        assert!(formatted.contains('\n'));
    }

    #[test]
    fn test_convert_pb_merge() {
        let raw1 = r#"{"inbounds": [{"protocol": "socks"}]}"#;
        let raw2 = r#"{"outbounds": [{"protocol": "freedom"}]}"#;
        let merged = convert_configs_to_pb_json(&[raw1, raw2]).unwrap();
        assert!(merged.contains("socks"));
        assert!(merged.contains("freedom"));
    }

    #[test]
    fn test_convert_subcommands() {
        let cmd = cmd_convert();
        assert_eq!(cmd.name, "convert");
        assert_eq!(cmd.subcommands.len(), 2);
        assert_eq!(cmd.subcommands[0].name, "pb");
        assert_eq!(cmd.subcommands[1].name, "json");
    }

    #[test]
    fn test_typed_message_to_json() {
        let value = typed_message_to_json("xray.app.dispatcher.Config", &[]).unwrap();
        assert_eq!(value, serde_json::json!({}));
        // shadowsocks.Account{password: "111", cipherType: AES_256_GCM}
        let account = typed_message_to_json(
            "xray.proxy.shadowsocks.Account",
            &[0x0a, 0x03, b'1', b'1', b'1', 0x10, 0x06],
        )
        .unwrap();
        assert_eq!(
            account,
            serde_json::json!({"cipherType": "AES_256_GCM", "password": "111"})
        );
        assert!(typed_message_to_json("xray.unknown.Thing", &[]).is_none());
    }

    #[test]
    fn test_convert_json_empty_input_list() {
        let mut output = Vec::new();
        let failure = execute_convert_json(&[], &mut output).unwrap_err();
        assert_eq!(failure.code, 1);
        assert_eq!(failure.message, "empty input list\n");
    }

    #[test]
    fn test_convert_pb_requires_outpbfile() {
        let mut output = Vec::new();
        let failure =
            execute_convert_pb(&[OsString::from("config.json")], &mut output).unwrap_err();
        assert_eq!(failure.code, 1);
        assert_eq!(failure.message, "-outpbfile not specified\n");
    }

    #[test]
    fn test_convert_pb_roundtrip_handlers_and_apps() {
        // JSON -> pb -> protobuf loader -> build: handlers and app
        // sections must survive with real settings, not just tags.
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "log": {"loglevel": "debug"},
            "stats": {},
            "policy": {"levels": {"0": {"handshake": 4}}, "system": {"statsOutboundUplink": true}},
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                {"type": "field", "domain": ["example.com"], "outboundTag": "direct"}
            ]},
            "dns": {"servers": ["1.1.1.1"]},
            "inbounds": [{
                "tag": "socks-in", "listen": "127.0.0.1", "port": 21080,
                "protocol": "socks", "settings": {"udp": true},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom",
                 "settings": {"domainStrategy": "UseIP"}},
                {"tag": "vless-out", "protocol": "vless",
                 "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
                 "streamSettings": {"network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": "example.com"}}}
            ]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        assert!(bytes.len() > 200, "pb too small: {}", bytes.len());
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        assert_eq!(loaded.proto_inbounds.len(), 1);
        assert_eq!(loaded.proto_outbounds.len(), 2);
        assert!(loaded.proto_router.is_some());
        assert!(loaded.proto_dns.is_some());
        assert!(loaded.proto_policy.is_some());
        assert!(loaded.stats.is_some());
        assert_eq!(
            loaded.log.as_ref().and_then(|log| log.loglevel.as_deref()),
            Some("debug")
        );
        let built = loaded.build().unwrap();
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.outbounds.len(), 2);
    }

    #[test]
    fn test_convert_pb_unsupported_is_honest_error() {
        // Sudoku encodes to protobuf now; ws rawRequest has no
        // websocket.Config proto field in Go or the fork.
        let sudoku_config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "x", "protocol": "freedom",
                "streamSettings": {"network": "tcp",
                    "finalmask": {"udp": [{"type": "sudoku",
                        "settings": {"password": "x"}}]}}}]
        }))
        .unwrap();
        #[cfg(not(feature = "client-only"))]
        assert!(encode_proto_config(&sudoku_config).is_ok());
        let stream = serde_json::json!({"network": "ws",
            "wsSettings": {"path": "/", "rawRequest": "GET / HTTP/1.1\r\n\r\n"}});
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "x", "protocol": "freedom",
                "streamSettings": stream}]
        }))
        .unwrap();
        let error = encode_proto_config(&config).unwrap_err();
        assert!(error.to_string().contains("rawRequest"), "{error}");
    }

    fn encode_json(value: serde_json::Value) -> Vec<u8> {
        let config: crate::infra::conf::Config = serde_json::from_value(value).unwrap();
        encode_proto_config(&config).unwrap()
    }

    fn build_pb(bytes: &[u8]) -> crate::infra::conf::conf::BuiltConfig {
        crate::core::load_config("protobuf", bytes)
            .unwrap()
            .build()
            .unwrap()
    }

    #[test]
    fn test_convert_pb_ssh_httpcustom_roundtrip() {
        use prost::Message;
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{
                "tag": "ssh-in", "listen": "127.0.0.1", "port": 2222,
                "protocol": "ssh",
                "settings": {"clients": [{"email": "alice@example.com", "password": "pw"}],
                             "maxChannels": 128},
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "ssh-out", "protocol": "ssh",
                "settings": {"address": "203.0.113.10", "port": 2222,
                             "username": "alice@example.com", "password": "pw",
                             "udpGatewayPorts": [7300, 7200]},
                "streamSettings": {"network": "httpcustom", "security": "none",
                    "httpcustomSettings": {"host": "example.com", "path": "/tunnel",
                        "readResponse": false,
                        "rawRequest": {"template": "GET [path] [protocol][crlf]Host: [host][crlf*2]",
                                       "responseTimeoutMs": 5000}}}
            }]
        }));
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let inbound = proto.inbound[0].proxy_settings.as_ref().unwrap();
        assert_eq!(inbound.type_name(), "xray.proxy.ssh.InboundConfig");
        let inbound_cfg =
            crate::proxy::ssh::config_pb::InboundConfig::decode(inbound.value.as_slice()).unwrap();
        assert_eq!(inbound_cfg.users[0].email, "alice@example.com");
        assert_eq!(
            inbound_cfg.users[0].account.as_ref().unwrap().type_name(),
            "xray.proxy.ssh.Account"
        );
        assert_eq!(inbound_cfg.max_channels, Some(128));
        // JSON defaults ride along; no host key is invented.
        assert_eq!(inbound_cfg.authentication_timeout, Some(60));
        assert_eq!(inbound_cfg.idle_timeout, Some(600));
        let outbound = proto.outbound[0].proxy_settings.as_ref().unwrap();
        assert_eq!(outbound.type_name(), "xray.proxy.ssh.OutboundConfig");
        let outbound_cfg =
            crate::proxy::ssh::config_pb::OutboundConfig::decode(outbound.value.as_slice())
                .unwrap();
        assert_eq!(outbound_cfg.udp_gateway_ports, [7300, 7200]);
        assert_eq!(outbound_cfg.connect_timeout, Some(15));
        assert_eq!(outbound_cfg.udp_enabled, Some(true));
        let stream = outbound_stream(&bytes);
        assert_eq!(stream.protocol_name, "httpcustom");
        assert_eq!(
            stream.transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .type_name(),
            "xray.transport.internet.httpcustom.Config"
        );
        let custom = crate::transport::internet::httpcustom::config_pb::Config::decode(
            stream.transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        assert_eq!(custom.host.as_deref(), Some("example.com"));
        assert_eq!(custom.response_timeout_ms, 5000);
        assert_eq!(custom.read_response, Some(false));
        let built = build_pb(&bytes);
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.outbounds.len(), 1);
    }

    #[test]
    fn test_convert_pb_slowdns_client_server_roundtrip() {
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{
                "tag": "in", "listen": "0.0.0.0", "port": 5353,
                "protocol": "vless",
                "settings": {"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}],
                             "decryption": "none"},
                "streamSettings": {"network": "slowdns", "security": "none",
                    "slowdnsSettings": {"domain": "t.example.com",
                        "privateKey": "b8e1373f5b7de4249090f75acb53a462be9cd862b447387ac027db572882396f",
                        "mtu": 1232, "maxSessions": 64, "maxStreams": 256}}
            }],
            "outbounds": [{
                "tag": "out", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                "streamSettings": {"network": "slowdns", "security": "none",
                    "slowdnsSettings": {"domain": "t.example.com",
                        "publicKey": "a37cbb3c8e1dd213c75be7a2ec269fcb690a1c5a32c993a92a89a05afb33ca6a",
                        "resolver": "udp://203.0.113.10:5353",
                        "qtype": "TXT", "udpLimit": 1232}}
            }]
        }));
        use prost::Message;
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let receiver = crate::core::wire::app::proxyman::ReceiverConfig::decode(
            proto.inbound[0]
                .receiver_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        let in_stream = receiver.stream_settings.unwrap();
        assert_eq!(in_stream.protocol_name, "slowdns");
        let server_cfg = crate::transport::internet::slowdns::config_pb::Config::decode(
            in_stream.transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        assert_eq!(server_cfg.max_sessions, 64);
        assert_eq!(server_cfg.max_streams, 256);
        assert!(!server_cfg.privkey.is_empty());
        let out_stream = outbound_stream(&bytes);
        assert_eq!(out_stream.protocol_name, "slowdns");
        let client_cfg = crate::transport::internet::slowdns::config_pb::Config::decode(
            out_stream.transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        assert_eq!(client_cfg.server, "udp://203.0.113.10:5353");
        assert_eq!(client_cfg.qtype, "TXT");
        assert_eq!(client_cfg.mtu, 1232);
        let built = build_pb(&bytes);
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.outbounds.len(), 1);
    }

    #[test]
    fn test_convert_pb_mixed_udpgw_roundtrip() {
        use prost::Message;
        let bytes = encode_json(serde_json::json!({
            "inbounds": [
                {"tag": "mixed-in", "listen": "127.0.0.1", "port": 10808,
                 "protocol": "mixed",
                 "settings": {"auth": "password", "udp": true,
                              "accounts": [{"user": "alice", "pass": "pw"}]}},
                {"tag": "udpgw-in", "listen": "127.0.0.1", "port": 7300,
                 "protocol": "udpgw",
                 "settings": {"maxClients": 32, "maxFlows": 64, "idleTimeout": 60}}
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let mixed = proto.inbound[0].proxy_settings.as_ref().unwrap();
        assert_eq!(mixed.type_name(), "xray.proxy.mixed.ServerConfig");
        let mixed_cfg =
            crate::proxy::mixed::config_pb::ServerConfig::decode(mixed.value.as_slice()).unwrap();
        assert_eq!(mixed_cfg.auth_type, 1);
        assert_eq!(
            mixed_cfg.accounts.get("alice").map(String::as_str),
            Some("pw")
        );
        assert!(mixed_cfg.udp_enabled);
        let udpgw = proto.inbound[1].proxy_settings.as_ref().unwrap();
        assert_eq!(udpgw.type_name(), "xray.proxy.udpgw.ServerConfig");
        let udpgw_cfg =
            crate::proxy::udpgw::config_pb::ServerConfig::decode(udpgw.value.as_slice()).unwrap();
        assert_eq!(udpgw_cfg.max_clients, Some(32));
        assert_eq!(udpgw_cfg.idle_timeout, Some(60));
        assert_eq!(build_pb(&bytes).inbounds.len(), 2);

        // UDPGW stays loopback-only through protobuf, like JSON.
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{"tag": "udpgw-in", "listen": "0.0.0.0", "port": 7300,
                          "protocol": "udpgw", "settings": {}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        let error = match crate::core::load_config("protobuf", &bytes)
            .unwrap()
            .build()
        {
            Ok(_) => panic!("non-loopback udpgw must be rejected"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("loopback"), "{error}");
    }

    #[test]
    fn test_convert_pb_mux_legacy_ignored_and_reverse_error() {
        // Go ignores legacy mux (warning) and builds normally.
        let bytes = encode_json(serde_json::json!({
            "outbounds": [{
                "tag": "out", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "none"},
                "mux": {"enabled": true, "concurrency": 8}
            }]
        }));
        assert_eq!(build_pb(&bytes).outbounds.len(), 1);

        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "reverse": {"bridges": [{"tag": "bridge", "domain": "example.com"}]},
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap();
        let error = encode_proto_config(&config).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("\"legacy reverse\" has been removed"),
            "{error}"
        );
    }

    #[test]
    fn test_convert_pb_freedom_fragment_noises_roundtrip() {
        use prost::Message;
        let bytes = encode_json(serde_json::json!({
            "outbounds": [{
                "tag": "direct", "protocol": "freedom",
                "settings": {
                    "fragment": {"packets": "tlshello", "length": "100-200",
                                 "interval": 10, "maxSplit": "2-4"},
                    "noises": [
                        {"type": "rand", "packet": "50-100", "delay": "5-10"},
                        {"type": "str", "packet": "hello", "applyTo": "ipv4"},
                        {"type": "hex", "packet": "deadbeef"},
                        {"type": "base64", "packet": "aGVsbG8=", "applyTo": "ipv6"}
                    ]
                }
            }]
        }));
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let settings = crate::core::wire::proxy::freedom::Config::decode(
            proto.outbound[0]
                .proxy_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        let fragment = settings.fragment.unwrap();
        assert_eq!((fragment.packets_from, fragment.packets_to), (0, 1));
        assert_eq!((fragment.length_min, fragment.length_max), (100, 200));
        assert_eq!((fragment.interval_min, fragment.interval_max), (10, 10));
        assert_eq!((fragment.max_split_min, fragment.max_split_max), (2, 4));
        assert_eq!(settings.noises.len(), 4);
        assert_eq!(
            (settings.noises[0].length_min, settings.noises[0].length_max),
            (50, 100)
        );
        assert_eq!(
            (settings.noises[0].delay_min, settings.noises[0].delay_max),
            (5, 10)
        );
        assert_eq!(settings.noises[0].apply_to, "ip");
        assert_eq!(settings.noises[1].packet, b"hello");
        assert_eq!(settings.noises[1].apply_to, "ipv4");
        assert_eq!(settings.noises[2].packet, [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(settings.noises[3].packet, b"hello");
        assert_eq!(settings.noises[3].apply_to, "ipv6");
        assert_eq!(build_pb(&bytes).outbounds.len(), 1);

        // Singular noise is Go's removed-feature error; fragment
        // without length errors exactly like Go Build.
        for (settings, needle) in [
            (
                serde_json::json!({"noise": {"type": "rand", "packet": "10-20"}}),
                "noise = { ... }",
            ),
            (
                serde_json::json!({"fragment": {"packets": "1-3", "interval": "10"}}),
                "Length can't be empty",
            ),
        ] {
            let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": settings}]
            }))
            .unwrap();
            let error = encode_proto_config(&config).unwrap_err();
            assert!(error.to_string().contains(needle), "{error}");
        }
    }

    fn outbound_stream(bytes: &[u8]) -> crate::core::wire::transport::internet::StreamConfig {
        use prost::Message;
        let proto = crate::core::config_pb::Config::decode(bytes).unwrap();
        let sender = crate::core::wire::app::proxyman::SenderConfig::decode(
            proto.outbound[0]
                .sender_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        sender.stream_settings.unwrap()
    }

    #[test]
    fn test_convert_pb_finalmask_tcp_udp_quic_roundtrip() {
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 21081,
                "protocol": "vless",
                "settings": {"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}],
                             "decryption": "none"},
                "streamSettings": {"network": "tcp", "finalmask": {
                    "tcp": [
                        {"type": "proxy-protocol", "settings": {"version": 1}},
                        {"type": "fragment", "settings": {
                            "packets": "tlshello",
                            "lengths": ["10-20", "30-40"],
                            "delays": ["1-2", "3-4"]}}
                    ],
                    "udp": [
                        {"type": "mkcp-legacy", "settings": {"header": "srtp"}},
                        {"type": "header-custom", "settings": {
                            "mode": "standalone",
                            "client": [{"type": "str", "packet": "HELLO"}],
                            "server": [{"type": "str", "packet": "HELLO"}]}}
                    ]
                }}
            }],
            "outbounds": [{
                "tag": "out", "protocol": "hysteria",
                "settings": {"version": 2, "address": "203.0.113.10", "port": 443},
                "streamSettings": {"network": "hysteria", "security": "tls",
                    "tlsSettings": {"serverName": "example.com"},
                    "hysteriaSettings": {"version": 2, "auth": "secret"},
                    "finalmask": {
                        "udp": [
                            {"type": "salamander",
                             "settings": {"password": "pw", "packetSize": "100-200"}},
                            {"type": "noise", "settings": {"noise": [
                                {"rand": "10-20", "delay": "1-2"}]}}
                        ],
                        "quicParams": {"congestion": "brutal",
                            "brutalUp": "100mbps", "brutalDown": "50mbps",
                            "maxIdleTimeout": 30}
                    }}
            }]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        // Wire shape: type names the builder decodes, fragment
        // arrays intact, quicParams built to bps.
        use prost::Message;
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let receiver = crate::core::wire::app::proxyman::ReceiverConfig::decode(
            proto.inbound[0]
                .receiver_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        let in_stream = receiver.stream_settings.unwrap();
        let tcp_types: Vec<&str> = in_stream.tcpmasks.iter().map(|m| m.type_name()).collect();
        assert_eq!(
            tcp_types,
            [
                "xray.transport.internet.finalmask.proxyprotocol.Config",
                "xray.transport.internet.finalmask.fragment.Config"
            ]
        );
        let fragment = crate::transport::internet::finalmask::fragment::Config::decode(
            in_stream.tcpmasks[1].value.as_slice(),
        )
        .unwrap();
        assert_eq!(fragment.lengths_min, [10, 30]);
        assert_eq!(fragment.lengths_max, [20, 40]);
        assert_eq!(fragment.delays_min, [1, 3]);
        assert_eq!(fragment.delays_max, [2, 4]);
        // Removed upstream tags 3-6 stay off the wire.
        assert_eq!(fragment.length_min, 0);
        let udp_types: Vec<&str> = in_stream.udpmasks.iter().map(|m| m.type_name()).collect();
        assert_eq!(
            udp_types,
            [
                "xray.transport.internet.finalmask.mkcp.header.Config",
                "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig"
            ]
        );
        let out_stream = outbound_stream(&bytes);
        let out_udp: Vec<&str> = out_stream.udpmasks.iter().map(|m| m.type_name()).collect();
        assert_eq!(
            out_udp,
            [
                "xray.transport.internet.finalmask.salamander.GeckoConfig",
                "xray.transport.internet.finalmask.noise.Config"
            ]
        );
        let quic = out_stream.quic_params.unwrap();
        assert_eq!(quic.congestion, "brutal");
        assert_eq!(quic.bbr_profile, "standard");
        assert_eq!(quic.brutal_up, 12_500_000);
        assert_eq!(quic.brutal_down, 6_250_000);
        assert_eq!(quic.max_idle_timeout, 30);
        // Full roundtrip: protobuf loader + builder build both sides.
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        let built = loaded.build().unwrap();
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.outbounds.len(), 1);
    }

    #[test]
    fn test_convert_pb_kcp_header_seed_and_sockopt() {
        // Go kcp.Config has no header/seed fields; KCPConfig.Build
        // drops both, so convert must not reject matrix configs.
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 21082,
                "protocol": "vless",
                "settings": {"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}],
                             "decryption": "none"},
                "streamSettings": {"network": "kcp",
                    "kcpSettings": {"mtu": 1350, "tti": 50,
                        "header": {"type": "srtp"}, "seed": "example-password"},
                    "sockopt": {"trustedXForwardedFor": ["X-Trusted-CDN"]}}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        use prost::Message;
        let proto = crate::core::config_pb::Config::decode(bytes.as_slice()).unwrap();
        let receiver = crate::core::wire::app::proxyman::ReceiverConfig::decode(
            proto.inbound[0]
                .receiver_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        let stream = receiver.stream_settings.unwrap();
        assert_eq!(stream.protocol_name, "mkcp");
        let socket = stream.socket_settings.unwrap();
        assert_eq!(socket.trusted_x_forwarded_for, ["X-Trusted-CDN"]);
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        assert_eq!(loaded.build().unwrap().inbounds.len(), 1);
        // tproxy enum: Go TProxyMode TProxy=1, Redirect=2
        // (encode-only; builder inbound socket fields are narrower).
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "x", "protocol": "freedom",
                "streamSettings": {"network": "tcp",
                    "sockopt": {"tproxy": "redirect"}}}]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        assert_eq!(outbound_stream(&bytes).socket_settings.unwrap().tproxy, 2);
    }

    #[test]
    fn test_convert_pb_xhttp_download_settings_roundtrip() {
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{
                "tag": "out", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                "streamSettings": {"network": "xhttp", "security": "tls",
                    "tlsSettings": {"serverName": "example.com"},
                    "xhttpSettings": {"host": "example.com", "path": "/up",
                        "mode": "packet-up",
                        "downloadSettings": {
                            "address": "203.0.113.11", "port": 8443,
                            "network": "xhttp", "security": "tls",
                            "tlsSettings": {"serverName": "dl.example.com"},
                            "xhttpSettings": {"host": "dl.example.com",
                                              "path": "/down", "mode": "stream-up"}
                        }}}
            }]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        let stream = outbound_stream(&bytes);
        assert_eq!(stream.protocol_name, "splithttp");
        // downloadSettings is inside the splithttp TypedMessage;
        // the builder roundtrip below proves it decodes and the
        // download runtime config is built from it.
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        assert_eq!(loaded.build().unwrap().outbounds.len(), 1);
    }

    #[test]
    fn test_convert_pb_tcp_ws_httpupgrade_settings() {
        // tcp header none + ws/httpupgrade acceptProxyProtocol and
        // fork httpupgrade rawRequest encode; builder consumes
        // outbound (acceptProxyProtocol is hub-only in Go).
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [
                {"tag": "tcp-out", "protocol": "vless",
                 "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                 "streamSettings": {"network": "tcp",
                    "tcpSettings": {"header": {"type": "none"},
                                    "acceptProxyProtocol": true}}},
                {"tag": "hu-out", "protocol": "vless",
                 "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                 "streamSettings": {"network": "httpupgrade",
                    "httpupgradeSettings": {"host": "example.com", "path": "/hu",
                        "acceptProxyProtocol": true,
                        "rawRequest": {"template": "GET /hu HTTP/1.1\r\nHost: example.com\r\n\r\n",
                                       "responseTimeoutMs": 5000}}}}
            ]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        assert_eq!(loaded.build().unwrap().outbounds.len(), 2);

        // tcp http header encodes (Go defaults) and the builder
        // consumes it (increment 239 runtime).
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "x", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "12345678-1234-1234-1234-123456789abc",
                               "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp",
                    "tcpSettings": {"header": {"type": "http",
                        "request": {"path": ["/login"]}}}}}]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        let stream = outbound_stream(&bytes);
        assert_eq!(stream.transport_settings[0].protocol_name, "tcp");
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        assert_eq!(loaded.build().unwrap().outbounds.len(), 1);
    }

    #[test]
    fn test_convert_pb_ssh_tcp_http_header_roundtrip_and_rejects() {
        // Increment 252: SSH + tcp http header encodes on
        // raw/tcp for both sides and the protobuf builder
        // consumes it (outbound TcpHeader upgrade slot,
        // inbound header wrapper); header+httpcustom/slowdns
        // is rejected at conversion instead of dropping the
        // tcpSettings silently.
        let header = serde_json::json!({"header": {"type": "http",
            "request": {"path": ["/ssh"], "headers": {"Host": ["ssh.example"]}},
            "response": {"status": "200", "reason": "OK"}}});
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"tag": "ssh-in", "listen": "127.0.0.1", "port": 2222,
                "protocol": "ssh",
                "settings": {"clients": [{"email": "tester@example.com",
                                          "password": "test-password"}]},
                "streamSettings": {"network": "tcp", "security": "none",
                                   "tcpSettings": header}}],
            "outbounds": [{"tag": "ssh-out", "protocol": "ssh",
                "settings": {"address": "127.0.0.1", "port": 2222,
                             "username": "tester@example.com", "password": "test-password"},
                "streamSettings": {"network": "raw", "security": "none",
                                   "rawSettings": header}}]
        }))
        .unwrap();
        let bytes = encode_proto_config(&config).unwrap();
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        let built = loaded.build().unwrap();
        assert_eq!(built.inbounds.len(), 1);
        assert!(built.outbounds.contains_key("ssh-out"));

        for (side, value) in [
            (
                "outbound httpcustom",
                serde_json::json!({"outbounds": [{"tag": "ssh-out", "protocol": "ssh",
                    "settings": {"address": "127.0.0.1", "port": 22,
                                 "username": "tester@example.com", "password": "test-password"},
                    "streamSettings": {"network": "httpcustom", "security": "none",
                        "httpcustomSettings": {"host": "ssh.example", "path": "/tunnel",
                            "rawRequest": "GET / HTTP/1.1[crlf*2][real_raw]"},
                        "tcpSettings": header}}]}),
            ),
            (
                "outbound slowdns",
                serde_json::json!({"outbounds": [{"tag": "ssh-out", "protocol": "ssh",
                    "settings": {"address": "127.0.0.1", "port": 22,
                                 "username": "tester@example.com", "password": "test-password"},
                    "streamSettings": {"network": "slowdns", "security": "none",
                        "slowdnsSettings": {"domain": "t.example.com",
                            "publicKey": "00".repeat(32), "resolver": "127.0.0.1"},
                        "tcpSettings": header}}]}),
            ),
            (
                "inbound httpcustom",
                serde_json::json!({"inbounds": [{"tag": "ssh-in", "listen": "127.0.0.1",
                    "port": 2222, "protocol": "ssh",
                    "settings": {"clients": [{"email": "tester@example.com",
                                              "password": "test-password"}]},
                    "streamSettings": {"network": "httpcustom", "security": "none",
                                       "tcpSettings": header}}],
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
            ),
        ] {
            let config: crate::infra::conf::Config = serde_json::from_value(value).unwrap();
            let error = encode_proto_config(&config).unwrap_err().to_string();
            assert!(error.contains("tcp http header"), "{side}: {error}");
            assert!(error.contains("raw/tcp"), "{side}: {error}");
        }
    }

    #[test]
    fn test_convert_pb_http_ws_tun_vless_encryption_roundtrip() {
        use crate::common::base64::Engine;
        use prost::Message;
        let b64 = |bytes: &[u8]| {
            crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        };

        // HTTP outbound over ws (plain and TLS): the pb builder
        // must consume the transport like the JSON runtime.
        for security in [
            serde_json::json!({"network": "ws",
                "wsSettings": {"path": "/ws", "host": "example.com"}}),
            serde_json::json!({"network": "ws", "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
                "wsSettings": {"path": "/ws", "host": "example.com"}}),
        ] {
            let bytes = encode_json(serde_json::json!({
                "outbounds": [{"tag": "proxy", "protocol": "http",
                    "settings": {"servers": [{"address": "203.0.113.10", "port": 8080,
                        "users": [{"user": "u", "pass": "p"}]}]},
                    "streamSettings": security}]
            }));
            let built = build_pb(&bytes);
            assert!(built.outbounds.contains_key("proxy"));
        }

        // TUN inbound has no port/listen in JSON or pb; the pb
        // build yields one device handler and no tun_devices
        // (that list is the JSON-runtime path).
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{"tag": "tun-in", "protocol": "tun",
                "settings": {"name": "xray-tun", "MTU": 1500,
                    "gateway": ["10.14.0.1/30"], "dns": ["1.1.1.1"],
                    "autoSystemRoutingTable": ["0.0.0.0/0"]}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        let built = build_pb(&bytes);
        assert_eq!(built.inbounds.len(), 1);
        assert_eq!(built.inbounds[0].1.tag(), "tun-in");
        assert!(built.tun_devices.is_empty());

        // VLESS encryption/decryption: convert must emit the Go
        // Build shape (dot-joined keys only, xorMode/seconds/
        // padding apart), not the JSON mlkem768x25519plus string.
        let client_key = b64(&[7u8; 32]);
        let server_seed = b64(&[9u8; 64]);
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "0.0.0.0", "port": 443,
                "protocol": "vless",
                "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                    "decryption": format!(
                        "mlkem768x25519plus.xorpub.600-900s.100-35-1000.50-0-111.{server_seed}")},
                "streamSettings": {"network": "tcp"}}],
            "outbounds": [{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "encryption": format!(
                            "mlkem768x25519plus.xorpub.1rtt.100-35-1000.50-0-111.{client_key}")}]}]},
                "streamSettings": {"network": "tcp"}}]
        }));
        let loaded = crate::core::load_config("protobuf", &bytes).unwrap();
        let inbound_cfg = crate::proxy::vless::inbound::config_pb::Config::decode(
            loaded.proto_inbounds[0]
                .proxy_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        assert_eq!(inbound_cfg.decryption, server_seed);
        assert_eq!(inbound_cfg.xor_mode, 1);
        assert_eq!(inbound_cfg.seconds_from, 600);
        assert_eq!(inbound_cfg.seconds_to, 900);
        assert_eq!(inbound_cfg.padding, "100-35-1000.50-0-111");
        let outbound_cfg = crate::proxy::vless::outbound::config_pb::Config::decode(
            loaded.proto_outbounds[0]
                .proxy_settings
                .as_ref()
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        let account = crate::proxy::vless::account::AccountProto::decode(
            outbound_cfg
                .vnext
                .unwrap()
                .user
                .unwrap()
                .account
                .unwrap()
                .value
                .as_slice(),
        )
        .unwrap();
        assert_eq!(account.encryption, client_key);
        assert_eq!(account.xor_mode, 1);
        assert_eq!(account.seconds, 0);
        assert_eq!(account.padding, "100-35-1000.50-0-111");
        // And the builder accepts both ends (ML-KEM seed/key init).
        let built = loaded.build().unwrap();
        assert_eq!(built.inbounds.len(), 1);
        assert!(built.outbounds.contains_key("proxy"));

        // random/0rtt + native/600s shapes roundtrip too.
        let bytes = encode_json(serde_json::json!({
            "inbounds": [{"tag": "in", "listen": "0.0.0.0", "port": 443,
                "protocol": "vless",
                "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                    "decryption": format!(
                        "mlkem768x25519plus.native.600s.{}", b64(&[3u8; 32]))},
                "streamSettings": {"network": "tcp"}}],
            "outbounds": [{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "encryption": format!(
                            "mlkem768x25519plus.random.0rtt.{}", b64(&[5u8; 32]))}]}]},
                "streamSettings": {"network": "ws",
                    "wsSettings": {"path": "/ws", "host": "example.com"}}}]
        }));
        let built = build_pb(&bytes);
        assert_eq!(built.inbounds.len(), 1);
        assert!(built.outbounds.contains_key("proxy"));

        // An unsupported encryption string fails convert honestly
        // instead of emitting pb the builder cannot decode.
        let config: crate::infra::conf::Config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.10", "port": 443,
                    "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "encryption": "mlkem768x25519plus.xorpub.1rtt.short"}]}]}}]
        }))
        .unwrap();
        let error = encode_proto_config(&config).unwrap_err();
        assert!(
            error.to_string().contains("unsupported \"encryption\""),
            "{error}"
        );
    }
}
