#[cfg(test)]
mod tests {
    use super::super::transport_internet::StreamConfig;

    #[test]
    fn system_ca_selects_tls_protobuf_field_23() {
        use super::super::TlsSettingsConfig;
        use prost::Message;
        for key in ["useSystemCA", "useSystemCa"] {
            let settings: TlsSettingsConfig =
                serde_json::from_value(serde_json::json!({(key):true})).unwrap();
            assert!(settings.use_system_ca);
            assert_eq!(
                serde_json::to_value(&settings).unwrap()["useSystemCA"],
                true
            );
            assert_eq!(settings.build().unwrap().encode_to_vec(), [0xb8, 1, 1]);
            assert!(
                serde_json::from_value::<TlsSettingsConfig>(serde_json::json!({(key):"true"}))
                    .is_err()
            );
        }
        assert!(!TlsSettingsConfig::default().build().unwrap().use_system_ca);
    }

    #[test]
    fn tls_pin_and_name_lists_preserve_order_and_wire_tags() {
        use super::super::TlsSettingsConfig;
        use prost::Message;
        let config: TlsSettingsConfig = serde_json::from_value(serde_json::json!({
            "pinnedPeerCertSha256": format!(" , {},, {} ,", ["AB";32].join(":"), "12".repeat(32)),
            "verifyPeerCertByName":" a,  ,B,"
        }))
        .unwrap();
        let tls = config.build().unwrap();
        assert_eq!(tls.verify_peer_cert_by_name, ["a", "B"]);
        assert_eq!(
            tls.pinned_peer_cert_sha256,
            [vec![0xab; 32], vec![0x12; 32]]
        );
        let mut wire = vec![0x8a, 1, 1, b'a', 0x8a, 1, 1, b'B'];
        for byte in [0xab, 0x12] {
            wire.extend([0xb2, 1, 32]);
            wire.extend([byte; 32]);
        }
        assert_eq!(tls.encode_to_vec(), wire);
        for v in [serde_json::Value::Null, serde_json::json!("  , ,")] {
            let settings: TlsSettingsConfig = serde_json::from_value(serde_json::json!({
                "pinnedPeerCertSha256":v,"verifyPeerCertByName":v
            }))
            .unwrap();
            assert!(settings.build().unwrap().encode_to_vec().is_empty());
        }
    }

    #[test]
    fn tls_pin_constraints_never_fall_back_to_unverified_startup() {
        use super::super::TlsSettingsConfig;
        for value in [
            serde_json::json!({"pinnedPeerCertSha256":"gg".repeat(32)}),
            serde_json::json!({"pinnedPeerCertSha256":"ab".repeat(33)}),
            serde_json::json!({"pinnedPeerCertSha256":format!("{},aa", "cd".repeat(32))}),
            serde_json::json!({"allowInsecure":true,"pinnedPeerCertSha256":"00".repeat(32)}),
            serde_json::json!({"allowInsecure":true,"verifyPeerCertByName":"localhost"}),
            serde_json::json!({"alpn":["h2","FromMITM"]}),
        ] {
            let settings: TlsSettingsConfig = serde_json::from_value(value).unwrap();
            assert!(settings.build().is_err());
            assert!(settings.peer_policy().is_err());
        }
    }

    #[test]
    fn allow_insecure_json_accepted_user_decision() {
        // User decision 2026-12-19: allowInsecure=true stays
        // accepted in JSON even though Go 26.11.9 removed it.
        // The protobuf schema cannot represent it, so build()
        // (convert/API) still errors explicitly.
        use super::super::TlsSettingsConfig;
        use crate::transport::internet::tls::PeerPolicy;
        let settings: TlsSettingsConfig =
            serde_json::from_value(serde_json::json!({"allowInsecure":true})).unwrap();
        assert!(matches!(
            settings.peer_policy().unwrap(),
            PeerPolicy::Insecure
        ));
        assert!(settings.build().is_err());
        for value in [
            serde_json::json!({"allowInsecure":false}),
            serde_json::json!({}),
        ] {
            let settings: TlsSettingsConfig = serde_json::from_value(value).unwrap();
            assert!(matches!(
                settings.peer_policy().unwrap(),
                PeerPolicy::Standard
            ));
        }
    }

    #[test]
    fn test_stream_config_parsing() {
        let json = r#"{"network": "ws", "security": "tls"}"#;
        let cfg: StreamConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.network, Some("ws".into()));
        assert_eq!(cfg.security, Some("tls".into()));
    }

    #[test]
    fn tls_builder_preserves_inline_pem_and_alpn() {
        let settings: super::super::TlsSettingsConfig = serde_json::from_value(serde_json::json!({
            "certificates": [{"certificateFile":"", "certificate":["line1", "line2"], "usage":"VERIFY"}],
            "alpn":"h2,http/1.1", "fingerprint":"Chrome", "disableSystemRoot":true
        })).unwrap();
        let message = settings.build().unwrap();
        assert_eq!(message.next_protocol, ["h2", "http/1.1"]);
        assert_eq!(message.fingerprint, "chrome");
        assert!(message.disable_system_root);
        let cert = &message.certificate[0];
        assert_eq!(cert.certificate, b"line1\nline2");
        assert_eq!(cert.usage, 1);
        assert!(cert.one_time_loading);
    }

    #[test]
    fn tls_builder_rejects_invalid_or_unrepresentable_settings() {
        for value in [
            serde_json::json!({"certificates":[{"certificate":[]}]}),
            serde_json::json!({"fingerprint":"invalid-fingerprint"}),
            serde_json::json!({"alpn":["fromMitm", "h2"]}),
            serde_json::json!({"allowInsecure":true}),
        ] {
            let settings: super::super::TlsSettingsConfig = serde_json::from_value(value).unwrap();
            assert!(settings.build().is_err());
        }
    }

    #[test]
    fn one_ring_server_name_resolves_like_mt_box_baseline() {
        use super::super::TlsSettingsConfig;
        use crate::transport::internet::tls::PeerPolicy;
        // Marker: REAL is the SNI, BUG rides in the internal
        // fingerprint, ALPN forced http/1.1, verification off,
        // configured fingerprint ignored.
        let settings: TlsSettingsConfig = serde_json::from_value(serde_json::json!({
            "serverName": "onering:REAL.example:bug.example",
            "fingerprint": "not-a-real-fingerprint",
            "alpn": ["h2", "http/1.1"]
        }))
        .unwrap();
        assert!(matches!(
            settings.peer_policy().unwrap(),
            PeerPolicy::Insecure
        ));
        let built = settings.build().unwrap();
        assert_eq!(built.server_name, "real.example");
        assert_eq!(built.fingerprint, "onering:bug.example");
        assert_eq!(built.next_protocol, ["http/1.1"]);
        // IPv6 bug name, explicit allowInsecure alongside.
        let settings: TlsSettingsConfig = serde_json::from_value(serde_json::json!({
            "serverName": "onering:real.example:[2001:db8::1]",
            "allowInsecure": true
        }))
        .unwrap();
        assert_eq!(settings.build().unwrap().fingerprint, "onering:2001:db8::1");
        // Pins / name constraints / ECH conflict; malformed
        // marker and a directly written onering fingerprint fail.
        for value in [
            serde_json::json!({"serverName":"onering:real.example:bug.example","pinnedPeerCertSha256":"00".repeat(32)}),
            serde_json::json!({"serverName":"onering:real.example:bug.example","verifyPeerCertByName":"localhost"}),
            serde_json::json!({"serverName":"onering:real.example:bug.example","echConfigList":"AAAA"}),
            serde_json::json!({"serverName":"onering::bug.example"}),
            serde_json::json!({"serverName":"real.example","fingerprint":"onering:bug.example"}),
        ] {
            let settings: TlsSettingsConfig = serde_json::from_value(value).unwrap();
            assert!(settings.build().is_err());
            assert!(settings.peer_policy().is_err() || settings.build().is_err());
        }
    }

    #[test]
    fn one_ring_carrier_gate_and_client_build() {
        use super::super::conf::{StreamSettingsConfig, build_optional_tls};
        let stream = |network: &str, alpn: serde_json::Value| -> StreamSettingsConfig {
            serde_json::from_value(serde_json::json!({
                "network": network,
                "security": "tls",
                "tlsSettings": {"serverName": "onering:real.example:bug.example", "alpn": alpn}
            }))
            .unwrap()
        };
        // TCP/WS carriers build; SNI is REAL, dial address is
        // untouched (it never reaches this function as a name).
        for network in ["tcp", "raw", "ws", "httpupgrade", "xhttp"] {
            let (client, sni) = build_optional_tls(
                Some(&stream(network, serde_json::json!(["h2"]))),
                "dial.example",
            )
            .unwrap_or_else(|e| panic!("{network}: {e}"));
            let client = client.expect("tls client");
            assert_eq!(sni.as_deref(), Some("real.example"), "{network}");
            assert!(client.allow_insecure(), "{network}");
            assert_eq!(client.alpn_protocols(), [b"http/1.1".to_vec()], "{network}");
        }
        // gRPC and QUIC carriers reject, with the baseline texts.
        let err = build_optional_tls(Some(&stream("grpc", serde_json::json!([]))), "dial.example")
            .err()
            .expect("grpc must reject OneRing")
            .to_string();
        assert!(err.contains("incompatible with gRPC"), "{err}");
        for (network, alpn) in [
            ("hysteria", serde_json::json!([])),
            ("masque", serde_json::json!([])),
            ("xhttp", serde_json::json!(["h3"])),
        ] {
            let err = build_optional_tls(Some(&stream(network, alpn)), "dial.example")
                .err()
                .expect("QUIC carrier must reject OneRing")
                .to_string();
            assert!(err.contains("not QUIC"), "{network}: {err}");
        }
        // MASQUE over HTTP/2 is TCP TLS, so OneRing applies.
        assert!(
            build_optional_tls(
                Some(&stream("masque", serde_json::json!(["h2"]))),
                "dial.example"
            )
            .is_ok()
        );
    }
}
