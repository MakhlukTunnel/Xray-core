#[cfg(test)]
mod tests {
    use super::super::ech::{
        DUMMY_FALLBACK_ECH_CONFIG, EchServerKey, EchSettings, HPKE_SUITES, convert_to_ech_keys,
        encode_ech_keys, encode_svcb_ech_param, go_base64_decode, hpke_suite, parse_ech_config,
        parse_svcb_ech_param, resolve_ech_config_list, server_ech_keys,
    };
    use crate::common::base64::Engine;

    #[test]
    fn test_ech_keys_encode_decode_roundtrip() {
        let keys = vec![
            EchServerKey {
                private_key: vec![0x11, 0x22, 0x33, 0x44],
                config: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            },
            EchServerKey {
                private_key: vec![0x55, 0x66],
                config: vec![0x77, 0x88, 0x99],
            },
        ];
        let encoded = encode_ech_keys(&keys);
        let decoded = convert_to_ech_keys(&encoded).expect("should decode cleanly");
        assert_eq!(decoded, keys);
    }

    #[test]
    fn test_ech_keys_invalid_length() {
        for truncated in [
            vec![0x00],
            vec![0x00, 0x10, 0x01, 0x02],
            vec![0x00, 0x01, 0xaa, 0x00, 0x05, 0xbb],
        ] {
            let res = convert_to_ech_keys(&truncated);
            assert_eq!(res.unwrap_err(), "goech: invalid length");
        }
    }

    #[test]
    fn test_svcb_ech_param_extraction() {
        let dummy_ech = vec![0x00, 0x40, 0xfe, 0x0d, 0x10, 0x20];
        let mut svcb_record = Vec::new();
        svcb_record.extend_from_slice(&1u16.to_be_bytes());
        svcb_record.extend_from_slice(&3u16.to_be_bytes());
        svcb_record.extend_from_slice(b"h2\0");
        svcb_record.extend_from_slice(&encode_svcb_ech_param(&dummy_ech));
        svcb_record.extend_from_slice(&4u16.to_be_bytes());
        svcb_record.extend_from_slice(&4u16.to_be_bytes());
        svcb_record.extend_from_slice(&[1, 1, 1, 1]);
        let extracted = parse_svcb_ech_param(&svcb_record).expect("must find ECH param");
        assert_eq!(extracted, dummy_ech);
        assert!(parse_svcb_ech_param(&svcb_record[..7]).is_none());
    }

    #[test]
    fn test_go_base64_decode() {
        assert_eq!(go_base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(go_base64_decode("aGVs\r\nbG8=").unwrap(), b"hello");
        assert_eq!(
            go_base64_decode("!!!not-base64!!!").unwrap_err(),
            "illegal base64 data at input byte 0"
        );
        assert_eq!(
            go_base64_decode("aGVsbG8*").unwrap_err(),
            "illegal base64 data at input byte 7"
        );
    }

    #[tokio::test]
    async fn test_resolve_ech_config_list_base64_and_dummy() {
        let raw = vec![0x10, 0x20, 0x30, 0x40];
        let settings = EchSettings {
            config_list: crate::common::base64::engine::general_purpose::STANDARD.encode(&raw),
            sockopt: None,
        };
        assert_eq!(resolve_ech_config_list(&settings, "example.com").await, raw);
        // Invalid base64: Go logs and falls back to the dummy
        // config so the dial fails.
        let settings = EchSettings {
            config_list: "!!!".into(),
            sockopt: None,
        };
        assert_eq!(
            resolve_ech_config_list(&settings, "example.com").await,
            DUMMY_FALLBACK_ECH_CONFIG
        );
        // DNS form without a domain serverName: same dummy.
        let settings = EchSettings {
            config_list: "udp://127.0.0.1:9".into(),
            sockopt: None,
        };
        assert_eq!(
            resolve_ech_config_list(&settings, "192.0.2.1").await,
            DUMMY_FALLBACK_ECH_CONFIG
        );
    }

    fn test_ech_config(kem: u16, public_key: &[u8]) -> Vec<u8> {
        let mut contents = vec![0x42u8];
        contents.extend_from_slice(&kem.to_be_bytes());
        contents.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
        contents.extend_from_slice(public_key);
        contents.extend_from_slice(&8u16.to_be_bytes());
        contents.extend_from_slice(&[0, 1, 0, 1, 0, 1, 0, 3]);
        contents.push(0); // maximum_name_length
        contents.push(14);
        contents.extend_from_slice(b"public.example");
        contents.extend_from_slice(&0u16.to_be_bytes());
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        config
    }

    #[test]
    fn test_parse_ech_config_and_server_keys() {
        let suite = hpke_suite(0x0020, 1, 1).unwrap();
        let (public, private) = suite.generate_key_pair().unwrap();
        let config = test_ech_config(0x0020, &public.0);
        let parsed = parse_ech_config(&config).unwrap();
        assert_eq!(parsed.config_id, 0x42);
        assert_eq!(parsed.kem_id, 0x0020);
        assert_eq!(parsed.public_name, "public.example");
        assert_eq!(parsed.suites, vec![(1, 1), (1, 3)]);
        let encoded = encode_ech_keys(&[EchServerKey {
            private_key: private.secret_bytes().to_vec(),
            config,
        }]);
        let keys = server_ech_keys(&encoded).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(server_ech_keys(&[0, 9, 1]).is_err());
    }

    #[test]
    fn test_hpke_all_suites_roundtrip_and_sequence() {
        assert_eq!(HPKE_SUITES.len(), 36);
        for suite in HPKE_SUITES {
            let (public, private) = suite.generate_key_pair().unwrap();
            let (enc, mut sealer) = suite.setup_sealer(b"tls ech\0config", &public).unwrap();
            let mut opener = suite
                .setup_opener(&enc, b"tls ech\0config", &private)
                .unwrap();
            for i in 0..3 {
                let plaintext = format!("inner hello {i}");
                let ciphertext = sealer.seal(b"outer aad", plaintext.as_bytes()).unwrap();
                assert_eq!(
                    opener.open(b"outer aad", &ciphertext).unwrap(),
                    plaintext.as_bytes()
                );
            }
            // Tampered AAD must fail.
            let (enc, ciphertext) = suite.seal(b"info", b"aad", b"secret", &public).unwrap();
            assert!(
                suite
                    .open(&enc, b"info", b"wrong", &ciphertext, &private)
                    .is_err()
            );
            assert_eq!(
                suite
                    .open(&enc, b"info", b"aad", &ciphertext, &private)
                    .unwrap(),
                b"secret"
            );
        }
    }
}
