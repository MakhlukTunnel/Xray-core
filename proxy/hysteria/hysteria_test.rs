#[cfg(test)]
mod tests {
    use crate::proxy::hysteria::{QuicVarint, TcpRequest};
    use std::io::Cursor;

    #[tokio::test]
    async fn test_quic_varint_roundtrip() {
        let test_vals = vec![0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824];
        for val in test_vals {
            let mut buf = Vec::new();
            QuicVarint::write(val, &mut buf);
            let mut cursor = Cursor::new(buf);
            let decoded = QuicVarint::read(&mut cursor).await.unwrap();
            assert_eq!(decoded, val);
        }
    }

    #[tokio::test]
    async fn test_hysteria_tcp_request_roundtrip() {
        let req = TcpRequest::new("google.com:443", 32);
        let encoded = req.encode();

        let mut cursor = Cursor::new(encoded);
        let decoded = TcpRequest::decode(&mut cursor).await.unwrap();
        assert_eq!(&*decoded.address, "google.com:443");
        // Go ReadTCPRequest discards padding; length is not retained.
        assert_eq!(decoded.padding_len, 0);
    }
}

#[cfg(test)]
mod validator_and_conf_tests {
    use crate::infra::conf::hysteria::{
        HysteriaClientConfig, HysteriaServerConfig, HysteriaUserConfig,
    };
    use crate::proxy::hysteria::account::config::{Account, MemoryUser, Validator};

    #[test]
    fn validator_uuid_vr() {
        let validator = Validator::new();
        let auth = "123e4567-e89b-12d3-a456-426614174000";
        validator.add(MemoryUser {
            email: "u@test".into(),
            level: 1,
            account: Account::new(auth).as_account(),
        });
        assert!(validator.not_empty());
        assert_eq!(validator.get_count(), 1);
        let user = validator.get(auth).unwrap();
        assert_eq!(user.account.vr, 0x12d3);
        // Same UUID with different VR bytes matches by ID and
        // carries the presented auth/VR.
        let presented = "123e4567-e89b-9999-a456-426614174000";
        let user = validator.get(presented).unwrap();
        assert_eq!(user.account.auth, presented);
        assert_eq!(user.account.vr, 0x9999);
        assert_eq!(user.email, "u@test");
        // Unknown UUID does not fall back to exact auth.
        assert!(
            validator
                .get("123e4567-e89b-12d3-a456-426614174001")
                .is_none()
        );
        validator.del_by_email("u@test");
        assert!(!validator.not_empty());
    }

    #[test]
    fn conf_build_version_and_clients_override() {
        assert!(
            HysteriaClientConfig {
                version: 1,
                address: Some("127.0.0.1".into()),
                port: 443,
            }
            .build()
            .is_err()
        );
        let built = HysteriaClientConfig {
            version: 2,
            address: Some("example.com".into()),
            port: 8443,
        }
        .build()
        .unwrap();
        assert_eq!(built.server.unwrap().net_addr(), "example.com:8443");
        let server = HysteriaServerConfig {
            version: 2,
            users: Some(vec![HysteriaUserConfig {
                auth: "a".into(),
                level: 0,
                email: "a@test".into(),
            }]),
            clients: Some(vec![]),
        }
        .build()
        .unwrap();
        // clients present (even empty) replaces users, like Go.
        assert!(server.users.is_empty());
        assert!(
            HysteriaServerConfig {
                version: 3,
                ..Default::default()
            }
            .build()
            .is_err()
        );
    }
}
