use super::{
    config::{Account, CipherType},
    config_pb,
};
use prost::Message;

#[test]
fn cipher_aliases_and_password_validation_follow_xray() {
    for (aliases, cipher) in [
        (
            &["aes-128-gcm", "AEAD_AES_128_GCM"][..],
            CipherType::Aes128Gcm,
        ),
        (
            &["aes-256-gcm", "AEAD_AES_256_GCM"][..],
            CipherType::Aes256Gcm,
        ),
        (
            &[
                "chacha20-poly1305",
                "chacha20-ietf-poly1305",
                "aead_chacha20_poly1305",
            ][..],
            CipherType::ChaCha20Poly1305,
        ),
        (
            &[
                "xchacha20-poly1305",
                "xchacha20-ietf-poly1305",
                "aead_xchacha20_poly1305",
            ][..],
            CipherType::XChaCha20Poly1305,
        ),
    ] {
        for alias in aliases {
            assert_eq!(CipherType::parse(alias), Some(cipher));
        }
        assert!(Account::new(cipher, "p").is_ok());
        assert!(Account::new(cipher, "").is_err());
    }
    for alias in ["none", "des-cbc", "2022-blake3-aes-128-gcm"] {
        assert_eq!(CipherType::parse(alias), None);
    }
}

#[test]
fn protobuf_account_has_upstream_field_tags_and_enum_values() {
    let config = config_pb::Account {
        password: "p".into(),
        cipher_type: config_pb::CipherType::Aes128Gcm as i32,
        iv_check: true,
    };
    assert_eq!(config.encode_to_vec(), [0x0a, 1, b'p', 0x10, 5, 0x18, 1]);
    for (wire, expected) in [
        (5, config_pb::CipherType::Aes128Gcm),
        (6, config_pb::CipherType::Aes256Gcm),
        (7, config_pb::CipherType::Chacha20Poly1305),
        (8, config_pb::CipherType::Xchacha20Poly1305),
    ] {
        assert_eq!(config_pb::CipherType::try_from(wire).unwrap(), expected);
    }
}
