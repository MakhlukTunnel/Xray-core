use super::{
    config::{Account, CipherType},
    protocol::{AeadStream, make_udp_packet, write_target_address},
    validator::{MemoryUser, Validator},
};
use crate::common::{net::Destination, protocol::user_pb::User, serial::TypedMessage};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
fn user(email: &str, password: &str, cipher: CipherType, level: u32) -> MemoryUser {
    MemoryUser {
        account: Account::new(cipher, password).unwrap(),
        email: email.into(),
        level,
    }
}
#[test]
fn registry_follows_go_duplicate_casefold_and_swap_remove_rules() {
    let registry = Validator::default();
    registry.add(user("A@example.com", "a", CipherType::Aes128Gcm, 1));
    registry.add(user("a@example.com", "b", CipherType::Aes128Gcm, 2));
    registry.add(user("last", "c", CipherType::Aes256Gcm, 3));
    assert_eq!(registry.get_count(), 3);
    assert_eq!(registry.get_by_email("a@EXAMPLE.com").unwrap().level, 1);
    let snapshot = registry.get_all();
    registry.del("a@EXAMPLE.com").unwrap();
    assert_eq!(snapshot.len(), 3);
    let users = registry.get_all();
    assert_eq!(users[0].email, "last");
    assert_eq!(users[1].level, 2);
    assert_eq!(registry.get_by_email("a@example.com").unwrap().level, 2);
    assert!(registry.del("").is_err());
    assert!(registry.del("missing").is_err());
    assert!(registry.get_by_email("").is_none());
    for (email, query) in [("Σ", "ς"), ("ſ", "S"), ("ϐ", "Β"), ("K", "k")] {
        registry.add(user(email, "p", CipherType::Aes128Gcm, 9));
        assert_eq!(registry.get_by_email(query).unwrap().level, 9);
    }
    registry.add(user("İ", "p", CipherType::Aes128Gcm, 4));
    assert!(registry.get_by_email("i\u{307}").is_none());
    registry.add(user("i", "p", CipherType::Aes128Gcm, 10));
    assert_eq!(registry.get_by_email("İ").unwrap().level, 10);
}
#[tokio::test]
async fn registry_matches_each_cipher_tcp_and_udp_then_removal_rejects_it() {
    let registry = Validator::default();
    for (i, cipher) in [
        CipherType::Aes128Gcm,
        CipherType::Aes256Gcm,
        CipherType::ChaCha20Poly1305,
        CipherType::XChaCha20Poly1305,
    ]
    .into_iter()
    .enumerate()
    {
        let account = Account::new(cipher, format!("p{i}")).unwrap();
        registry.add(MemoryUser {
            account: account.clone(),
            email: format!("u{i}"),
            level: i as u32,
        });
        let packet = make_udp_packet(
            &account,
            Destination::udp("127.0.0.1".parse().unwrap(), 1234),
            b"test string".to_vec(),
        )
        .unwrap();
        let (matched, _, payload) = registry.decode_udp(&packet).unwrap();
        assert_eq!(matched.email, format!("u{i}"));
        assert_eq!(payload, b"test string");
        let (a, mut b) = tokio::io::duplex(1024);
        let mut stream = AeadStream::new(Box::pin(a), account).unwrap();
        write_target_address(
            &mut stream,
            &Destination::tcp("127.0.0.1".parse().unwrap(), 1234),
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();
        let mut probe = [0; 50];
        b.read_exact(&mut probe).await.unwrap();
        assert_eq!(registry.match_tcp(&probe).unwrap().email, format!("u{i}"));
        registry.del(&format!("u{i}")).unwrap();
        assert!(registry.decode_udp(&packet).is_err());
        assert!(registry.match_tcp(&probe).is_err());
    }
}
#[test]
fn protobuf_users_reject_missing_and_invalid_accounts_and_canonicalize_iv_check() {
    assert!(MemoryUser::from_protobuf(User::default()).is_err());
    assert!(
        MemoryUser::from_protobuf(User {
            account: Some(TypedMessage::new("other", vec![])),
            ..Default::default()
        })
        .is_err()
    );
    let pb = super::config_pb::Account {
        password: String::new(),
        cipher_type: 5,
        iv_check: true,
    };
    let user = MemoryUser::from_protobuf(User {
        account: Some(TypedMessage::new(
            "xray.proxy.shadowsocks.Account",
            pb.encode_to_vec(),
        )),
        email: "e".into(),
        level: 7,
    })
    .unwrap();
    assert_eq!(user.level, 7);
    assert_eq!(user.email, "e");
    let pb =
        super::config_pb::Account::decode(user.to_protobuf().account.unwrap().value.as_slice())
            .unwrap();
    assert!(!pb.iv_check);
    assert_eq!(pb.password, "");
}

#[test]
fn registry_operations_match_independent_go_snapshots() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("testdata/xray_registry.json")).unwrap();
    let registry = Validator::default();
    for row in rows {
        let email = row["email"].as_str().unwrap();
        match row["op"].as_str().unwrap() {
            "add" => registry.add(user(
                email,
                "p",
                CipherType::Aes128Gcm,
                row["level"].as_u64().unwrap() as u32,
            )),
            "get" => assert_eq!(
                registry.get_by_email(email).map(|u| u.level),
                row["found_level"].as_u64().map(|n| n as u32),
                "query {email}"
            ),
            "del" => assert_eq!(
                registry.del(email).is_err(),
                row["error"].as_bool().unwrap(),
                "delete {email}"
            ),
            _ => unreachable!(),
        }
        let expected: Vec<_> = row["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let actual: Vec<_> = registry
            .get_all()
            .into_iter()
            .map(|u| u.email.clone())
            .collect();
        assert_eq!(actual, expected, "{row}");
        assert_eq!(registry.get_count(), expected.len());
    }
}

#[tokio::test]
async fn user_mutation_changes_new_handshakes_and_preserves_accepted_streams() {
    use crate::features::inbound::InboundHandler;
    let settings:crate::infra::conf::shadowsocks::ShadowsocksServerConfig=serde_json::from_value(serde_json::json!({"clients":[{"method":"aes-128-gcm","password":"p","email":"a","level":3}]})).unwrap();
    let server = super::server::Server::from_protobuf("ss", settings.build().unwrap()).unwrap();
    let registry = server.users().unwrap();
    let account = Account::new(CipherType::Aes128Gcm, "p").unwrap();
    async fn request(account: Account) -> (AeadStream, crate::common::net::BoxStream) {
        let (a, b) = tokio::io::duplex(1024);
        let mut client = AeadStream::new(Box::pin(a), account).unwrap();
        write_target_address(
            &mut client,
            &Destination::tcp("127.0.0.1".parse().unwrap(), 1234),
        )
        .await
        .unwrap();
        client.flush().await.unwrap();
        (client, Box::pin(b))
    }
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut client, transport) = request(account.clone()).await;
        let mut accepted = server
            .handle_connection(transport, "127.0.0.1:3000".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(accepted.session.user.as_ref().unwrap().level, 3);
        registry.del("A").unwrap();
        client.write_all(b"active").await.unwrap();
        client.flush().await.unwrap();
        let mut payload = [0; 6];
        accepted.stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"active");
        let (_, transport) = request(account.clone()).await;
        assert!(
            server
                .handle_connection(transport, "127.0.0.1:3000".parse().unwrap())
                .await
                .is_err()
        );
        registry.add(MemoryUser {
            account,
            email: "b".into(),
            level: 9,
        });
        let (_client, transport) = request(Account::new(CipherType::Aes128Gcm, "p").unwrap()).await;
        let accepted = server
            .handle_connection(transport, "127.0.0.1:3000".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(accepted.session.user.unwrap().email, "b");
    })
    .await
    .expect("user mutation handshake timed out");
}
