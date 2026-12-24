use super::{account::AccountProto, inbound::Handler, validator::MemoryValidator};
use crate::{
    common::{protocol::user_pb::User, serial::TypedMessage},
    features::inbound::InboundHandler,
    proxy::vless::validator::Validator,
};
use prost::Message;

fn user(email: &str, id: &str) -> User {
    User {
        level: 7,
        email: email.into(),
        account: Some(TypedMessage::new(
            "xray.proxy.vless.Account",
            AccountProto {
                id: id.into(),
                flow: "xtls-rprx-vision".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        )),
    }
}

#[test]
fn handler_user_manager_adds_lists_queries_and_removes_vless_users() {
    let handler = Handler::new("vless-in", Vec::new());
    let manager = InboundHandler::user_manager(&handler).unwrap();
    let account = user("MiXeD@example.test", "66ad4540-b58c-4ad2-9926-ea63445a9b57");

    manager.add_user(account.clone()).unwrap();
    assert_eq!(manager.get_users_count(), 1);
    assert_eq!(
        manager.get_user("mixed@EXAMPLE.test"),
        Some(account.clone())
    );
    assert_eq!(manager.get_users(), vec![account.clone()]);

    manager.remove_user("MIXED@example.test").unwrap();
    assert_eq!(manager.get_users_count(), 0);
    assert!(manager.get_user("mixed@example.test").is_none());
    assert!(manager.get_users().is_empty());
}

#[test]
fn handler_user_manager_rejects_bad_accounts_and_duplicate_emails() {
    let handler = Handler::new("vless-in", Vec::new());
    let manager = InboundHandler::user_manager(&handler).unwrap();
    let first = user("same@example.test", "66ad4540-b58c-4ad2-9926-ea63445a9b57");
    manager.add_user(first.clone()).unwrap();
    assert!(
        manager
            .add_user(user(
                "SAME@example.test",
                "b3e4e5f7-1fb8-4ed0-b8a8-0500ac06fd22"
            ))
            .is_err()
    );

    let mut wrong_type = user("wrong@example.test", "8d4e55a1-5fa0-429a-b175-b35512cfa911");
    wrong_type.account.as_mut().unwrap().r#type = "xray.proxy.vmess.Account".into();
    assert!(manager.add_user(wrong_type).is_err());

    let mut bad_id = user("bad-id@example.test", "not-a-uuid");
    bad_id.account.as_mut().unwrap().value = AccountProto {
        id: "not-a-uuid".into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(manager.add_user(bad_id).is_err());
    assert_eq!(manager.get_users_count(), 1);
}

#[test]
fn vless_empty_email_user_authenticates_but_is_not_in_email_queries() {
    let handler = Handler::new("vless-in", Vec::new());
    let manager = InboundHandler::user_manager(&handler).unwrap();
    manager
        .add_user(user("", "66ad4540-b58c-4ad2-9926-ea63445a9b57"))
        .unwrap();
    assert_eq!(manager.get_users_count(), 0);
    assert!(manager.get_users().is_empty());
    assert!(manager.get_user("").is_none());
}

#[test]
fn vless_validator_keeps_flow_for_runtime_authorization() {
    let validator = MemoryValidator::new();
    let user = user(
        "vision@example.test",
        "66ad4540-b58c-4ad2-9926-ea63445a9b57",
    );
    validator.add_api_user(user).unwrap();
    let id = crate::common::uuid::Uuid::parse_str("66ad4540-b58c-4ad2-9926-ea63445a9b57").unwrap();
    assert_eq!(validator.get_flow(&id).as_deref(), Some("xtls-rprx-vision"));
}
