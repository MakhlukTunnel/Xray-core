use super::command_pb::*;
use crate::common::{protocol::user_pb::User, serial::TypedMessage};
use crate::core::config_pb::{InboundHandlerConfig, OutboundHandlerConfig};
use prost::Message;

// Fixtures are encoded by protoc using /root/Xray-core's schemas, independently
// of the Rust types under test. Check both decoding and byte-for-byte encoding.
fn check<M: Message + Default + PartialEq + std::fmt::Debug>(name: &str, expected: M) {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("testdata/xray_wire.json")).unwrap();
    let bytes = crate::common::hex::decode(fixtures[name]["hex"].as_str().unwrap()).unwrap();
    assert_eq!(M::decode(bytes.as_slice()).unwrap(), expected, "{name}");
    assert_eq!(expected.encode_to_vec(), bytes, "{name}");
}

fn typed(name: &str, value: &[u8]) -> Option<TypedMessage> {
    Some(TypedMessage::new(name, value.to_vec()))
}

#[test]
fn handler_commands_match_xray_protobuf_wire() {
    let user = User {
        level: 7,
        email: "user@test".into(),
        account: typed("test.Account", &[1, 2]),
    };
    check(
        "AddUserOperation",
        AddUserOperation {
            user: Some(user.clone()),
        },
    );
    check(
        "RemoveUserOperation",
        RemoveUserOperation {
            email: "user@test".into(),
        },
    );
    check(
        "AddInboundRequest",
        AddInboundRequest {
            inbound: Some(InboundHandlerConfig {
                tag: "in".into(),
                receiver_settings: typed("test.Receiver", &[1, 2]),
                proxy_settings: typed("test.Proxy", &[3]),
            }),
        },
    );
    check(
        "RemoveInboundRequest",
        RemoveInboundRequest { tag: "in".into() },
    );
    check(
        "AlterInboundRequest",
        AlterInboundRequest {
            tag: "in".into(),
            operation: typed("test.Op", &[1, 2]),
        },
    );
    check(
        "ListInboundsRequest",
        ListInboundsRequest { is_only_tags: true },
    );
    check(
        "ListInboundsResponse",
        ListInboundsResponse {
            inbounds: vec![
                InboundHandlerConfig::new("in"),
                InboundHandlerConfig::new("in2"),
            ],
        },
    );
    check(
        "GetInboundUserRequest",
        GetInboundUserRequest {
            tag: "in".into(),
            email: "user@test".into(),
        },
    );
    check(
        "GetInboundUserResponse",
        GetInboundUserResponse { users: vec![user] },
    );
    check(
        "GetInboundUsersCountResponse",
        GetInboundUsersCountResponse { count: 1_i64 << 32 },
    );
    check(
        "AddOutboundRequest",
        AddOutboundRequest {
            outbound: Some(OutboundHandlerConfig {
                tag: "out".into(),
                sender_settings: typed("test.Sender", &[1, 2]),
                proxy_settings: typed("test.Proxy", &[3]),
                expire: -1,
                comment: "note".into(),
            }),
        },
    );
    check(
        "RemoveOutboundRequest",
        RemoveOutboundRequest { tag: "out".into() },
    );
    check(
        "AlterOutboundRequest",
        AlterOutboundRequest {
            tag: "out".into(),
            operation: typed("test.Op", &[1, 2]),
        },
    );
    check(
        "ListOutboundsResponse",
        ListOutboundsResponse {
            outbounds: vec![
                OutboundHandlerConfig {
                    expire: -1,
                    comment: "note".into(),
                    ..OutboundHandlerConfig::new("out")
                },
                OutboundHandlerConfig::new("out2"),
            ],
        },
    );
    check("AddInboundResponse", AddInboundResponse {});
    check("RemoveInboundResponse", RemoveInboundResponse {});
    check("AlterInboundResponse", AlterInboundResponse {});
    check("AddOutboundResponse", AddOutboundResponse {});
    check("RemoveOutboundResponse", RemoveOutboundResponse {});
    check("AlterOutboundResponse", AlterOutboundResponse {});
    check("ListOutboundsRequest", ListOutboundsRequest {});
    check("Config", Config {});
}

#[test]
fn handler_commands_preserve_message_presence_and_validate_wire() {
    assert_eq!(AddInboundRequest::decode(&[][..]).unwrap().inbound, None);
    let empty = AddInboundRequest {
        inbound: Some(InboundHandlerConfig::default()),
    };
    assert_eq!(empty.encode_to_vec(), vec![0x0a, 0x00]);
    assert_eq!(AddInboundRequest::decode(&[0x0a, 0x00][..]).unwrap(), empty);
    assert!(AddInboundRequest::decode(&[0x0a, 0x02, 0x0a][..]).is_err());
    // Proto3 consumers ignore unknown fields when decoding newer senders.
    assert_eq!(
        RemoveInboundRequest::decode(&[0x0a, 2, b'i', b'n', 0x78, 1][..])
            .unwrap()
            .tag,
        "in"
    );
}
