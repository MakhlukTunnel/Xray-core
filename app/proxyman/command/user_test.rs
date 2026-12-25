use super::{HandlerService, command_pb::*};
use crate::{
    common::{protocol::user_pb::User, serial::TypedMessage},
    core::{Instance, config_pb::InboundHandlerConfig, wire},
    features::inbound::InboundManager,
    proxy::shadowsocks::{
        config_pb,
        protocol::{Account, AeadStream, CipherType, write_target_address},
    },
};
use prost::Message;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn typed<M: Message>(name: &str, message: &M) -> TypedMessage {
    TypedMessage::new(name, message.encode_to_vec())
}
fn user(email: &str, password: &str, level: u32) -> User {
    User {
        email: email.into(),
        level,
        account: Some(typed(
            "xray.proxy.shadowsocks.Account",
            &config_pb::Account {
                password: password.into(),
                cipher_type: 5,
                iv_check: true,
            },
        )),
    }
}
async fn setup() -> (Instance, HandlerService) {
    let instance = Instance::new(
        serde_json::from_value(serde_json::json!({
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8"]}]},"tag":"direct"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let service = HandlerService::new(Some(instance.inbound_manager.clone()), None)
        .with_dispatcher(instance.dispatcher.clone());
    service
        .add_inbound_rpc(AddInboundRequest {
            inbound: Some(InboundHandlerConfig {
                tag: "ss".into(),
                receiver_settings: Some(typed(
                    "xray.app.proxyman.ReceiverConfig",
                    &wire::app::proxyman::ReceiverConfig {
                        port_list: Some(wire::common::net::PortList {
                            range: vec![wire::common::net::PortRange {
                                from: 12345,
                                to: 12345,
                            }],
                        }),
                        sniffing_settings: Some(wire::app::proxyman::SniffingConfig {
                            enabled: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )),
                proxy_settings: Some(typed(
                    "xray.proxy.shadowsocks.ServerConfig",
                    &config_pb::ServerConfig::default(),
                )),
            }),
        })
        .await
        .unwrap();
    (instance, service)
}
fn alter(operation: TypedMessage) -> AlterInboundRequest {
    AlterInboundRequest {
        tag: "ss".into(),
        operation: Some(operation),
    }
}

#[tokio::test]
async fn user_rpc_matches_actual_go_service_responses_and_rejections() {
    let (_instance, service) = setup().await;
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../testing/interop/handler_api/users.json"
    ))
    .unwrap();
    for (index, row) in rows.into_iter().enumerate() {
        let bytes = crate::common::hex::decode(row["request"].as_str().unwrap()).unwrap();
        let result = match row["method"].as_str().unwrap() {
            "AlterInbound" => service
                .alter_inbound_rpc(AlterInboundRequest::decode(bytes.as_slice()).unwrap())
                .await
                .map(|r| r.encode_to_vec()),
            "GetInboundUsers" => service
                .get_inbound_users_rpc(GetInboundUserRequest::decode(bytes.as_slice()).unwrap())
                .await
                .map(|r| r.encode_to_vec()),
            "GetInboundUsersCount" => service
                .get_inbound_users_count_rpc(
                    GetInboundUserRequest::decode(bytes.as_slice()).unwrap(),
                )
                .await
                .map(|r| r.encode_to_vec()),
            _ => unreachable!(),
        };
        if row["error"].as_str().unwrap().is_empty() {
            assert_eq!(
                crate::common::hex::encode(result.unwrap()),
                row["response"].as_str().unwrap(),
                "case {index}"
            );
        } else {
            assert!(result.is_err(), "case {index}: {row}");
        }
    }
}

#[tokio::test]
async fn user_mutation_changes_new_handshakes_and_preserves_accepted_streams() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (instance, service) = setup().await;
        let add = typed(
            "xray.app.proxyman.command.AddUserOperation",
            &AddUserOperation {
                user: Some(user("MiXeD", "password", 17)),
            },
        );
        service.alter_inbound_rpc(alter(add)).await.unwrap();
        let handler = instance.inbound_manager.get_handler("ss").await.unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let mut client = AeadStream::new(
            Box::pin(client),
            Account::new(CipherType::Aes128Gcm, "password").unwrap(),
        )
        .unwrap();
        write_target_address(
            &mut client,
            &crate::common::net::Destination::tcp("127.0.0.1".parse().unwrap(), 80),
        )
        .await
        .unwrap();
        client.write_all(b"first").await.unwrap();
        client.flush().await.unwrap();
        let mut accepted = handler
            .handle_connection(Box::pin(server), "127.0.0.1:9".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(accepted.session.user.as_ref().unwrap().email, "MiXeD");
        assert_eq!(accepted.session.user.as_ref().unwrap().level, 17);
        service
            .alter_inbound_rpc(alter(typed(
                "xray.app.proxyman.command.RemoveUserOperation",
                &RemoveUserOperation {
                    email: "mixed".into(),
                },
            )))
            .await
            .unwrap();
        let mut payload = [0; 5];
        accepted.stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"first");
        client.write_all(b"later").await.unwrap();
        client.flush().await.unwrap();
        accepted.stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"later");
        let (client, server) = tokio::io::duplex(1024);
        let mut client = AeadStream::new(
            Box::pin(client),
            Account::new(CipherType::Aes128Gcm, "password").unwrap(),
        )
        .unwrap();
        write_target_address(
            &mut client,
            &crate::common::net::Destination::tcp("127.0.0.1".parse().unwrap(), 80),
        )
        .await
        .unwrap();
        client.flush().await.unwrap();
        assert!(
            handler
                .handle_connection(Box::pin(server), "127.0.0.1:9".parse().unwrap())
                .await
                .is_err()
        );
        assert_eq!(
            service
                .get_inbound_users_count_rpc(GetInboundUserRequest {
                    tag: "ss".into(),
                    email: "ignored".into()
                })
                .await
                .unwrap()
                .count,
            0
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn user_rpc_rejects_non_user_handlers_and_static_json_exposes_registry() {
    let instance=Instance::new(serde_json::from_value(serde_json::json!({"inbounds":[
        {"tag":"ss","protocol":"shadowsocks","port":12345,"sniffing":{"enabled":true},"settings":{"method":"aes-128-gcm","password":"p","email":"initial"}},
        {"tag":"http","protocol":"http","port":12346}
    ]})).unwrap()).unwrap();
    let service = HandlerService::new(Some(instance.inbound_manager.clone()), None);
    let req = |tag: &str| GetInboundUserRequest {
        tag: tag.into(),
        email: String::new(),
    };
    assert_eq!(
        service
            .get_inbound_users_rpc(req("ss"))
            .await
            .unwrap()
            .users[0]
            .email,
        "initial"
    );
    assert!(service.get_inbound_users_rpc(req("http")).await.is_err());
    assert!(
        service
            .get_inbound_users_count_rpc(req("http"))
            .await
            .is_err()
    );
    let mut op = alter(typed(
        "xray.app.proxyman.command.AddUserOperation",
        &AddUserOperation {
            user: Some(user("e", "p", 0)),
        },
    ));
    op.tag = "http".into();
    assert!(service.alter_inbound_rpc(op).await.is_err());
    // A wrapper exposing the live registry must not retain a separate copy.
    let handler = instance.inbound_manager.get_handler("ss").await.unwrap();
    service
        .alter_inbound_rpc(alter(typed(
            "xray.app.proxyman.command.RemoveUserOperation",
            &RemoveUserOperation {
                email: "INITIAL".into(),
            },
        )))
        .await
        .unwrap();
    assert_eq!(handler.user_manager().unwrap().get_users_count(), 0);
}

#[tokio::test]
async fn ssh_user_rpc_add_list_remove_through_handler_service() {
    // SSH joins the HandlerService user manager like trojan/vless:
    // AlterInbound add/remove + GetInboundUsers[/Count] against the
    // live inbound registry (email = SSH login username).
    let instance = Instance::new(
        serde_json::from_value(serde_json::json!({"inbounds":[
            {"tag":"ssh","protocol":"ssh","port":12347,"settings":{"clients":[
                {"email":"alice@example.com","password":"secret"}
            ]}}
        ]}))
        .unwrap(),
    )
    .unwrap();
    let service = HandlerService::new(Some(instance.inbound_manager.clone()), None)
        .with_dispatcher(instance.dispatcher.clone());
    let ssh_user = |email: &str, password: &str, level: u32| {
        crate::proxy::ssh::config_pb::Account {
            password: password.into(),
        }
        .to_user(email.into(), level)
    };
    let alter_ssh = |operation: TypedMessage| AlterInboundRequest {
        tag: "ssh".into(),
        operation: Some(operation),
    };
    let add = |user: User| {
        typed(
            "xray.app.proxyman.command.AddUserOperation",
            &AddUserOperation { user: Some(user) },
        )
    };
    let req = |email: &str| GetInboundUserRequest {
        tag: "ssh".into(),
        email: email.into(),
    };
    assert_eq!(
        service
            .get_inbound_users_count_rpc(req(""))
            .await
            .unwrap()
            .count,
        1
    );
    service
        .alter_inbound_rpc(alter_ssh(add(ssh_user("bob@example.com", "hunter2", 3))))
        .await
        .unwrap();
    // Duplicate and invalid users are rejected, registry unchanged.
    assert!(
        service
            .alter_inbound_rpc(alter_ssh(add(ssh_user("bob@example.com", "x", 0))))
            .await
            .is_err()
    );
    // Free-form email label is accepted.
    service
        .alter_inbound_rpc(alter_ssh(add(ssh_user("not-an-email", "x", 0))))
        .await
        .unwrap();
    service
        .alter_inbound_rpc(alter_ssh(typed(
            "xray.app.proxyman.command.RemoveUserOperation",
            &RemoveUserOperation {
                email: "not-an-email".into(),
            },
        )))
        .await
        .unwrap();
    let users = service.get_inbound_users_rpc(req("")).await.unwrap().users;
    assert_eq!(
        users.iter().map(|u| u.email.as_str()).collect::<Vec<_>>(),
        ["alice@example.com", "bob@example.com"]
    );
    assert_eq!(users[1].level, 3);
    assert_eq!(
        users[1].account.as_ref().unwrap().type_name(),
        "xray.proxy.ssh.Account"
    );
    let one = service
        .get_inbound_users_rpc(req("bob@example.com"))
        .await
        .unwrap()
        .users;
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].email, "bob@example.com");
    service
        .alter_inbound_rpc(alter_ssh(typed(
            "xray.app.proxyman.command.RemoveUserOperation",
            &RemoveUserOperation {
                email: "alice@example.com".into(),
            },
        )))
        .await
        .unwrap();
    assert_eq!(
        service
            .get_inbound_users_count_rpc(req(""))
            .await
            .unwrap()
            .count,
        1
    );
    assert!(
        service
            .alter_inbound_rpc(alter_ssh(typed(
                "xray.app.proxyman.command.RemoveUserOperation",
                &RemoveUserOperation {
                    email: "alice@example.com".into(),
                },
            )))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn removing_user_via_grpc_force_closes_live_dispatch_and_blocks_carrier_children() {
    // Every protocol dispatches through the same registry
    // under (inbound tag, user email): removing the user via
    // AlterInbound must force-close the live relay, and a
    // carrier that outlives the removal (mux/SSH/QUIC) must
    // not dispatch new children for that user until re-added.
    tokio::time::timeout(Duration::from_secs(180), async {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let instance = Instance::new(
            serde_json::from_value(serde_json::json!({
                "inbounds":[{"tag":"ssh","protocol":"ssh","port":0,"settings":{"clients":[
                    {"email":"alice@example.com","password":"secret"}
                ]}}],
                "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8"]}]},"tag":"direct"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let service = HandlerService::new(Some(instance.inbound_manager.clone()), None)
            .with_dispatcher(instance.dispatcher.clone());
        let alter_ssh = |operation: TypedMessage| AlterInboundRequest {
            tag: "ssh".into(),
            operation: Some(operation),
        };
        let dispatch_alice = |instance: &Instance| {
            let (client, server) = tokio::io::duplex(1024);
            let mut session = crate::common::protocol::SessionContext::new(
                "ssh",
                crate::common::net::Destination::tcp(
                    "127.0.0.1".parse().unwrap(),
                    echo_port,
                ),
            );
            session.user = Some(crate::common::protocol::User::with_email(
                crate::common::uuid::Uuid::nil(),
                "alice@example.com",
                0,
            ));
            let dispatcher = instance.dispatcher.clone();
            let task = tokio::spawn(async move {
                dispatcher.dispatch(Box::pin(server), session).await
            });
            (client, task)
        };

        let (mut client, task) = dispatch_alice(&instance);
        tokio::time::timeout(Duration::from_secs(30), client.write_all(b"hello"))
            .await
            .expect("hello write timed out")
            .unwrap();
        let mut buf = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut buf))
            .await
            .expect("hello echo timed out")
            .unwrap();
        assert_eq!(&buf, b"hello");

        service
            .alter_inbound_rpc(alter_ssh(typed(
                "xray.app.proxyman.command.RemoveUserOperation",
                &RemoveUserOperation {
                    email: "alice@example.com".into(),
                },
            )))
            .await
            .unwrap();
        // Live relay is force-closed.
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), client.read(&mut byte))
                .await
                .expect("live relay was not force-closed")
                .unwrap(),
            0
        );
        let _ = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("live dispatch task did not finish")
            .unwrap();

        // New child dispatch for the removed user is refused.
        let (mut client, task) = dispatch_alice(&instance);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), client.read(&mut byte))
                .await
                .expect("removed-user dispatch was not refused")
                .unwrap(),
            0
        );
        let _ = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("refused dispatch task did not finish")
            .unwrap();

        // Re-adding lifts the block.
        service
            .alter_inbound_rpc(alter_ssh(typed(
                "xray.app.proxyman.command.AddUserOperation",
                &AddUserOperation {
                    user: Some(
                        crate::proxy::ssh::config_pb::Account {
                            password: "secret".into(),
                        }
                        .to_user("alice@example.com".into(), 0),
                    ),
                },
            )))
            .await
            .unwrap();
        let (mut client, task) = dispatch_alice(&instance);
        tokio::time::timeout(Duration::from_secs(30), client.write_all(b"again"))
            .await
            .expect("again write timed out")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut buf))
            .await
            .expect("again echo timed out")
            .unwrap();
        assert_eq!(&buf, b"again");
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("re-added dispatch task did not finish")
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_user_rpc_add_list_remove_through_handler_service() {
    // VMess joins the HandlerService user manager like
    // trojan/vless/ssh; JSON client email/level are kept so
    // removal by email (and live-connection force-close)
    // works for statically configured users too.
    let instance = Instance::new(
        serde_json::from_value(serde_json::json!({"inbounds":[
            {"tag":"vmess","protocol":"vmess","port":12349,"settings":{"clients":[
                {"id":"a0000000-0000-0000-0000-000000000001","email":"alice@example.com","level":2}
            ]}}
        ]}))
        .unwrap(),
    )
    .unwrap();
    let service = HandlerService::new(Some(instance.inbound_manager.clone()), None)
        .with_dispatcher(instance.dispatcher.clone());
    let alter_vmess = |operation: TypedMessage| AlterInboundRequest {
        tag: "vmess".into(),
        operation: Some(operation),
    };
    let vmess_user = |email: &str, id: &str, level: u32| User {
        email: email.into(),
        level,
        account: Some(typed(
            "xray.proxy.vmess.Account",
            &crate::proxy::vmess::account_pb::Account {
                id: id.into(),
                ..Default::default()
            },
        )),
    };
    let req = |email: &str| GetInboundUserRequest {
        tag: "vmess".into(),
        email: email.into(),
    };
    let users = service.get_inbound_users_rpc(req("")).await.unwrap().users;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].email, "alice@example.com");
    assert_eq!(users[0].level, 2);
    assert_eq!(
        users[0].account.as_ref().unwrap().type_name(),
        "xray.proxy.vmess.Account"
    );
    service
        .alter_inbound_rpc(alter_vmess(typed(
            "xray.app.proxyman.command.AddUserOperation",
            &AddUserOperation {
                user: Some(vmess_user(
                    "bob@example.com",
                    "a0000000-0000-0000-0000-000000000002",
                    3,
                )),
            },
        )))
        .await
        .unwrap();
    assert!(
        service
            .alter_inbound_rpc(alter_vmess(typed(
                "xray.app.proxyman.command.AddUserOperation",
                &AddUserOperation {
                    user: Some(vmess_user(
                        "bob@example.com",
                        "a0000000-0000-0000-0000-000000000003",
                        0,
                    )),
                },
            )))
            .await
            .is_err()
    );
    assert_eq!(
        service
            .get_inbound_users_count_rpc(req(""))
            .await
            .unwrap()
            .count,
        2
    );
    service
        .alter_inbound_rpc(alter_vmess(typed(
            "xray.app.proxyman.command.RemoveUserOperation",
            &RemoveUserOperation {
                email: "alice@example.com".into(),
            },
        )))
        .await
        .unwrap();
    assert_eq!(
        service
            .get_inbound_users_count_rpc(req(""))
            .await
            .unwrap()
            .count,
        1
    );
    assert!(
        service
            .alter_inbound_rpc(alter_vmess(typed(
                "xray.app.proxyman.command.RemoveUserOperation",
                &RemoveUserOperation {
                    email: "alice@example.com".into(),
                },
            )))
            .await
            .is_err()
    );
}
