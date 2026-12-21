use super::config::{
    Expr, ExprArg, TCPConfig, TCPItem, TCPSequence, UDPItem, UDPStandaloneConfig, expr_arg,
};
use super::evaluator::{EvalContext, evaluate_udp_items_with_context};

#[allow(dead_code)]
fn bytes_arg(b: &[u8]) -> ExprArg {
    ExprArg {
        value: Some(expr_arg::Value::Bytes(b.to_vec())),
    }
}
#[allow(dead_code)]
fn u64_arg(v: u64) -> ExprArg {
    ExprArg {
        value: Some(expr_arg::Value::U64(v)),
    }
}
#[allow(dead_code)]
fn var_arg(v: &str) -> ExprArg {
    ExprArg {
        value: Some(expr_arg::Value::Var(v.into())),
    }
}
#[allow(dead_code)]
fn meta_arg(v: &str) -> ExprArg {
    ExprArg {
        value: Some(expr_arg::Value::Metadata(v.into())),
    }
}
#[allow(dead_code)]
fn expr_arg(op: &str, args: Vec<ExprArg>) -> ExprArg {
    ExprArg {
        value: Some(expr_arg::Value::Expr(Box::new(Expr {
            op: op.into(),
            args,
        }))),
    }
}
#[allow(dead_code)]
fn expr_item(op: &str, args: Vec<ExprArg>) -> UDPItem {
    UDPItem {
        expr: Some(Expr {
            op: op.into(),
            args,
        }),
        ..Default::default()
    }
}

use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn metadata_evaluator_rejects_unknown_name() {
    let items = vec![expr_item("be16", vec![meta_arg("nope")])];
    let err = evaluate_udp_items_with_context(&items, &mut EvalContext::new())
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown metadata"), "{err}");
}

#[test]
fn metadata_aliases_expose_src_and_dst_names() {
    let mut ctx =
        EvalContext::with_addrs(Some(addr("10.0.0.1:3478")), Some(addr("203.0.113.9:54321")));
    let items = vec![expr_item(
        "concat",
        vec![
            expr_arg("be16", vec![meta_arg("src_port_u16")]),
            expr_arg("be32", vec![meta_arg("src_ip4_u32")]),
        ],
    )];
    assert_eq!(
        evaluate_udp_items_with_context(&items, &mut ctx).unwrap(),
        vec![0xD4, 0x31, 203, 0, 113, 9]
    );
}

#[test]
fn metadata_aliases_expose_dst_names() {
    let mut ctx =
        EvalContext::with_addrs(Some(addr("10.0.0.1:3478")), Some(addr("203.0.113.9:54321")));
    let items = vec![expr_item(
        "concat",
        vec![
            expr_arg("be16", vec![meta_arg("dst_port_u16")]),
            expr_arg("be32", vec![meta_arg("dst_ip4_u32")]),
        ],
    )];
    assert_eq!(
        evaluate_udp_items_with_context(&items, &mut ctx).unwrap(),
        vec![0x0D, 0x96, 10, 0, 0, 1]
    );
}

#[tokio::test]
async fn metadata_udp_standalone_write_uses_remote_port() {
    // Packet-level: handshake request encodes the remote port; the
    // exact-size reply completes the handshake (Go socket scenario
    // is covered by the Go interop driver).
    let cfg = UDPStandaloneConfig {
        client: vec![expr_item("be16", vec![meta_arg("remote_port")])],
        server: vec![UDPItem {
            packet: vec![0xCA, 0xFE],
            ..Default::default()
        }],
    };
    let client = cfg.wrap_packet_conn_client().unwrap();
    let server_addr = addr("127.0.0.1:54321");
    let request = client
        .handshake_request(Some(addr("127.0.0.1:3478")), Some(server_addr))
        .unwrap();
    assert_eq!(request, 54321u16.to_be_bytes());
    assert!(!client.try_complete_handshake(Some(server_addr), &[0xCA]));
    assert!(client.try_complete_handshake(Some(server_addr), &[0xCA, 0xFE]));
    assert!(client.established(Some(server_addr)));
}

#[tokio::test]
async fn metadata_tcp_handshake_uses_endpoint_ports() {
    let meta_item = |name: &str| TCPItem {
        expr: Some(Expr {
            op: "be16".into(),
            args: vec![meta_arg(name)],
        }),
        ..Default::default()
    };
    let client_cfg = TCPConfig {
        clients: vec![TCPSequence {
            sequence: vec![meta_item("remote_port")],
        }],
        servers: vec![TCPSequence {
            sequence: vec![meta_item("local_port")],
        }],
        errors: vec![],
    };
    let server_cfg = TCPConfig {
        clients: vec![TCPSequence {
            sequence: vec![meta_item("local_port")],
        }],
        servers: vec![TCPSequence {
            sequence: vec![meta_item("remote_port")],
        }],
        errors: vec![],
    };
    // Explicit handshake fns with endpoint addrs over a duplex pair.
    let (mut client_stream, mut server_stream) = tokio::io::duplex(1024);
    let client_local = addr("127.0.0.1:40001");
    let server_local = addr("127.0.0.1:40002");
    let client_task = tokio::spawn(async move {
        super::tcp::client_handshake_with_addrs(
            &mut client_stream,
            &client_cfg,
            Some(client_local),
            Some(server_local),
            None,
        )
        .await
        .unwrap();
        client_stream.write_all(b"meta").await.unwrap();
    });
    super::tcp::server_handshake_with_addrs(
        &mut server_stream,
        &server_cfg,
        Some(server_local),
        Some(client_local),
        None,
    )
    .await
    .unwrap();
    let mut buf = [0u8; 4];
    server_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"meta");
    client_task.await.unwrap();
}
