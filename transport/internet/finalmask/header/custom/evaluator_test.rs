use super::config::{Expr, ExprArg, TCPItem, TCPSequence, UDPItem, expr_arg};
use super::evaluator::{evaluate_tcp_sequence, evaluate_udp_items, measure_udp_items};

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

#[test]
fn evaluator_save_and_reuse_within_packet() {
    let items = vec![
        UDPItem {
            rand: 4,
            rand_min: 0x2A,
            rand_max: 0x2A,
            save: "txid".into(),
            ..Default::default()
        },
        UDPItem {
            var: "txid".into(),
            ..Default::default()
        },
    ];
    assert_eq!(evaluate_udp_items(&items).unwrap(), vec![0x2A; 8]);
}

#[test]
fn evaluator_slice_returns_window() {
    let seq = TCPSequence {
        sequence: vec![TCPItem {
            expr: Some(Expr {
                op: "slice".into(),
                args: vec![bytes_arg(&[1, 2, 3, 4]), u64_arg(1), u64_arg(2)],
            }),
            ..Default::default()
        }],
    };
    assert_eq!(evaluate_tcp_sequence(&seq).unwrap(), vec![2, 3]);
}

#[test]
fn evaluator_concat_preserves_order() {
    let items = vec![expr_item(
        "concat",
        vec![bytes_arg(b"ab"), bytes_arg(b"cd"), bytes_arg(b"ef")],
    )];
    assert_eq!(evaluate_udp_items(&items).unwrap(), b"abcdef");
}

#[test]
fn evaluator_be_xor_produces_expected_bytes() {
    let items = vec![expr_item(
        "be16",
        vec![expr_arg("xor16", vec![u64_arg(0x1234), u64_arg(0xFFFF)])],
    )];
    assert_eq!(evaluate_udp_items(&items).unwrap(), vec![0xED, 0xCB]);
}

#[test]
fn evaluator_rejects_invalid_arg_type() {
    let items = vec![expr_item("be16", vec![bytes_arg(&[0x01])])];
    assert!(evaluate_udp_items(&items).is_err());
}

#[test]
fn evaluator_little_endian_produces_expected_bytes() {
    let items = vec![expr_item(
        "concat",
        vec![
            expr_arg("le16", vec![u64_arg(0x1234)]),
            expr_arg("le32", vec![u64_arg(0xA1B2C3D4)]),
            expr_arg("le64", vec![u64_arg(0x0102030405060708)]),
        ],
    )];
    assert_eq!(
        evaluate_udp_items(&items).unwrap(),
        vec![
            0x34, 0x12, 0xD4, 0xC3, 0xB2, 0xA1, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
        ]
    );
}

#[test]
fn evaluator_pad_and_truncate_shape_bytes() {
    let items = vec![expr_item(
        "concat",
        vec![
            expr_arg(
                "pad",
                vec![
                    bytes_arg(&[0xAA, 0xBB]),
                    u64_arg(5),
                    bytes_arg(&[0xCC, 0xDD]),
                ],
            ),
            expr_arg("truncate", vec![bytes_arg(&[1, 2, 3, 4]), u64_arg(2)]),
        ],
    )];
    assert_eq!(
        evaluate_udp_items(&items).unwrap(),
        vec![0xAA, 0xBB, 0xCC, 0xDD, 0xCC, 0x01, 0x02]
    );
}

#[test]
fn measure_udp_items_supports_pad_and_truncate() {
    let items = vec![
        expr_item(
            "pad",
            vec![bytes_arg(&[0xAA]), u64_arg(4), bytes_arg(&[0x00])],
        ),
        expr_item("truncate", vec![bytes_arg(&[1, 2, 3, 4]), u64_arg(3)]),
    ];
    assert_eq!(measure_udp_items(&items).unwrap(), 7);
}

#[test]
fn evaluator_arithmetic_and_bitwise_produce_expected_bytes() {
    let be16 = |op: &str, args: Vec<ExprArg>| expr_arg("be16", vec![expr_arg(op, args)]);
    let items = vec![expr_item(
        "concat",
        vec![
            be16("add", vec![u64_arg(1), u64_arg(2)]),
            be16("sub", vec![u64_arg(10), u64_arg(3)]),
            be16("and", vec![u64_arg(0xF0F0), u64_arg(0x0FF0)]),
            be16(
                "or",
                vec![
                    expr_arg("shl", vec![u64_arg(1), u64_arg(8)]),
                    expr_arg("shr", vec![u64_arg(0x80), u64_arg(7)]),
                ],
            ),
        ],
    )];
    assert_eq!(
        evaluate_udp_items(&items).unwrap(),
        vec![0, 3, 0, 7, 0, 0xF0, 1, 1]
    );
}

#[test]
fn evaluator_rejects_invalid_shaping_and_arithmetic() {
    let cases: Vec<(Vec<UDPItem>, &str)> = vec![
        (
            vec![expr_item(
                "pad",
                vec![bytes_arg(&[0xAA]), u64_arg(4), bytes_arg(&[])],
            )],
            "pad fill",
        ),
        (
            vec![expr_item("truncate", vec![bytes_arg(&[1, 2]), u64_arg(3)])],
            "truncate",
        ),
        (
            vec![expr_item(
                "be16",
                vec![expr_arg("sub", vec![u64_arg(1), u64_arg(2)])],
            )],
            "underflow",
        ),
        (
            vec![expr_item(
                "be16",
                vec![expr_arg("shl", vec![u64_arg(1), u64_arg(64)])],
            )],
            "shift",
        ),
    ];
    for (items, needle) in cases {
        let err = evaluate_udp_items(&items).unwrap_err().to_string();
        assert!(err.contains(needle), "{err} lacks {needle}");
    }
}
