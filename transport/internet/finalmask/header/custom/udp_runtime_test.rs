use super::config::{UDPConfig, UDPItem};

fn server_cfg() -> UDPConfig {
    UDPConfig {
        client: vec![
            UDPItem {
                rand: 2,
                save: "txid".into(),
                ..Default::default()
            },
            UDPItem {
                var: "txid".into(),
                ..Default::default()
            },
        ],
        server: vec![],
    }
}

#[test]
fn dsl_udp_server_match_captures_saved_values() {
    let server = server_cfg().wrap_packet_conn_server().unwrap();
    assert!(server.match_packet(&[0x01, 0x02, 0x01, 0x02], None));
    assert_eq!(server.vars()["txid"], vec![0x01, 0x02]);
}

#[test]
fn dsl_udp_server_rejects_malformed_var_reference() {
    let server = server_cfg().wrap_packet_conn_server().unwrap();
    assert!(!server.match_packet(&[0x01, 0x02, 0x03, 0x04], None));
}
