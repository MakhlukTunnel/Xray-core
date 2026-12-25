//! Counterpart of Go `proxy/hysteria/protocol_test.go`.

use super::frag::{UDPMessage, parse_udp_message, parse_udp_message_with_last};

#[test]
fn test_parse_udp_message() {
    let msg = UDPMessage {
        session_id: 0,
        packet_id: 1,
        frag_id: 2,
        frag_count: 3,
        address: "example.com:443".into(),
        data: b"hello".to_vec(),
    };
    let buf = msg.serialize();
    for last_addr in ["", "example.com:443", "other:1"] {
        let last: std::sync::Arc<str> = last_addr.into();
        let parsed = parse_udp_message_with_last(&buf, Some(&last)).unwrap();
        assert_eq!(parsed, msg);
    }
    assert_eq!(parse_udp_message(&buf).unwrap(), msg);
}

#[test]
fn test_parse_udp_message_invalid() {
    // Short header.
    assert!(parse_udp_message(&[0u8; 7]).is_err());
    // Zero address length.
    let mut buf = vec![0u8; 16];
    buf[8] = 0;
    assert!(parse_udp_message(&buf).is_err());
    // No data after the address.
    let msg = UDPMessage {
        session_id: 0,
        packet_id: 1,
        frag_id: 0,
        frag_count: 1,
        address: "example.com:443".into(),
        data: Vec::new(),
    };
    assert!(parse_udp_message(&msg.serialize()).is_err());
}
