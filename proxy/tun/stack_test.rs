use super::ipstack::{IpStack, IpStackConfig, IpStackStream};
use super::packet::parse_packet;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn udp_packet(src: &str, dst: &str, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let builder = etherparse::PacketBuilder::ipv4(
        src.parse::<std::net::Ipv4Addr>().unwrap().octets(),
        dst.parse::<std::net::Ipv4Addr>().unwrap().octets(),
        64,
    )
    .udp(sport, dport);
    let mut bytes = Vec::new();
    builder.write(&mut bytes, payload).unwrap();
    bytes
}

/// Injected UDP packet is accepted as a flow; writing to it emits a
/// reply packet back to the sender (Go stack_test input/output).
#[tokio::test]
async fn stack_udp_input_accept_and_reply() {
    let (stack, mut handle) = IpStack::new_packet_device(IpStackConfig::default());
    handle
        .inject
        .send(udp_packet("10.0.0.2", "10.0.0.1", 12345, 53, b"query"))
        .unwrap();
    let stream = tokio::time::timeout(Duration::from_secs(5), stack.accept())
        .await
        .unwrap()
        .unwrap();
    let IpStackStream::Udp(mut s) = stream else {
        panic!("not udp")
    };
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"query");
    s.write_all(b"answer").await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), handle.packets.recv())
        .await
        .unwrap()
        .unwrap();
    let p = parse_packet(&reply, 0).unwrap();
    assert_eq!(p.src.to_string(), "10.0.0.1");
    assert_eq!(p.dst.to_string(), "10.0.0.2");
    assert_eq!(&p.payload[8..], b"answer");
    assert!(p.verified());
}

/// Client stack (accept disabled, like MASQUE outbound) refuses
/// unsolicited packets instead of accepting them.
#[tokio::test]
async fn stack_client_mode_drops_unsolicited() {
    let mut cfg = IpStackConfig::default();
    cfg.accept_enabled = false;
    let (stack, handle) = IpStack::new_packet_device(cfg);
    handle
        .inject
        .send(udp_packet(
            "10.0.0.1",
            "10.0.0.2",
            53,
            12345,
            b"unsolicited",
        ))
        .unwrap();
    let accepted = tokio::time::timeout(Duration::from_millis(300), stack.accept()).await;
    assert!(accepted.is_err(), "unsolicited packet must not be accepted");
}
