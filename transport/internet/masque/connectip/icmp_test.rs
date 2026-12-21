use super::icmp::*;

fn ipv4_packet() -> Vec<u8> {
    let mut packet = vec![0u8; 60];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&60u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    packet
}

fn ipv6_packet() -> Vec<u8> {
    let mut packet = vec![0u8; 100];
    packet[0] = 0x60;
    packet[6] = 6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet[24..40].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet
}

#[test]
fn test_compose_icmp_too_large_ipv4() {
    let packet = compose_icmp_too_large_packet(&ipv4_packet(), 1280).unwrap();
    assert_eq!(packet[0], 0x45);
    assert_eq!(
        u16::from_be_bytes([packet[2], packet[3]]) as usize,
        packet.len()
    );
    assert_eq!(packet[8], 64);
    assert_eq!(packet[9], 1);
    // addresses swapped
    assert_eq!(&packet[12..16], &[198, 51, 100, 2]);
    assert_eq!(&packet[16..20], &[192, 0, 2, 1]);
    // ICMP type 3 code 4, MTU field, original header + 8 bytes quoted
    assert_eq!(packet[20], 3);
    assert_eq!(packet[21], 4);
    assert_eq!(u16::from_be_bytes([packet[26], packet[27]]), 1280);
    assert_eq!(packet.len(), 20 + 8 + 28);
    assert_eq!(&packet[28..32], &[0x45, 0, 0, 60]);
}

#[test]
fn test_compose_icmp_too_large_ipv6() {
    let packet = compose_icmp_too_large_packet(&ipv6_packet(), 1280).unwrap();
    assert_eq!(packet[0], 0x60);
    assert_eq!(packet[6], 58);
    assert_eq!(packet[7], 64);
    assert_eq!(
        &packet[8..24],
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets()
    );
    assert_eq!(packet[40], 2);
    assert_eq!(packet[41], 0);
    assert_eq!(
        u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]),
        1280
    );
    assert_eq!(packet.len(), 40 + 8 + 100);
}

#[test]
fn test_compose_icmp_too_large_errors() {
    assert!(
        compose_icmp_too_large_packet(&[], 1280)
            .unwrap_err()
            .to_string()
            .contains("empty packet")
    );
    assert!(
        compose_icmp_too_large_packet(&[0x45, 0, 0], 1280)
            .unwrap_err()
            .to_string()
            .contains("IPv4 packet too short")
    );
    assert!(
        compose_icmp_too_large_packet(&[0x60, 0, 0], 1280)
            .unwrap_err()
            .to_string()
            .contains("IPv6 packet too short")
    );
    let err = compose_icmp_too_large_packet(&ipv4_packet(), 67).unwrap_err();
    assert!(is_mtu_too_small(&err), "{err}");
    let err = compose_icmp_too_large_packet(&ipv6_packet(), 1279).unwrap_err();
    assert!(is_mtu_too_small(&err), "{err}");
    assert!(
        compose_icmp_too_large_packet(&[0x50; 40], 1280)
            .unwrap_err()
            .to_string()
            .contains("unknown IP version: 5")
    );
}
