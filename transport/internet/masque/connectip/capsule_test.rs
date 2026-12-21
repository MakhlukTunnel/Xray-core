use super::capsule::*;
use super::{Prefix, append_quic_varint};
use std::net::IpAddr;

fn prefix(s: &str) -> Prefix {
    s.parse().unwrap()
}

#[test]
fn test_parse_and_write_address_assign_capsule() {
    let capsule = AddressAssignCapsule {
        assigned_addresses: vec![
            AssignedAddress {
                request_id: AddressRequestId(1337),
                ip_prefix: prefix("1.2.3.0/24"),
            },
            AssignedAddress {
                request_id: AddressRequestId(1338),
                ip_prefix: prefix("2001:db8::1/128"),
            },
        ],
    };
    let data = capsule.encode();
    let frame = parse_capsule_frame(&data).unwrap();
    assert_eq!(frame.capsule_type, CAPSULE_TYPE_ADDRESS_ASSIGN);
    assert_eq!(frame.consumed, data.len());
    assert_eq!(
        AddressAssignCapsule::parse(&frame.payload).unwrap(),
        capsule
    );
    // Exact wire bytes: type 1, length, varint ids, version, addr, bits.
    let mut expected = vec![1u8];
    let mut payload = Vec::new();
    append_quic_varint(&mut payload, 1337);
    payload.extend_from_slice(&[4, 1, 2, 3, 0, 24]);
    append_quic_varint(&mut payload, 1338);
    payload.push(6);
    payload.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    payload.push(128);
    append_quic_varint(&mut expected, payload.len() as u64);
    expected.extend_from_slice(&payload);
    assert_eq!(data, expected);
}

#[test]
fn test_assigned_address_rejected() {
    for p in ["0.0.0.0/32", "::/128"] {
        assert!(
            AssignedAddress {
                request_id: AddressRequestId(1),
                ip_prefix: prefix(p)
            }
            .rejected()
        );
    }
    for p in [
        "0.0.0.0/0",
        "0.0.0.0/31",
        "::/0",
        "::/127",
        "192.0.2.1/32",
        "2001:db8::1/128",
    ] {
        assert!(
            !AssignedAddress {
                request_id: AddressRequestId(1),
                ip_prefix: prefix(p)
            }
            .rejected()
        );
    }
}

#[test]
fn test_parse_address_capsule_invalid() {
    // invalid IP version
    let mut payload = Vec::new();
    append_quic_varint(&mut payload, 1337);
    payload.extend_from_slice(&[5, 1, 2, 3, 4, 32]);
    let err = AddressAssignCapsule::parse(&payload).unwrap_err();
    assert!(err.to_string().contains("invalid IP version: 5"), "{err}");
    // invalid prefix length
    let mut payload = Vec::new();
    append_quic_varint(&mut payload, 1337);
    payload.extend_from_slice(&[4, 1, 2, 3, 4, 33]);
    let err = AddressRequestCapsule::parse(&payload).unwrap_err();
    assert!(
        err.to_string()
            .contains("prefix length 33 exceeds IP address length (32)"),
        "{err}"
    );
    // lower bits not zero
    let mut payload = Vec::new();
    append_quic_varint(&mut payload, 1337);
    payload.extend_from_slice(&[4, 1, 2, 3, 4, 28]);
    let err = AddressAssignCapsule::parse(&payload).unwrap_err();
    assert!(
        err.to_string()
            .contains("lower bits not covered by prefix length are not all zero"),
        "{err}"
    );
    // truncated entry is unexpected EOF
    let err = AddressAssignCapsule::parse(&[1, 4, 192]).unwrap_err();
    assert!(matches!(err, crate::common::errors::Error::Io(_)), "{err}");
}

#[test]
fn test_address_request_capsule() {
    let capsule = AddressRequestCapsule {
        request_ids: vec![AddressRequestId(1337), AddressRequestId(1338)],
        prefixes: vec![prefix("1.2.3.0/24"), prefix("2001:db8::1/128")],
    };
    let frame = parse_capsule_frame(&capsule.encode()).unwrap();
    assert_eq!(frame.capsule_type, CAPSULE_TYPE_ADDRESS_REQUEST);
    assert_eq!(
        AddressRequestCapsule::parse(&frame.payload).unwrap(),
        capsule
    );
    // empty and zero request ID are rejected
    assert!(
        AddressRequestCapsule::parse(&[])
            .unwrap_err()
            .to_string()
            .contains("contains no addresses")
    );
    let zero = AddressRequestCapsule {
        request_ids: vec![AddressRequestId(0)],
        prefixes: vec![prefix("192.0.2.1/32")],
    };
    let frame = parse_capsule_frame(&zero.encode()).unwrap();
    assert!(
        AddressRequestCapsule::parse(&frame.payload)
            .unwrap_err()
            .to_string()
            .contains("zero request ID")
    );
}

#[test]
fn test_capsule_entry_limits() {
    let entry = [1u8, 4, 192, 0, 2, 1, 32];
    let payload: Vec<u8> = entry.repeat(MAX_ADDRESSES_PER_CAPSULE);
    assert!(AddressAssignCapsule::parse(&payload).is_ok());
    let mut over = payload.clone();
    over.push(0);
    let err = AddressAssignCapsule::parse(&over).unwrap_err();
    assert!(is_capsule_limit_error(&err), "{err}");
    assert!(err.to_string().contains("too many addresses"), "{err}");

    let route_entry = [4u8, 192, 0, 2, 1, 192, 0, 2, 1, 0];
    // Distinct ascending routes are required, so build them by address.
    let mut payload = Vec::new();
    for i in 0..MAX_ROUTES_PER_CAPSULE as u32 {
        let addr = std::net::Ipv4Addr::from(0x0a00_0000 + i);
        payload.push(4);
        payload.extend_from_slice(&addr.octets());
        payload.extend_from_slice(&addr.octets());
        payload.push(0);
    }
    assert!(RouteAdvertisementCapsule::parse(&payload).is_ok());
    let _ = route_entry;
}

#[test]
fn test_route_advertisement_capsule() {
    let capsule = RouteAdvertisementCapsule {
        ip_address_ranges: vec![
            IpRoute {
                start_ip: "192.0.2.0".parse::<IpAddr>().unwrap(),
                end_ip: "192.0.2.255".parse::<IpAddr>().unwrap(),
                ip_protocol: 0,
            },
            IpRoute {
                start_ip: "2001:db8::".parse::<IpAddr>().unwrap(),
                end_ip: "2001:db8::ffff".parse::<IpAddr>().unwrap(),
                ip_protocol: 6,
            },
        ],
    };
    let frame = parse_capsule_frame(&capsule.encode()).unwrap();
    assert_eq!(frame.capsule_type, CAPSULE_TYPE_ROUTE_ADVERTISEMENT);
    assert_eq!(
        RouteAdvertisementCapsule::parse(&frame.payload).unwrap(),
        capsule
    );
    // overlapping / unordered routes rejected
    let bad = RouteAdvertisementCapsule {
        ip_address_ranges: vec![
            IpRoute {
                start_ip: "192.0.2.0".parse::<IpAddr>().unwrap(),
                end_ip: "192.0.2.255".parse::<IpAddr>().unwrap(),
                ip_protocol: 0,
            },
            IpRoute {
                start_ip: "192.0.2.128".parse::<IpAddr>().unwrap(),
                end_ip: "192.0.3.0".parse::<IpAddr>().unwrap(),
                ip_protocol: 0,
            },
        ],
    };
    let frame = parse_capsule_frame(&bad.encode()).unwrap();
    assert!(
        RouteAdvertisementCapsule::parse(&frame.payload)
            .unwrap_err()
            .to_string()
            .contains("overlap or are not in ascending order")
    );
    // start > end rejected at parse
    let mut payload = vec![4u8];
    payload.extend_from_slice(&[192, 0, 2, 2]);
    payload.extend_from_slice(&[192, 0, 2, 1]);
    payload.push(0);
    assert!(
        RouteAdvertisementCapsule::parse(&payload)
            .unwrap_err()
            .to_string()
            .contains("start IP is greater than end IP")
    );
}

#[test]
fn test_capsule_frame_and_datagram() {
    // truncated frames need more bytes
    assert!(parse_capsule_frame(&[]).is_none());
    assert!(parse_capsule_frame(&[1]).is_none());
    assert!(parse_capsule_frame(&[1, 4, 0, 0]).is_none());
    // unknown capsule types still frame correctly (skipped by readers)
    let mut data = Vec::new();
    append_capsule(&mut data, 0x1234, b"hello");
    let frame = parse_capsule_frame(&data).unwrap();
    assert_eq!(frame.capsule_type, 0x1234);
    assert_eq!(frame.payload, b"hello");
    // datagram capsule: context ID 0 + IP packet
    let mut data = Vec::new();
    append_datagram_capsule(&mut data, 0, &[0x45, 0, 0, 20]);
    let frame = parse_capsule_frame(&data).unwrap();
    assert_eq!(frame.capsule_type, CAPSULE_TYPE_DATAGRAM);
    let (context_id, packet) = parse_datagram_capsule(&frame.payload).unwrap();
    assert_eq!(context_id, 0);
    assert_eq!(packet, &[0x45, 0, 0, 20]);
    assert!(parse_datagram_capsule(&[]).is_err());
}

#[test]
fn test_quic_varint_roundtrip() {
    for value in [
        0u64,
        63,
        64,
        16_383,
        16_384,
        1_073_741_823,
        1_073_741_824,
        u64::MAX >> 2,
    ] {
        let mut buf = Vec::new();
        append_quic_varint(&mut buf, value);
        assert_eq!(buf.len(), super::quic_varint_len(value));
        assert_eq!(super::parse_quic_varint(&buf), Some((value, buf.len())));
    }
    assert_eq!(super::parse_quic_varint(&[0x40]), None);
}
