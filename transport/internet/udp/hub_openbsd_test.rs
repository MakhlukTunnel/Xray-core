//! Mirrors Go `transport/internet/udp/hub_openbsd_test.go`: original
//! destination recovery from OpenBSD control messages. The parsing is
//! platform-independent and runs on every target; only the kernel
//! emitting `IP_RECVDSTADDR` / `IPV6_PKTINFO` ancillary data is
//! OpenBSD-specific.
use super::hub_openbsd::{
    ControlMessage, IP_RECVDSTADDR, IP_RECVDSTPORT, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO,
    IPV6_RECVDSTPORT, retrieve_original_dest, retrieve_original_dest_from_control_messages,
};
use crate::common::net::Network;

#[test]
fn retrieve_original_dest_from_control_messages_ipv4() {
    let msgs: [ControlMessage<'_>; 2] = [
        (IPPROTO_IP, IP_RECVDSTPORT, &[0x30, 0x39]),
        (IPPROTO_IP, IP_RECVDSTADDR, &[203, 0, 113, 7]),
    ];
    let dest = retrieve_original_dest_from_control_messages(&msgs).unwrap();
    assert_eq!(dest.address.to_string(), "203.0.113.7");
    assert_eq!(dest.port, 12345);
    assert_eq!(dest.network, Network::Udp);
}

#[test]
fn retrieve_original_dest_from_control_messages_ipv6() {
    // 2001:db8::7 followed by the interface index, as in struct
    // in6_pktinfo.
    let pktinfo: [u8; 20] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x02, 0, 0, 0,
    ];
    let msgs: [ControlMessage<'_>; 2] = [
        (IPPROTO_IPV6, IPV6_RECVDSTPORT, &[0x30, 0x39]),
        (IPPROTO_IPV6, IPV6_PKTINFO, &pktinfo),
    ];
    let dest = retrieve_original_dest_from_control_messages(&msgs).unwrap();
    assert_eq!(
        dest.to_socket_addr().unwrap().to_string(),
        "[2001:db8::7]:12345"
    );
    assert_eq!(dest.port, 12345);
    assert_eq!(dest.network, Network::Udp);
}

#[test]
fn retrieve_original_dest_requires_address_and_port() {
    let zero_pktinfo = [0u8; 20];
    let cases: [&[ControlMessage<'_>]; 4] = [
        &[(IPPROTO_IP, IP_RECVDSTADDR, &[203, 0, 113, 7])],
        &[(IPPROTO_IP, IP_RECVDSTPORT, &[0x30, 0x39])],
        &[(IPPROTO_IPV6, IPV6_PKTINFO, &zero_pktinfo)],
        &[(IPPROTO_IPV6, IPV6_RECVDSTPORT, &[0x30, 0x39])],
    ];
    for msgs in cases {
        assert_eq!(retrieve_original_dest_from_control_messages(msgs), None);
    }
    // Short data is skipped and a zero port is not a destination, as
    // in Go.
    let short: [ControlMessage<'_>; 2] = [
        (IPPROTO_IP, IP_RECVDSTADDR, &[203, 0, 113]),
        (IPPROTO_IP, IP_RECVDSTPORT, &[0x30]),
    ];
    assert_eq!(retrieve_original_dest_from_control_messages(&short), None);
    let zero_port: [ControlMessage<'_>; 2] = [
        (IPPROTO_IP, IP_RECVDSTADDR, &[203, 0, 113, 7]),
        (IPPROTO_IP, IP_RECVDSTPORT, &[0, 0]),
    ];
    assert_eq!(
        retrieve_original_dest_from_control_messages(&zero_port),
        None
    );
}

/// The raw ancillary buffer Go's `RetrieveOriginalDest` parses:
/// OpenBSD `cmsghdr` is `{len: u32, level: i32, type: i32}` with the
/// data at pointer alignment.
#[test]
fn retrieve_original_dest_from_raw_control_buffer() {
    fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let align = std::mem::size_of::<usize>();
        let data_offset = (12 + align - 1) & !(align - 1);
        let len = data_offset + data.len();
        let mut out = Vec::new();
        out.extend((len as u32).to_ne_bytes());
        out.extend(level.to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.resize(data_offset, 0);
        out.extend(data);
        out.resize((len + align - 1) & !(align - 1), 0);
        out
    }
    let buffer = [
        cmsg(IPPROTO_IP, IP_RECVDSTPORT, &[0x30, 0x39]),
        cmsg(IPPROTO_IP, IP_RECVDSTADDR, &[203, 0, 113, 7]),
    ]
    .concat();
    let dest = retrieve_original_dest(&buffer).unwrap();
    assert_eq!(dest.net_addr(), "203.0.113.7:12345");

    // A malformed later header invalidates the whole buffer, and a
    // truncated buffer yields no destination.
    let mut malformed = buffer.clone();
    malformed.extend([0xff; 16]);
    assert_eq!(retrieve_original_dest(&malformed), None);
    assert_eq!(retrieve_original_dest(&buffer[..8]), None);
    assert_eq!(retrieve_original_dest(&[]), None);
}
