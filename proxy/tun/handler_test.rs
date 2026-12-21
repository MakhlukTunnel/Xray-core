use super::handler::TunHandler;
use super::packet::*;
use std::net::IpAddr;

fn udp_packet(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 40 + 8 + payload.len()];
    let n = put_ip_header(&mut b, PROTO_UDP, src, dst);
    let udp = &mut b[n..n + 8 + payload.len()];
    udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let c = transport_checksum(&b[..n].to_vec(), PROTO_UDP, &b[n..n + 8].to_vec(), payload);
    b[n + 6..n + 8].copy_from_slice(&c.to_be_bytes());
    b.truncate(n + 8 + payload.len());
    let total = b.len();
    let mut ip = b[..n].to_vec();
    set_ip_length(&mut ip, total);
    b[..n].copy_from_slice(&ip);
    b
}

#[test]
fn parse_ipv4_and_ipv6_udp() {
    for (src, dst) in [("10.0.0.2", "1.1.1.1"), ("fd00::2", "2606:4700:4700::1111")] {
        let pkt = udp_packet(src.parse().unwrap(), dst.parse().unwrap(), b"hello");
        let (s, d, proto, net, sp, dp) = TunHandler::parse_ip_packet(&pkt).unwrap();
        assert_eq!(s.to_string(), src);
        assert_eq!(d.to_string(), dst);
        assert_eq!((proto, net, sp, dp), (17, "udp", 12345, 53));
        let parsed = parse_packet(&pkt, 0).unwrap();
        assert!(parsed.verified(), "checksum must verify for {src}");
        assert_eq!(&parsed.payload[8..], b"hello");
    }
}

#[test]
fn parse_rejects_garbage_and_bad_checksum_detected() {
    assert!(TunHandler::parse_ip_packet(&[0u8; 10]).is_err());
    assert!(parse_packet(&[0x60; 20], 0).is_none());
    let mut pkt = udp_packet(
        "10.0.0.2".parse().unwrap(),
        "1.1.1.1".parse().unwrap(),
        b"x",
    );
    let last = pkt.len() - 1;
    pkt[last] ^= 0xff;
    assert!(!parse_packet(&pkt, 0).unwrap().verified());
}

#[test]
fn fragments_round_trip_through_reassembly() {
    // 2000-byte UDP payload over a 576 MTU, IPv4 and IPv6.
    for (src, dst) in [("10.0.0.2", "10.0.0.1"), ("fd00::2", "fd00::1")] {
        let payload = vec![0xabu8; 2000];
        let pkt = udp_packet(src.parse().unwrap(), dst.parse().unwrap(), &payload);
        let ip_len = if src.contains(':') { 40 } else { 20 };
        let mut frags: Vec<Vec<u8>> = Vec::new();
        write_fragments(
            &mut |h, d| {
                let mut f = h.to_vec();
                f.extend_from_slice(d);
                frags.push(f);
                Ok(())
            },
            576,
            42,
            &pkt[..ip_len + 8],
            &pkt[ip_len + 8..],
        )
        .unwrap();
        assert!(frags.len() > 2);
        assert!(frags.iter().all(|f| f.len() <= 576));
        let re = Reassembly::new();
        let mut done = None;
        // deliver out of order
        for f in frags.iter().rev() {
            let p = parse_packet(f, 0).unwrap();
            assert!(p.fragment);
            if let Some(whole) = re.add(p) {
                done = Some(whole);
            }
        }
        let whole = done.expect("reassembled");
        assert!(!whole.fragment);
        assert_eq!(&whole.payload[8..], &payload[..]);
        assert!(whole.verified());
    }
}

#[test]
fn reassembly_rejects_overlap() {
    let payload = vec![1u8; 1000];
    let pkt = udp_packet(
        "10.0.0.2".parse().unwrap(),
        "10.0.0.1".parse().unwrap(),
        &payload,
    );
    let mut frags: Vec<Vec<u8>> = Vec::new();
    write_fragments(
        &mut |h, d| {
            let mut f = h.to_vec();
            f.extend_from_slice(d);
            frags.push(f);
            Ok(())
        },
        576,
        7,
        &pkt[..28],
        &pkt[28..],
    )
    .unwrap();
    let re = Reassembly::new();
    assert!(re.add(parse_packet(&frags[0], 0).unwrap()).is_none());
    // same fragment again: duplicate, ignored
    assert!(re.add(parse_packet(&frags[0], 0).unwrap()).is_none());
    // tampered offset overlapping the first fragment: given up
    let mut bad = frags[1].clone();
    bad[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
    assert!(re.add(parse_packet(&bad, 0).unwrap()).is_none());
}
