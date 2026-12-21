use super::tun_fd::{FdTun, VNET_SIZE};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;

fn pair() -> (FdTun, File) {
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .unwrap();
    (FdTun::new(a, VNET_SIZE), File::from(b))
}

fn send(peer: &mut File, packet: &[u8]) {
    let mut buf = vec![0xeeu8; VNET_SIZE];
    buf.extend_from_slice(packet);
    peer.write_all(&buf).unwrap();
}

#[test]
fn read_parts_strips_vnet_header() {
    let (tun, mut peer) = pair();
    let large = vec![0x5au8; 20000];
    send(&mut peer, &large);
    send(&mut peer, b"small");
    let mut parts: Vec<Vec<u8>> = vec![vec![0; 8192], vec![0; 8192], vec![0; 8192]];
    for packet in [&large, &b"small".to_vec()] {
        let mut refs: Vec<&mut [u8]> = parts.iter_mut().map(|p| p.as_mut_slice()).collect();
        let n = tun.read_parts(&mut refs).unwrap();
        assert_eq!(n, packet.len());
        let joined: Vec<u8> = parts.iter().flatten().copied().take(n).collect();
        assert_eq!(&joined, packet);
    }
}

#[test]
fn write_packet_and_segment_prepend_vnet() {
    let (tun, mut peer) = pair();
    assert!(tun.segments());
    tun.write_packet(&[0x45, 0, 0, 28], b"payload").unwrap();
    let mut buf = [0u8; 64];
    let n = peer.read(&mut buf).unwrap();
    assert_eq!(&buf[..VNET_SIZE], &[0u8; VNET_SIZE]);
    assert_eq!(
        &buf[VNET_SIZE..n],
        &[0x45, 0, 0, 28, b'p', b'a', b'y', b'l', b'o', b'a', b'd']
    );

    let mut header = vec![0u8; 40];
    header[0] = 0x45;
    let payload = vec![7u8; 3000];
    tun.write_segment(&header, &[&payload], 1460).unwrap();
    let mut big = vec![0u8; 4096];
    let n = peer.read(&mut big).unwrap();
    assert_eq!(big[0], 1); // NEEDS_CSUM
    assert_eq!(big[1], 1); // GSO_TCPV4
    assert_eq!(u16::from_ne_bytes([big[4], big[5]]), 1460);
    assert_eq!(n, VNET_SIZE + 40 + 3000);
    tun.close();
    assert!(tun.write_packet(&[0x45], b"x").is_err());
    let _: OwnedFd = peer.into();
}
