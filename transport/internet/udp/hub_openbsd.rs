//! OpenBSD original-destination recovery, mirroring Go
//! `transport/internet/udp/hub_openbsd.go`. The control-message parsing
//! is platform-independent so it is exercised on every target; only the
//! socket options that make the kernel emit these messages are OpenBSD
//! specific (see `sockopt_openbsd`).
use crate::common::net::{Destination, address::ip_address_from_bytes};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub const SO_REUSEPORT: bool = true;

// OpenBSD <netinet/in.h> values, as in golang.org/x/sys/unix.
pub(crate) const IPPROTO_IP: i32 = 0;
pub(crate) const IPPROTO_IPV6: i32 = 41;
pub(crate) const IP_RECVDSTADDR: i32 = 7;
pub(crate) const IP_RECVDSTPORT: i32 = 33;
pub(crate) const IPV6_PKTINFO: i32 = 46;
pub(crate) const IPV6_RECVDSTPORT: i32 = 64;

/// One parsed socket control message: `(level, type, data)`, the Rust
/// shape of Go's `unix.SocketControlMessage`.
pub(crate) type ControlMessage<'a> = (i32, i32, &'a [u8]);

/// Go `retrieveOriginalDestFromControlMessages`: the destination needs
/// both an address and a non-zero port; short data is skipped, and a
/// later message of the same kind replaces an earlier one.
pub(crate) fn retrieve_original_dest_from_control_messages(
    messages: &[ControlMessage<'_>],
) -> Option<Destination> {
    let mut ip: &[u8] = &[];
    let mut port = 0u16;
    let mut have_address = false;
    let mut have_port = false;
    for &(level, kind, data) in messages {
        match (level, kind) {
            (IPPROTO_IP, IP_RECVDSTADDR) if data.len() >= 4 => {
                ip = &data[..4];
                have_address = true;
            }
            (IPPROTO_IP, IP_RECVDSTPORT) if data.len() >= 2 => {
                port = u16::from_be_bytes([data[0], data[1]]);
                have_port = true;
            }
            (IPPROTO_IPV6, IPV6_PKTINFO) if data.len() >= 16 => {
                // struct in6_pktinfo: the destination address is
                // followed by the interface index.
                ip = &data[..16];
                have_address = true;
            }
            (IPPROTO_IPV6, IPV6_RECVDSTPORT) if data.len() >= 2 => {
                port = u16::from_be_bytes([data[0], data[1]]);
                have_port = true;
            }
            _ => {}
        }
    }
    if !have_address || !have_port || port == 0 {
        return None;
    }
    Some(Destination::udp(ip_address_from_bytes(ip)?, port))
}

/// Go `RetrieveOriginalDest`: parse the ancillary buffer the way
/// `unix.ParseSocketControlMessage` does on OpenBSD, where `cmsghdr` is
/// `{len: u32, level: i32, type: i32}` in native byte order and each
/// message is padded to pointer alignment (8 bytes on armv7). A
/// malformed header invalidates the whole buffer.
pub fn retrieve_original_dest(oob: &[u8]) -> Option<Destination> {
    let align = if cfg!(target_arch = "arm") {
        8
    } else {
        std::mem::size_of::<usize>()
    };
    let header = 12usize;
    let data_offset = (header + align - 1) & !(align - 1);
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset + data_offset <= oob.len() {
        let rest = &oob[offset..];
        let len = u32::from_ne_bytes(rest[..4].try_into().ok()?) as usize;
        if len < data_offset || len > rest.len() {
            return None;
        }
        let level = i32::from_ne_bytes(rest[4..8].try_into().ok()?);
        let kind = i32::from_ne_bytes(rest[8..12].try_into().ok()?);
        messages.push((level, kind, &rest[data_offset..len]));
        offset += (len + align - 1) & !(align - 1);
    }
    retrieve_original_dest_from_control_messages(&messages)
}

pub async fn read_udp_msg(
    conn: &UdpSocket,
    payload: &mut [u8],
    _oob: &mut [u8],
) -> std::io::Result<(usize, usize, usize, Option<SocketAddr>)> {
    let (n, addr) = conn.recv_from(payload).await?;
    Ok((n, 0, 0, Some(addr)))
}
