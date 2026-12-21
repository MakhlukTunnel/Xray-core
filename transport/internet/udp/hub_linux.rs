use crate::common::net::{Destination, address::ip_address_from_bytes};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub const SO_REUSEPORT: bool = true;

pub fn retrieve_original_dest(oob: &[u8]) -> Option<Destination> {
    // Linux cmsghdr uses native size_t followed by two native ints. Parse
    // bytes rather than dereferencing possibly unaligned ancillary storage.
    let word = std::mem::size_of::<usize>();
    let header = word + 8;
    let mut messages = Vec::new();
    let mut remaining = oob;
    while remaining.len() >= header {
        let len = usize::from_ne_bytes(remaining[..word].try_into().ok()?);
        if len < header || len > remaining.len() {
            return None;
        }
        let level = i32::from_ne_bytes(remaining[word..word + 4].try_into().ok()?);
        let kind = i32::from_ne_bytes(remaining[word + 4..header].try_into().ok()?);
        messages.push((level, kind, &remaining[header..len]));
        let aligned = len.checked_add(word - 1)? & !(word - 1);
        remaining = remaining.get(aligned..).unwrap_or_default();
    }
    // Go validates the complete control-message list before selecting the first
    // recognized destination. A malformed later header invalidates the list.
    for (level, kind, data) in messages {
        let ip = match (level, kind) {
            (0, 20) => data.get(4..8),   // SOL_IP, IP_RECVORIGDSTADDR
            (41, 74) => data.get(8..24), // SOL_IPV6, IPV6_RECVORIGDSTADDR
            _ => continue,
        }?;
        let port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
        return Some(Destination::udp(ip_address_from_bytes(ip)?, port));
    }
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn poll_read_udp_msg(
    conn: &UdpSocket,
    cx: &mut std::task::Context<'_>,
    payload: &mut [u8],
    oob: &mut [u8],
) -> std::task::Poll<std::io::Result<(usize, usize, usize, Option<SocketAddr>)>> {
    use std::task::{Poll, ready};
    loop {
        ready!(conn.poll_recv_ready(cx))?;
        match conn.try_io(tokio::io::Interest::READABLE, || {
            let (n, noob, flags, addr) =
                socket2::SockRef::from(conn).recv_from_with_control(payload, oob)?;
            Ok((n, noob, flags as usize, addr.as_socket()))
        }) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

#[cfg(target_os = "linux")]
pub async fn read_udp_msg(
    conn: &UdpSocket,
    payload: &mut [u8],
    oob: &mut [u8],
) -> std::io::Result<(usize, usize, usize, Option<SocketAddr>)> {
    std::future::poll_fn(|cx| poll_read_udp_msg(conn, cx, payload, oob)).await
}

#[cfg(not(target_os = "linux"))]
pub async fn read_udp_msg(
    conn: &UdpSocket,
    payload: &mut [u8],
    _oob: &mut [u8],
) -> std::io::Result<(usize, usize, usize, Option<SocketAddr>)> {
    let (n, addr) = conn.recv_from(payload).await?;
    Ok((n, 0, 0, Some(addr)))
}
