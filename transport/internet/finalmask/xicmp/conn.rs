//! XICMP packet conns (Go `xicmp/client.go` + `server.go`): payload
//! rides in ICMP echo request/reply data with an 8-byte client ID
//! prefix. Client owns raw (`ip4:icmp`/`ip6:ipv6-icmp`) or dgram
//! ping sockets; server always raw and maps client IDs to synthetic
//! `fd00::/64`-style addresses, remembering id/seq/peer for replies.

use crate::common::errors::{Error, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Config {
    #[prost(bool, tag = "1")]
    pub dgram: bool,
    #[prost(string, repeated, tag = "2")]
    pub ips: Vec<String>,
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn marshal(typ: u8, id: u16, seq: u16, data: &[u8], ipv4: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8 + data.len());
    pkt.extend([typ, 0, 0, 0]);
    pkt.extend(id.to_be_bytes());
    pkt.extend(seq.to_be_bytes());
    pkt.extend_from_slice(data);
    if ipv4 {
        let sum = checksum(&pkt);
        pkt[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    pkt
}

struct IcmpSockets {
    v4: Socket,
    v6: Socket,
}

fn open_sockets(dgram: bool) -> Result<IcmpSockets> {
    let (type_, proto4, proto6) = if dgram {
        (
            Type::DGRAM,
            Protocol::from(1),  // IPPROTO_ICMP
            Protocol::from(58), // IPPROTO_ICMPV6
        )
    } else {
        (Type::RAW, Protocol::from(1), Protocol::from(58))
    };
    let v4 = Socket::new(Domain::IPV4, type_, Some(proto4))
        .map_err(|e| Error::Message(format!("xicmp: listen icmp4: {e}")))?;
    let v6 = Socket::new(Domain::IPV6, type_, Some(proto6))
        .map_err(|e| Error::Message(format!("xicmp: listen icmp6: {e}")))?;
    v4.set_nonblocking(false).ok();
    v6.set_nonblocking(false).ok();
    let _ = v4.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into());
    let _ = v6.bind(&SocketAddr::from(([0u16; 8], 0)).into());
    Ok(IcmpSockets { v4, v6 })
}

type Packet = (Vec<u8>, SocketAddr);

fn recv_from_socket(
    socket: &Socket,
    buf: &mut [u8],
    ipv4: bool,
) -> std::io::Result<(usize, SocketAddr)> {
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    #[cfg(unix)]
    {
        if ipv4 {
            let (n, addr) =
                nix::sys::socket::recvfrom::<nix::sys::socket::SockaddrIn>(socket.as_raw_fd(), buf)
                    .map_err(std::io::Error::from)?;
            let addr = addr
                .map(SocketAddr::from)
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
            Ok((n, addr))
        } else {
            let (n, addr) = nix::sys::socket::recvfrom::<nix::sys::socket::SockaddrIn6>(
                socket.as_raw_fd(),
                buf,
            )
            .map_err(std::io::Error::from)?;
            let addr = addr
                .map(SocketAddr::from)
                .unwrap_or_else(|| SocketAddr::from(([0u16; 8], 0)));
            Ok((n, addr))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, buf, ipv4);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "xicmp: unsupported platform",
        ))
    }
}

/// Client conn: echo requests out, echo replies in.
pub struct ClientConn {
    sockets: Arc<IcmpSockets>,
    ips: Vec<IpAddr>,
    ip: IpAddr,
    client_id: [u8; 8],
    id: u16,
    seq: Mutex<u16>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
    closed: Arc<Mutex<bool>>,
}

impl ClientConn {
    pub fn new(config: &Config, dest: SocketAddr) -> Result<Arc<Self>> {
        let ips: Vec<IpAddr> = config
            .ips
            .iter()
            .map(|ip| {
                ip.parse()
                    .map_err(|_| Error::Config(format!("xicmp: invalid ip {ip}")))
            })
            .collect::<Result<_>>()?;
        let ip = if ips.is_empty() {
            dest.ip()
        } else {
            ips[rand::random::<u64>() as usize % ips.len()]
        };
        let sockets = Arc::new(open_sockets(config.dgram)?);
        let mut client_id = [0u8; 8];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut client_id);
        let (tx, rx) = mpsc::channel::<Packet>(256);
        let closed = Arc::new(Mutex::new(false));
        let conn = Arc::new(Self {
            sockets: sockets.clone(),
            ips,
            ip,
            client_id,
            id: rand::random(),
            seq: Mutex::new(1),
            rx: tokio::sync::Mutex::new(rx),
            closed: closed.clone(),
        });
        for (ipv4, socket) in [(true, &sockets.v4), (false, &sockets.v6)] {
            let socket = socket.try_clone().map_err(Error::from)?;
            let tx = tx.clone();
            let closed = closed.clone();
            let client_id = client_id;
            let id = conn.id;
            let dgram = config.dgram;
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                loop {
                    if *closed.lock().unwrap() {
                        return;
                    }
                    match recv_from_socket(&socket, &mut buf, ipv4) {
                        Ok((n, addr)) => {
                            let pkt = &buf[..n];
                            // Raw IPv4 sockets include the IP header.
                            let pkt = if ipv4 && !dgram && pkt.len() > 20 {
                                let ihl = (pkt[0] & 0x0f) as usize * 4;
                                if ihl >= 20 && pkt.len() > ihl {
                                    &pkt[ihl..]
                                } else {
                                    pkt
                                }
                            } else {
                                pkt
                            };
                            let want_type = if ipv4 { 0 } else { 129 };
                            if pkt.len() < 8 || pkt[0] != want_type {
                                continue;
                            }
                            let echo_id = u16::from_be_bytes([pkt[4], pkt[5]]);
                            if !dgram && echo_id != id {
                                continue;
                            }
                            let data = &pkt[8..];
                            if data.len() > 8 && data[..8] == client_id {
                                continue;
                            }
                            let source = SocketAddr::new(addr.ip(), 0);
                            if tx.blocking_send((data.to_vec(), source)).is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            if *closed.lock().unwrap() {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            });
        }
        Ok(conn)
    }

    pub async fn send_to(&self, payload: &[u8], _addr: SocketAddr) -> Result<usize> {
        if payload.len() + 16 > 4096 {
            crate::common::errors::log_error_fmt(format_args!(
                "xicmp: drop packet with size {}",
                payload.len()
            ));
            return Ok(0);
        }
        let seq = {
            let mut seq = self.seq.lock().unwrap();
            let current = *seq;
            *seq = seq.wrapping_add(1);
            current
        };
        let ip = if self.ips.is_empty() {
            self.ip
        } else {
            self.ips[rand::random::<u64>() as usize % self.ips.len()]
        };
        let mut data = self.client_id.to_vec();
        data.extend_from_slice(payload);
        let (pkt, socket) = match ip {
            IpAddr::V4(_) => (marshal(8, self.id, seq, &data, true), &self.sockets.v4),
            IpAddr::V6(_) => (marshal(128, self.id, seq, &data, false), &self.sockets.v6),
        };
        socket
            .send_to(&pkt, &SocketAddr::new(ip, 0).into())
            .map_err(|e| Error::Message(format!("xicmp: send err: {e}")))?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((payload, addr)) => {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Ok((n, addr))
            }
            None => Err(Error::Closed),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }
}

struct Record {
    id: u16,
    seq: u16,
    addr: SocketAddr,
    last: Instant,
}

fn client_id_to_addr(client_id: &[u8; 8]) -> SocketAddr {
    let mut ip = [0u8; 16];
    ip[0] = 0xfd;
    ip[8..].copy_from_slice(client_id);
    SocketAddr::from((ip, 0))
}

/// Server conn: echo requests in (payload after client ID), echo
/// replies out to the recorded peer.
pub struct ServerConn {
    sockets: Arc<IcmpSockets>,
    records: Arc<Mutex<HashMap<SocketAddr, Record>>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
    closed: Arc<Mutex<bool>>,
}

impl ServerConn {
    pub fn new(config: &Config) -> Result<Arc<Self>> {
        let allowed: Vec<IpAddr> = config
            .ips
            .iter()
            .map(|ip| {
                ip.parse()
                    .map_err(|_| Error::Config(format!("xicmp: invalid ip {ip}")))
            })
            .collect::<Result<_>>()?;
        let sockets = Arc::new(open_sockets(false)?);
        let records: Arc<Mutex<HashMap<SocketAddr, Record>>> = Default::default();
        let (tx, rx) = mpsc::channel::<Packet>(256);
        let closed = Arc::new(Mutex::new(false));
        for (ipv4, socket) in [(true, &sockets.v4), (false, &sockets.v6)] {
            let socket = socket.try_clone().map_err(Error::from)?;
            let tx = tx.clone();
            let closed = closed.clone();
            let records = records.clone();
            let allowed = allowed.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                loop {
                    if *closed.lock().unwrap() {
                        return;
                    }
                    match recv_from_socket(&socket, &mut buf, ipv4) {
                        Ok((n, addr)) => {
                            let pkt = &buf[..n];
                            let pkt = if ipv4 && pkt.len() > 20 {
                                let ihl = (pkt[0] & 0x0f) as usize * 4;
                                if ihl >= 20 && pkt.len() > ihl {
                                    &pkt[ihl..]
                                } else {
                                    pkt
                                }
                            } else {
                                pkt
                            };
                            let want_type = if ipv4 { 8 } else { 128 };
                            if pkt.len() <= 16 || pkt[0] != want_type {
                                continue;
                            }
                            let source = addr;
                            if !allowed.is_empty() && !allowed.contains(&source.ip()) {
                                continue;
                            }
                            let client_id: [u8; 8] = pkt[8..16].try_into().unwrap();
                            let client_addr = client_id_to_addr(&client_id);
                            records.lock().unwrap().insert(
                                client_addr,
                                Record {
                                    id: u16::from_be_bytes([pkt[4], pkt[5]]),
                                    seq: u16::from_be_bytes([pkt[6], pkt[7]]),
                                    addr: SocketAddr::new(source.ip(), 0),
                                    last: Instant::now(),
                                },
                            );
                            if tx.blocking_send((pkt[16..].to_vec(), client_addr)).is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            if *closed.lock().unwrap() {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            });
        }
        // Record cleanup (Go clean(): drop after a minute idle).
        let records_cleanup = records.clone();
        let closed_cleanup = closed.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(30));
                if *closed_cleanup.lock().unwrap() {
                    return;
                }
                records_cleanup
                    .lock()
                    .unwrap()
                    .retain(|_, r| r.last.elapsed() < Duration::from_secs(60));
            }
        });
        Ok(Arc::new(Self {
            sockets,
            records,
            rx: tokio::sync::Mutex::new(rx),
            closed,
        }))
    }

    pub async fn send_to(&self, payload: &[u8], addr: SocketAddr) -> Result<usize> {
        if payload.len() + 8 > 4096 {
            crate::common::errors::log_error_fmt(format_args!(
                "xicmp: drop packet to {addr} with size {}",
                payload.len()
            ));
            return Ok(0);
        }
        let (id, seq, peer) = {
            let mut records = self.records.lock().unwrap();
            match records.get_mut(&addr) {
                Some(record) => {
                    record.last = Instant::now();
                    (record.id, record.seq, record.addr)
                }
                None => {
                    crate::common::errors::log_error_fmt(format_args!(
                        "xicmp: drop packet to {addr} with size {}",
                        payload.len()
                    ));
                    return Ok(0);
                }
            }
        };
        let (pkt, socket) = match peer.ip() {
            IpAddr::V4(_) => (marshal(0, id, seq, payload, true), &self.sockets.v4),
            IpAddr::V6(_) => (marshal(129, id, seq, payload, false), &self.sockets.v6),
        };
        socket
            .send_to(&pkt, &peer.into())
            .map_err(|e| Error::Message(format!("xicmp: send err: {e}")))?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((payload, addr)) => {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Ok((n, addr))
            }
            None => Err(Error::Closed),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
    pub fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }
}
