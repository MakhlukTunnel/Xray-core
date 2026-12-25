use crate::common::buf::{Buffer, buffer::DEFAULT_BUFFER_SIZE};
use crate::common::errors::{Error, Result};
use crate::common::net::{Address, Destination, Port};
pub use crate::common::protocol::udp::UdpPacket;
use crate::transport::internet::MemoryStreamConfig;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "macos")]
use super::hub_darwin as platform_hub;
#[cfg(target_os = "freebsd")]
use super::hub_freebsd as platform_hub;
#[cfg(target_os = "linux")]
use super::hub_linux as platform_hub;
#[cfg(target_os = "openbsd")]
use super::hub_openbsd as platform_hub;
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
use super::hub_other as platform_hub;

#[derive(Debug, Clone, Copy)]
pub enum HubOption {
    Capacity(usize),
    ReceiveOriginalDestination(bool),
}

struct PacketCache {
    packets: VecDeque<UdpPacket>,
    capacity: usize,
    receiver: Option<Waker>,
    closed: bool,
}

struct PacketSender(Arc<Mutex<PacketCache>>);

impl PacketSender {
    fn deliver(&self, packet: UdpPacket) {
        let wake = {
            let mut cache = self.0.lock().unwrap();
            // Go's select-send has a default branch. Capacity zero allows a
            // handoff only to a receiver that is already waiting. Taking its
            // waker commits that receive and prevents a second handoff.
            let has_room = cache.packets.len() < cache.capacity
                || (cache.capacity == 0 && cache.receiver.is_some() && cache.packets.is_empty());
            if !has_room {
                return;
            }
            cache.packets.push_back(packet);
            cache.receiver.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

impl Drop for PacketSender {
    fn drop(&mut self) {
        let wake = {
            let mut cache = self.0.lock().unwrap();
            cache.closed = true;
            cache.receiver.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

struct ReceiveRegistration<'a>(&'a Mutex<PacketCache>);

impl Drop for ReceiveRegistration<'_> {
    fn drop(&mut self) {
        // Cancelling recv must not leave a fictitious rendezvous receiver.
        let mut cache = self.0.lock().unwrap();
        cache.receiver = None;
        if cache.capacity == 0 {
            // A committed handoff belongs to this receive. If the future was
            // cancelled before polling it again, drop its packet as well.
            cache.packets.clear();
        }
    }
}

struct HubSocket {
    // The reader and writer borrow this socket only during a nonblocking poll.
    // Close can therefore deregister and release the fd synchronously, without
    // an Arc<UdpSocket> in an idle read task keeping the port alive.
    socket: Mutex<Option<UdpSocket>>,
    closed: CancellationToken,
    write_gate: tokio::sync::Mutex<()>,
}

impl HubSocket {
    async fn read(
        &self,
        payload: &mut [u8],
        oob: &mut [u8],
    ) -> std::io::Result<(usize, usize, usize, Option<SocketAddr>)> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(closed_socket()),
            result = poll_fn(|cx| {
                let socket = self.socket.lock().unwrap();
                let Some(socket) = socket.as_ref() else {
                    return Poll::Ready(Err(closed_socket()));
                };
                #[cfg(target_os = "linux")]
                {
                    platform_hub::poll_read_udp_msg(socket, cx, payload, oob)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = &oob;
                    let mut buffer = tokio::io::ReadBuf::new(payload);
                    socket.poll_recv_from(cx, &mut buffer)
                        .map_ok(|addr| (buffer.filled().len(), 0, 0, Some(addr)))
                }
            }) => result,
        }
    }

    async fn send_to(&self, payload: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(closed_socket()),
            result = async {
                // Go serializes writes through the fd write lock. One pending
                // poll_send_to also preserves Tokio's single write-waker rule.
                let _writer = self.write_gate.lock().await;
                poll_fn(|cx| {
                    let socket = self.socket.lock().unwrap();
                    match socket.as_ref() {
                        Some(socket) => socket.poll_send_to(cx, payload, target),
                        None => Poll::Ready(Err(closed_socket())),
                    }
                }).await
            } => result,
        }
    }

    fn close(&self) {
        self.socket.lock().unwrap().take();
        self.closed.cancel();
    }
}

fn closed_socket() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        "use of closed network connection",
    )
}

pub struct Hub {
    socket: Arc<HubSocket>,
    local_addr: SocketAddr,
    cache: Arc<Mutex<PacketCache>>,
    capacity: usize,
    recv_orig_dest: bool,
}

pub type UdpHub = Hub;

impl Hub {
    pub async fn listen_udp(
        address: &Address,
        port: Port,
        stream_settings: Option<&MemoryStreamConfig>,
        options: &[HubOption],
    ) -> Result<Self> {
        let (mut capacity, mut recv_orig_dest) = (256, false);
        for opt in options {
            match *opt {
                HubOption::Capacity(c) => capacity = c,
                HubOption::ReceiveOriginalDestination(r) => recv_orig_dest = r,
            }
        }
        if stream_settings
            .and_then(|ss| ss.socket_settings.as_ref())
            .is_some_and(|s| s.receive_original_dest_address)
        {
            recv_orig_dest = true;
        }
        let bind_addr = match address.domain_name() {
            Some("localhost") => Address::ip([127, 0, 0, 1].into()),
            Some(domain) => {
                return Err(Error::Other(format!(
                    "domain address is not allowed for listening: {}",
                    domain
                )));
            }
            None => address.clone(),
        };
        let ip = bind_addr
            .to_ip()
            .ok_or_else(|| Error::Other("invalid IP address".into()))?;
        let udp = super::super::system_listener::SystemListener::listen_packet(
            SocketAddr::new(ip, port.value()),
            stream_settings.and_then(|settings| settings.socket_settings.as_ref()),
        )
        .await?;
        crate::common::errors::log_info_fmt(format_args!(
            "listening UDP on {}:{}",
            address,
            port.value()
        ));
        let local_addr = udp.local_addr()?;
        let socket = Arc::new(HubSocket {
            socket: Mutex::new(Some(udp)),
            closed: CancellationToken::new(),
            write_gate: tokio::sync::Mutex::new(()),
        });
        let cache = Arc::new(Mutex::new(PacketCache {
            packets: VecDeque::new(),
            capacity,
            receiver: None,
            closed: false,
        }));
        // Construct this before spawning so even an unpolled task closes the
        // receive queue when its future is dropped by runtime shutdown.
        let sender = PacketSender(cache.clone());
        let reader = socket.clone();
        tokio::spawn(async move {
            let (mut payload, mut oob) = (vec![0u8; DEFAULT_BUFFER_SIZE], vec![0u8; 256]);
            loop {
                match reader.read(&mut payload, &mut oob).await {
                    Ok((n, noob, _, Some(addr))) if n > 0 => {
                        let source = Destination::udp(Address::from(addr.ip()), addr.port());
                        let target = if recv_orig_dest && noob > 0 {
                            match platform_hub::retrieve_original_dest(&oob[..noob]) {
                                Some(target) => {
                                    crate::common::errors::log_debug_fmt(format_args!(
                                        "UDP original destination: {}",
                                        target.go_string()
                                    ));
                                    target
                                }
                                None => {
                                    crate::common::errors::log_info(
                                        "failed to read UDP original destination",
                                    );
                                    Destination::default()
                                }
                            }
                        } else {
                            Destination::default()
                        };
                        sender.deliver(UdpPacket::new(
                            Buffer::from_bytes(&payload[..n]),
                            source,
                            target,
                        ));
                    }
                    Err(error) => {
                        if !reader.closed.is_cancelled() {
                            crate::common::errors::log_info_inner(&error, "failed to read UDP msg");
                        }
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(Self {
            socket,
            local_addr,
            cache,
            capacity,
            recv_orig_dest,
        })
    }
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let address = Address::from(addr.ip());
        let port = Port::new(addr.port());
        Self::listen_udp(&address, port, None, &[]).await
    }
    pub async fn recv(&mut self) -> Option<UdpPacket> {
        let _registration = ReceiveRegistration(&self.cache);
        poll_fn(|cx| {
            let mut cache = self.cache.lock().unwrap();
            if let Some(packet) = cache.packets.pop_front() {
                Poll::Ready(Some(packet))
            } else if cache.closed {
                Poll::Ready(None)
            } else {
                cache.receiver = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
    pub async fn write_to(&self, payload: &[u8], dest: &Destination) -> Result<usize> {
        if let Some(target) = dest.to_socket_addr() {
            self.send_to(payload, target).await
        } else {
            Err(Error::Other(format!(
                "cannot resolve destination: {:?}",
                dest
            )))
        }
    }
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> Result<usize> {
        self.socket
            .send_to(payload, target)
            .await
            .map_err(Error::Io)
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }
    pub fn close(&self) {
        self.socket.close();
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn receive_original_destination(&self) -> bool {
        self.recv_orig_dest
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "hub_test.rs"]
mod tests;
