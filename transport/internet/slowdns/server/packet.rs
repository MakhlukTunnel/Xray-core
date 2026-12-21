//! Adapted from read-only rust_proxy/src/slowdns/transport/packet.rs; same queue/lifecycle wire flow.
use bytes::Bytes;
use kcp_tokio::transport::Transport;
use std::{fmt, io, ops::Deref, sync::Arc};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub [u8; 8]);
impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct InboundPacket {
    pub client_id: ClientId,
    pub packet: Bytes,
}
pub struct OutboundPacket {
    pub client_id: ClientId,
    pub packet: PacketBytes,
    pub ack: oneshot::Sender<io::Result<usize>>,
}

/// The permit follows the payload through both the router and the per-client queue.
#[derive(Debug)]
pub struct PacketBytes {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
impl Deref for PacketBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data
    }
}
impl PacketBytes {
    fn reserve(data: &[u8], budget: Arc<Semaphore>) -> io::Result<Self> {
        let size = u32::try_from(data.len().max(1))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "oversized KCP packet"))?;
        let permit = budget.try_acquire_many_owned(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "SlowDNS output byte budget exhausted",
            )
        })?;
        Ok(Self {
            data: data.to_vec(),
            _permit: permit,
        })
    }
}

/// A KCP datagram transport backed by DNS query/response queues rather than UDP.
pub struct DnsKcpTransport {
    inbound: Mutex<mpsc::Receiver<InboundPacket>>,
    outbound: mpsc::Sender<OutboundPacket>,
    budget: Arc<Semaphore>,
}

impl DnsKcpTransport {
    #[cfg(test)]
    pub fn new(
        inbound: mpsc::Receiver<InboundPacket>,
        outbound: mpsc::Sender<OutboundPacket>,
    ) -> Self {
        Self::with_budget(inbound, outbound, 4 * 1024 * 1024)
    }
    pub fn with_budget(
        inbound: mpsc::Receiver<InboundPacket>,
        outbound: mpsc::Sender<OutboundPacket>,
        bytes: usize,
    ) -> Self {
        Self {
            inbound: Mutex::new(inbound),
            outbound,
            budget: Arc::new(Semaphore::new(bytes)),
        }
    }
}

impl Transport for DnsKcpTransport {
    type Addr = ClientId;

    async fn send_to(&self, buf: &[u8], target: &Self::Addr) -> io::Result<usize> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.outbound
            .send(OutboundPacket {
                client_id: *target,
                packet: PacketBytes::reserve(buf, self.budget.clone())?,
                ack: ack_tx,
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "SlowDNS outbound queue closed")
            })?;
        ack_rx.await.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "SlowDNS outbound router stopped")
        })?
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Self::Addr)> {
        let mut rx = self.inbound.lock().await;
        let packet = rx.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "SlowDNS inbound queue closed")
        })?;
        if packet.packet.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "KCP datagram exceeds receive buffer",
            ));
        }
        buf[..packet.packet.len()].copy_from_slice(&packet.packet);
        Ok((packet.packet.len(), packet.client_id))
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(ClientId([0u8; 8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_transport_receives_packets_with_client_identity() {
        let (in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);
        let transport = DnsKcpTransport::new(in_rx, out_tx);
        let client_id = ClientId([1, 2, 3, 4, 5, 6, 7, 8]);
        let expected = b"kcp-datagram";

        in_tx
            .send(InboundPacket {
                client_id,
                packet: Bytes::copy_from_slice(expected),
            })
            .await
            .unwrap();

        let mut buffer = [0u8; 64];
        let (n, source) = transport.recv_from(&mut buffer).await.unwrap();
        assert_eq!(source, client_id);
        assert_eq!(&buffer[..n], expected);
    }

    #[tokio::test]
    async fn shared_transport_routes_outbound_packet_by_client_identity() {
        let (_in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let transport = DnsKcpTransport::new(in_rx, out_tx);
        let client_id = ClientId([8, 7, 6, 5, 4, 3, 2, 1]);
        let payload = b"reply";

        let sender =
            tokio::spawn(async move { transport.send_to(payload, &client_id).await.unwrap() });

        let outbound = out_rx.recv().await.unwrap();
        assert_eq!(outbound.client_id, client_id);
        assert_eq!(&*outbound.packet, payload);
        outbound.ack.send(Ok(payload.len())).unwrap();
        assert_eq!(sender.await.unwrap(), payload.len());
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn output_permit_survives_queue_moves_and_releases_on_drop() {
        let budget = Arc::new(Semaphore::new(5));
        let packet = PacketBytes::reserve(b"12345", budget.clone()).unwrap();
        let queue = std::collections::VecDeque::from([packet]);
        assert!(PacketBytes::reserve(b"x", budget.clone()).is_err());
        drop(queue);
        assert_eq!(budget.available_permits(), 5);
    }
}
