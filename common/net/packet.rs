//! Packet I/O is separate from byte streams so datagram boundaries and empty packets survive.
use crate::common::errors::{Error, Result};
use crate::common::net::{Destination, Network};
use async_trait::async_trait;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    net::UdpSocket,
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

/// Close both endpoints on completion, failure, or cancellation of the relay.
pub async fn relay_packets(
    inbound: BoxPacketConn,
    outbound: BoxPacketConn,
    idle: std::time::Duration,
) -> Result<()> {
    struct Close(BoxPacketConn);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _inbound = Close(inbound.clone());
    let _outbound = Close(outbound.clone());
    let (activity, mut changed) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let uplink = async {
        loop {
            let payload = inbound.recv().await?;
            outbound.send(&payload).await?;
            activity.send_replace(tokio::time::Instant::now());
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let downlink = async {
        loop {
            let payload = outbound.recv().await?;
            inbound.send(&payload).await?;
            activity.send_replace(tokio::time::Instant::now());
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let timeout = async {
        loop {
            let deadline = *changed.borrow_and_update() + idle;
            tokio::select! {
                biased;
                _ = changed.changed() => {},
                _ = tokio::time::sleep_until(deadline) => return Err(Error::Timeout),
            }
        }
    };
    tokio::select! {
        result = uplink => result,
        result = downlink => result,
        result = timeout => result,
    }
}

/// Like `relay_packets`, but per-packet destinations/sources are preserved
/// (XUDP associations carry a destination per packet). A connector without
/// per-packet support falls back to its fixed peer.
pub async fn relay_packet_destinations(
    inbound: BoxPacketConn,
    outbound: BoxPacketConn,
    idle: std::time::Duration,
) -> Result<()> {
    struct Close(BoxPacketConn);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _inbound = Close(inbound.clone());
    let _outbound = Close(outbound.clone());
    let (activity, mut changed) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let uplink = async {
        loop {
            let (payload, destination) = inbound.recv_from().await?;
            match outbound.send_to(&payload, &destination).await {
                Ok(()) => {}
                Err(Error::Unsupported(_)) => outbound.send(&payload).await?,
                Err(error) => return Err(error),
            }
            activity.send_replace(tokio::time::Instant::now());
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let downlink = async {
        loop {
            let (payload, source) = outbound.recv_from().await?;
            match inbound.send_to(&payload, &source).await {
                Ok(()) => {}
                Err(Error::Unsupported(_)) => inbound.send(&payload).await?,
                Err(error) => return Err(error),
            }
            activity.send_replace(tokio::time::Instant::now());
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let timeout = async {
        loop {
            let deadline = *changed.borrow_and_update() + idle;
            tokio::select! {
                biased;
                _ = changed.changed() => {},
                _ = tokio::time::sleep_until(deadline) => return Err(Error::Timeout),
            }
        }
    };
    tokio::select! {
        result = uplink => result,
        result = downlink => result,
        result = timeout => result,
    }
}

#[async_trait]
pub trait PacketConn: Send + Sync {
    async fn send(&self, payload: &[u8]) -> Result<()>;
    async fn recv(&self) -> Result<Vec<u8>>;
    /// Send a datagram with a logical destination. Fixed-peer connectors must
    /// reject changes rather than silently send a packet to the wrong peer.
    async fn send_to(&self, _payload: &[u8], _destination: &Destination) -> Result<()> {
        Err(Error::Unsupported(
            "packet connector has no per-packet destination support".into(),
        ))
    }
    /// Receive a datagram and its logical source/destination metadata. Fixed
    /// peer connectors return an unspecified destination by default.
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        Ok((self.recv().await?, Destination::default()))
    }
    fn close(&self);
}

pub type BoxPacketConn = Arc<dyn PacketConn>;

#[cfg(test)]
#[path = "packet_test.rs"]
mod tests;

pub struct ConnectedUdp {
    socket: UdpSocket,
    destination: Option<Destination>,
    closed: CancellationToken,
}

impl ConnectedUdp {
    pub fn new(socket: UdpSocket) -> Self {
        Self {
            socket,
            destination: None,
            closed: CancellationToken::new(),
        }
    }

    /// Construct an unconnected UDP socket whose default peer is used by the
    /// legacy `send`/`recv` methods. `send_to`/`recv_from` can then carry a
    /// different logical peer on the same socket.
    pub fn with_destination(socket: UdpSocket, destination: Destination) -> Self {
        Self {
            socket,
            destination: Some(destination),
            closed: CancellationToken::new(),
        }
    }
}

#[async_trait]
impl PacketConn for ConnectedUdp {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = async {
                if let Some(destination) = &self.destination {
                    let target = destination.to_socket_addr().ok_or_else(|| Error::Other(
                        format!("cannot resolve destination: {destination}"),
                    ))?;
                    self.socket.send_to(payload, target).await?
                } else {
                    self.socket.send(payload).await?
                };
                Ok::<(), Error>(())
            } => result
        }
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        let mut payload = vec![0; 65535];
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = async {
                let n = self.socket.recv_from(&mut payload).await?.0;
                payload.truncate(n);
                Ok::<Vec<u8>, Error>(payload)
            } => result
        }
    }
    async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let target = destination
            .to_socket_addr()
            .ok_or_else(|| Error::Other(format!("cannot resolve destination: {destination}")))?;
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = self.socket.send_to(payload, target) => { result?; Ok(()) }
        }
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        let mut payload = vec![0; 65535];
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = self.socket.recv_from(&mut payload) => {
                let (n, source) = result?;
                payload.truncate(n);
                let mut destination = Destination::from(source);
                destination.network = Network::Udp;
                Ok((payload, destination))
            }
        }
    }
    fn close(&self) {
        self.closed.cancel();
    }
}

/// DNS over TCP: one length-prefixed DNS message per packet operation.
pub struct DnsTcpConn {
    reader: Mutex<ReadHalf<super::BoxStream>>,
    writer: Mutex<WriteHalf<super::BoxStream>>,
    stopped: CancellationToken,
}

impl DnsTcpConn {
    pub fn new(stream: super::BoxStream, parent: &CancellationToken) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            stopped: parent.child_token(),
        }
    }
}

#[async_trait]
impl PacketConn for DnsTcpConn {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let length = u16::try_from(payload.len())
            .map_err(|_| Error::Protocol("DNS message exceeds 16-bit length".into()))?;
        tokio::select! {
            biased;
            _ = self.stopped.cancelled() => Err(Error::Closed),
            result = async {
                let mut writer = self.writer.lock().await;
                // A cancelled partial frame cannot be retried on the same stream.
                let guard = self.stopped.clone().drop_guard();
                writer.write_u16(length).await?;
                writer.write_all(payload).await?;
                writer.flush().await?;
                guard.disarm();
                Ok(())
            } => { if result.is_err() { self.close(); } result }
        }
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        tokio::select! {
            biased;
            _ = self.stopped.cancelled() => Err(Error::Closed),
            result = async {
                let mut reader = self.reader.lock().await;
                let guard = self.stopped.clone().drop_guard();
                let length = usize::from(reader.read_u16().await?);
                let mut payload = vec![0; length];
                reader.read_exact(&mut payload).await?;
                guard.disarm();
                Ok(payload)
            } => { if result.is_err() { self.close(); } result }
        }
    }
    fn close(&self) {
        self.stopped.cancel();
    }
}

/// Reply socket for inbound datagram handlers: the raw UDP socket, or a
/// finalmask packet conn wrapping it (Go `net.PacketConn`).
#[async_trait]
pub trait DatagramSocket: Send + Sync {
    async fn send_to(&self, payload: &[u8], addr: std::net::SocketAddr) -> std::io::Result<usize>;
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr>;
    fn mark(&self) -> u32 {
        0
    }
}

#[async_trait]
impl DatagramSocket for UdpSocket {
    async fn send_to(&self, payload: &[u8], addr: std::net::SocketAddr) -> std::io::Result<usize> {
        UdpSocket::send_to(self, payload, addr).await
    }
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        UdpSocket::local_addr(self)
    }
    fn mark(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            socket2::SockRef::from(self).mark().unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }
}
