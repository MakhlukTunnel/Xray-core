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

/// Byte-stream adapter that preserves packet boundaries, like a Go
/// `buf.Reader`/`buf.Writer` pair over a packet framing: each read
/// returns at most one packet and each write is handed over as one
/// packet. Protocol tasks feed `inbound` with decoded packets and
/// drain `outbound` to encode them; plain-UDP dispatch copies chunk
/// by chunk, so the chunk must stay one datagram end to end.
pub struct PacketStream {
    inbound: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    outbound: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    // Mutex only for Sync (AsyncStream bound); poll_write has &mut.
    reserve: std::sync::Mutex<
        Option<
            std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = std::result::Result<
                                tokio::sync::mpsc::OwnedPermit<Vec<u8>>,
                                tokio::sync::mpsc::error::SendError<()>,
                            >,
                        > + Send,
                >,
            >,
        >,
    >,
    pending: Vec<u8>,
    pending_offset: usize,
}

impl PacketStream {
    /// Returns the adapter plus the protocol task's ends: send decoded
    /// packets (or one terminal error) into the first channel, receive
    /// packets to encode from the second. Dropping the sender signals
    /// EOF; the receiver closes when the adapter shuts down or drops.
    pub fn channel(
        capacity: usize,
    ) -> (
        Self,
        tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(capacity);
        (
            Self {
                inbound: inbound_rx,
                outbound: Some(outbound_tx),
                reserve: std::sync::Mutex::new(None),
                pending: Vec::new(),
                pending_offset: 0,
            },
            inbound_tx,
            outbound_rx,
        )
    }
}

impl tokio::io::AsyncRead for PacketStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if self.pending_offset < self.pending.len() {
                let n = buf
                    .remaining()
                    .min(self.pending.len() - self.pending_offset);
                buf.put_slice(&self.pending[self.pending_offset..self.pending_offset + n]);
                self.pending_offset += n;
                if self.pending_offset == self.pending.len() {
                    self.pending.clear();
                    self.pending_offset = 0;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            match self.inbound.poll_recv(cx) {
                std::task::Poll::Ready(Some(Ok(packet))) => {
                    // An empty packet must not read as EOF.
                    if packet.is_empty() {
                        continue;
                    }
                    self.pending = packet;
                    self.pending_offset = 0;
                }
                std::task::Poll::Ready(Some(Err(error))) => {
                    return std::task::Poll::Ready(Err(error));
                }
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for PacketStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let Some(outbound) = &self.outbound else {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        };
        let mut reserve = self.reserve.lock().unwrap();
        if reserve.is_none() {
            // Fast path: a free slot needs no boxed reserve future.
            match outbound.try_reserve() {
                Ok(permit) => {
                    permit.send(buf.to_vec());
                    return std::task::Poll::Ready(Ok(buf.len()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    *reserve = Some(Box::pin(outbound.clone().reserve_owned()));
                }
            }
        }
        match std::future::Future::poll(reserve.as_mut().unwrap().as_mut(), cx) {
            std::task::Poll::Ready(Ok(permit)) => {
                *reserve = None;
                permit.send(buf.to_vec());
                std::task::Poll::Ready(Ok(buf.len()))
            }
            std::task::Poll::Ready(Err(_)) => {
                *reserve = None;
                std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.outbound = None;
        *self.reserve.lock().unwrap() = None;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Packet connector as a packet-preserving byte stream: one write is
/// one datagram to the connector's fixed destination, one read
/// returns at most one reply datagram. Stream dispatch (plain-UDP
/// inbounds) copies chunk by chunk, so this is how packet-only
/// outbounds (shadowsocks, socks, hysteria, ...) serve a UDP
/// destination reached through `connect` instead of `connect_packet`.
pub fn packet_conn_stream(conn: BoxPacketConn) -> super::BoxStream {
    let (stream, inbound, mut outbound) = PacketStream::channel(16);
    let reader = conn.clone();
    tokio::spawn(async move {
        loop {
            match reader.recv().await {
                Ok(packet) => {
                    if inbound.send(Ok(packet)).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    if !matches!(error, Error::Closed | Error::Eof) {
                        let _ = inbound
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                error.to_string(),
                            )))
                            .await;
                    }
                    break;
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(packet) = outbound.recv().await {
            if conn.send(&packet).await.is_err() {
                break;
            }
        }
        conn.close();
    });
    Box::pin(stream)
}

#[cfg(test)]
#[path = "packet_test.rs"]
mod tests;

pub struct ConnectedUdp {
    socket: UdpSocket,
    destination: Option<Destination>,
    closed: CancellationToken,
    /// One reusable receive buffer (capacity only; payloads handed
    /// to callers are exact-sized copies). Concurrent receivers
    /// beyond the first allocate a temporary.
    recv_buf: std::sync::Mutex<Option<Vec<u8>>>,
}

impl ConnectedUdp {
    pub fn new(socket: UdpSocket) -> Self {
        Self {
            socket,
            destination: None,
            closed: CancellationToken::new(),
            recv_buf: std::sync::Mutex::new(None),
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
            recv_buf: std::sync::Mutex::new(None),
        }
    }
}

impl ConnectedUdp {
    async fn recv_datagram(&self) -> Result<(Vec<u8>, std::net::SocketAddr)> {
        let mut buf = self
            .recv_buf
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| Vec::with_capacity(65535));
        buf.clear();
        if buf.capacity() < 65535 {
            buf.reserve(65535 - buf.capacity());
        }
        let result = tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = async {
                let mut read_buf =
                    tokio::io::ReadBuf::uninit(buf.spare_capacity_mut());
                let (_, source) = self.socket.recv_buf_from(&mut read_buf).await?;
                Ok::<_, Error>((read_buf.filled().to_vec(), source))
            } => result
        };
        buf.clear();
        let mut pool = self.recv_buf.lock().unwrap();
        if pool.is_none() {
            *pool = Some(buf);
        }
        result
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
        Ok(self.recv_datagram().await?.0)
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
        let (payload, source) = self.recv_datagram().await?;
        let mut destination = Destination::from(source);
        destination.network = Network::Udp;
        Ok((payload, destination))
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
                let mut payload = Vec::with_capacity(length);
                (&mut *reader)
                    .take(length as u64)
                    .read_to_end(&mut payload)
                    .await?;
                if payload.len() != length {
                    return Err(Error::Io(std::io::Error::from(
                        std::io::ErrorKind::UnexpectedEof,
                    )));
                }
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
