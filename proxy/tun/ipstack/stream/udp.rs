use crate::proxy::tun::ipstack::headers::{IpNumber, Ipv4Header, Ipv6Header, UdpHeader};
use crate::proxy::tun::ipstack::{
    IpStackError, PacketReceiver, PacketSender, SESSION_QUEUE, TTL,
    packet::{IpHeader, NetworkPacket, TransportHeader},
};
use std::{future::Future, net::SocketAddr, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::Sleep,
};

#[derive(Debug)]
pub struct IpStackUdpStream {
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    stream_sender: PacketSender,
    stream_receiver: PacketReceiver,
    up_pkt_sender: PacketSender,
    first_payload: Option<Vec<u8>>,
    timeout: Pin<Box<Sleep>>,
    timeout_interval: Duration,
    mtu: u16,
    destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
}

impl IpStackUdpStream {
    pub fn new(
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        payload: Vec<u8>,
        up_pkt_sender: PacketSender,
        mtu: u16,
        timeout_interval: Duration,
        destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        let (stream_sender, stream_receiver) = mpsc::channel::<NetworkPacket>(SESSION_QUEUE);
        let deadline = tokio::time::Instant::now() + timeout_interval;
        IpStackUdpStream {
            src_addr,
            dst_addr,
            stream_sender,
            stream_receiver,
            up_pkt_sender,
            first_payload: Some(payload),
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            timeout_interval,
            mtu,
            destroy_messenger,
        }
    }

    pub(crate) fn clear_first_payload(&mut self) {
        self.first_payload = None;
    }

    pub(crate) fn stream_sender(&self) -> PacketSender {
        self.stream_sender.clone()
    }

    /// Preserve datagram boundaries independently of the legacy byte-stream API.
    pub fn into_packet_conn(self) -> crate::common::net::BoxPacketConn {
        std::sync::Arc::new(UdpPacketConn {
            stream: std::sync::Mutex::new(self),
            receiving: tokio::sync::Mutex::new(()),
            closed: tokio_util::sync::CancellationToken::new(),
        })
    }

    fn create_rev_packet(&self, ttl: u8, mut payload: Vec<u8>) -> std::io::Result<NetworkPacket> {
        const UHS: usize = 8;
        match (self.dst_addr.ip(), self.src_addr.ip()) {
            (std::net::IpAddr::V4(dst), std::net::IpAddr::V4(src)) => {
                let mut ip_h = Ipv4Header::new(0, ttl, IpNumber::UDP, dst.octets(), src.octets())
                    .map_err(IpStackError::from)?;
                let line_buffer = self.mtu.saturating_sub((ip_h.header_len() + UHS) as u16);
                payload.truncate(line_buffer as usize);
                ip_h.set_payload_len(payload.len() + UHS)
                    .map_err(IpStackError::from)?;
                let udp_header = UdpHeader::with_ipv4_checksum(
                    self.dst_addr.port(),
                    self.src_addr.port(),
                    &ip_h,
                    &payload,
                )
                .map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv4(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            (std::net::IpAddr::V6(dst), std::net::IpAddr::V6(src)) => {
                let mut ip_h = Ipv6Header {
                    traffic_class: 0,
                    flow_label: 0,
                    payload_length: 0,
                    next_header: IpNumber::UDP,
                    hop_limit: ttl,
                    source: dst.octets(),
                    destination: src.octets(),
                };
                let line_buffer = self.mtu.saturating_sub((ip_h.header_len() + UHS) as u16);

                payload.truncate(line_buffer as usize);

                ip_h.payload_length = (payload.len() + UHS) as u16;
                let udp_header = UdpHeader::with_ipv6_checksum(
                    self.dst_addr.port(),
                    self.src_addr.port(),
                    &ip_h,
                    &payload,
                )
                .map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv6(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            _ => unreachable!(),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.src_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    fn reset_timeout(&mut self) {
        let deadline = tokio::time::Instant::now() + self.timeout_interval;
        self.timeout.as_mut().reset(deadline);
    }
}

struct UdpPacketConn {
    stream: std::sync::Mutex<IpStackUdpStream>,
    receiving: tokio::sync::Mutex<()>,
    closed: tokio_util::sync::CancellationToken,
}

#[async_trait::async_trait]
impl crate::common::net::PacketConn for UdpPacketConn {
    async fn recv(&self) -> crate::common::errors::Result<Vec<u8>> {
        use crate::common::errors::Error;
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = async {
                let _receiver = self.receiving.lock().await;
                std::future::poll_fn(|cx| {
                    let mut stream = self.stream.lock().unwrap();
                    if let Some(payload) = stream.first_payload.take() {
                        stream.reset_timeout();
                        return std::task::Poll::Ready(Ok(payload));
                    }
                    if stream.timeout.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(Err(Error::Timeout));
                    }
                    match stream.stream_receiver.poll_recv(cx) {
                        std::task::Poll::Ready(Some(packet)) => {
                            stream.reset_timeout();
                            std::task::Poll::Ready(Ok(packet.payload.unwrap_or_default()))
                        }
                        std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(Error::Closed)),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                }).await
            } => result,
        }
    }

    async fn send(&self, payload: &[u8]) -> crate::common::errors::Result<()> {
        use crate::common::errors::Error;
        if self.closed.is_cancelled() {
            return Err(Error::Closed);
        }
        let mut stream = self.stream.lock().unwrap();
        let headers = if stream.src_addr.is_ipv4() { 28 } else { 48 };
        if payload.len() > usize::from(stream.mtu.saturating_sub(headers)) {
            return Err(Error::Protocol(
                "UDP reply exceeds TUN MTU; fragmentation is not implemented".into(),
            ));
        }
        let packet = stream.create_rev_packet(TTL, payload.to_vec())?;
        match stream.up_pkt_sender.try_send(packet) {
            Ok(()) => {}
            // Full up queue: drop the datagram.
            Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(Error::Closed),
        }
        stream.reset_timeout();
        Ok(())
    }

    fn close(&self) {
        self.closed.cancel();
        let mut stream = self.stream.lock().unwrap();
        // Signal session removal even if callers retain a closed Arc.
        if let Some(messenger) = stream.destroy_messenger.take() {
            let _ = messenger.send(());
        }
    }
}

impl AsyncRead for IpStackUdpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(p) = self.first_payload.take() {
            let n = p.len().min(buf.remaining());
            buf.put_slice(&p[..n]);
            return std::task::Poll::Ready(Ok(()));
        }
        if matches!(self.timeout.as_mut().poll(cx), std::task::Poll::Ready(_)) {
            return std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::TimedOut)));
        }

        self.reset_timeout();

        match self.stream_receiver.poll_recv(cx) {
            std::task::Poll::Ready(Some(p)) => {
                if let Some(payload) = p.payload {
                    let n = payload.len().min(buf.remaining());
                    buf.put_slice(&payload[..n]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for IpStackUdpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.reset_timeout();
        let packet = self.create_rev_packet(TTL, buf.to_vec())?;
        let payload_len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
        match self.up_pkt_sender.try_send(packet) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return std::task::Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
        std::task::Poll::Ready(Ok(payload_len))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for IpStackUdpStream {
    fn drop(&mut self) {
        if let Some(messenger) = self.destroy_messenger.take() {
            let _ = messenger.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn stream(first_payload: Vec<u8>) -> IpStackUdpStream {
        let (up_tx, _up_rx) = mpsc::channel(128);
        IpStackUdpStream::new(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            first_payload,
            up_tx,
            1500,
            Duration::from_secs(30),
            None,
        )
    }

    #[tokio::test]
    async fn poll_read_truncates_oversized_first_payload() {
        let mut s = stream(vec![7u8; 1250]);
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
        assert!(small.iter().all(|&b| b == 7));
    }

    #[tokio::test]
    async fn poll_read_truncates_oversized_relayed_datagram() {
        let mut s = stream(Vec::new());
        s.first_payload = None;
        let pkt = s.create_rev_packet(64, vec![9u8; 1250]).unwrap();
        s.stream_sender().try_send(pkt).unwrap();
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
    }

    #[tokio::test]
    async fn packet_api_keeps_empty_packets_and_full_datagrams_in_both_directions() {
        for (src, dst, headers) in [
            ("10.0.0.2:1234", "192.0.2.5:443", 28),
            ("[fd00::2]:1234", "[2001:db8::5]:443", 48),
        ] {
            let (up, mut packets) = mpsc::channel(128);
            let (destroy, destroyed) = tokio::sync::oneshot::channel();
            let stream = IpStackUdpStream::new(
                src.parse().unwrap(),
                dst.parse().unwrap(),
                Vec::new(),
                up,
                1500,
                Duration::from_secs(30),
                Some(destroy),
            );
            let input = stream.stream_sender();
            let template = stream.create_rev_packet(64, Vec::new()).unwrap();
            let connection = stream.into_packet_conn();
            assert!(connection.recv().await.unwrap().is_empty());
            // A pending read must allow a simultaneous reply to the device.
            let receive = tokio::spawn({
                let connection = connection.clone();
                async move { connection.recv().await }
            });
            tokio::task::yield_now().await;
            connection.send(b"reply").await.unwrap();
            let reply = packets.recv().await.unwrap();
            assert_eq!(reply.src_addr().to_string(), dst);
            assert_eq!(reply.dst_addr().to_string(), src);
            let parsed = NetworkPacket::parse(&reply.to_bytes().unwrap()).unwrap();
            assert_eq!(parsed.payload.unwrap(), b"reply");
            let mut packet = template.clone();
            packet.payload = Some(vec![7; 1400]);
            input.try_send(packet).unwrap();
            assert_eq!(receive.await.unwrap().unwrap(), vec![7; 1400]);
            input.try_send(template).unwrap();
            assert!(connection.recv().await.unwrap().is_empty());
            connection.send(&vec![0; 1500 - headers]).await.unwrap();
            assert_eq!(
                packets.recv().await.unwrap().to_bytes().unwrap().len(),
                1500
            );
            assert!(connection.send(&vec![0; 1501 - headers]).await.is_err());
            assert!(packets.try_recv().is_err()); // Never emit a truncated datagram.
            connection.close();
            destroyed.await.unwrap();
            assert!(connection.recv().await.is_err());
            assert!(connection.send(b"late").await.is_err());
        }
    }

    #[tokio::test]
    async fn cancelled_packet_reads_do_not_extend_idle_timeout() {
        let mut stream = stream(vec![1]);
        // Wide margins: on a loaded Windows runner each 10ms timeout can
        // overshoot past a 60ms idle deadline, failing the loop assertion
        // even though the timeout fired correctly.
        stream.timeout_interval = Duration::from_millis(1000);
        let connection = stream.into_packet_conn();
        assert_eq!(connection.recv().await.unwrap(), vec![1]);
        for _ in 0..3 {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), connection.recv())
                    .await
                    .is_err()
            );
        }
        tokio::time::sleep(Duration::from_millis(900)).await;
        // Deadline is 1000ms from the last packet; if cancelled reads had
        // extended it, it would not fire until ~1150ms.
        assert!(matches!(
            tokio::time::timeout(Duration::from_millis(100), connection.recv()).await,
            Ok(Err(crate::common::errors::Error::Timeout))
        ));
    }
}
