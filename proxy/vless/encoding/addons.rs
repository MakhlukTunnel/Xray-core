use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addons {
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub seed: Vec<u8>,
}

impl Addons {
    pub fn new(flow: impl Into<String>) -> Self {
        Self {
            flow: flow.into(),
            seed: Vec::new(),
        }
    }
}

/// Plain-UDP body framing for a VLESS request, Go
/// `LengthPacketReader`/`MultiLengthPacketWriter`
/// (proxy/vless/encoding/addons.go): packets on the wire carry a
/// 2-byte big-endian length prefix. Reads return at most one packet
/// (the dispatcher copy forwards one chunk per datagram) and each
/// write is framed as one packet. Without this the length prefix
/// leaks into the outbound datagram and replies go back unframed.
pub struct LengthPacketStream {
    inner: crate::common::net::BoxStream,
    read_buf: Vec<u8>,
    read_offset: usize,
    packet_remaining: usize,
    pending_write: Vec<u8>,
    write_offset: usize,
}

impl LengthPacketStream {
    pub fn new(inner: crate::common::net::BoxStream) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_offset: 0,
            packet_remaining: 0,
            pending_write: Vec::new(),
            write_offset: 0,
        }
    }

    fn flush_pending_write(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use tokio::io::AsyncWrite;
        while self.write_offset < self.pending_write.len() {
            match std::pin::Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending_write[self.write_offset..])
            {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write buffered VLESS UDP frame",
                    )));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    let n = n.min(self.pending_write.len() - self.write_offset);
                    self.write_offset += n;
                    if self.write_offset >= self.pending_write.len() {
                        self.pending_write.clear();
                        self.write_offset = 0;
                    }
                }
                std::task::Poll::Ready(Err(error)) => {
                    return std::task::Poll::Ready(Err(error));
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for LengthPacketStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if self.packet_remaining > 0 {
                // Return one whole packet: a partial inner read must
                // not become a truncated datagram downstream. Only a
                // caller buffer smaller than the packet splits it.
                let available = self.read_buf.len() - self.read_offset;
                if available >= self.packet_remaining || available >= buf.remaining() {
                    let n = buf.remaining().min(self.packet_remaining).min(available);
                    buf.put_slice(&self.read_buf[self.read_offset..self.read_offset + n]);
                    self.read_offset += n;
                    if self.read_offset >= self.read_buf.len() {
                        self.read_buf.clear();
                        self.read_offset = 0;
                    }
                    self.packet_remaining -= n;
                    return std::task::Poll::Ready(Ok(()));
                }
            } else if self.read_buf.len() - self.read_offset >= 2 {
                let length = u16::from_be_bytes([
                    self.read_buf[self.read_offset],
                    self.read_buf[self.read_offset + 1],
                ]) as usize;
                self.read_offset += 2;
                if self.read_offset >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_offset = 0;
                }
                // An empty packet must not read as EOF.
                self.packet_remaining = length;
                continue;
            }
            let mut temp = [0u8; 8192];
            let mut temp_buf = tokio::io::ReadBuf::new(&mut temp);
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut temp_buf) {
                std::task::Poll::Ready(Ok(())) => {
                    let filled = temp_buf.filled();
                    if filled.is_empty() {
                        if self.packet_remaining > 0 || self.read_offset < self.read_buf.len() {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "VLESS UDP stream closed mid-frame",
                            )));
                        }
                        return std::task::Poll::Ready(Ok(()));
                    }
                    if self.read_offset > 0 {
                        let offset = self.read_offset;
                        self.read_buf.copy_within(offset.., 0);
                        let kept = self.read_buf.len() - offset;
                        self.read_buf.truncate(kept);
                        self.read_offset = 0;
                    }
                    self.read_buf.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl tokio::io::AsyncWrite for LengthPacketStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        if self.write_offset < self.pending_write.len() {
            match self.flush_pending_write(cx) {
                std::task::Poll::Ready(Ok(())) => {}
                // Nothing consumed yet: the caller retries this buffer.
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(error)) => {
                    return std::task::Poll::Ready(Err(error));
                }
            }
        }
        let payload = &buf[..buf.len().min(u16::MAX as usize)];
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, &frame) {
            std::task::Poll::Ready(Ok(0)) => std::task::Poll::Ready(Ok(0)),
            std::task::Poll::Ready(Ok(written)) => {
                self.pending_write.clear();
                self.write_offset = 0;
                self.pending_write
                    .extend_from_slice(&frame[written.min(frame.len())..]);
                std::task::Poll::Ready(Ok(payload.len()))
            }
            std::task::Poll::Pending => {
                // Buffer one frame; the next write blocks on flushing it.
                self.pending_write = frame;
                self.write_offset = 0;
                std::task::Poll::Ready(Ok(payload.len()))
            }
            std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Err(error)),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.flush_pending_write(cx) {
            std::task::Poll::Ready(Ok(())) => std::pin::Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.flush_pending_write(cx) {
            std::task::Poll::Ready(Ok(())) => std::pin::Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod length_packet_tests {
    use super::LengthPacketStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn strips_and_adds_length_prefix_per_packet() {
        let (client, mut wire) = tokio::io::duplex(4096);
        let mut stream = LengthPacketStream::new(Box::pin(client));
        // Two packets coalesced, then one split across writes.
        wire.write_all(b"\x00\x03abc\x00\x02de\x00").await.unwrap();
        wire.write_all(b"\x04fghi").await.unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc");
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"de");
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"fghi");
        stream.write_all(b"reply").await.unwrap();
        stream.flush().await.unwrap();
        let n = wire.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\x00\x05reply");
        // A packet split across inner reads is delivered whole, not
        // as a truncated first chunk.
        let (client, mut wire) = tokio::io::duplex(4096);
        let mut stream = LengthPacketStream::new(Box::pin(client));
        wire.write_all(b"\x00\x05ab").await.unwrap();
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), stream.read(&mut buf))
                .await
                .is_err(),
            "partial packet must not be returned"
        );
        wire.write_all(b"cde").await.unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abcde");
        // EOF at a frame boundary is a clean close; mid-frame is not.
        wire.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        let (client, mut wire) = tokio::io::duplex(4096);
        let mut stream = LengthPacketStream::new(Box::pin(client));
        wire.write_all(b"\x00\x05ab").await.unwrap();
        wire.shutdown().await.unwrap();
        let mut out = Vec::new();
        assert!(stream.read_to_end(&mut out).await.is_err());
        // The partial packet is not delivered as a truncated datagram.
        assert!(out.is_empty());
    }
}
