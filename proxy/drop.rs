//! Port of Go `proxy/drop.go`: wait to drain all the possible
//! incoming UDP data, because a re-established QUIC UDP flow may
//! bypass the sniffer. Rejected UDP/443 traffic (XTLS Vision flow,
//! XUDP `xudpProxyUDP443: reject`) is swallowed until it has been
//! inactive for a random 30..90 seconds instead of being refused
//! immediately.
//!
//! Go `DropUDP(ctx, reader)` blocks copying the link reader to
//! `buf.Discard`, updating an inactivity timer per chunk; the
//! timer (or the parent context) cancels the copy context and
//! interrupts the reader. The Rust outbound model hands the caller
//! a conn instead of owning the link reader, so the same behavior
//! is exposed three ways: `drop_udp` for a `buf::Reader`, and
//! `DropPacketConn` / `DropStream` sinks whose sends/writes are
//! the drained incoming data and whose receives/reads only finish
//! (closed/EOF) once the inactivity timer fires or `close` runs.
use crate::common::buf::{CopyOptions, Discard, Reader, copy};
use crate::common::errors::{Error, Result};
use crate::common::net::{BoxPacketConn, Destination, PacketConn};
use crate::common::signal::{ActivityTimer, cancel_after_inactivity};
use async_trait::async_trait;
use rand::Rng;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Go `time.Duration(30+rand.N(60)) * time.Second`.
fn drop_timeout() -> Duration {
    Duration::from_secs(30 + rand::thread_rng().gen_range(0..60))
}

/// Go `DropUDP`: drain `reader` to discard until it ends, the
/// parent token is cancelled, or no data has arrived for the
/// random inactivity timeout. Dropping the copy future is the
/// interrupt Go applies to the reader.
pub async fn drop_udp<R: Reader>(parent: &CancellationToken, reader: &mut R) {
    drop_udp_with_timeout(parent, reader, drop_timeout()).await
}

async fn drop_udp_with_timeout<R: Reader>(
    parent: &CancellationToken,
    reader: &mut R,
    timeout: Duration,
) {
    let ctx = parent.child_token();
    let timer = cancel_after_inactivity(
        {
            let ctx = ctx.clone();
            move || ctx.cancel()
        },
        timeout,
    );
    let options = CopyOptions::new().with_timer(timer);
    let mut discard = Discard;
    tokio::select! {
        biased;
        _ = ctx.cancelled() => {}
        _ = copy(reader, &mut discard, &options) => {}
    }
}

struct DropState {
    closed: CancellationToken,
    timer: Arc<ActivityTimer>,
}

impl DropState {
    fn new(timeout: Duration) -> Self {
        let closed = CancellationToken::new();
        let timer = cancel_after_inactivity(
            {
                let closed = closed.clone();
                move || closed.cancel()
            },
            timeout,
        );
        Self { closed, timer }
    }
    fn update(&self) {
        self.timer.update();
    }
    fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }
}

/// Packet-conn form of `DropUDP`: every sent datagram is drained
/// and discarded (updating activity); receives never produce data
/// and fail closed once the flow has been inactive long enough.
pub struct DropPacketConn {
    state: DropState,
}

impl DropPacketConn {
    pub fn new() -> BoxPacketConn {
        Arc::new(Self {
            state: DropState::new(drop_timeout()),
        })
    }
    #[cfg(test)]
    fn with_timeout(timeout: Duration) -> Self {
        Self {
            state: DropState::new(timeout),
        }
    }
}

#[async_trait]
impl PacketConn for DropPacketConn {
    async fn send(&self, _payload: &[u8]) -> Result<()> {
        if self.state.is_closed() {
            return Err(Error::Closed);
        }
        self.state.update();
        Ok(())
    }
    async fn send_to(&self, payload: &[u8], _destination: &Destination) -> Result<()> {
        self.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        self.state.closed.cancelled().await;
        Err(Error::Closed)
    }
    async fn recv_from(&self) -> Result<(Vec<u8>, Destination)> {
        self.state.closed.cancelled().await;
        Err(Error::Closed)
    }
    fn close(&self) {
        self.state.closed.cancel();
    }
}

/// Stream form of `DropUDP` for the UDP-over-stream relay path:
/// writes are drained and discarded (updating activity); reads
/// stay pending until the inactivity timer fires, then EOF.
pub struct DropStream {
    state: DropState,
}

impl DropStream {
    pub fn new() -> Self {
        Self {
            state: DropState::new(drop_timeout()),
        }
    }
    #[cfg(test)]
    fn with_timeout(timeout: Duration) -> Self {
        Self {
            state: DropState::new(timeout),
        }
    }
}

impl Default for DropStream {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncRead for DropStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.state.is_closed() {
            return Poll::Ready(Ok(()));
        }
        // Wake when the inactivity timer (or shutdown) closes us.
        let closed = self.state.closed.clone();
        let waker = cx.waker().clone();
        tokio::spawn(async move {
            closed.cancelled().await;
            waker.wake();
        });
        Poll::Pending
    }
}

impl AsyncWrite for DropStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.state.is_closed() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "drop stream closed",
            )));
        }
        self.state.update();
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.state.closed.cancel();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::buf::{Buffer, MultiBuffer};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct QueueReader {
        chunks: Mutex<Vec<Vec<u8>>>,
        drained: Arc<Mutex<Vec<u8>>>,
    }

    #[async_trait]
    impl Reader for QueueReader {
        async fn read_multi_buffer(&mut self) -> Result<MultiBuffer> {
            let chunk = {
                let mut chunks = self.chunks.lock().unwrap();
                if chunks.is_empty() {
                    None
                } else {
                    Some(chunks.remove(0))
                }
            };
            match chunk {
                Some(chunk) => {
                    self.drained.lock().unwrap().extend_from_slice(&chunk);
                    let mut mb = MultiBuffer::new();
                    mb.push(Buffer::from_bytes(&chunk));
                    Ok(mb)
                }
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drop_udp_drains_until_inactivity_timeout() {
        let drained = Arc::new(Mutex::new(Vec::new()));
        let mut reader = QueueReader {
            chunks: Mutex::new(vec![b"quic-initial".to_vec(), b"more".to_vec()]),
            drained: drained.clone(),
        };
        let parent = CancellationToken::new();
        let drop = tokio::spawn(async move {
            drop_udp_with_timeout(&parent, &mut reader, Duration::from_secs(10)).await;
        });
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!drop.is_finished(), "activity keeps the drain alive");
        // Activity token is consumed at the first 10s check; the
        // second check with no new data cancels, like Go.
        tokio::time::advance(Duration::from_secs(12)).await;
        drop.await.unwrap();
        assert_eq!(&*drained.lock().unwrap(), b"quic-initialmore");
    }

    #[tokio::test(start_paused = true)]
    async fn drop_udp_parent_cancel_interrupts() {
        let mut reader = QueueReader {
            chunks: Mutex::new(Vec::new()),
            drained: Arc::new(Mutex::new(Vec::new())),
        };
        let parent = CancellationToken::new();
        let cancel = parent.clone();
        let drop = tokio::spawn(async move {
            drop_udp_with_timeout(&parent, &mut reader, Duration::from_secs(60)).await;
        });
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!drop.is_finished());
        cancel.cancel();
        drop.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn drop_packet_conn_swallows_until_inactive() {
        let conn = DropPacketConn::with_timeout(Duration::from_secs(10));
        conn.send(b"initial").await.unwrap();
        conn.send_to(b"more", &Destination::default())
            .await
            .unwrap();
        let recv = tokio::spawn({
            let conn = DropPacketConn::with_timeout(Duration::from_secs(10));
            async move {
                conn.send(b"x").await.unwrap();
                conn.recv().await
            }
        });
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(!recv.is_finished());
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(recv.await.unwrap(), Err(Error::Closed)));
        // After the timer fired the original conn rejects sends too.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(conn.send(b"late").await, Err(Error::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn drop_stream_swallows_writes_then_eofs() {
        let mut stream = DropStream::with_timeout(Duration::from_secs(10));
        stream.write_all(b"quic").await.unwrap();
        let mut buf = [0u8; 8];
        let read = tokio::spawn(async move {
            let n = stream.read(&mut buf).await.unwrap();
            (n, stream)
        });
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(!read.is_finished());
        tokio::time::advance(Duration::from_secs(10)).await;
        let (n, mut stream) = read.await.unwrap();
        assert_eq!(n, 0, "EOF after inactivity");
        assert!(stream.write_all(b"late").await.is_err());
    }

    #[test]
    fn drop_timeout_matches_go_range() {
        for _ in 0..100 {
            let timeout = drop_timeout();
            assert!(timeout >= Duration::from_secs(30));
            assert!(timeout < Duration::from_secs(90));
        }
    }
}
