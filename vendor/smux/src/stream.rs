use crate::{
    config::Config,
    error::{Result, SmuxError},
    frame::Frame,
    session::SessionState,
};
use bytes::Bytes;
use flume;
use futures::{Stream as FuturesStream, task::AtomicWaker};
use std::future::Future;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// smux v2 bootstraps with a 64 KiB peer window; UPD advertises the
/// cumulative bytes consumed and the peer's configured receive window.
#[derive(Debug)]
pub(crate) struct StreamFlow {
    pub sent: AtomicU32,
    pub peer_consumed: AtomicU32,
    pub peer_window: AtomicU32,
    pub consumed: AtomicU32,
    pub advertised: AtomicU32,
    pub writer: AtomicWaker,
    pub dropped: AtomicBool,
    pub peer_closed: AtomicBool,
    pub flushed: AtomicU32,
    pub fin_flushed: AtomicBool,
    pub fin_queued: AtomicBool,
}

impl StreamFlow {
    fn new() -> Self {
        Self {
            sent: AtomicU32::new(0),
            peer_consumed: AtomicU32::new(0),
            peer_window: AtomicU32::new(65536),
            consumed: AtomicU32::new(0),
            advertised: AtomicU32::new(0),
            writer: AtomicWaker::new(),
            dropped: AtomicBool::new(false),
            peer_closed: AtomicBool::new(false),
            flushed: AtomicU32::new(0),
            fin_flushed: AtomicBool::new(false),
            fin_queued: AtomicBool::new(false),
        }
    }
}

type PendingRead = flume::r#async::RecvStream<'static, Bytes>;

/// A multiplexed stream within a smux session.
///
/// `Stream` represents a single logical stream within a multiplexed session.
/// It implements `AsyncRead` and `AsyncWrite` for seamless integration with
/// tokio-based applications.
///
/// Streams are created through `Session::open_stream()` (client side) or
/// `Session::accept_stream()` (server side). Each stream provides independent,
/// bidirectional communication over the shared underlying connection.
///
/// # Examples
///
/// ## Using a stream for reading and writing
///
/// ```rust,no_run
/// use smux::{Config, Session};
/// use tokio::net::TcpStream;
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let conn = TcpStream::connect("127.0.0.1:8080").await?;
///     let mut session = Session::client(conn, Config::default()).await?;
///     
///     let mut stream = session.open_stream().await?;
///     
///     // Write some data
///     stream.write_all(b"Hello, world!").await?;
///     
///     // Read the response
///     let mut buffer = vec![0; 1024];
///     let n = stream.read(&mut buffer).await?;
///     println!("Read {} bytes: {:?}", n, &buffer[..n]);
///     
///     Ok(())
/// }
/// ```
///
/// Implements AsyncRead and AsyncWrite for seamless integration with tokio.
pub struct Stream {
    /// Stream ID
    stream_id: u32,
    /// Sends frames to the session's send_loop
    frame_tx: flume::Sender<Frame>,
    /// Receives incoming data chunks from the session
    data_rx: flume::Receiver<Bytes>,
    /// A temporary buffer for when a user reads only part of a data chunk
    current_chunk: Option<Bytes>,
    /// Set when a FIN frame is received (no more data from peer)
    is_read_closed: Arc<AtomicBool>,
    /// Set when the stream is closed for writing
    is_write_closed: Arc<AtomicBool>,
    /// Session state
    session_state: SessionState,
    /// Reference to session config for max_frame_size
    config: Arc<Config>,
    pub(crate) flow: Arc<StreamFlow>,
    pending_read: Option<PendingRead>,
    read_cancel: Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
    capacity_wait: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("stream_id", &self.stream_id)
            .finish()
    }
}

impl Stream {
    pub(crate) fn new(
        stream_id: u32,
        frame_tx: flume::Sender<Frame>,
        data_rx: flume::Receiver<Bytes>,
        session_state: SessionState,
        config: Arc<Config>,
    ) -> Self {
        Self {
            stream_id,
            frame_tx,
            data_rx,
            current_chunk: None,
            is_read_closed: Arc::new(AtomicBool::new(false)),
            is_write_closed: Arc::new(AtomicBool::new(false)),
            session_state,
            config,
            flow: Arc::new(StreamFlow::new()),
            pending_read: None,
            read_cancel: None,
            capacity_wait: None,
        }
    }

    // Register before try_send to avoid a lost wake when the consumer frees a slot.
    fn wait_for_capacity(&mut self, cx: &mut Context<'_>) {
        if let Some(wait) = &mut self.capacity_wait {
            if wait.as_mut().poll(cx).is_pending() {
                return;
            }
        }
        let mut wait = Box::pin(self.session_state.send_capacity.clone().notified_owned());
        let _ = wait.as_mut().poll(cx);
        self.capacity_wait = Some(wait);
    }

    fn has_capacity(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.frame_tx.is_full() {
            return true;
        }
        self.wait_for_capacity(cx);
        !self.frame_tx.is_full()
    }

    fn queue_full(&mut self, cx: &mut Context<'_>) {
        self.wait_for_capacity(cx);
        // Another writer may fill a slot after the fast check. Register and
        // recheck again so a concurrent dequeue cannot be a lost wakeup.
        if !self.frame_tx.is_full() {
            cx.waker().wake_by_ref();
        }
    }

    /// Get the stream ID
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Check if the stream is closed for reading
    pub fn is_read_closed(&self) -> bool {
        self.is_read_closed.load(Ordering::Relaxed)
    }

    /// Check if the stream is closed for writing
    pub fn is_write_closed(&self) -> bool {
        self.is_write_closed.load(Ordering::Relaxed)
    }

    /// Check if the stream is fully closed
    pub fn is_closed(&self) -> bool {
        self.is_read_closed() && self.is_write_closed()
    }

    fn consumed(&self, count: usize) {
        self.session_state.return_tokens(count);
        if self.config.version == 2 && count != 0 {
            self.flow
                .consumed
                .fetch_add(count as u32, Ordering::Release);
            self.session_state.request_window_update();
        }
    }

    /// Close the stream for writing after its queued data and FIN are flushed.
    pub async fn close(&mut self) -> Result<()> {
        self.shutdown().await.map_err(SmuxError::from)
    }

    fn poll_drain(&self, cx: &Context<'_>, fin: bool) -> Poll<std::io::Result<()>> {
        self.flow.writer.register(cx.waker());
        let drained =
            self.flow.flushed.load(Ordering::Acquire) == self.flow.sent.load(Ordering::Acquire);
        if drained
            && (!fin
                || self.flow.fin_flushed.load(Ordering::Acquire)
                || self.flow.peer_closed.load(Ordering::Acquire))
        {
            return Poll::Ready(Ok(()));
        }
        if self.session_state.is_closed() || self.flow.peer_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "smux closed before queued frames were flushed",
            )));
        }
        Poll::Pending
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some(ref mut chunk) = this.current_chunk {
            let to_copy = std::cmp::min(chunk.len(), buf.remaining());
            if to_copy > 0 {
                let data = chunk.split_to(to_copy);
                buf.put_slice(&data);

                // Return tokens for consumed data
                // If chunk is now empty, remove it
                if chunk.is_empty() {
                    this.current_chunk = None;
                }
                this.consumed(to_copy);

                return Poll::Ready(Ok(()));
            }
        }

        let receiver = this
            .pending_read
            .get_or_insert_with(|| this.data_rx.clone().into_stream());
        let result = match Pin::new(receiver).poll_next(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Ok(chunk)),
            Poll::Ready(None) => Poll::Ready(Err(flume::RecvError::Disconnected)),
            Poll::Pending => {
                // One cancellation waiter per stream, reused across reads.
                let cancel = this.read_cancel.get_or_insert_with(|| {
                    Box::pin(this.session_state.cancellation_token().cancelled_owned())
                });
                if cancel.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Err(flume::RecvError::Disconnected))
                } else {
                    Poll::Pending
                }
            }
        };
        match result {
            Poll::Ready(Ok(mut chunk)) => {
                let to_copy = std::cmp::min(chunk.len(), buf.remaining());
                if to_copy > 0 {
                    let data = chunk.split_to(to_copy);
                    buf.put_slice(&data);

                    // Return tokens for consumed data
                    this.consumed(to_copy);

                    if !chunk.is_empty() {
                        this.current_chunk = Some(chunk);
                    }
                } else {
                    this.current_chunk = Some(chunk);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.pending_read = None;
                if this.session_state.is_closed() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "Session is closed",
                    )));
                }
                this.is_read_closed.store(true, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        this.flow.writer.register(cx.waker());

        // Check if session is closed - if so, return BrokenPipe error
        if this.session_state.is_closed() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Session is closed",
            )));
        }

        if this.is_write_closed.load(Ordering::Relaxed)
            || this.flow.peer_closed.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Stream is closed for writing",
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Fragment according to the configured frame size and peer window.
        let max_frame_size = this.config.max_frame_size;
        // Account for frame header size when calculating max payload size
        let max_payload_size = max_frame_size;
        let mut chunk_size = std::cmp::min(buf.len(), max_payload_size);
        if this.config.version == 2 {
            let sent = this.flow.sent.load(Ordering::Acquire);
            let consumed = this.flow.peer_consumed.load(Ordering::Acquire);
            let in_flight = sent.wrapping_sub(consumed);
            let window = this.flow.peer_window.load(Ordering::Acquire);
            if in_flight > i32::MAX as u32 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "smux peer consumed unsent bytes",
                )));
            }
            let available = window.saturating_sub(in_flight) as usize;
            if available == 0 {
                return Poll::Pending;
            }
            chunk_size = chunk_size.min(available);
        }
        if !this.has_capacity(cx) {
            return Poll::Pending;
        }
        let data = Bytes::copy_from_slice(&buf[..chunk_size]);

        let psh_frame = Frame::new_psh(this.config.version, this.stream_id, data);

        // Try to send the frame
        match this.frame_tx.try_send(psh_frame) {
            Ok(_) => {
                this.capacity_wait = None;
                this.flow
                    .sent
                    .fetch_add(chunk_size as u32, Ordering::Release);
                Poll::Ready(Ok(chunk_size))
            }
            Err(flume::TrySendError::Full(_)) => {
                this.queue_full(cx);
                Poll::Pending
            }
            Err(flume::TrySendError::Disconnected(_)) => {
                // Channel closed
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "Session is closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_drain(cx, false)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.is_write_closed.load(Ordering::Relaxed) {
            if this.flow.peer_closed.load(Ordering::Acquire) {
                this.is_write_closed.store(true, Ordering::Relaxed);
                return this.poll_drain(cx, true);
            }
            if this.session_state.is_closed() || this.flow.peer_closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "smux is closed",
                )));
            }
            if !this.has_capacity(cx) {
                return Poll::Pending;
            }
            let fin_frame = Frame::new_fin(this.config.version, this.stream_id);
            match this.frame_tx.try_send(fin_frame) {
                Ok(()) => {
                    this.capacity_wait = None;
                    this.flow.fin_queued.store(true, Ordering::Release);
                    this.is_write_closed.store(true, Ordering::Relaxed);
                }
                Err(flume::TrySendError::Full(_)) => {
                    this.queue_full(cx);
                    return Poll::Pending;
                }
                Err(flume::TrySendError::Disconnected(_)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "smux sender closed",
                    )));
                }
            }
        }
        this.poll_drain(cx, true)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.pending_read = None;
        let mut unread = self.current_chunk.take().map_or(0, |chunk| chunk.len());
        while let Ok(chunk) = self.data_rx.try_recv() {
            unread += chunk.len();
        }
        self.session_state.return_tokens(unread);
        // Preserve FIFO if there is space. Otherwise send_loop owes the FIN
        // after flushing all data; it does not need another detached task.
        if !self.is_write_closed.swap(true, Ordering::Relaxed) {
            self.flow.fin_queued.store(true, Ordering::Release);
            if self
                .frame_tx
                .try_send(Frame::new_fin(self.config.version, self.stream_id))
                .is_err()
            {
                self.flow.fin_queued.store(false, Ordering::Release);
            }
        }
        // send_loop sends any missing FIN once all queued PSH frames are flushed.
        self.flow.dropped.store(true, Ordering::Release);
        self.session_state.request_window_update();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_stream_creation() {
        let (frame_tx, _) = flume::bounded(1);
        let (_, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let stream = Stream::new(123, frame_tx, data_rx, session_state, config);
        assert_eq!(stream.stream_id(), 123);
        assert!(!stream.is_read_closed());
        assert!(!stream.is_write_closed());
        assert!(!stream.is_closed());
    }

    #[tokio::test]
    async fn test_stream_read_with_data() {
        let (frame_tx, _) = flume::bounded(1);
        let (data_tx, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Send data directly to the data channel
        let test_data = Bytes::from("hello world");
        data_tx.send(test_data.clone()).unwrap();

        // Read from stream
        let mut buf = [0u8; 20];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, test_data.len());
        assert_eq!(&buf[..n], test_data.as_ref());
    }

    #[tokio::test]
    async fn test_stream_read_eof() {
        let (frame_tx, _) = flume::bounded(1);
        let (data_tx, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Close the data channel to simulate EOF
        drop(data_tx);

        // Read should return 0 (EOF)
        let mut buf = [0u8; 20];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn test_stream_write() {
        let (frame_tx, frame_rx) = flume::bounded(1);
        let (_, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Write some data
        let test_data = b"hello world";
        let n = stream.write(test_data).await.unwrap();
        assert_eq!(n, test_data.len());

        // Verify PSH frame was sent
        let frame = frame_rx.recv_async().await.unwrap();
        assert_eq!(frame.cmd, Command::Psh);
        assert_eq!(frame.stream_id, 123);
        assert_eq!(frame.data.as_ref(), test_data);
    }

    #[tokio::test]
    async fn test_stream_shutdown() {
        let (frame_tx, frame_rx) = flume::bounded(1);
        let (_, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Shutdown the stream
        let flow = stream.flow.clone();
        let sent = async {
            let frame = frame_rx.recv_async().await.unwrap();
            flow.fin_flushed.store(true, Ordering::Release);
            flow.writer.wake();
            frame
        };
        let (result, frame) = tokio::join!(stream.shutdown(), sent);
        result.unwrap();
        assert!(stream.is_write_closed());
        assert_eq!(frame.cmd, Command::Fin);
        assert_eq!(frame.stream_id, 123);
    }

    #[tokio::test]
    async fn test_stream_close() {
        let (frame_tx, frame_rx) = flume::bounded(1);
        let (_, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Close the stream
        let flow = stream.flow.clone();
        let sent = async {
            let frame = frame_rx.recv_async().await.unwrap();
            flow.fin_flushed.store(true, Ordering::Release);
            flow.writer.wake();
            frame
        };
        let (result, frame) = tokio::join!(stream.close(), sent);
        result.unwrap();
        assert!(stream.is_write_closed());
        assert_eq!(frame.cmd, Command::Fin);
        assert_eq!(frame.stream_id, 123);
    }

    #[tokio::test]
    async fn test_stream_multiple_reads() {
        let (frame_tx, _) = flume::bounded(1);
        let (data_tx, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        let mut stream = Stream::new(123, frame_tx, data_rx, session_state, config);

        // Send multiple data chunks
        let data1 = Bytes::from("hello ");
        let data2 = Bytes::from("world");

        data_tx.send(data1).unwrap();
        data_tx.send(data2).unwrap();

        // Read all data
        let mut buf = [0u8; 20];
        let n1 = stream.read(&mut buf).await.unwrap();
        let n2 = stream.read(&mut buf[n1..]).await.unwrap();

        let total_len = n1 + n2;
        let expected = b"hello world";
        assert_eq!(total_len, expected.len());
        assert_eq!(&buf[..total_len], expected);
    }

    #[tokio::test]
    async fn test_stream_drop_sends_fin() {
        let (frame_tx, frame_rx) = flume::bounded(1);
        let (_, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);
        let config = Arc::new(crate::Config::default());

        {
            let _stream = Stream::new(123, frame_tx, data_rx, session_state, config);
            // Stream is dropped here
        }

        // Verify FIN frame was sent on drop
        let frame = frame_rx.try_recv().unwrap();
        assert_eq!(frame.cmd, Command::Fin);
        assert_eq!(frame.stream_id, 123);
    }

    #[tokio::test]
    async fn test_stream_integration_with_session() {
        use crate::{Config, Session};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Create a duplex connection for client-server communication
        let (client_transport, server_transport) = tokio::io::duplex(1024);
        let config = Config::default();

        // Create client and server sessions
        let client_session = Session::client(client_transport, config.clone())
            .await
            .unwrap();
        let server_session = Session::server(server_transport, config).await.unwrap();

        // Client opens a stream
        let mut client_stream = client_session.open_stream().await.unwrap();

        // Give some time for the SYN frame to propagate
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Server accepts the stream
        let mut server_stream = server_session.accept_stream().await.unwrap();

        // Verify stream IDs match
        assert_eq!(client_stream.stream_id(), server_stream.stream_id());

        // Client writes data
        let test_data = b"Hello from client!";
        client_stream.write_all(test_data).await.unwrap();

        // Give some time for the data to propagate
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Server reads data
        let mut buffer = [0u8; 64];
        let n = server_stream.read(&mut buffer).await.unwrap();
        assert_eq!(n, test_data.len());
        assert_eq!(&buffer[..n], test_data);

        // Server writes response
        let response_data = b"Hello from server!";
        server_stream.write_all(response_data).await.unwrap();

        // Give some time for the data to propagate
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Client reads response
        let mut response_buffer = [0u8; 64];
        let n = client_stream.read(&mut response_buffer).await.unwrap();
        assert_eq!(n, response_data.len());
        assert_eq!(&response_buffer[..n], response_data);

        // Close streams
        client_stream.shutdown().await.unwrap();
        server_stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_stream_immediate_close_on_session_closed() {
        let (frame_tx, _frame_rx) = flume::bounded(1);
        let (data_tx, data_rx) = flume::unbounded();
        let session_state = crate::session::SessionState::new(65536);

        let mut stream = Stream::new(
            123,
            frame_tx,
            data_rx,
            session_state.clone(),
            Arc::new(crate::Config::default()),
        );

        // Initially, read and write should work normally
        assert!(!session_state.is_closed());

        // Send some test data for reading
        data_tx.send(Bytes::from("test data")).unwrap();
        let mut read_buf = [0u8; 10];
        let n = stream.read(&mut read_buf).await.unwrap();
        assert_eq!(n, 9); // "test data" length
        assert_eq!(&read_buf[..n], b"test data");

        // Write should work
        let write_result = stream.write(b"hello").await;
        assert!(write_result.is_ok());

        // Now simulate session closure
        session_state.close();

        // Read should immediately return EOF (0 bytes)
        let mut read_buf2 = [0u8; 10];
        assert!(stream.read(&mut read_buf2).await.is_err());

        // Write should immediately return BrokenPipe error
        let write_result = stream.write(b"should fail").await;
        assert!(write_result.is_err());
        let err = write_result.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(err.to_string().contains("Session is closed"));
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    struct WakeCount(AtomicUsize);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[test]
    fn full_queue_sleeps_until_capacity_notification() {
        let (tx, rx) = flume::bounded(1);
        tx.send(Frame::new_nop(2)).unwrap();
        let (_data_tx, data_rx) = flume::unbounded();
        let state = SessionState::new(65536);
        let mut stream = Stream::new(
            1,
            tx,
            data_rx,
            state.clone(),
            Arc::new(Config {
                version: 2,
                ..Config::default()
            }),
        );
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"abc")
                .is_pending()
        );
        assert_eq!(
            count.0.load(Ordering::Relaxed),
            0,
            "must not busy-wake itself"
        );
        rx.recv().unwrap();
        state.send_capacity.notify_waiters();
        assert!(count.0.load(Ordering::Relaxed) > 0);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"abc"),
            Poll::Ready(Ok(3))
        ));
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn cancelled_full_write_does_not_reuse_the_old_payload() {
        let (tx, rx) = flume::bounded(1);
        tx.send(Frame::new_nop(2)).unwrap();
        let (_data_tx, data_rx) = flume::unbounded();
        let state = SessionState::new(65536);
        let mut stream = Stream::new(1, tx, data_rx, state.clone(), Arc::new(Config::default()));
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"cancelled")
                .is_pending()
        );
        rx.recv().unwrap();
        state.send_capacity.notify_waiters();
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"new"),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(rx.recv().unwrap().data.as_ref(), b"new");
        assert_eq!(stream.flow.sent.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn reused_receiver_preserves_split_reads_and_cancellation_wakeup() {
        let (tx, _rx) = flume::bounded(8);
        let (data_tx, data_rx) = flume::unbounded();
        let state = SessionState::new(65536);
        let mut stream = Stream::new(1, tx, data_rx, state.clone(), Arc::new(Config::default()));
        data_tx.send(Bytes::from_static(b"abcdef")).unwrap();
        let mut small = [0u8; 2];
        for expected in [b"ab", b"cd", b"ef"] {
            assert_eq!(stream.read(&mut small).await.unwrap(), 2);
            assert_eq!(&small, expected);
        }
        let close = async {
            tokio::task::yield_now().await;
            state.close();
        };
        let (result, ()) = tokio::join!(stream.read(&mut small), close);
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }
}
