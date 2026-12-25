use super::protocol::{CloseFrame, Decoder, Message, Role, encode_frame_into};
use crate::common::net::BoxStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub struct WebSocketConnection {
    stream: BoxStream,
    remote_addr: String,
}

impl WebSocketConnection {
    pub fn new(stream: BoxStream, remote_addr: impl Into<String>) -> Self {
        Self {
            stream,
            remote_addr: remote_addr.into(),
        }
    }
    pub fn remote_addr(&self) -> &str {
        &self.remote_addr
    }
    pub fn into_stream(self) -> BoxStream {
        self.stream
    }
}

/// Close-handshake state, shared by the reader and writer tasks. Transitions
/// and the frame enqueue they authorize happen under the same lock, so a
/// data frame can never be queued behind a close frame and a pong is never
/// queued after we sent close.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    ClosedByUs,
    ClosedByPeer,
    CloseAcknowledged,
}

struct OutFrame {
    opcode: u8,
    payload: Vec<u8>,
    /// Completed once the frame is written and flushed. App-originated
    /// frames wait for it, matching the old sink `send().await`; pong and
    /// close replies are fire-and-forget so a blocked network write cannot
    /// stall the reader.
    flushed: Option<oneshot::Sender<std::io::Result<()>>>,
}

type FrameSender = mpsc::Sender<OutFrame>;
/// Bounded writer queue: app frames wait for flush (at most a couple
/// in flight), so only pong/close replies can accumulate; pongs are
/// dropped when nearly full, reserving room for close/app frames.
const FRAME_QUEUE: usize = 64;

fn enqueue(sender: &FrameSender, opcode: u8, payload: Vec<u8>) -> bool {
    // Reserve slots for close/app frames: drop pongs under pressure.
    if opcode == 10 && sender.capacity() <= 8 {
        return false;
    }
    sender
        .try_send(OutFrame {
            opcode,
            payload,
            flushed: None,
        })
        .is_ok()
}

/// Send one app-originated frame and wait until it is flushed. Fails without
/// queueing anything once the connection is no longer active (the old
/// `SendAfterClosing`).
async fn send_app_frame(
    sender: &FrameSender,
    state: &Mutex<State>,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let (flushed, wait) = oneshot::channel();
    {
        let state = state.lock().unwrap();
        if *state != State::Active {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Sending after closing is not allowed",
            ));
        }
        sender
            .try_send(OutFrame {
                opcode,
                payload: payload.to_vec(),
                flushed: Some(flushed),
            })
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
    }
    wait.await
        .unwrap_or_else(|_| Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
}

/// Bridge a handshaken WebSocket stream to a plain byte stream: each app
/// write chunk becomes one binary frame, text and binary messages both
/// surface as bytes, ping is answered with exactly one pong carrying the
/// same payload, and app EOF sends close 1000 (5s flush budget, as before).
pub(crate) fn bridge_ws_stream(stream: BoxStream, role: Role, heartbeat_period: u32) -> BoxStream {
    let (mut network_read, mut network_write) = tokio::io::split(stream);
    let (mut r_client, w_server) = tokio::io::duplex(64 * 1024);
    let (r_server, mut w_client) = tokio::io::duplex(64 * 1024);
    let state = Arc::new(Mutex::new(State::Active));
    let (frame_sender, mut frame_receiver) = mpsc::channel::<OutFrame>(FRAME_QUEUE);

    // Sole owner of the network write half: frames leave in enqueue order,
    // each flushed before the next, and queued frames are still drained
    // after both producers finish.
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let mut encoded: Vec<u8> = Vec::new();
        while let Some(frame) = frame_receiver.recv().await {
            encode_frame_into(role, frame.opcode, &frame.payload, &mut encoded);
            let result = async {
                network_write.write_all(&encoded).await?;
                network_write.flush().await
            }
            .await;
            let failed = result.is_err();
            if let Some(flushed) = frame.flushed {
                let _ = flushed.send(result);
            }
            if failed {
                break;
            }
        }
    });

    let writer_sender = frame_sender.clone();
    let writer_state = state.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 16 * 1024];
        let mut heartbeat = if heartbeat_period > 0 {
            let mut iv = tokio::time::interval(Duration::from_secs(heartbeat_period as u64));
            iv.tick().await;
            Some(iv)
        } else {
            None
        };
        loop {
            tokio::select! {
                res = r_client.read(&mut buf) => match res {
                    Ok(0) => {
                        let close = {
                            let mut state = writer_state.lock().unwrap();
                            if *state == State::Active {
                                *state = State::ClosedByUs;
                                let (flushed, wait) = oneshot::channel();
                                let payload = CloseFrame { code: 1000, reason: String::new() }.payload();
                                writer_sender.try_send(OutFrame {
                                    opcode: 8,
                                    payload,
                                    flushed: Some(flushed),
                                }).ok().map(|_| wait)
                            } else {
                                // Peer closed first; its close reply is
                                // already queued by the reader.
                                None
                            }
                        };
                        if let Some(wait) = close {
                            let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
                        }
                        break;
                    }
                    Ok(n) => if send_app_frame(&writer_sender, &writer_state, 2, &buf[..n]).await.is_err() { break; },
                    Err(_) => break,
                },
                _ = async {
                    match heartbeat.as_mut() {
                        Some(iv) => iv.tick().await,
                        None => std::future::pending().await,
                    }
                } => if send_app_frame(&writer_sender, &writer_state, 9, &[]).await.is_err() { break; }
            }
        }
    });

    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let mut decoder = Decoder::new(role);
        loop {
            match decoder.next_message(&mut network_read).await {
                Ok(Some(Message::Binary(data))) => {
                    if w_client.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Some(Message::Text(text))) => {
                    if w_client.write_all(text.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Ok(Some(Message::Ping(data))) => {
                    // Exactly one pong per ping, unless we already sent
                    // close (then no pong, as tungstenite behaved).
                    let state = state.lock().unwrap();
                    if *state == State::Active {
                        enqueue(&frame_sender, 10, data);
                    }
                }
                Ok(Some(Message::Pong(_))) => {}
                Ok(Some(Message::Close(frame))) => {
                    let mut state = state.lock().unwrap();
                    match *state {
                        State::Active => {
                            *state = State::ClosedByPeer;
                            let reply = match frame {
                                Some(frame) if CloseFrame::code_is_allowed(frame.code) => {
                                    frame.payload()
                                }
                                Some(_) => CloseFrame {
                                    code: 1002,
                                    reason: "Protocol violation".into(),
                                }
                                .payload(),
                                None => Vec::new(),
                            };
                            enqueue(&frame_sender, 8, reply);
                        }
                        State::ClosedByUs => *state = State::CloseAcknowledged,
                        State::ClosedByPeer | State::CloseAcknowledged => {}
                    }
                    break;
                }
                Ok(None) | Err(_) => break,
            }
        }
    });
    Box::pin(CombinedStream {
        reader: r_server,
        writer: w_server,
    })
}

pub struct PrefixedStream {
    pub(crate) prefix: Vec<u8>,
    pub(crate) offset: usize,
    pub(crate) inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let n = (self.prefix.len() - self.offset).min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct CombinedStream<R, W> {
    pub reader: R,
    pub writer: W,
}

impl<R: tokio::io::AsyncRead + Unpin, W: Unpin> tokio::io::AsyncRead for CombinedStream<R, W> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CombinedStream<R, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}
