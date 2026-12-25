use super::encoding::{MAX_MESSAGE_SIZE, decode_hunk_message_bytes, encode_hunk_frame};
use super::remoteaddr::{GrpcPeerContext, local_addr_from_context, remote_addr_from_context};
use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Counterpart of Go `encoding.NewHunkConn`: the connection's
/// remote/local addresses are resolved from the stream context at
/// construction; CF-Connecting-IP is believed only
/// from a Cloudflare peer, X-Forwarded-For only from loopback.
pub struct HunkConnection {
    pub buffer: Vec<u8>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
}

impl HunkConnection {
    pub fn new(ctx: &GrpcPeerContext) -> Self {
        Self {
            buffer: Vec::new(),
            remote_addr: remote_addr_from_context(ctx),
            local_addr: local_addr_from_context(ctx),
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Default for HunkConnection {
    fn default() -> Self {
        Self::new(&GrpcPeerContext::default())
    }
}

/// Which end of the gRPC stream this is; decides how
/// `poll_shutdown` half-closes (client: END_STREAM data frame,
/// like grpc-go `CloseSend`; server: `grpc-status: 0` trailers,
/// like a grpc-go handler returning nil).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcStreamSide {
    Client,
    Server,
}

/// One Tun/TunMulti stream as a byte stream: writes become
/// `Hunk`/`MultiHunk` gRPC frames, reads yield the concatenated
/// hunk payloads. Counterpart of Go `HunkReaderWriter` /
/// `MultiHunkReaderWriter` over a grpc-go stream.
///
/// Flow control: a writer task owns the h2 `SendStream` and
/// hands frames to h2 as capacity is assigned (driving capacity
/// from `poll_write`/`poll_read` deadlocks: the reader waiting
/// for an echo never re-polls the writer). Writes queue through
/// a bounded channel, so `poll_write` applies backpressure once
/// a few frames are in flight; receive capacity is released as
/// DATA frames are taken off the `RecvStream`, and no further
/// DATA is polled while a decoded payload is still unread.
enum WriteMsg {
    Data(Bytes),
}

pub struct GrpcHunkStream {
    write_tx: Option<mpsc::Sender<WriteMsg>>,
    /// In-flight channel reservation for `pending_write`
    /// backpressure (tokio mpsc has no poll_ready Sink surface).
    write_reserve: Option<
        Pin<
            Box<
                dyn Future<Output = Result<mpsc::OwnedPermit<WriteMsg>, mpsc::error::SendError<()>>>
                    + Send
                    + Sync,
            >,
        >,
    >,
    recv: Option<h2::RecvStream>,
    /// Client side only: response headers not yet received.
    /// grpc-go's server sends headers lazily (on first Send), and
    /// its client `NewStream` does not wait for them, so neither
    /// do we: headers are validated on the first read. Waiting
    /// for them in `client_stream` deadlocks against a Go server
    /// whose handler reads before it writes (the normal Xray
    /// inbound shape).
    pending_response: Option<h2::client::ResponseFuture>,
    multi: bool,
    /// Encoded frame not yet queued to the writer task.
    pending_write: Option<Bytes>,
    write_closed: bool,
    /// Raw frame bytes received but not yet decoded.
    inbound: BytesMut,
    /// Decoded payload chunks waiting for the reader.
    payloads: VecDeque<Bytes>,
    /// DATA side ended (END_STREAM seen); trailers may follow.
    read_eof: bool,
    /// Trailers consumed and checked; reads now return EOF.
    trailers_done: bool,
}

impl GrpcHunkStream {
    pub fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        multi: bool,
        side: GrpcStreamSide,
    ) -> Self {
        Self {
            write_tx: Some(spawn_writer(send, side)),
            write_reserve: None,
            recv: Some(recv),
            pending_response: None,
            multi,
            pending_write: None,
            write_closed: false,
            inbound: BytesMut::new(),
            payloads: VecDeque::new(),
            read_eof: false,
            trailers_done: false,
        }
    }

    /// Client-side constructor: headers arrive via the response
    /// future and are validated lazily on first read.
    pub fn new_client(
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
        multi: bool,
    ) -> Self {
        Self {
            write_tx: Some(spawn_writer(send, GrpcStreamSide::Client)),
            write_reserve: None,
            recv: None,
            pending_response: Some(response),
            multi,
            pending_write: None,
            write_closed: false,
            inbound: BytesMut::new(),
            payloads: VecDeque::new(),
            read_eof: false,
            trailers_done: false,
        }
    }

    /// Queue `pending_write` to the writer task. Ready(Ok) when
    /// queued (or nothing pending).
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_write.is_none() {
            return Poll::Ready(Ok(()));
        }
        if self.write_reserve.is_none() {
            let Some(tx) = self.write_tx.as_ref() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC stream closed",
                )));
            };
            self.write_reserve = Some(Box::pin(tx.clone().reserve_owned()));
        }
        let reserve = self.write_reserve.as_mut().expect("reserve set");
        match reserve.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.write_reserve = None;
                let frame = self.pending_write.take().expect("pending");
                permit.send(WriteMsg::Data(frame));
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.write_reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC stream closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Try to decode one complete frame from `inbound` into
    /// `payloads`. Returns false when more bytes are needed.
    fn decode_one_frame(&mut self) -> io::Result<bool> {
        if self.inbound.len() < 5 {
            return Ok(false);
        }
        let flag = self.inbound[0];
        let len = u32::from_be_bytes(self.inbound[1..5].try_into().unwrap()) as usize;
        if len > MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gRPC message length {len} exceeds {MAX_MESSAGE_SIZE}"),
            ));
        }
        if self.inbound.len() < 5 + len {
            return Ok(false);
        }
        if flag != 0 {
            // No grpc-encoding was negotiated; grpc-go answers a
            // compressed message with Unimplemented (12).
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("compressed gRPC frame (flag {flag}) with no decompressor installed"),
            ));
        }
        let frame = self.inbound.split_to(5 + len).freeze();
        let mut chunks = decode_hunk_message_bytes(frame.slice(5..))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !self.multi && chunks.len() > 1 {
            // Singular proto3 bytes field: last occurrence wins.
            chunks.drain(..chunks.len() - 1);
        }
        for chunk in chunks {
            if !chunk.is_empty() {
                self.payloads.push_back(chunk);
            }
        }
        Ok(true)
    }
}

impl AsyncRead for GrpcHunkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(response) = self.pending_response.as_mut() {
            match Pin::new(response).poll(cx) {
                Poll::Ready(Ok(response)) => {
                    self.pending_response = None;
                    if let Err(e) = validate_response_headers(&response) {
                        self.trailers_done = true;
                        return Poll::Ready(Err(e));
                    }
                    self.recv = Some(response.into_body());
                }
                Poll::Ready(Err(e)) => {
                    self.pending_response = None;
                    self.trailers_done = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("gRPC stream failed before headers: {e}"),
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        loop {
            if let Some(front) = self.payloads.front_mut() {
                let size = front.len().min(buf.remaining());
                if size > 0 {
                    let chunk = front.split_to(size);
                    buf.put_slice(&chunk);
                    if front.is_empty() {
                        self.payloads.pop_front();
                    }
                    return Poll::Ready(Ok(()));
                }
                self.payloads.pop_front();
                continue;
            }
            match self.decode_one_frame() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if self.trailers_done {
                return Poll::Ready(Ok(())); // EOF
            }
            if self.read_eof {
                if !self.inbound.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "gRPC stream ended mid-frame",
                    )));
                }
                return match self.recv.as_mut().expect("recv set").poll_trailers(cx) {
                    Poll::Ready(Ok(trailers)) => {
                        self.trailers_done = true;
                        if let Some(trailers) = trailers
                            && let Some(status) = trailers
                                .get("grpc-status")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.parse::<i32>().ok())
                            && status != 0
                        {
                            let message = trailers
                                .get("grpc-message")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default();
                            return Poll::Ready(Err(io::Error::other(format!(
                                "gRPC status {status}: {message}"
                            ))));
                        }
                        Poll::Ready(Ok(())) // EOF
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        e.to_string(),
                    ))),
                    Poll::Pending => Poll::Pending,
                };
            }
            match self.recv.as_mut().expect("recv set").poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self
                        .recv
                        .as_mut()
                        .expect("recv set")
                        .flow_control()
                        .release_capacity(chunk.len());
                    self.inbound.extend_from_slice(&chunk);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        e.to_string(),
                    )));
                }
                Poll::Ready(None) => {
                    self.read_eof = true;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for GrpcHunkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream write side closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // One frame in flight at most: wait for the previous
        // frame to be handed to h2 before accepting more.
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        self.pending_write = Some(Bytes::from(encode_hunk_frame(buf, self.multi)));
        // Best effort immediate queue; the writer task drives
        // h2 capacity from here.
        let _ = self.poll_flush_pending(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        self.poll_flush_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        // Dropping the sender half-closes after the writer drains
        // queued frames, same as an explicit Close message.
        self.write_tx = None;
        self.write_closed = true;
        Poll::Ready(Ok(()))
    }
}

/// Writer task owning the h2 send side: reserves capacity per
/// frame and hands data to h2 as capacity is assigned, then
/// half-closes per side (client END_STREAM, server trailers).
/// Channel close (stream dropped) half-closes the same way.
fn spawn_writer(mut send: h2::SendStream<Bytes>, side: GrpcStreamSide) -> mpsc::Sender<WriteMsg> {
    let (tx, mut rx) = mpsc::channel::<WriteMsg>(4);
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                WriteMsg::Data(mut frame) => {
                    while !frame.is_empty() {
                        send.reserve_capacity(frame.len());
                        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                        match capacity {
                            Some(Ok(capacity)) if capacity > 0 => {
                                let size = capacity.min(frame.len());
                                let chunk = frame.split_to(size);
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }
            }
        }
        match side {
            GrpcStreamSide::Client => {
                let _ = send.send_data(Bytes::new(), true);
            }
            GrpcStreamSide::Server => {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                let _ = send.send_trailers(trailers);
            }
        }
    });
    tx
}

/// Client-side response header validation, as grpc-go does on
/// first Recv: HTTP 200, `application/grpc` content type, and no
/// trailers-only `grpc-status` in the headers.
fn validate_response_headers(response: &http::Response<h2::RecvStream>) -> io::Result<()> {
    if response.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "unexpected HTTP status code received from server: {}",
            response.status()
        )));
    }
    if let Some(status) = response
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
    {
        let message = response
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        return Err(io::Error::other(format!(
            "gRPC stream ended with status {status}: {message}"
        )));
    }
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if content_type != "application/grpc"
        && !content_type.starts_with("application/grpc+")
        && !content_type.starts_with("application/grpc;")
    {
        return Err(io::Error::other(format!(
            "unexpected content-type {content_type:?} from gRPC server"
        )));
    }
    Ok(())
}
