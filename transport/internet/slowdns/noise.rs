//! Shared client/server Noise NK layer for SlowDNS.
//!
//! Ported from the read-only xray-rust client and rust_proxy server baselines.
//!
//! Each message is framed by a two-byte big-endian length, and each frame
//! carries one Noise message. The handshake is the initiator's `e, es`
//! followed by the responder's `e, ee`; both are empty of payload.

use snow::{Builder, params::NoiseParams};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

const PROLOGUE: &[u8] = b"dnstt 2020-04-13";
/// The largest plaintext one Noise message carries, as the server's pump
/// reads it.
const MAX_NOISE_PLAINTEXT: usize = 4096;
/// An empty NK handshake message: a 32-byte ephemeral key and a 16-byte tag.
const NK_EMPTY_MESSAGE: usize = 48;

type Failure = Arc<Mutex<Option<(io::ErrorKind, String)>>>;

/// What the sending pump has handed to the transport, so `flush` can wait
/// for it and report a pump that stopped.
#[derive(Default)]
struct SendProgress {
    flushed: AtomicU64,
    stopped: AtomicBool,
    writer: Mutex<Option<Waker>>,
}

impl SendProgress {
    fn register(&self, cx: &Context<'_>) {
        *self.writer.lock().unwrap() = Some(cx.waker().clone());
    }

    fn wake(&self) {
        if let Some(waker) = self.writer.lock().unwrap().take() {
            waker.wake();
        }
    }
}

/// An authenticated stream: plaintext goes in and comes out, while the two
/// pumps own the KCP connection underneath. Dropping it cancels the pumps.
pub struct NoiseStream {
    inner: DuplexStream,
    failure: Failure,
    cancel: CancellationToken,
    tasks: [JoinHandle<()>; 2],
    accepted: u64,
    progress: Arc<SendProgress>,
}

impl Drop for NoiseStream {
    fn drop(&mut self) {
        self.cancel.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn recorded_error(failure: &Failure) -> Option<io::Error> {
    failure
        .lock()
        .ok()?
        .as_ref()
        .map(|(kind, message)| io::Error::new(*kind, message.clone()))
}

impl AsyncRead for NoiseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before => {
                Poll::Ready(recorded_error(&self.failure).map_or(Ok(()), Err))
            }
            result => result,
        }
    }
}

impl AsyncWrite for NoiseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = recorded_error(&self.failure) {
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.accepted += n as u64;
                Poll::Ready(Ok(n))
            }
            result => result,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.progress.register(cx);
        if let Some(error) = recorded_error(&self.failure) {
            return Poll::Ready(Err(error));
        }
        if self.progress.flushed.load(Ordering::Acquire) == self.accepted {
            return Poll::Ready(Ok(()));
        }
        if self.progress.stopped.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Noise sender stopped before flush",
            )));
        }
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.progress.register(cx);
        if let Some(error) = recorded_error(&self.failure) {
            return Poll::Ready(Err(error));
        }
        if self.progress.stopped.load(Ordering::Acquire) {
            return Poll::Ready(
                if self.progress.flushed.load(Ordering::Acquire) == self.accepted {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Noise sender stopped before shutdown drained",
                    ))
                },
            );
        }
        Poll::Pending
    }
}

fn record_failure(failure: &Failure, direction: &str, error: io::Error) {
    if let Ok(mut first) = failure.lock()
        && first.is_none()
    {
        let message = format!("SlowDNS Noise {direction}: {error}");
        *first = Some((error.kind(), message));
    }
}

fn crypto_error(err: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("Noise: {err}"))
}

async fn read_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    data: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut prefix = [0u8; 2];
    if reader.read(&mut prefix[..1]).await? == 0 {
        return Ok(false);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let len = u16::from_be_bytes(prefix) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty Noise frame",
        ));
    }
    data.resize(len, 0);
    reader.read_exact(data).await?;
    Ok(true)
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Noise frame too large"))?;
    writer.write_u16(len).await?;
    writer.write_all(data).await?;
    writer.flush().await
}

/// Runs the initiator's NK handshake over `kcp` and returns the encrypted
/// stream.
pub async fn client<S>(kcp: S, public_key: Option<&[u8; 32]>) -> io::Result<NoiseStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // With a server public key: NK (authenticated). Without:
    // NN (encrypted, unauthenticated) — the no-key default.
    let params: NoiseParams = if public_key.is_some() {
        "Noise_NK_25519_ChaChaPoly_BLAKE2s"
    } else {
        "Noise_NN_25519_ChaChaPoly_BLAKE2s"
    }
    .parse()
    .map_err(crypto_error)?;
    let mut builder = Builder::new(params)
        .prologue(PROLOGUE)
        .map_err(crypto_error)?;
    if let Some(public_key) = public_key {
        builder = builder
            .remote_public_key(public_key)
            .map_err(crypto_error)?;
    }
    let mut handshake = builder.build_initiator().map_err(crypto_error)?;

    // -> e, es
    let mut message = [0u8; NK_EMPTY_MESSAGE];
    let len = handshake
        .write_message(&[], &mut message)
        .map_err(crypto_error)?;
    let expected = if public_key.is_some() {
        NK_EMPTY_MESSAGE
    } else {
        32
    };
    if len != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Noise initiator message length",
        ));
    }

    let mut kcp = kcp;
    write_frame(&mut kcp, &message[..len]).await?;

    // <- e, ee
    let reply = read_handshake(&mut kcp, NK_EMPTY_MESSAGE).await?;
    let mut scratch = [0u8; NK_EMPTY_MESSAGE];
    let payload_len = handshake
        .read_message(&reply, &mut scratch)
        .map_err(crypto_error)?;
    if payload_len != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Noise server payload",
        ));
    }
    start(kcp, handshake.into_transport_mode().map_err(crypto_error)?)
}

/// Authenticate the peer's carrier and return a decrypted stream. Backend
/// selection belongs to the configured inbound, not to this transport layer.
pub async fn server<S>(mut kcp: S, private_key: Option<&[u8; 32]>) -> io::Result<NoiseStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let params: NoiseParams = if private_key.is_some() {
        "Noise_NK_25519_ChaChaPoly_BLAKE2s"
    } else {
        "Noise_NN_25519_ChaChaPoly_BLAKE2s"
    }
    .parse()
    .map_err(crypto_error)?;
    let mut builder = Builder::new(params)
        .prologue(PROLOGUE)
        .map_err(crypto_error)?;
    if let Some(private_key) = private_key {
        builder = builder
            .local_private_key(private_key)
            .map_err(crypto_error)?;
    }
    let mut handshake = builder.build_responder().map_err(crypto_error)?;
    let first = read_handshake(
        &mut kcp,
        if private_key.is_some() {
            NK_EMPTY_MESSAGE
        } else {
            32
        },
    )
    .await?;
    let mut scratch = [0u8; NK_EMPTY_MESSAGE];
    let payload_len = handshake
        .read_message(&first, &mut scratch)
        .map_err(crypto_error)?;
    if payload_len != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Noise client payload",
        ));
    }
    let n = handshake
        .write_message(&[], &mut scratch)
        .map_err(crypto_error)?;
    write_frame(&mut kcp, &scratch[..n]).await?;
    start(kcp, handshake.into_transport_mode().map_err(crypto_error)?)
}

// Validate the fixed NK size before allocating or waiting for an advertised
// body. Neither role accepts handshake payload extensions on this carrier.
async fn read_handshake<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected: usize,
) -> io::Result<Vec<u8>> {
    if reader.read_u16().await? as usize != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Noise handshake length",
        ));
    }
    let mut message = vec![0u8; expected];
    reader.read_exact(&mut message).await?;
    Ok(message)
}

fn start<S>(kcp: S, state: snow::TransportState) -> io::Result<NoiseStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let state = Arc::new(Mutex::new(state));
    let (mut kcp_reader, mut kcp_writer) = tokio::io::split(kcp);
    let (application, tunnel_side) = tokio::io::duplex(128 * 1024);
    let (mut tunnel_reader, mut tunnel_writer) = tokio::io::split(tunnel_side);
    let cancel = CancellationToken::new();
    let failure: Failure = Arc::new(Mutex::new(None));
    let progress = Arc::new(SendProgress::default());

    let recv_state = state.clone();
    let recv_cancel = cancel.clone();
    let recv_failure = failure.clone();
    let recv_task = tokio::spawn(async move {
        let result: io::Result<()> = tokio::select! {
            _ = recv_cancel.cancelled() => Ok(()),
            result = async {
                let mut encrypted = Vec::new();
                let mut plain = Vec::new();
                loop {
                    if !read_frame_into(&mut kcp_reader, &mut encrypted).await? {
                        return Ok(());
                    }
                    plain.resize(encrypted.len(), 0);
                    let n = recv_state
                        .lock()
                        .map_err(crypto_error)?
                        .read_message(&encrypted, &mut plain)
                        .map_err(crypto_error)?;
                    // A valid tag-only transport message carries no bytes;
                    // it is not EOF and must not close the stream.
                    if n != 0 {
                        tunnel_writer.write_all(&plain[..n]).await?;
                    }
                }
            } => result,
        };
        if let Err(error) = result {
            record_failure(&recv_failure, "receive", error);
            recv_cancel.cancel();
        }
        let _ = tunnel_writer.shutdown().await;
    });

    let send_state = state;
    let send_cancel = cancel.clone();
    let send_failure = failure.clone();
    let send_progress = progress.clone();
    let send_task = tokio::spawn(async move {
        let mut plain = vec![0u8; MAX_NOISE_PLAINTEXT];
        let mut encrypted = Vec::new();
        let result: io::Result<()> = tokio::select! {
            _ = send_cancel.cancelled() => Ok(()),
            result = async {
                loop {
                    let n = tunnel_reader.read(&mut plain).await?;
                    if n == 0 {
                        kcp_writer.shutdown().await?;
                        return Ok(());
                    }
                    encrypted.resize(n + 16, 0);
                    let encrypted_len = send_state
                        .lock()
                        .map_err(crypto_error)?
                        .write_message(&plain[..n], &mut encrypted)
                        .map_err(crypto_error)?;
                    write_frame(&mut kcp_writer, &encrypted[..encrypted_len]).await?;
                    send_progress.flushed.fetch_add(n as u64, Ordering::Release);
                    send_progress.wake();
                }
            } => result,
        };
        if let Err(error) = result {
            record_failure(&send_failure, "send", error);
            send_cancel.cancel();
        }
        send_progress.stopped.store(true, Ordering::Release);
        send_progress.wake();
    });

    Ok(NoiseStream {
        inner: application,
        failure,
        cancel,
        tasks: [recv_task, send_task],
        accepted: 0,
        progress,
    })
}

#[cfg(test)]
#[path = "noise_test.rs"]
mod tests;
