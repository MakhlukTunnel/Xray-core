//! Shared client/server Noise layer for SlowDNS.
//!
//! Ported from the read-only xray-rust client and rust_proxy server baselines.
//!
//! Each message is framed by a two-byte big-endian length, and each frame
//! carries one Noise message. With a server static key the pattern is
//! NK (`e, es` then `e, ee`, responder static key as pre-message);
//! without one it is NN (`e` then `e, ee`). Both handshake messages are
//! empty of payload. The Noise state machine below implements exactly
//! those two patterns of `Noise_{NK,NN}_25519_ChaChaPoly_BLAKE2s`
//! (Noise Protocol Framework: SymmetricState/CipherState, HMAC-BLAKE2s
//! HKDF, ChaChaPoly nonce = 32 zero bits || little-endian counter)
//! directly on x25519-dalek, chacha20poly1305 and the own BLAKE2s, replacing
//! the snow crate; wire bytes are pinned by known-answer tests
//! captured from snow and by the Go baseline interop test.

use crate::common::crypto::hash::Blake2s256;
use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{AeadInOut, KeyInit, Tag},
};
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

const NK_PROTOCOL: &[u8] = b"Noise_NK_25519_ChaChaPoly_BLAKE2s";
const NN_PROTOCOL: &[u8] = b"Noise_NN_25519_ChaChaPoly_BLAKE2s";
const TAG_LEN: usize = 16;

fn noise_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("Noise: {message}"))
}

fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// HMAC-BLAKE2s (block length 64); Noise keys here are always 32 bytes.
fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(key);
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner_parts: Vec<&[u8]> = vec![&inner];
    inner_parts.extend_from_slice(parts);
    let inner_hash = hash_parts(&inner_parts);
    hash_parts(&[&outer, &inner_hash])
}

/// Noise HKDF with two outputs: temp = HMAC(salt, ikm),
/// out1 = HMAC(temp, 0x01), out2 = HMAC(temp, out1 || 0x02).
fn hkdf2(salt: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(salt, &[ikm]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    (out1, out2)
}

fn dh(secret: &StaticSecret, public: &PublicKey) -> io::Result<[u8; 32]> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(noise_error("non-contributory DH result"));
    }
    Ok(shared.to_bytes())
}

/// Noise CipherState: an optional key plus a message counter.
struct CipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl CipherState {
    fn empty() -> Self {
        Self {
            key: None,
            nonce: 0,
        }
    }

    fn with_key(key: [u8; 32]) -> Self {
        Self {
            key: Some(key),
            nonce: 0,
        }
    }

    fn nonce_bytes(&mut self) -> io::Result<[u8; 12]> {
        // 2^64 - 1 is reserved for rekeying in the Noise spec and
        // must never encrypt a message; fail instead of wrapping.
        if self.nonce == u64::MAX {
            return Err(noise_error("message counter exhausted"));
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_le_bytes());
        self.nonce += 1;
        Ok(nonce)
    }

    fn encrypt(&mut self, ad: &[u8], plaintext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let Some(key) = self.key else {
            out[..plaintext.len()].copy_from_slice(plaintext);
            return Ok(plaintext.len());
        };
        let nonce = self.nonce_bytes()?;
        out[..plaintext.len()].copy_from_slice(plaintext);
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| noise_error("bad cipher key"))?;
        let tag = cipher
            .encrypt_inout_detached(
                &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                ad,
                (&mut out[..plaintext.len()]).into(),
            )
            .map_err(|_| noise_error("encryption failed"))?;
        out[plaintext.len()..plaintext.len() + TAG_LEN].copy_from_slice(&tag);
        Ok(plaintext.len() + TAG_LEN)
    }

    fn decrypt(&mut self, ad: &[u8], ciphertext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let Some(key) = self.key else {
            out[..ciphertext.len()].copy_from_slice(ciphertext);
            return Ok(ciphertext.len());
        };
        if ciphertext.len() < TAG_LEN {
            return Err(noise_error("ciphertext shorter than tag"));
        }
        let nonce = self.nonce_bytes()?;
        let plain_len = ciphertext.len() - TAG_LEN;
        out[..plain_len].copy_from_slice(&ciphertext[..plain_len]);
        let tag = Tag::<ChaCha20Poly1305>::try_from(&ciphertext[plain_len..])
            .map_err(|_| noise_error("bad tag length"))?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| noise_error("bad cipher key"))?;
        cipher
            .decrypt_inout_detached(
                &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                ad,
                (&mut out[..plain_len]).into(),
                &tag,
            )
            .map_err(|_| noise_error("decryption failed"))?;
        Ok(plain_len)
    }
}

/// Noise SymmetricState for BLAKE2s (HASHLEN 32, so the MixKey output
/// is used as the cipher key untruncated).
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    cipher: CipherState,
}

impl SymmetricState {
    fn new(protocol: &[u8], pre_static: Option<&[u8; 32]>) -> Self {
        let h = if protocol.len() <= 32 {
            let mut padded = [0u8; 32];
            padded[..protocol.len()].copy_from_slice(protocol);
            padded
        } else {
            hash_parts(&[protocol])
        };
        let mut state = Self {
            ck: h,
            h,
            cipher: CipherState::empty(),
        };
        state.mix_hash(PROLOGUE);
        if let Some(public) = pre_static {
            state.mix_hash(public);
        }
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash_parts(&[&self.h, data]);
    }

    fn mix_key(&mut self, ikm: &[u8; 32]) {
        let (ck, key) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cipher = CipherState::with_key(key);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let h = self.h;
        let n = self.cipher.encrypt(&h, plaintext, out)?;
        let ciphertext = out[..n].to_vec();
        self.mix_hash(&ciphertext);
        Ok(n)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let h = self.h;
        let n = self.cipher.decrypt(&h, ciphertext, out)?;
        self.mix_hash(ciphertext);
        Ok(n)
    }

    fn split(self, initiator: bool) -> TransportState {
        let (first, second) = hkdf2(&self.ck, &[]);
        let (send, recv) = if initiator {
            (first, second)
        } else {
            (second, first)
        };
        TransportState {
            send: CipherState::with_key(send),
            recv: CipherState::with_key(recv),
        }
    }
}

/// Transport-mode cipher pair after Split().
struct TransportState {
    send: CipherState,
    recv: CipherState,
}

impl TransportState {
    fn write_message(&mut self, plaintext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        if out.len() < plaintext.len() + TAG_LEN {
            return Err(noise_error("output buffer too small"));
        }
        self.send.encrypt(&[], plaintext, out)
    }

    fn read_message(&mut self, ciphertext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        if ciphertext.len() < TAG_LEN || out.len() < ciphertext.len() - TAG_LEN {
            return Err(noise_error("output buffer too small"));
        }
        self.recv.decrypt(&[], ciphertext, out)
    }
}

/// The two-message NK/NN handshake with empty payloads. The ephemeral
/// secret is a parameter so tests can pin known-answer vectors;
/// production callers pass fresh randomness.
struct Handshake {
    symmetric: SymmetricState,
    ephemeral: StaticSecret,
    initiator: bool,
    local_static: Option<StaticSecret>,
    remote_static: Option<PublicKey>,
    remote_ephemeral: Option<PublicKey>,
}

impl Handshake {
    fn initiator(public_key: Option<&[u8; 32]>, ephemeral: [u8; 32]) -> Self {
        let protocol = if public_key.is_some() {
            NK_PROTOCOL
        } else {
            NN_PROTOCOL
        };
        Self {
            symmetric: SymmetricState::new(protocol, public_key),
            ephemeral: StaticSecret::from(ephemeral),
            initiator: true,
            local_static: None,
            remote_static: public_key.map(|key| PublicKey::from(*key)),
            remote_ephemeral: None,
        }
    }

    fn responder(private_key: Option<&[u8; 32]>, ephemeral: [u8; 32]) -> Self {
        let local_static = private_key.map(|key| StaticSecret::from(*key));
        let pre_static = local_static
            .as_ref()
            .map(|secret| PublicKey::from(secret).to_bytes());
        let protocol = if private_key.is_some() {
            NK_PROTOCOL
        } else {
            NN_PROTOCOL
        };
        Self {
            symmetric: SymmetricState::new(protocol, pre_static.as_ref()),
            ephemeral: StaticSecret::from(ephemeral),
            initiator: false,
            local_static,
            remote_static: None,
            remote_ephemeral: None,
        }
    }

    /// Initiator message: `e` (NN) or `e, es` (NK), empty payload.
    fn write_first(&mut self) -> io::Result<Vec<u8>> {
        let mut message = vec![0u8; NK_EMPTY_MESSAGE];
        let public = PublicKey::from(&self.ephemeral).to_bytes();
        message[..32].copy_from_slice(&public);
        self.symmetric.mix_hash(&public);
        if let Some(remote_static) = &self.remote_static {
            let shared = dh(&self.ephemeral, remote_static)?;
            self.symmetric.mix_key(&shared);
        }
        let n = self.symmetric.encrypt_and_hash(&[], &mut message[32..])?;
        message.truncate(32 + n);
        Ok(message)
    }

    fn read_first(&mut self, message: &[u8]) -> io::Result<()> {
        let expected = if self.local_static.is_some() {
            NK_EMPTY_MESSAGE
        } else {
            32
        };
        if message.len() != expected {
            return Err(noise_error("unexpected handshake message length"));
        }
        let remote_ephemeral = PublicKey::from(<[u8; 32]>::try_from(&message[..32]).unwrap());
        self.symmetric.mix_hash(remote_ephemeral.as_bytes());
        if let Some(local_static) = &self.local_static {
            let shared = dh(local_static, &remote_ephemeral)?;
            self.symmetric.mix_key(&shared);
        }
        self.remote_ephemeral = Some(remote_ephemeral);
        let mut scratch = [];
        let n = self
            .symmetric
            .decrypt_and_hash(&message[32..], &mut scratch)?;
        if n != 0 {
            return Err(noise_error("unexpected handshake payload"));
        }
        Ok(())
    }

    /// Responder message: `e, ee`, empty payload (both patterns).
    fn write_second(&mut self) -> io::Result<Vec<u8>> {
        let remote_ephemeral = self
            .remote_ephemeral
            .ok_or_else(|| noise_error("handshake out of order"))?;
        let mut message = vec![0u8; NK_EMPTY_MESSAGE];
        let public = PublicKey::from(&self.ephemeral).to_bytes();
        message[..32].copy_from_slice(&public);
        self.symmetric.mix_hash(&public);
        let shared = dh(&self.ephemeral, &remote_ephemeral)?;
        self.symmetric.mix_key(&shared);
        let n = self.symmetric.encrypt_and_hash(&[], &mut message[32..])?;
        message.truncate(32 + n);
        Ok(message)
    }

    fn read_second(&mut self, message: &[u8]) -> io::Result<()> {
        if message.len() != NK_EMPTY_MESSAGE {
            return Err(noise_error("unexpected handshake message length"));
        }
        let remote_ephemeral = PublicKey::from(<[u8; 32]>::try_from(&message[..32]).unwrap());
        self.symmetric.mix_hash(remote_ephemeral.as_bytes());
        let shared = dh(&self.ephemeral, &remote_ephemeral)?;
        self.symmetric.mix_key(&shared);
        self.remote_ephemeral = Some(remote_ephemeral);
        let mut scratch = [];
        let n = self
            .symmetric
            .decrypt_and_hash(&message[32..], &mut scratch)?;
        if n != 0 {
            return Err(noise_error("unexpected handshake payload"));
        }
        Ok(())
    }

    fn into_transport(self) -> TransportState {
        self.symmetric.split(self.initiator)
    }
}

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
    let mut handshake = Handshake::initiator(public_key, rand::random());
    // -> e [, es]
    let message = handshake.write_first()?;
    let expected = if public_key.is_some() {
        NK_EMPTY_MESSAGE
    } else {
        32
    };
    if message.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Noise initiator message length",
        ));
    }
    let mut kcp = kcp;
    write_frame(&mut kcp, &message).await?;
    // <- e, ee
    let reply = read_handshake(&mut kcp, NK_EMPTY_MESSAGE).await?;
    handshake.read_second(&reply)?;
    start(kcp, handshake.into_transport())
}

/// Authenticate the peer's carrier and return a decrypted stream. Backend
/// selection belongs to the configured inbound, not to this transport layer.
pub async fn server<S>(mut kcp: S, private_key: Option<&[u8; 32]>) -> io::Result<NoiseStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut handshake = Handshake::responder(private_key, rand::random());
    let first = read_handshake(
        &mut kcp,
        if private_key.is_some() {
            NK_EMPTY_MESSAGE
        } else {
            32
        },
    )
    .await?;
    handshake.read_first(&first)?;
    let message = handshake.write_second()?;
    write_frame(&mut kcp, &message).await?;
    start(kcp, handshake.into_transport())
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

fn start<S>(kcp: S, state: TransportState) -> io::Result<NoiseStream>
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
