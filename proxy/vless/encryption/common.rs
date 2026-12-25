use super::xor::{XorState, new_ctr};
use crate::common::crypto::{blake3, rand_between};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
#[allow(deprecated)]
use aes_gcm::aead::AeadInPlace;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, aead::Payload as ChaChaPayload};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const MAX_NONCE: [u8; 12] = [0xFF; 12];

/// Go `protocol.HasAESGCMHardwareSupport`: AES-GCM assembly on
/// amd64/arm64 (s390x/ppc64 not targeted here).
pub fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

pub fn increase_nonce(nonce: &mut [u8; 12]) -> [u8; 12] {
    for i in 0..12 {
        nonce[11 - i] = nonce[11 - i].wrapping_add(1);
        if nonce[11 - i] != 0 {
            break;
        }
    }
    *nonce
}

pub fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

pub fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | b[1] as usize
}

pub fn encode_header(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (l >> 8) as u8;
    h[4] = l as u8;
}

/// Go `DecodeHeader`: length, or 0 with an "invalid header: [..]"
/// error (the text is relied on by the client's 0-RTT expiry check).
pub fn decode_header(h: &[u8]) -> Result<usize> {
    let mut l = ((h[3] as usize) << 8) | h[4] as usize;
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(17..=16640).contains(&l) {
        return Err(Error::Protocol(format!(
            "invalid header: [{}]",
            h[..5]
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        )));
    }
    Ok(l)
}

/// Length `DecodeHeader` reports even on error (XorConn ignores the
/// error): 0 when the record type is wrong, else the raw length.
pub fn decode_header_len(h: &[u8]) -> usize {
    if h.len() < 5 || h[0] != 23 || h[1] != 3 || h[2] != 3 {
        0
    } else {
        ((h[3] as usize) << 8) | h[4] as usize
    }
}

enum Cipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

/// Go `encryption.AEAD`: cipher keyed by
/// `blake3.DeriveKey(ctx, key)`, nonce counted up from zero.
pub struct AeadConn {
    cipher: Cipher,
    pub nonce: [u8; 12],
}

#[allow(deprecated)]
impl AeadConn {
    pub fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = blake3::derive_key(ctx, key);
        let cipher = if use_aes {
            Cipher::Aes(Box::new(Aes256Gcm::new_from_slice(&k).unwrap()))
        } else {
            Cipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&k).unwrap()))
        };
        Self {
            cipher,
            nonce: [0; 12],
        }
    }

    /// Go `AEAD.Seal(dst, nonce, ...)`: `None` nonce counts up first.
    pub fn seal(&mut self, nonce: Option<[u8; 12]>, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = nonce.unwrap_or_else(|| increase_nonce(&mut self.nonce));
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match &self.cipher {
            Cipher::Aes(c) => c
                .encrypt(
                    &AesNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    payload,
                )
                .expect("AEAD seal cannot fail for in-memory buffers"),
            Cipher::ChaCha(c) => c
                .encrypt(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    ChaChaPayload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("AEAD seal cannot fail for in-memory buffers"),
        }
    }

    /// Seal `buf[start..]` in place with `aad`, appending the tag.
    pub fn seal_tail(&mut self, buf: &mut Vec<u8>, start: usize, aad: &[u8]) {
        let nonce = increase_nonce(&mut self.nonce);
        let tag: [u8; 16] = match &self.cipher {
            Cipher::Aes(c) => c
                .encrypt_in_place_detached(
                    &AesNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    aad,
                    &mut buf[start..],
                )
                .expect("AEAD seal cannot fail for in-memory buffers")
                .into(),
            Cipher::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.encrypt_in_place_detached(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    aad,
                    &mut buf[start..],
                )
                .expect("AEAD seal cannot fail for in-memory buffers")
                .into()
            }
        };
        buf.extend_from_slice(&tag);
    }

    /// Open ciphertext+tag in `buf` in place; returns plaintext len.
    pub fn open_in_place(&mut self, buf: &mut [u8], aad: &[u8]) -> Result<usize> {
        let nonce = increase_nonce(&mut self.nonce);
        if buf.len() < 16 {
            return Err(Error::Crypto(
                "cipher: message authentication failed".into(),
            ));
        }
        let (cipher, tag) = buf.split_at_mut(buf.len() - 16);
        let result = match &self.cipher {
            Cipher::Aes(c) => c.decrypt_in_place_detached(
                &AesNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                aad,
                cipher,
                aes_gcm::Tag::from_slice(tag),
            ),
            Cipher::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.decrypt_in_place_detached(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    aad,
                    cipher,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| aes_gcm::aead::Error)
            }
        };
        result.map_err(|_| Error::Crypto("cipher: message authentication failed".into()))?;
        Ok(cipher.len())
    }

    /// Go `AEAD.Open(dst, nonce, ...)`.
    pub fn open(
        &mut self,
        nonce: Option<[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = nonce.unwrap_or_else(|| increase_nonce(&mut self.nonce));
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let result = match &self.cipher {
            Cipher::Aes(c) => c.decrypt(
                &AesNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                payload,
            ),
            Cipher::ChaCha(c) => c
                .decrypt(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    ChaChaPayload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| aes_gcm::aead::Error),
        };
        // Go cipher.AEAD.Open error text.
        result.map_err(|_| Error::Crypto("cipher: message authentication failed".into()))
    }
}

/// Go `ParsePadding`, including its error texts.
pub fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>)> {
    let (mut padding_lens, mut padding_gaps) = (Vec::new(), Vec::new());
    if padding.is_empty() {
        return Ok((padding_lens, padding_gaps));
    }
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(Error::Config(format!(
                "invalid padding lenth/gap parameter: {s}"
            )));
        }
        let mut y = [0i64; 3];
        for j in 0..3 {
            y[j] = x[j].parse().map_err(|_| {
                Error::Config(format!("strconv.Atoi: parsing {:?}: invalid syntax", x[j]))
            })?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(Error::Config(
                "first padding length must not be smaller than 35".into(),
            ));
        }
        if i % 2 == 0 {
            padding_lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            padding_gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(Error::Config(
            "total padding length must not be larger than 65553".into(),
        ));
    }
    Ok((padding_lens, padding_gaps))
}

/// Go `CreatPadding` (sic).
pub fn create_padding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    let (default_lens, default_gaps);
    let (padding_lens, padding_gaps) = if padding_lens.is_empty() {
        default_lens = [[100, 111, 1111], [50, 0, 3333]];
        default_gaps = [[75, 0, 111]];
        (&default_lens[..], &default_gaps[..])
    } else {
        (padding_lens, padding_gaps)
    };
    let mut length = 0usize;
    let mut lens = Vec::with_capacity(padding_lens.len());
    for y in padding_lens {
        let mut l = 0i64;
        if y[0] >= rand_between(0, 100) {
            l = rand_between(y[1], y[2]);
        }
        lens.push(l.max(0) as usize);
        length += l.max(0) as usize;
    }
    let mut gaps = Vec::with_capacity(padding_gaps.len());
    for y in padding_gaps {
        let mut g = 0i64;
        if y[0] >= rand_between(0, 100) {
            g = rand_between(y[1], y[2]);
        }
        gaps.push(Duration::from_millis(g.max(0) as u64));
    }
    (length, lens, gaps)
}

enum ReadState {
    /// Client 0-RTT: 16-byte server random still to read.
    ServerRandom {
        buf: Vec<u8>,
    },
    /// Client 1-RTT: encrypted server padding still to read/verify.
    PeerPadding {
        buf: Vec<u8>,
        len: usize,
    },
    Header {
        buf: Vec<u8>,
    },
    Data {
        header: [u8; 5],
        buf: Vec<u8>,
        len: usize,
    },
}

/// Go `encryption.CommonConn`: TLS-record-shaped AEAD framing over
/// the transport stream, with optional header xor below it.
pub struct CommonConn {
    pub inner: BoxStream,
    pub use_aes: bool,
    pub client: Option<Arc<super::client::ClientInstance>>,
    pub united_key: Vec<u8>,
    pub pre_write: Option<Vec<u8>>,
    pub aead: AeadConn,
    pub peer_aead: Option<AeadConn>,
    pub peer_padding: Option<usize>,
    pub xor: Option<XorState>,
    read_state: ReadState,
    plain: Vec<u8>,
    plain_offset: usize,
    write_buf: Vec<u8>,
    write_offset: usize,
}

impl CommonConn {
    pub fn new(inner: BoxStream, use_aes: bool) -> Self {
        Self {
            inner,
            use_aes,
            client: None,
            united_key: Vec::new(),
            pre_write: None,
            // Replaced by the handshake before any traffic.
            aead: AeadConn::new(&[], &[], use_aes),
            peer_aead: None,
            peer_padding: None,
            xor: None,
            read_state: ReadState::Header { buf: Vec::new() },
            plain: Vec::new(),
            plain_offset: 0,
            write_buf: Vec::new(),
            write_offset: 0,
        }
    }

    /// Position the read state machine at the start of the data
    /// phase, after the handshake set `peer_aead`/`peer_padding`.
    pub fn begin_read(&mut self) {
        self.read_state = if self.peer_aead.is_none() {
            ReadState::ServerRandom { buf: Vec::new() }
        } else if let Some(len) = self.peer_padding {
            ReadState::PeerPadding {
                buf: Vec::new(),
                len,
            }
        } else {
            ReadState::Header { buf: Vec::new() }
        };
    }

    fn io_error(error: Error) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
    }

    /// Read raw bytes into `buf` up to `want` total, applying the
    /// header-xor transform per underlying read like Go `XorConn.Read`
    /// under `io.ReadFull`. Returns Ready(true) when full.
    fn poll_read_exact(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Vec<u8>,
        want: usize,
    ) -> Poll<std::io::Result<bool>> {
        while buf.len() < want {
            let start = buf.len();
            buf.resize(want, 0);
            let mut read_buf = ReadBuf::new(&mut buf[start..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    buf.truncate(start + n);
                    if n == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF",
                        )));
                    }
                    if let Some(xor) = &mut self.xor {
                        xor.read_transform(&mut buf[start..start + n]);
                    }
                }
                Poll::Ready(Err(e)) => {
                    buf.truncate(start);
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    buf.truncate(start);
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(true))
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.write_offset < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for CommonConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.plain_offset < self.plain.len() {
                let n = buf.remaining().min(self.plain.len() - self.plain_offset);
                buf.put_slice(&self.plain[self.plain_offset..self.plain_offset + n]);
                self.plain_offset += n;
                if self.plain_offset == self.plain.len() {
                    self.plain.clear();
                    self.plain_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            // Take the state out to satisfy the borrow checker; every
            // branch puts a state back before returning or looping.
            let state =
                std::mem::replace(&mut self.read_state, ReadState::Header { buf: Vec::new() });
            match state {
                ReadState::ServerRandom { buf: mut raw } => {
                    match self.poll_read_exact(cx, &mut raw, 16) {
                        Poll::Ready(Ok(_)) => {
                            self.peer_aead =
                                Some(AeadConn::new(&raw, &self.united_key, self.use_aes));
                            let peer_ctr = new_ctr(&self.united_key, &raw);
                            if let Some(xor) = &mut self.xor {
                                xor.peer_ctr = Some(peer_ctr);
                            }
                            self.read_state = ReadState::Header { buf: Vec::new() };
                        }
                        Poll::Ready(Err(e)) => {
                            self.read_state = ReadState::ServerRandom { buf: raw };
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            self.read_state = ReadState::ServerRandom { buf: raw };
                            return Poll::Pending;
                        }
                    }
                }
                ReadState::PeerPadding { buf: mut raw, len } => {
                    match self.poll_read_exact(cx, &mut raw, len) {
                        Poll::Ready(Ok(_)) => {
                            let peer_aead = self.peer_aead.as_mut().unwrap();
                            if let Err(e) = peer_aead.open_in_place(&mut raw, &[]) {
                                return Poll::Ready(Err(Self::io_error(e)));
                            }
                            self.peer_padding = None;
                            self.read_state = ReadState::Header { buf: Vec::new() };
                        }
                        Poll::Ready(Err(e)) => {
                            self.read_state = ReadState::PeerPadding { buf: raw, len };
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            self.read_state = ReadState::PeerPadding { buf: raw, len };
                            return Poll::Pending;
                        }
                    }
                }
                ReadState::Header { buf: mut raw } => match self.poll_read_exact(cx, &mut raw, 5) {
                    Poll::Ready(Ok(_)) => {
                        let header: [u8; 5] = raw[..5].try_into().unwrap();
                        match decode_header(&header) {
                            Ok(len) => {
                                self.client = None;
                                self.read_state = ReadState::Data {
                                    header,
                                    buf: Vec::new(),
                                    len,
                                };
                            }
                            Err(e) => {
                                if let Some(client) = &self.client
                                    && e.to_string().contains("invalid header: ")
                                {
                                    client.expire_if_current(&self.united_key);
                                    return Poll::Ready(Err(Self::io_error(Error::Protocol(
                                        "new handshake needed".into(),
                                    ))));
                                }
                                return Poll::Ready(Err(Self::io_error(e)));
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.read_state = ReadState::Header { buf: raw };
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.read_state = ReadState::Header { buf: raw };
                        return Poll::Pending;
                    }
                },
                ReadState::Data {
                    header,
                    buf: mut raw,
                    len,
                } => match self.poll_read_exact(cx, &mut raw, len) {
                    Poll::Ready(Ok(_)) => {
                        let use_aes = self.use_aes;
                        let need_rekey = self.peer_aead.as_ref().unwrap().nonce == MAX_NONCE;
                        let united_key = need_rekey.then(|| self.united_key.clone());
                        let peer_aead = self.peer_aead.as_mut().unwrap();
                        let rekey = if need_rekey {
                            let mut ctx = Vec::with_capacity(header.len() + raw.len());
                            ctx.extend_from_slice(&header);
                            ctx.extend_from_slice(&raw);
                            Some(AeadConn::new(
                                &ctx,
                                united_key.as_deref().unwrap_or(&[]),
                                use_aes,
                            ))
                        } else {
                            None
                        };
                        let opened = peer_aead.open_in_place(&mut raw, &header);
                        if let Some(new_aead) = rekey {
                            self.peer_aead = Some(new_aead);
                        }
                        match opened {
                            Ok(plain_len) => {
                                raw.truncate(plain_len);
                                // Swap: decrypted buf becomes plain, old
                                // plain capacity reused for next header.
                                std::mem::swap(&mut self.plain, &mut raw);
                                self.plain_offset = 0;
                                self.read_state = ReadState::Header { buf: raw };
                            }
                            Err(e) => return Poll::Ready(Err(Self::io_error(e))),
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.read_state = ReadState::Data {
                            header,
                            buf: raw,
                            len,
                        };
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        self.read_state = ReadState::Data {
                            header,
                            buf: raw,
                            len,
                        };
                        return Poll::Pending;
                    }
                },
            }
        }
    }
}

impl AsyncWrite for CommonConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Go Write blocks until the whole frame is out; here a
        // still-pending previous frame applies backpressure first.
        match self.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let chunk_len = buf.len().min(8192);
        let max = self.aead.nonce == MAX_NONCE;
        self.write_buf.clear();
        self.write_buf.reserve(chunk_len + 21);
        if let Some(pre_write) = self.pre_write.take() {
            self.write_buf.extend_from_slice(&pre_write);
        }
        let frame_start = self.write_buf.len();
        self.write_buf.resize(frame_start + 5, 0);
        encode_header(
            &mut self.write_buf[frame_start..frame_start + 5],
            chunk_len + 16,
        );
        self.write_buf.extend_from_slice(&buf[..chunk_len]);
        let header: [u8; 5] = self.write_buf[frame_start..frame_start + 5]
            .try_into()
            .unwrap();
        let mut write_buf = std::mem::take(&mut self.write_buf);
        self.aead
            .seal_tail(&mut write_buf, frame_start + 5, &header);
        self.write_buf = write_buf;
        if max {
            let frame = self.write_buf[frame_start..].to_vec();
            self.aead = AeadConn::new(&frame, &self.united_key, self.use_aes);
        }
        if self.xor.is_some() {
            let mut write_buf = std::mem::take(&mut self.write_buf);
            self.xor.as_mut().unwrap().write_transform(&mut write_buf);
            self.write_buf = write_buf;
        }
        self.write_offset = 0;
        match self.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
