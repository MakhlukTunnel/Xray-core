//! VMess body records (Xray's chunk masking, global padding and AEAD).
use crate::common::crypto::hash::Shake128;
#[allow(deprecated)]
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_PAYLOAD: usize = 8192 - 2 - 16 - 63;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Cipher {
    Aes128Gcm,
    ChaCha20Poly1305,
}
impl Cipher {
    pub(crate) fn from_wire(value: u8) -> std::io::Result<Self> {
        match value & 0x0f {
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            _ => Err(invalid("unsupported VMess body security")),
        }
    }
}

enum AeadCipher {
    Aes(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}
#[allow(deprecated)]
impl AeadCipher {
    fn new(cipher: Cipher, key: &[u8; 16]) -> Self {
        match cipher {
            Cipher::Aes128Gcm => Self::Aes(Aes128Gcm::new_from_slice(key).unwrap()),
            Cipher::ChaCha20Poly1305 => {
                use crate::common::crypto::md5::{Digest, Md5};
                let first = Md5::digest(key);
                let second = Md5::digest(first);
                let mut derived = [0u8; 32];
                derived[..16].copy_from_slice(&first);
                derived[16..].copy_from_slice(&second);
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(&derived).unwrap())
            }
        }
    }
    /// Seal `buf[start..]` in place, appending the 16-byte tag.
    fn seal_tail(&self, nonce: &[u8; 12], buf: &mut Vec<u8>, start: usize) -> std::io::Result<()> {
        let tag = match self {
            Self::Aes(c) => c
                .encrypt_in_place_detached(
                    &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(|_| invalid("VMess body encryption failed"))?,
            Self::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.encrypt_in_place_detached(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(|_| invalid("VMess body encryption failed"))?
            }
        };
        buf.extend_from_slice(&tag);
        Ok(())
    }
    /// Open `buf[..len]` (ciphertext+tag) in place; returns plain len.
    fn open_in_place(&self, nonce: &[u8; 12], buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.len() < 16 {
            return Err(invalid("VMess body authentication failed"));
        }
        let (cipher, tag) = buf.split_at_mut(buf.len() - 16);
        match self {
            Self::Aes(c) => c
                .decrypt_in_place_detached(
                    &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    b"",
                    cipher,
                    aes_gcm::Tag::from_slice(tag),
                )
                .map_err(|_| invalid("VMess body authentication failed"))?,
            Self::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.decrypt_in_place_detached(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    b"",
                    cipher,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| invalid("VMess body authentication failed"))?
            }
        }
        Ok(cipher.len())
    }
}

pub(crate) struct Records {
    body: AeadCipher,
    iv: [u8; 12],
    counter: u16,
    mask: Option<Shake128>,
    padding: bool,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
}
impl Records {
    pub(crate) fn new(
        key: &[u8; 16],
        iv: &[u8; 16],
        security: u8,
        option: u8,
    ) -> std::io::Result<Self> {
        let cipher = Cipher::from_wire(security)?;
        let body = AeadCipher::new(cipher, key);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv[..12]);
        let mask = if option & 0x04 != 0 {
            let mut shake = Shake128::new();
            shake.update(iv);
            Some(shake)
        } else {
            None
        };
        Ok(Self {
            body,
            iv: nonce,
            counter: 0,
            mask,
            padding: option & 0x08 != 0,
            write_buf: Vec::new(),
            read_buf: Vec::new(),
        })
    }
    fn next_mask(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        if let Some(m) = self.mask.as_mut() {
            m.read(&mut bytes)
        }
        u16::from_be_bytes(bytes)
    }
    fn next_nonce(&mut self) -> std::io::Result<[u8; 12]> {
        if self.counter == u16::MAX {
            return Err(invalid("VMess body nonce counter exhausted"));
        }
        let n = self.counter;
        self.counter += 1;
        self.iv[..2].copy_from_slice(&n.to_be_bytes());
        Ok(self.iv)
    }
    pub(crate) async fn write_all<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        data: &[u8],
    ) -> std::io::Result<()> {
        for chunk in data.chunks(MAX_PAYLOAD) {
            self.write_record(writer, chunk).await?;
        }
        Ok(())
    }
    pub(crate) async fn write_termination<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> std::io::Result<()> {
        self.write_record(writer, &[]).await
    }
    async fn write_record<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plain: &[u8],
    ) -> std::io::Result<()> {
        let padding_len = if self.padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let size = plain.len() + 16 + padding_len;
        if size > u16::MAX as usize {
            return Err(invalid("VMess body record too large"));
        }
        let encoded_size = (size as u16)
            ^ if self.mask.is_some() {
                self.next_mask()
            } else {
                0
            };
        let nonce = self.next_nonce()?;
        // One reused buffer, one write: len + ciphertext + padding.
        self.write_buf.clear();
        self.write_buf.reserve(2 + size);
        self.write_buf
            .extend_from_slice(&encoded_size.to_be_bytes());
        self.write_buf.extend_from_slice(plain);
        self.body.seal_tail(&nonce, &mut self.write_buf, 2)?;
        if padding_len != 0 {
            let start = self.write_buf.len();
            self.write_buf.resize(start + padding_len, 0);
            rand::rng().fill_bytes(&mut self.write_buf[start..]);
        }
        writer.write_all(&self.write_buf).await?;
        Ok(())
    }
    pub(crate) async fn read_record<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let mut length = [0u8; 2];
        match reader.read_exact(&mut length).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let padding_len = if self.padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let size = (u16::from_be_bytes(length)
            ^ if self.mask.is_some() {
                self.next_mask()
            } else {
                0
            }) as usize;
        if size < 16 + padding_len {
            return Err(invalid("invalid VMess body record length"));
        }
        self.read_buf.clear();
        self.read_buf.resize(size, 0);
        reader.read_exact(&mut self.read_buf).await?;
        let ciphertext_len = size - padding_len;
        let nonce = self.next_nonce()?;
        let plain_len = self
            .body
            .open_in_place(&nonce, &mut self.read_buf[..ciphertext_len])?;
        if plain_len == 0 {
            Ok(None)
        } else {
            // Hand the decrypted buffer to the caller; the next record
            // reuses whatever capacity the caller drops back via a
            // fresh Vec only when this one is taken. Swap keeps the
            // read_buf slot reusable after termination records.
            let mut plain = std::mem::take(&mut self.read_buf);
            plain.truncate(plain_len);
            Ok(Some(plain))
        }
    }
}
fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}
