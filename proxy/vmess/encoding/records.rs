//! VMess body records (Xray's chunk masking, global padding and AEAD).
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::Rng;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};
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
    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> std::io::Result<Vec<u8>> {
        let n = Nonce::try_from(nonce.as_slice()).expect("12-byte nonce");
        match self {
            Self::Aes(c) => c
                .encrypt(&n, plain)
                .map_err(|_| invalid("VMess body encryption failed")),
            Self::ChaCha(c) => c
                .encrypt(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    plain,
                )
                .map_err(|_| invalid("VMess body encryption failed")),
        }
    }
    fn open(&self, nonce: &[u8; 12], cipher: &[u8]) -> std::io::Result<Vec<u8>> {
        let n = Nonce::try_from(nonce.as_slice()).expect("12-byte nonce");
        match self {
            Self::Aes(c) => c
                .decrypt(&n, cipher)
                .map_err(|_| invalid("VMess body authentication failed")),
            Self::ChaCha(c) => c
                .decrypt(
                    &ChaChaNonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                    cipher,
                )
                .map_err(|_| invalid("VMess body authentication failed")),
        }
    }
}

pub(crate) struct Records {
    body: AeadCipher,
    iv: [u8; 12],
    counter: u16,
    mask: Option<Shake128Reader>,
    padding: bool,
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
            let mut shake = Shake128::default();
            shake.update(iv);
            Some(shake.finalize_xof())
        } else {
            None
        };
        Ok(Self {
            body,
            iv: nonce,
            counter: 0,
            mask,
            padding: option & 0x08 != 0,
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
        let nonce = self.next_nonce()?;
        let encrypted = self.body.seal(&nonce, plain)?;
        let size = encrypted.len() + padding_len;
        if size > u16::MAX as usize {
            return Err(invalid("VMess body record too large"));
        }
        let encoded_size = (size as u16)
            ^ if self.mask.is_some() {
                self.next_mask()
            } else {
                0
            };
        writer.write_all(&encoded_size.to_be_bytes()).await?;
        writer.write_all(&encrypted).await?;
        if padding_len != 0 {
            let mut padding = vec![0u8; padding_len];
            rand::rng().fill_bytes(&mut padding);
            writer.write_all(&padding).await?;
        }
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
        let mut encrypted = vec![0u8; size];
        reader.read_exact(&mut encrypted).await?;
        let ciphertext_len = size - padding_len;
        let nonce = self.next_nonce()?;
        let plain = self.body.open(&nonce, &encrypted[..ciphertext_len])?;
        if plain.is_empty() {
            Ok(None)
        } else {
            Ok(Some(plain))
        }
    }
}
fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}
