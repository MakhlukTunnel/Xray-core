use crate::common::errors::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};

pub struct VmessAeadEncryptor {
    cipher: Aes128Gcm,
}

impl VmessAeadEncryptor {
    pub fn new(key: &[u8; 16]) -> Self {
        let cipher = Aes128Gcm::new_from_slice(key).unwrap();
        Self { cipher }
    }
    pub fn seal(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        let n = Nonce::try_from(nonce.as_slice()).expect("12-byte nonce");
        self.cipher
            .encrypt(&n, plaintext)
            .map_err(|e| Error::Crypto(e.to_string()))
    }
    pub fn open(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let n = Nonce::try_from(nonce.as_slice()).expect("12-byte nonce");
        self.cipher
            .decrypt(&n, ciphertext)
            .map_err(|e| Error::Crypto(e.to_string()))
    }
}

/// VMess command key from common/protocol/id.go (not the UUID itself).
pub fn command_key(id: &crate::common::uuid::Uuid) -> [u8; 16] {
    use crate::common::crypto::md5::Digest;
    let mut hash = crate::common::crypto::md5::Md5::new();
    hash.update(id.as_bytes());
    hash.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    hash.finalize()
}
fn header_cipher(
    key: &[u8; 16],
    salt: &[u8],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
) -> Aes128Gcm {
    let derived = super::kdf::kdf(key, &[salt, auth_id, connection_nonce]);
    Aes128Gcm::new_from_slice(&derived[..16]).unwrap()
}
fn header_nonce(
    key: &[u8; 16],
    salt: &[u8],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
) -> [u8; 12] {
    super::kdf::kdf(key, &[salt, auth_id, connection_nonce])[..12]
        .try_into()
        .unwrap()
}
/// Seal only the AEAD envelope. Header field parsing/body records remain the
/// encoding session's responsibility, as in Xray-core aead/encrypt.go.
pub fn seal_header(key: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>> {
    use rand::Rng;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Error::Protocol(e.to_string()))?
        .as_secs();
    let auth_id = super::authid::AuthIdGenerator::new(key).create_auth_id(now);
    let mut connection_nonce = [0; 8];
    rand::rng().fill_bytes(&mut connection_nonce);
    seal_header_with_nonce(key, &auth_id, &connection_nonce, payload)
}
pub fn seal_header_with_nonce(
    key: &[u8; 16],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    let length = u16::try_from(payload.len())
        .map_err(|_| Error::Protocol("VMess header exceeds 65535 bytes".into()))?
        .to_be_bytes();
    let mut output = auth_id.to_vec();
    for (index, (key_salt, iv_salt, plain)) in [
        (
            b"VMess Header AEAD Key_Length".as_slice(),
            b"VMess Header AEAD Nonce_Length".as_slice(),
            length.as_slice(),
        ),
        (
            b"VMess Header AEAD Key".as_slice(),
            b"VMess Header AEAD Nonce".as_slice(),
            payload,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let cipher = header_cipher(key, key_salt, auth_id, connection_nonce);
        let nonce = header_nonce(key, iv_salt, auth_id, connection_nonce);
        let encrypted = cipher
            .encrypt(
                &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                Payload {
                    msg: plain,
                    aad: auth_id,
                },
            )
            .map_err(|_| Error::Crypto("VMess header encryption failed".into()))?;
        output.extend_from_slice(&encrypted);
        if index == 0 {
            output.extend_from_slice(connection_nonce);
        }
    }
    Ok(output)
}
/// Caller must validate AuthID time/checksum/replay before admitting the header.
/// This mirrors OpenVMessAEADHeader, which receives an already matched AuthID.
pub async fn open_header<R: tokio::io::AsyncRead + Unpin>(
    key: &[u8; 16],
    auth_id: &[u8; 16],
    reader: &mut R,
) -> Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    use tokio::io::AsyncReadExt;
    let mut encrypted_length = [0; 18];
    let mut connection_nonce = [0; 8];
    reader.read_exact(&mut encrypted_length).await?;
    reader.read_exact(&mut connection_nonce).await?;
    let open = |key_salt: &[u8], iv_salt: &[u8], encrypted: &[u8]| {
        let cipher = header_cipher(key, key_salt, auth_id, &connection_nonce);
        let nonce = header_nonce(key, iv_salt, auth_id, &connection_nonce);
        cipher
            .decrypt(
                &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
                Payload {
                    msg: encrypted,
                    aad: auth_id,
                },
            )
            .map_err(|_| Error::Crypto("VMess header authentication failed".into()))
    };
    let plain = open(
        b"VMess Header AEAD Key_Length",
        b"VMess Header AEAD Nonce_Length",
        &encrypted_length,
    )?;
    let length = u16::from_be_bytes(
        plain
            .try_into()
            .map_err(|_| Error::Protocol("VMess header length invalid".into()))?,
    ) as usize;
    let mut payload = vec![0; length + 16];
    reader.read_exact(&mut payload).await?;
    open(
        b"VMess Header AEAD Key",
        b"VMess Header AEAD Nonce",
        &payload,
    )
}
