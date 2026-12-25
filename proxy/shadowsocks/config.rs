//! Account and cipher configuration from Xray-core `proxy/shadowsocks/config.go`.
use crate::common::crypto::hash::hkdf_sha1;
use crate::common::crypto::md5::{Digest, Md5};
use crate::common::errors::{Error, Result};
#[allow(deprecated)]
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, Nonce as AesNonce,
    aead::{Aead, KeyInit},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
const TAG: usize = 16;
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub enum CipherType {
    Unknown,
    #[default]
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl CipherType {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Some(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => {
                Some(Self::ChaCha20Poly1305)
            }
            "xchacha20-poly1305" | "xchacha20-ietf-poly1305" | "aead_xchacha20_poly1305" => {
                Some(Self::XChaCha20Poly1305)
            }
            _ => None,
        }
    }
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
            Self::Unknown => 0,
        }
    }
    pub(crate) fn nonce_len(self) -> usize {
        if self == Self::XChaCha20Poly1305 {
            24
        } else {
            12
        }
    }
}

#[derive(Clone)]
pub struct Account {
    pub cipher: CipherType,
    pub password: String,
    key: Vec<u8>,
}
impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}
impl Account {
    pub fn new(cipher: CipherType, password: impl Into<String>) -> Result<Self> {
        let password = password.into();
        if cipher.key_len() == 0 {
            return Err(Error::Config("unknown Shadowsocks cipher".into()));
        }
        if password.is_empty() {
            return Err(Error::Config(
                "Shadowsocks password is not specified".into(),
            ));
        }
        let key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        Ok(Self {
            cipher,
            password,
            key,
        })
    }
    pub fn key_len(&self) -> usize {
        self.key.len()
    }
    pub fn subkey(&self, salt: &[u8]) -> Result<Vec<u8>> {
        derive_subkey_vec(&self.key, salt, self.key.len())
    }
    pub fn matches_tcp_probe(&self, probe: &[u8]) -> bool {
        let salt_len = self.key_len();
        if probe.len() < salt_len + 2 + TAG {
            return false;
        }
        let Ok(key) = self.subkey(&probe[..salt_len]) else {
            return false;
        };
        self.open(
            &key,
            &[0u8; 24][..self.cipher.nonce_len()],
            &probe[salt_len..salt_len + 2 + TAG],
        )
        .is_ok()
    }
    pub(crate) fn open(&self, key: &[u8], nonce: &[u8], cipher: &[u8]) -> Result<Vec<u8>> {
        let decrypted = match self.cipher {
            CipherType::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(crypto_error)?
                .decrypt(
                    &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    cipher,
                ),
            CipherType::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(crypto_error)?
                .decrypt(
                    &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    cipher,
                ),
            CipherType::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(&ChaChaKey::try_from(key).expect("32-byte key"))
                    .decrypt(
                        &ChaChaNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                        cipher,
                    )
                    .map_err(|_| aes_gcm::aead::Error)
            }
            CipherType::XChaCha20Poly1305 => {
                XChaCha20Poly1305::new(&ChaChaKey::try_from(key).expect("32-byte key"))
                    .decrypt(&XNonce::try_from(nonce).expect("24-byte nonce"), cipher)
                    .map_err(|_| aes_gcm::aead::Error)
            }
            CipherType::Unknown => {
                return Err(Error::Config("unknown Shadowsocks cipher".into()));
            }
        };
        decrypted.map_err(|error| Error::AuthFailed(error.to_string()))
    }
}
/// Keyed cipher cached for a stream's lifetime: no rekey (key
/// schedule) per chunk, in-place seal/open on reused buffers.
pub(crate) enum CachedCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
    XChaCha(Box<XChaCha20Poly1305>),
}

impl Account {
    pub(crate) fn cached_cipher(&self, key: &[u8]) -> Result<CachedCipher> {
        Ok(match self.cipher {
            CipherType::Aes128Gcm => CachedCipher::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key).map_err(crypto_error)?,
            )),
            CipherType::Aes256Gcm => CachedCipher::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key).map_err(crypto_error)?,
            )),
            CipherType::ChaCha20Poly1305 => CachedCipher::ChaCha(Box::new(ChaCha20Poly1305::new(
                &ChaChaKey::try_from(key).expect("32-byte key"),
            ))),
            CipherType::XChaCha20Poly1305 => CachedCipher::XChaCha(Box::new(
                XChaCha20Poly1305::new(&ChaChaKey::try_from(key).expect("32-byte key")),
            )),
            CipherType::Unknown => {
                return Err(Error::Config("unknown Shadowsocks cipher".into()));
            }
        })
    }
}

#[allow(deprecated)]
impl CachedCipher {
    /// Seal `buf[start..]` in place, appending the tag.
    pub(crate) fn seal_tail(&self, nonce: &[u8], buf: &mut Vec<u8>, start: usize) -> Result<()> {
        let tag: [u8; TAG] = match self {
            Self::Aes128(c) => c
                .encrypt_in_place_detached(
                    &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(crypto_error)?
                .into(),
            Self::Aes256(c) => c
                .encrypt_in_place_detached(
                    &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(crypto_error)?
                .into(),
            Self::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.encrypt_in_place_detached(
                    &ChaChaNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(|e| crypto_error(e.to_string()))?
                .into()
            }
            Self::XChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.encrypt_in_place_detached(
                    &XNonce::try_from(nonce).expect("24-byte nonce"),
                    b"",
                    &mut buf[start..],
                )
                .map_err(|e| crypto_error(e.to_string()))?
                .into()
            }
        };
        buf.extend_from_slice(&tag);
        Ok(())
    }
    /// Open ciphertext+tag in place; returns plaintext length.
    pub(crate) fn open_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<usize> {
        if buf.len() < TAG {
            return Err(Error::AuthFailed("ciphertext too short".into()));
        }
        let (cipher, tag) = buf.split_at_mut(buf.len() - TAG);
        let result = match self {
            Self::Aes128(c) => c.decrypt_in_place_detached(
                &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                b"",
                cipher,
                aes_gcm::Tag::from_slice(tag),
            ),
            Self::Aes256(c) => c.decrypt_in_place_detached(
                &AesNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                b"",
                cipher,
                aes_gcm::Tag::from_slice(tag),
            ),
            Self::ChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.decrypt_in_place_detached(
                    &ChaChaNonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                    b"",
                    cipher,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| aes_gcm::aead::Error)
            }
            Self::XChaCha(c) => {
                use chacha20poly1305::aead::AeadInPlace as _;
                c.decrypt_in_place_detached(
                    &XNonce::try_from(nonce).expect("24-byte nonce"),
                    b"",
                    cipher,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| aes_gcm::aead::Error)
            }
        };
        result.map_err(|error| Error::AuthFailed(error.to_string()))?;
        Ok(cipher.len())
    }
}

fn crypto_error(error: impl std::fmt::Display) -> Error {
    Error::Crypto(error.to_string())
}

/// Shadowsocks EVP_BytesToKey (MD5) password expansion used by Xray-core.
pub fn evp_bytes_to_key(password: &[u8], length: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(length);
    let mut previous = Vec::new();
    while key.len() < length {
        let mut digest = Md5::new();
        digest.update(&previous);
        digest.update(password);
        previous = digest.finalize().to_vec();
        key.extend_from_slice(&previous);
    }
    key.truncate(length);
    key
}

pub fn derive_subkey(key: &[u8], salt: &[u8], output: &mut [u8]) -> Result<()> {
    hkdf_sha1(Some(salt), key, b"ss-subkey", output)
        .map_err(|error| Error::Crypto(format!("HKDF subkey derivation failed: {error}")))?;
    Ok(())
}
fn derive_subkey_vec(key: &[u8], salt: &[u8], length: usize) -> Result<Vec<u8>> {
    let mut result = vec![0; length];
    derive_subkey(key, salt, &mut result)?;
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksConfig {
    pub cipher: CipherType,
    pub password: String,
    #[serde(default)]
    pub udp_enabled: bool,
}

impl Default for ShadowsocksConfig {
    fn default() -> Self {
        Self {
            cipher: CipherType::Aes128Gcm,
            password: String::new(),
            udp_enabled: true,
        }
    }
}

impl CipherType {
    pub fn to_proto(self) -> super::config_pb::CipherType {
        use super::config_pb::CipherType as Pb;
        match self {
            Self::Unknown => Pb::Unknown,
            Self::Aes128Gcm => Pb::Aes128Gcm,
            Self::Aes256Gcm => Pb::Aes256Gcm,
            Self::ChaCha20Poly1305 => Pb::Chacha20Poly1305,
            Self::XChaCha20Poly1305 => Pb::Xchacha20Poly1305,
        }
    }
    pub fn from_proto(value: i32) -> Result<Self> {
        match value {
            5 => Ok(Self::Aes128Gcm),
            6 => Ok(Self::Aes256Gcm),
            7 => Ok(Self::ChaCha20Poly1305),
            8 => Ok(Self::XChaCha20Poly1305),
            _ => Err(Error::Config("Unsupported cipher.".into())),
        }
    }
    pub fn method(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-ietf-poly1305",
        }
    }
}
impl Account {
    pub fn from_protobuf(config: super::config_pb::Account) -> Result<Self> {
        let cipher = CipherType::from_proto(config.cipher_type)?;
        // Account.AsAccount accepts empty passwords; the JSON builder rejects them.
        let key = evp_bytes_to_key(config.password.as_bytes(), cipher.key_len());
        Ok(Self {
            cipher,
            password: config.password,
            key,
        })
    }
    pub fn to_protobuf(&self) -> super::config_pb::Account {
        super::config_pb::Account {
            password: self.password.clone(),
            cipher_type: self.cipher.to_proto() as i32,
            iv_check: false,
        }
    }
}
