use crate::common::crypto::md5::{Digest, Md5};
use crate::common::errors::Result;

pub const AUTH_TIME_TOLERANCE: u64 = 120;

pub fn authenticate(b: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &byte in b {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

pub fn generate_chacha20poly1305_key(b: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut hasher = Md5::new();
    hasher.update(b);
    let t1 = hasher.finalize();
    key[0..16].copy_from_slice(&t1);
    let mut hasher2 = Md5::new();
    hasher2.update(&key[0..16]);
    let t2 = hasher2.finalize();
    key[16..32].copy_from_slice(&t2);
    key
}

pub struct ShakeSizeParser {
    reader: crate::common::crypto::hash::Shake128,
}
impl ShakeSizeParser {
    pub fn new(nonce: &[u8]) -> Self {
        let mut shake = crate::common::crypto::hash::Shake128::new();
        shake.update(nonce);
        Self { reader: shake }
    }
    fn next_mask(&mut self) -> u16 {
        let mut bytes = [0; 2];
        self.reader.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }
    pub fn size_bytes(&self) -> usize {
        2
    }
    pub fn encode(&mut self, size: u16) -> [u8; 2] {
        let mask = self.next_mask();
        let val = size ^ mask;
        val.to_be_bytes()
    }
    pub fn decode(&mut self, b: &[u8; 2]) -> Result<u16> {
        let mask = self.next_mask();
        let val = u16::from_be_bytes(*b);
        Ok(val ^ mask)
    }
    pub fn next_padding_len(&mut self) -> u16 {
        self.next_mask() % 64
    }
    pub fn max_padding_len(&self) -> u16 {
        64
    }
}

pub struct NoOpAuthenticator;

impl NoOpAuthenticator {
    pub fn seal<'a>(&self, plaintext: &'a [u8]) -> &'a [u8] {
        plaintext
    }
    pub fn open<'a>(&self, ciphertext: &'a [u8]) -> Result<&'a [u8]> {
        Ok(ciphertext)
    }
}
