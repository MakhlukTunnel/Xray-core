//! Nested HMAC hash construction from Xray-core proxy/vmess/aead/kdf.go.
use sha2::{Digest, Sha256};

fn nested_hmac(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, prefix)) = path.split_last() else {
        return Sha256::digest(data).into();
    };
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&nested_hmac(prefix, key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let digest = nested_hmac(prefix, &inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&digest);
    nested_hmac(prefix, &outer)
}

pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut full = Vec::with_capacity(path.len() + 1);
    full.push(b"VMess AEAD KDF".as_slice());
    full.extend_from_slice(path);
    nested_hmac(&full, key)
}
pub fn vmess_kdf_1(key: &[u8], path1: &[u8]) -> [u8; 16] {
    kdf(key, &[path1])[..16].try_into().unwrap()
}
pub fn vmess_kdf_2(key: &[u8], path1: &[u8], path2: &[u8]) -> [u8; 16] {
    kdf(key, &[path1, path2])[..16].try_into().unwrap()
}
