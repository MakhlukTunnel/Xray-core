use crate::common::crypto::hash;
use crate::common::errors::Result;

pub struct Authentication;

impl Authentication {
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        Ok(hash::hmac_sha256(key, data))
    }
    pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8]) -> bool {
        let actual = hash::hmac_sha256(key, data);
        actual.len() == expected.len()
            && actual
                .iter()
                .zip(expected)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}
