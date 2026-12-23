use super::{consts::AUTH_ID_SIZE, kdf::vmess_kdf_1};
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use rand::RngCore;
pub const AUTH_TIME_TOLERANCE: u64 = 120;

pub struct AuthIdGenerator {
    cipher: aes::Aes128,
}
impl AuthIdGenerator {
    pub fn new(command_key: &[u8]) -> Self {
        let key = vmess_kdf_1(command_key, b"AES Auth ID Encryption");
        Self {
            cipher: aes::Aes128::new_from_slice(&key).unwrap(),
        }
    }
    pub fn create_auth_id(&self, timestamp: u64) -> [u8; AUTH_ID_SIZE] {
        let mut random = [0; 4];
        rand::thread_rng().fill_bytes(&mut random);
        self.create_with_random(timestamp, random)
    }
    pub fn create_with_random(&self, timestamp: u64, random: [u8; 4]) -> [u8; AUTH_ID_SIZE] {
        let mut id = [0; AUTH_ID_SIZE];
        id[..8].copy_from_slice(&timestamp.to_be_bytes());
        id[8..12].copy_from_slice(&random);
        let crc = crate::common::hex::crc32(&id[..12]);
        id[12..].copy_from_slice(&crc.to_be_bytes());
        self.cipher.encrypt_block((&mut id).into());
        id
    }
    /// Validate timestamp and checksum. Replay admission belongs to the server
    /// validator and is deliberately not implied by this stateless function.
    pub fn matches(&self, auth_id: &[u8], current_ts: u64, window: u64) -> bool {
        let Ok(mut id): Result<[u8; 16], _> = auth_id.try_into() else {
            return false;
        };
        self.cipher.decrypt_block((&mut id).into());
        let timestamp = u64::from_be_bytes(id[..8].try_into().unwrap());
        timestamp <= i64::MAX as u64
            && timestamp.abs_diff(current_ts) <= window
            && crate::common::hex::crc32(&id[..12])
                == u32::from_be_bytes(id[12..].try_into().unwrap())
    }
}
