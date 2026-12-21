use crate::common::errors::{Error, Result};
use rand::Rng;
use sha1::{Digest, Sha1};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UUID(pub [u8; 16]);

impl UUID {
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | (4 << 4);
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        UUID(bytes)
    }
    pub fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
    pub fn to_bytes(&self) -> [u8; 16] {
        self.0
    }
    pub fn equals(&self, another: Option<&UUID>) -> bool {
        match another {
            Some(a) => self.0 == a.0,
            None => false,
        }
    }
    pub fn to_string_formatted(&self) -> String {
        uuid::Uuid::from_bytes(self.0).to_string()
    }
}

pub fn parse_bytes(b: &[u8]) -> Result<UUID> {
    if b.len() != 16 {
        return Err(Error::Protocol(
            "invalid UUID: slice must be 16 bytes".into(),
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(b);
    Ok(UUID(out))
}

pub fn parse_string(str: &str) -> Result<UUID> {
    let text = str.as_bytes();
    if !(32..=36).contains(&text.len()) {
        if text.is_empty() || text.len() > 30 {
            return Err(Error::Protocol(format!("invalid UUID: {}", str)));
        }
        let mut h = Sha1::new();
        h.update([0u8; 16]);
        h.update(text);
        let mut u: [u8; 16] = h.finalize()[..16].try_into().unwrap();
        u[6] = (u[6] & 0x0f) | (5 << 4);
        u[8] = (u[8] & 0x3f) | 0x80;
        return Ok(UUID(u));
    }
    let cleaned: String = str.chars().filter(|&c| c != '-').collect();
    if cleaned.len() != 32 {
        return Err(Error::Protocol(format!("invalid UUID: {}", str)));
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16)
            .map_err(|e| Error::Protocol(format!("invalid UUID hex: {}", e)))?;
    }
    Ok(UUID(out))
}

impl fmt::Display for UUID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_string_formatted())
    }
}

impl From<uuid::Uuid> for UUID {
    fn from(u: uuid::Uuid) -> Self {
        UUID(*u.as_bytes())
    }
}

impl From<UUID> for uuid::Uuid {
    fn from(u: UUID) -> Self {
        uuid::Uuid::from_bytes(u.0)
    }
}

pub fn new_uuid() -> uuid::Uuid {
    uuid::Uuid::new_v4()
}

pub fn parse_uuid(s: &str) -> Option<uuid::Uuid> {
    uuid::Uuid::parse_str(s).ok()
}
