use crate::common::crypto::hash::Sha1;
use crate::common::errors::{Error, Result};
use rand::RngExt;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UUID(pub [u8; 16]);

impl UUID {
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        rand::rng().fill(&mut bytes);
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
        Uuid::from_bytes(self.0).to_string()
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

/// Parse a client id: a real UUID is used as-is, any other
/// non-empty string is a free-form password-like id hashed
/// deterministically (UUIDv5-style, same derivation as Go
/// `uuid.ParseString` for short strings), so client and server
/// derive identical bytes without UUID format validation.
pub fn parse_string(str: &str) -> Result<UUID> {
    if str.is_empty() {
        return Err(Error::Protocol("invalid UUID: empty id".into()));
    }
    if let Ok(uuid) = Uuid::parse_str(str) {
        return Ok(UUID(*uuid.as_bytes()));
    }
    let mut h = Sha1::new();
    h.update([0u8; 16]);
    h.update(str.as_bytes());
    let mut u: [u8; 16] = h.finalize()[..16].try_into().unwrap();
    u[6] = (u[6] & 0x0f) | (5 << 4);
    u[8] = (u[8] & 0x3f) | 0x80;
    Ok(UUID(u))
}

/// `parse_string` as the internal `Uuid` type.
pub fn parse_id(str: &str) -> Result<Uuid> {
    Ok(Uuid::from_bytes(*parse_string(str)?.bytes()))
}

impl fmt::Display for UUID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_string_formatted())
    }
}

impl From<Uuid> for UUID {
    fn from(u: Uuid) -> Self {
        UUID(*u.as_bytes())
    }
}

impl From<UUID> for Uuid {
    fn from(u: UUID) -> Self {
        Uuid::from_bytes(u.0)
    }
}

pub fn new_uuid() -> Uuid {
    Uuid::new_v4()
}

pub fn parse_uuid(s: &str) -> Option<Uuid> {
    Uuid::parse_str(s).ok()
}

/// Direct UUID type replacing the `uuid` crate: v4 (random), v5
/// (SHA-1 namespace), nil, and the crate's parse forms (hyphenated,
/// simple, braced, and urn:).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Uuid([u8; 16]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {}

impl Uuid {
    pub const NAMESPACE_DNS: Uuid = Uuid([
        0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ]);

    pub const fn nil() -> Self {
        Uuid([0; 16])
    }

    pub fn new_v4() -> Self {
        let mut bytes = [0u8; 16];
        rand::rng().fill(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | (4 << 4);
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid(bytes)
    }

    pub fn new_v5(namespace: &Uuid, name: &[u8]) -> Self {
        let mut h = Sha1::new();
        h.update(namespace.0);
        h.update(name);
        let mut bytes: [u8; 16] = h.finalize()[..16].try_into().unwrap();
        bytes[6] = (bytes[6] & 0x0f) | (5 << 4);
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Uuid(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> std::result::Result<Self, ParseError> {
        let bytes: [u8; 16] = bytes
            .try_into()
            .map_err(|_| ParseError(format!("invalid length: {}", bytes.len())))?;
        Ok(Uuid(bytes))
    }

    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub const fn as_u128(&self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    pub const fn is_nil(&self) -> bool {
        self.as_u128() == 0
    }

    pub fn parse_str(input: &str) -> std::result::Result<Self, ParseError> {
        let text = input
            .strip_prefix("urn:uuid:")
            .or_else(|| input.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .unwrap_or(input);
        let bytes = text.as_bytes();
        // Hyphenated groups 8-4-4-4-12, or the 32-digit simple form.
        let hex: Vec<u8> = if bytes.len() == 36 {
            for (i, &b) in bytes.iter().enumerate() {
                if matches!(i, 8 | 13 | 18 | 23) && b != b'-' {
                    return Err(ParseError(format!(
                        "invalid character: expected an optional prefix of `urn:uuid:` followed by [0-9a-fA-F-]{{36}}, found `-` at {i}"
                    )));
                }
            }
            bytes.iter().copied().filter(|&b| b != b'-').collect()
        } else {
            bytes.to_vec()
        };
        if hex.len() != 32 {
            // Report a non-hex character before the length, as the
            // crate scans characters first for short inputs like "zz".
            for (i, &b) in bytes.iter().enumerate() {
                if !b.is_ascii_hexdigit() && b != b'-' {
                    return Err(ParseError(format!(
                        "invalid character: found `{}` at {i}",
                        b as char
                    )));
                }
            }
            return Err(ParseError(format!(
                "invalid length: expected 32 or 36 characters, found {}",
                input.len()
            )));
        }
        let mut out = [0u8; 16];
        for (i, pair) in hex.chunks_exact(2).enumerate() {
            let digit = |b: u8| -> std::result::Result<u8, ParseError> {
                (b as char)
                    .to_digit(16)
                    .map(|d| d as u8)
                    .ok_or_else(|| ParseError(format!("invalid character: found `{}`", b as char)))
            };
            out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Ok(Uuid(out))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl std::str::FromStr for Uuid {
    type Err = ParseError;

    fn from_str(s: &str) -> std::result::Result<Self, ParseError> {
        Uuid::parse_str(s)
    }
}

impl serde::Serialize for Uuid {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Uuid {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Uuid::parse_str(&text).map_err(serde::de::Error::custom)
    }
}
