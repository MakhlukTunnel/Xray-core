//! Direct base64 codec replacing the `base64` crate: the standard and
//! URL-safe alphabets, padded and unpadded, with the crate's decode
//! strictness (canonical padding, no whitespace, trailing bits in the
//! final symbol rejected unless explicitly allowed).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    InvalidByte(usize, u8),
    InvalidLength(usize),
    InvalidLastSymbol(usize, u8),
    InvalidPadding,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::InvalidByte(index, byte) => {
                write!(f, "Invalid symbol {byte}, offset {index}.")
            }
            DecodeError::InvalidLength(len) => write!(f, "Invalid input length: {len}"),
            DecodeError::InvalidLastSymbol(index, byte) => write!(
                f,
                "Invalid last symbol 0x{byte:02x} ('{}') at offset {index}.",
                *byte as char
            ),
            DecodeError::InvalidPadding => write!(f, "Invalid padding"),
        }
    }
}

impl std::error::Error for DecodeError {}

pub mod alphabet {
    #[derive(Debug)]
    pub struct Alphabet(pub(super) [u8; 64]);

    pub const STANDARD: Alphabet =
        Alphabet(*b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    pub const URL_SAFE: Alphabet =
        Alphabet(*b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
}

pub mod engine {
    use super::alphabet::Alphabet;

    #[derive(Debug, Clone, Copy)]
    pub struct GeneralPurposeConfig {
        pub(super) padding: bool,
        pub(super) allow_trailing_bits: bool,
    }

    impl GeneralPurposeConfig {
        pub const fn with_decode_allow_trailing_bits(mut self, allow: bool) -> Self {
            self.allow_trailing_bits = allow;
            self
        }
    }

    #[derive(Debug)]
    pub struct GeneralPurpose {
        pub(super) alphabet: &'static Alphabet,
        pub(super) config: GeneralPurposeConfig,
    }

    impl GeneralPurpose {
        pub const fn new(alphabet: &'static Alphabet, config: GeneralPurposeConfig) -> Self {
            Self { alphabet, config }
        }
    }

    pub mod general_purpose {
        use super::{GeneralPurpose, GeneralPurposeConfig};
        use crate::common::base64::codec::alphabet;

        pub const PAD: GeneralPurposeConfig = GeneralPurposeConfig {
            padding: true,
            allow_trailing_bits: false,
        };
        pub const NO_PAD: GeneralPurposeConfig = GeneralPurposeConfig {
            padding: false,
            allow_trailing_bits: false,
        };

        pub const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, PAD);
        pub const STANDARD_NO_PAD: GeneralPurpose =
            GeneralPurpose::new(&alphabet::STANDARD, NO_PAD);
        pub const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, PAD);
        pub const URL_SAFE_NO_PAD: GeneralPurpose =
            GeneralPurpose::new(&alphabet::URL_SAFE, NO_PAD);
    }
}

pub trait Engine {
    fn encode(&self, input: impl AsRef<[u8]>) -> String;
    fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError>;
}

impl Engine for engine::GeneralPurpose {
    fn encode(&self, input: impl AsRef<[u8]>) -> String {
        let input = input.as_ref();
        let table = &self.alphabet.0;
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
            out.push(table[(n >> 18) as usize & 63] as char);
            out.push(table[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(table[(n >> 6) as usize & 63] as char);
            } else if self.config.padding {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(table[n as usize & 63] as char);
            } else if self.config.padding {
                out.push('=');
            }
        }
        out
    }

    fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        let input = input.as_ref();
        let table = &self.alphabet.0;
        let value = |byte: u8| table.iter().position(|&c| c == byte).map(|i| i as u8);

        // Split off canonical padding; '=' anywhere else is an invalid
        // symbol at its own offset, as in the crate. Junk after padding
        // is reported at the junk byte, data after padding at the '='.
        let mut data = input;
        if let Some(first_pad) = input.iter().position(|&b| b == b'=') {
            let tail = &input[first_pad..];
            if tail.iter().any(|&b| b != b'=') {
                if tail.iter().any(|&b| value(b).is_some()) {
                    return Err(DecodeError::InvalidByte(first_pad, b'='));
                }
                let junk = tail.iter().position(|&b| b != b'=').unwrap();
                return Err(DecodeError::InvalidByte(first_pad + junk, tail[junk]));
            }
            let pad = tail.len();
            if !self.config.padding {
                if first_pad % 4 < 2 {
                    return Err(DecodeError::InvalidByte(first_pad, b'='));
                }
                for (i, &byte) in input[..first_pad].iter().enumerate() {
                    if value(byte).is_none() {
                        return Err(DecodeError::InvalidByte(i, byte));
                    }
                }
                return Err(DecodeError::InvalidPadding);
            }
            if input.len() % 4 != 0 || pad > 2 {
                if first_pad % 4 < 2 {
                    return Err(DecodeError::InvalidByte(first_pad, b'='));
                }
                return Err(DecodeError::InvalidPadding);
            }
            data = &input[..first_pad];
        } else if self.config.padding && input.len() % 4 != 0 {
            // Missing padding: still report an invalid symbol first
            // if one is present, matching the crate's scan order.
            for (i, &byte) in input.iter().enumerate() {
                if value(byte).is_none() {
                    return Err(DecodeError::InvalidByte(i, byte));
                }
            }
            return Err(DecodeError::InvalidPadding);
        }
        if data.len() % 4 == 1 {
            return Err(DecodeError::InvalidLength(input.len()));
        }

        let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
        let mut chunks = data.chunks_exact(4);
        for (ci, chunk) in (&mut chunks).enumerate() {
            let mut n = 0u32;
            for (i, &byte) in chunk.iter().enumerate() {
                let v = value(byte).ok_or(DecodeError::InvalidByte(ci * 4 + i, byte))?;
                n = n << 6 | u32::from(v);
            }
            out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let base = data.len() - rem.len();
            let mut vals = [0u8; 3];
            for (i, &byte) in rem.iter().enumerate() {
                vals[i] = value(byte).ok_or(DecodeError::InvalidByte(base + i, byte))?;
            }
            // Unused low bits of the final symbol must be zero unless
            // the engine allows trailing bits (Go's RawURLEncoding
            // early-data path in the WebSocket handshake).
            let unused = if rem.len() == 2 { 4 } else { 2 };
            if !self.config.allow_trailing_bits && vals[rem.len() - 1] & ((1u8 << unused) - 1) != 0
            {
                return Err(DecodeError::InvalidLastSymbol(
                    base + rem.len() - 1,
                    rem[rem.len() - 1],
                ));
            }
            out.push((vals[0] << 2) | (vals[1] >> 4));
            if rem.len() == 3 {
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    use super::*;

    #[test]
    fn roundtrip_and_strictness() {
        for len in 0..64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            assert_eq!(STANDARD.decode(STANDARD.encode(&data)).unwrap(), data);
            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(URL_SAFE_NO_PAD.encode(&data))
                    .unwrap(),
                data
            );
            assert_eq!(
                STANDARD_NO_PAD
                    .decode(STANDARD_NO_PAD.encode(&data))
                    .unwrap(),
                data
            );
        }
        assert_eq!(STANDARD.encode(b"f"), "Zg==");
        assert_eq!(STANDARD.encode(b"fo"), "Zm8=");
        assert_eq!(STANDARD.encode(b"foo"), "Zm9v");
        assert!(STANDARD.decode("Zg").is_err());
        assert!(STANDARD.decode("Zh==").is_err());
        assert!(STANDARD.decode("Zg==\n").is_err());
        assert!(STANDARD.decode("-w==").is_err());
        assert!(URL_SAFE_NO_PAD.decode("Zg==").is_err());
        assert!(URL_SAFE_NO_PAD.decode("Zh").is_err());
        assert!(URL_SAFE_NO_PAD.decode("Z").is_err());
        assert_eq!(URL_SAFE_NO_PAD.decode("-_8").unwrap(), [0xfb, 0xff]);
    }
}
