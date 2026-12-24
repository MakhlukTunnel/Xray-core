//! RFC 4648 base32 without padding (uppercase), replacing
//! `data_encoding::BASE32_NOPAD` for SlowDNS labels.

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_len(len: usize) -> usize {
    (len * 8).div_ceil(5)
}

pub fn encode_mut(input: &[u8], output: &mut [u8]) {
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut pos = 0;
    for &byte in input {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output[pos] = ALPHABET[((buffer >> bits) & 31) as usize];
            pos += 1;
        }
    }
    if bits > 0 {
        output[pos] = ALPHABET[((buffer << (5 - bits)) & 31) as usize];
    }
}

pub fn encode(input: &[u8]) -> String {
    let mut out = vec![0u8; encode_len(input.len())];
    encode_mut(input, &mut out);
    String::from_utf8(out).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid base32")
    }
}

impl std::error::Error for DecodeError {}

pub fn decode(input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for &c in input {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(DecodeError),
        };
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    // Trailing bits must be zero, as in data-encoding's canonical check.
    if bits > 0 && buffer & ((1u32 << bits) - 1) != 0 {
        return Err(DecodeError);
    }
    // Reject lengths that cannot occur in unpadded base32.
    if matches!(input.len() % 8, 1 | 3 | 6) {
        return Err(DecodeError);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc4648_vectors() {
        for (raw, enc) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(super::encode(raw.as_bytes()), enc);
            assert_eq!(super::decode(enc.as_bytes()).unwrap(), raw.as_bytes());
        }
        assert!(super::decode(b"MY======").is_err());
        assert!(super::decode(b"M").is_err());
        assert!(super::decode(b"MZXW6YQ=").is_err());
    }
}
