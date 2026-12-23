// Copyright 2009 The Go Authors.
// Go base64 quantum-decoding behavior is ported under BSD-3-Clause; see LICENSE-GO.

use super::{GZIP_PREFIX, PREFIX};
use crate::common::errors::{Error, Result};

fn invalid_base64(offset: usize) -> Error {
    Error::Message(format!(
        "common/base64: failed to decode base64 > illegal base64 data at input byte {offset}"
    ))
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard padded base64, ignoring only CR/LF and permitting unused pad bits.
/// Error offsets follow Go's encoding/base64 quantum decoder (BSD-3-Clause;
/// see LICENSE-GO). Decode discards partial output on any error, as Xray does.
pub fn decode(value: &[u8]) -> Result<Vec<u8>> {
    let (value, gzip) = if let Some(value) = value.strip_prefix(GZIP_PREFIX.as_bytes()) {
        (value, true)
    } else {
        (
            value.strip_prefix(PREFIX.as_bytes()).unwrap_or(value),
            false,
        )
    };
    let mut output = Vec::with_capacity(value.len() / 4 * 3);
    let mut index = 0;
    loop {
        let mut quantum = [0u8; 4];
        let mut count = 0;
        let mut padded = false;
        while count < 4 {
            let Some(&byte) = value.get(index) else {
                if count == 0 {
                    return if gzip {
                        decompress_gzip(&output)
                    } else {
                        Ok(output)
                    };
                }
                return Err(invalid_base64(index - count));
            };
            index += 1;
            if let Some(decoded) = digit(byte) {
                quantum[count] = decoded;
                count += 1;
            } else if byte == b'\r' || byte == b'\n' {
                continue;
            } else if byte == b'=' && count >= 2 {
                if count == 2 {
                    while matches!(value.get(index), Some(b'\r' | b'\n')) {
                        index += 1;
                    }
                    if index == value.len() {
                        return Err(invalid_base64(index));
                    }
                    if value[index] != b'=' {
                        return Err(invalid_base64(index - 1));
                    }
                    index += 1;
                }
                while matches!(value.get(index), Some(b'\r' | b'\n')) {
                    index += 1;
                }
                if index != value.len() {
                    return Err(invalid_base64(index));
                }
                padded = true;
                break;
            } else {
                return Err(invalid_base64(index - 1));
            }
        }
        output.push((quantum[0] << 2) | (quantum[1] >> 4));
        if count >= 3 {
            output.push((quantum[1] << 4) | (quantum[2] >> 2));
        }
        if count == 4 {
            output.push((quantum[2] << 6) | quantum[3]);
        }
        if padded {
            return if gzip {
                decompress_gzip(&output)
            } else {
                Ok(output)
            };
        }
    }
}

fn gzip_error(message: impl std::fmt::Display) -> Error {
    Error::Message(format!(
        "common/base64: failed to decompress gzip > {message}"
    ))
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    if data.len() < count {
        return Err(gzip_error("unexpected EOF"));
    }
    let (part, tail) = data.split_at(count);
    *data = tail;
    Ok(part)
}

fn decompress_gzip(mut data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(gzip_error("EOF"));
    }
    let mut output = Vec::new();
    while !data.is_empty() {
        let member = data;
        let header = take(&mut data, 10)?;
        if header[..3] != [0x1f, 0x8b, 8] {
            return Err(gzip_error("gzip: invalid header"));
        }
        let flags = header[3];
        if flags & 4 != 0 {
            let length = u16::from_le_bytes(take(&mut data, 2)?.try_into().unwrap()) as usize;
            take(&mut data, length)?;
        }
        for bit in [8, 16] {
            if flags & bit != 0 {
                let mut terminated = false;
                for _ in 0..512 {
                    if take(&mut data, 1)?[0] == 0 {
                        terminated = true;
                        break;
                    }
                }
                if !terminated {
                    return Err(gzip_error("gzip: invalid header"));
                }
            }
        }
        if flags & 2 != 0 {
            let digest = crate::common::hex::crc32(&member[..member.len() - data.len()]) as u16;
            let expected = u16::from_le_bytes(take(&mut data, 2)?.try_into().unwrap());
            if expected != digest {
                return Err(gzip_error("gzip: invalid header"));
            }
        }
        let mut decoder = flate2::Decompress::new(false);
        let start = output.len();
        loop {
            let before_in = decoder.total_in();
            let before_out = decoder.total_out();
            let mut block = [0; 8192];
            let status = decoder
                .decompress(data, &mut block, flate2::FlushDecompress::None)
                .map_err(|_| {
                    gzip_error(format!(
                        "flate: corrupt input before offset {}",
                        decoder.total_in()
                    ))
                })?;
            let consumed = (decoder.total_in() - before_in) as usize;
            let written = (decoder.total_out() - before_out) as usize;
            data = &data[consumed..];
            output.extend_from_slice(&block[..written]);
            if status == flate2::Status::StreamEnd {
                break;
            }
            if consumed == 0 && written == 0 {
                return Err(gzip_error("unexpected EOF"));
            }
        }
        let footer = take(&mut data, 8)?;
        let crc = u32::from_le_bytes(footer[..4].try_into().unwrap());
        let size = u32::from_le_bytes(footer[4..].try_into().unwrap());
        if crate::common::hex::crc32(&output[start..]) != crc
            || (output.len() - start) as u32 != size
        {
            return Err(gzip_error("gzip: invalid checksum"));
        }
    }
    Ok(output)
}
