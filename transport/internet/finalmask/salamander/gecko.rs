//! Port of Go `transport/internet/finalmask/salamander/gecko.go`:
//! the Gecko fragment frame codec. A QUIC long-header packet is
//! split into 2..=8 chunks; each chunk travels (after Salamander
//! obfuscation) as one frame:
//!
//! ```text
//! byte 0:   0x80 (fragment marker; low 7 bits reserved)
//! byte 1:   msgID
//! byte 2:   chunkIdx:4 | totalChunks:4
//! byte 3-4: padLen (uint16, big-endian)
//! then padLen random padding bytes, then the chunk payload
//! ```
use crate::common::errors::{Error, Result};
use rand::RngCore;

pub const GECKO_FLAG_FRAGMENT: u8 = 0x80;
pub const GECKO_HEADER_SIZE: usize = 5;
pub const GECKO_MIN_FRAGMENT_CHUNKS: u8 = 2;
pub const GECKO_MAX_FRAGMENT_CHUNKS: u8 = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameHeader {
    pub pad_len: u16,
    pub msg_id: u8,
    /// `< total_chunks`
    pub chunk_idx: u8,
    /// `[2, 8]`
    pub total_chunks: u8,
}

fn err_truncated() -> Error {
    Error::Protocol("gecko frame truncated".into())
}

fn err_invalid() -> Error {
    Error::Protocol("gecko frame invalid".into())
}

/// Go `encodeFrame`: writes a frame into `out`, filling the padding
/// region with random bytes. `out` must be at least
/// `GECKO_HEADER_SIZE + h.pad_len + payload.len()` long.
pub fn encode_frame(h: FrameHeader, payload: &[u8], out: &mut [u8]) -> Result<usize> {
    if !(GECKO_MIN_FRAGMENT_CHUNKS..=GECKO_MAX_FRAGMENT_CHUNKS).contains(&h.total_chunks) {
        return Err(err_invalid());
    }
    if h.chunk_idx >= h.total_chunks {
        return Err(err_invalid());
    }
    let needed = GECKO_HEADER_SIZE + h.pad_len as usize + payload.len();
    if out.len() < needed {
        return Err(err_truncated());
    }
    out[0] = GECKO_FLAG_FRAGMENT;
    out[1] = h.msg_id;
    out[2] = (h.chunk_idx << 4) | (h.total_chunks & 0x0f);
    out[3..5].copy_from_slice(&h.pad_len.to_be_bytes());
    rand::thread_rng()
        .fill_bytes(&mut out[GECKO_HEADER_SIZE..GECKO_HEADER_SIZE + h.pad_len as usize]);
    out[GECKO_HEADER_SIZE + h.pad_len as usize..needed].copy_from_slice(payload);
    Ok(needed)
}

/// Go `decodeFrame`: parses a frame from `input`. The returned
/// payload borrows `input` (zero-copy) covering the bytes after the
/// header and padding.
pub fn decode_frame(input: &[u8]) -> Result<(FrameHeader, &[u8])> {
    if input.len() < GECKO_HEADER_SIZE {
        return Err(err_truncated());
    }
    if input[0] & GECKO_FLAG_FRAGMENT == 0 {
        return Err(err_invalid());
    }
    let h = FrameHeader {
        msg_id: input[1],
        chunk_idx: input[2] >> 4,
        total_chunks: input[2] & 0x0f,
        pad_len: u16::from_be_bytes([input[3], input[4]]),
    };
    if !(GECKO_MIN_FRAGMENT_CHUNKS..=GECKO_MAX_FRAGMENT_CHUNKS).contains(&h.total_chunks) {
        return Err(err_invalid());
    }
    if h.chunk_idx >= h.total_chunks {
        return Err(err_invalid());
    }
    if GECKO_HEADER_SIZE + h.pad_len as usize > input.len() {
        return Err(err_truncated());
    }
    Ok((h, &input[GECKO_HEADER_SIZE + h.pad_len as usize..]))
}
