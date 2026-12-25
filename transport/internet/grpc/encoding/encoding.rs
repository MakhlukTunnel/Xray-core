//! gRPC length-prefixed framing plus the `Hunk` / `MultiHunk`
//! protobuf messages from `stream.proto`, encoded by hand:
//! `Hunk { bytes data = 1 }`, `MultiHunk { repeated bytes data = 1 }`.
//! A frame is 1 compression-flag byte, a big-endian u32 message
//! length, then the protobuf message — exactly what grpc-go puts
//! on the wire for `encoding.GRPCService` Tun/TunMulti streams.

use crate::common::errors::{Error, Result};

/// Largest single gRPC message accepted on receive. grpc-go's
/// default max receive message size is 4 MiB; Xray hunks are one
/// buffer (<= 64 KiB) in practice, but a peer may coalesce writes.
pub const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

pub fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn decode_grpc_frame(data: &[u8]) -> Result<(&[u8], &[u8])> {
    if data.len() < 5 {
        return Err(Error::Protocol("Incomplete gRPC frame header".into()));
    }
    let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if data.len() < 5 + len {
        return Err(Error::Protocol("Incomplete gRPC frame payload".into()));
    }
    Ok((&data[5..5 + len], &data[5 + len..]))
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn get_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    for shift in (0..64).step_by(7) {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| Error::Protocol("truncated protobuf varint".into()))?;
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::Protocol("protobuf varint too long".into()))
}

/// Encode one write as a full gRPC frame carrying a `Hunk`
/// (`multi == false`) or a single-entry `MultiHunk`
/// (`multi == true`). Empty data encodes as an empty message,
/// like proto3 marshaling of `Hunk{Data: nil}` in Go.
pub fn encode_hunk_frame(data: &[u8], multi: bool) -> Vec<u8> {
    let _ = multi; // Hunk and one-entry MultiHunk are wire-identical.
    // One allocation: gRPC header + protobuf tag/varint + data.
    let mut frame = Vec::with_capacity(data.len() + 15);
    frame.extend_from_slice(&[0, 0, 0, 0, 0]);
    if !data.is_empty() {
        frame.push(0x0a); // field 1, wire type 2
        put_varint(&mut frame, data.len() as u64);
        frame.extend_from_slice(data);
    }
    let message_len = (frame.len() - 5) as u32;
    frame[1..5].copy_from_slice(&message_len.to_be_bytes());
    frame
}

/// Decode into zero-copy `Bytes` slices of the received frame.
pub fn decode_hunk_message_bytes(message: bytes::Bytes) -> Result<Vec<bytes::Bytes>> {
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < message.len() {
        let tag = get_varint(&message, &mut pos)?;
        let field = tag >> 3;
        match tag & 0x07 {
            0 => {
                get_varint(&message, &mut pos)?;
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf fixed64".into()))?;
            }
            2 => {
                let len = get_varint(&message, &mut pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf bytes field".into()))?;
                if field == 1 {
                    chunks.push(message.slice(pos..end));
                }
                pos = end;
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf fixed32".into()))?;
            }
            wire => {
                return Err(Error::Protocol(format!(
                    "unsupported protobuf wire type {wire}"
                )));
            }
        }
    }
    Ok(chunks)
}

/// Decode a `Hunk` / `MultiHunk` protobuf message into its data
/// chunks, in wire order. Unknown fields are skipped the way
/// protobuf does; malformed input is a protocol error.
pub fn decode_hunk_message(message: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < message.len() {
        let tag = get_varint(message, &mut pos)?;
        let field = tag >> 3;
        match tag & 0x07 {
            0 => {
                get_varint(message, &mut pos)?;
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf fixed64".into()))?;
            }
            2 => {
                let len = get_varint(message, &mut pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf bytes field".into()))?;
                if field == 1 {
                    chunks.push(message[pos..end].to_vec());
                }
                pos = end;
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| Error::Protocol("truncated protobuf fixed32".into()))?;
            }
            wire => {
                return Err(Error::Protocol(format!(
                    "unsupported protobuf wire type {wire}"
                )));
            }
        }
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunk_frame_round_trip() {
        for multi in [false, true] {
            for data in [&b""[..], b"x", &[7u8; 70000]] {
                let frame = encode_hunk_frame(data, multi);
                assert_eq!(frame[0], 0);
                let (message, rest) = decode_grpc_frame(&frame).unwrap();
                assert!(rest.is_empty());
                let chunks = decode_hunk_message(message).unwrap();
                if data.is_empty() {
                    assert!(chunks.is_empty());
                } else {
                    assert_eq!(chunks, vec![data.to_vec()]);
                }
            }
        }
    }

    #[test]
    fn hunk_wire_bytes_match_protobuf() {
        // Hunk{data: "hi"} = 0a 02 68 69, framed.
        assert_eq!(
            encode_hunk_frame(b"hi", false),
            vec![0, 0, 0, 0, 4, 0x0a, 2, b'h', b'i']
        );
        // MultiHunk with two entries, as Go WriteMultiBuffer sends.
        let message = [0x0a, 1, b'a', 0x0a, 2, b'b', b'c'];
        assert_eq!(
            decode_hunk_message(&message).unwrap(),
            vec![b"a".to_vec(), b"bc".to_vec()]
        );
        // Unknown fields (varint field 2, bytes field 3) are skipped.
        let message = [0x10, 0x96, 0x01, 0x1a, 1, b'z', 0x0a, 1, b'a'];
        assert_eq!(decode_hunk_message(&message).unwrap(), vec![b"a".to_vec()]);
        assert!(decode_hunk_message(&[0x0a, 5, b'a']).is_err());
        assert!(decode_hunk_message(&[0x0b]).is_err());
    }
}
