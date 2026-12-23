//! Port of Go `realm/punch.go`: obfuscated hole-punch packets.
//! Plain payload: 8-byte magic, 1-byte type, 16-byte nonce, then
//! 0..1024 random padding; wire adds an 8-byte salt prefix and XORs
//! the plain part with SHA256(obfs_key || salt) repeated.

use super::http::PunchMetadata;
use crate::common::errors::{Error, Result};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

pub const MAX_PUNCH_PADDING: usize = 1024;

const PUNCH_SALT_LEN: usize = 8;
const PUNCH_HEADER_LEN: usize = 25;
const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN;
pub const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING;

const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchPacket {
    pub packet_type: PunchPacketType,
    pub padding_length: usize,
}

fn invalid(msg: &str) -> Error {
    Error::Message(format!("invalid punch packet: {msg}"))
}

pub fn encode_punch_packet(packet_type: PunchPacketType, meta: &PunchMetadata) -> Result<Vec<u8>> {
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let padding_length = rand::thread_rng().gen_range(0..=MAX_PUNCH_PADDING);
    let mut plain = vec![0u8; PUNCH_HEADER_LEN + padding_length];
    plain[..PUNCH_MAGIC.len()].copy_from_slice(&PUNCH_MAGIC);
    plain[PUNCH_MAGIC.len()] = packet_type as u8;
    plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN].copy_from_slice(&nonce);
    if padding_length > 0 {
        rand::thread_rng().fill_bytes(&mut plain[PUNCH_HEADER_LEN..]);
    }
    let mut packet = vec![0u8; PUNCH_SALT_LEN + plain.len()];
    rand::thread_rng().fill_bytes(&mut packet[..PUNCH_SALT_LEN]);
    packet[PUNCH_SALT_LEN..].copy_from_slice(&plain);
    let (salt, body) = packet.split_at_mut(PUNCH_SALT_LEN);
    xor_punch_packet(body, &obfs_key, salt);
    Ok(packet)
}

pub fn decode_punch_packet(packet: &[u8], meta: &PunchMetadata) -> Result<PunchPacket> {
    if packet.len() < PUNCH_MIN_WIRE_LEN {
        return Err(invalid("packet too short"));
    }
    if packet.len() > PUNCH_MAX_WIRE_LEN {
        return Err(invalid("packet too long"));
    }
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let salt = &packet[..PUNCH_SALT_LEN];
    let mut plain = packet[PUNCH_SALT_LEN..].to_vec();
    xor_punch_packet(&mut plain, &obfs_key, salt);
    if plain[..PUNCH_MAGIC.len()] != PUNCH_MAGIC {
        return Err(invalid("bad magic"));
    }
    let packet_type = match plain[PUNCH_MAGIC.len()] {
        0x01 => PunchPacketType::Hello,
        0x02 => PunchPacketType::Ack,
        _ => return Err(invalid("unknown packet type")),
    };
    if plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN] != nonce[..] {
        return Err(invalid("nonce mismatch"));
    }
    Ok(PunchPacket {
        packet_type,
        padding_length: plain.len() - PUNCH_HEADER_LEN,
    })
}

fn decode_punch_metadata(meta: &PunchMetadata) -> Result<(Vec<u8>, Vec<u8>)> {
    let nonce = decode_hex_size("nonce", &meta.nonce, super::http::PUNCH_NONCE_SIZE)?;
    let obfs_key = decode_hex_size("obfs", &meta.obfs, super::http::PUNCH_OBFS_KEY_SIZE)?;
    Ok((nonce, obfs_key))
}

fn decode_hex_size(name: &str, value: &str, size: usize) -> Result<Vec<u8>> {
    let b = crate::common::hex::decode(value).map_err(|_| invalid(&format!("invalid {name}")))?;
    if b.len() != size {
        return Err(invalid(&format!("invalid {name} length")));
    }
    Ok(b)
}

fn xor_punch_packet(packet: &mut [u8], obfs_key: &[u8], salt: &[u8]) {
    let mut h = Sha256::new();
    h.update(obfs_key);
    h.update(salt);
    let mask = h.finalize();
    for (i, b) in packet.iter_mut().enumerate() {
        *b ^= mask[i % mask.len()];
    }
}
