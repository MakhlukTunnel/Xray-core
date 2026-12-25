//! UDPMessage wire format, fragmentation and defragmentation,
//! ported from Go `proxy/hysteria/protocol.go` (the Rust tree split
//! this out of protocol.rs earlier; names follow Go).
//!
//! Format: Session ID (uint32 BE, written by the transport
//! InterConn, not by Serialize — Go's Serialize leaves the first
//! four bytes untouched), Packet ID (uint16 BE), Fragment ID,
//! Fragment count, Address length (QUIC varint), Address, Data.

use std::sync::Arc;

use bytes::BytesMut;

use super::protocol::{MAX_MESSAGE_LENGTH, QuicVarint};
use crate::common::errors::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UDPMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: Arc<str>,
    pub data: Vec<u8>,
}

impl UDPMessage {
    pub fn new(session_id: u32, packet_id: u16, address: String, data: Vec<u8>) -> Self {
        Self {
            session_id,
            packet_id,
            frag_id: 0,
            frag_count: 1,
            address: address.into(),
            data,
        }
    }
    /// Go `HeaderSize`.
    pub fn header_size(&self) -> usize {
        8 + QuicVarint::len(self.address.len() as u64) + self.address.len()
    }
    /// Go `Size`.
    pub fn size(&self) -> usize {
        self.header_size() + self.data.len()
    }
    /// Go `Serialize`: returns bytes written, or -1 (None here) when
    /// the buffer is too small. Like Go it does not write the
    /// session ID; the transport stamps it afterwards.
    pub fn serialize_into(&self, buf: &mut [u8]) -> Option<usize> {
        if buf.len() < self.size() {
            return None;
        }
        buf[4..6].copy_from_slice(&self.packet_id.to_be_bytes());
        buf[6] = self.frag_id;
        buf[7] = self.frag_count;
        // Address-length varint via a stack buffer, no allocation.
        let mut tail = [0u8; 8];
        let n = QuicVarint::len(self.address.len() as u64);
        {
            let val = self.address.len() as u64;
            match n {
                1 => tail[0] = val as u8,
                2 => tail[..2].copy_from_slice(&(0x4000 | val as u16).to_be_bytes()),
                4 => tail[..4].copy_from_slice(&(0x8000_0000 | val as u32).to_be_bytes()),
                _ => tail.copy_from_slice(&(0xc000_0000_0000_0000 | val).to_be_bytes()),
            }
        }
        buf[8..8 + n].copy_from_slice(&tail[..n]);
        buf[8 + n..8 + n + self.address.len()].copy_from_slice(self.address.as_bytes());
        let data_at = 8 + n + self.address.len();
        buf[data_at..data_at + self.data.len()].copy_from_slice(&self.data);
        Some(data_at + self.data.len())
    }
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = vec![0u8; self.size()];
        self.serialize_into(&mut buf);
        buf
    }
}

/// Go `ParseUDPMessage`.
pub fn parse_udp_message(msg: &[u8]) -> Result<UDPMessage> {
    parse_udp_message_with_last(msg, None)
}

/// Go `parseUDPMessage`: `last_addr` is reused when equal so an
/// unchanged address is not allocated again (observable only as
/// allocation; the value is identical either way).
pub fn parse_udp_message_with_last(msg: &[u8], last_addr: Option<&Arc<str>>) -> Result<UDPMessage> {
    if msg.len() < 8 {
        return Err(Error::Io(std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof,
        )));
    }
    let (addr_len, n) = QuicVarint::parse(&msg[8..])?;
    if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH as u64 {
        return Err(Error::Message("invalid address length".into()));
    }
    let bs = &msg[8 + n..];
    if bs.len() <= addr_len as usize {
        // Go expects at least one byte of data after the address.
        return Err(Error::Message("invalid message length".into()));
    }
    let addr_bytes = &bs[..addr_len as usize];
    let address: Arc<str> = match last_addr {
        // Unchanged address: refcount clone, no new allocation.
        Some(last) if addr_bytes == last.as_bytes() => last.clone(),
        _ => String::from_utf8_lossy(addr_bytes).into_owned().into(),
    };
    Ok(UDPMessage {
        session_id: u32::from_be_bytes(msg[0..4].try_into().unwrap()),
        packet_id: u16::from_be_bytes(msg[4..6].try_into().unwrap()),
        frag_id: msg[6],
        frag_count: msg[7],
        address,
        data: bs[addr_len as usize..].to_vec(),
    })
}

/// Go `FragUDPMessage`. Returns an empty vec when the header alone
/// does not fit (Go nil).
pub fn frag_udp_message(m: &UDPMessage, max_size: usize) -> Vec<UDPMessage> {
    if m.size() <= max_size {
        return vec![m.clone()];
    }
    let max_payload = max_size as isize - m.header_size() as isize;
    if max_payload <= 0 {
        return Vec::new();
    }
    let max_payload = max_payload as usize;
    let frag_count = m.data.len().div_ceil(max_payload);
    if frag_count > 255 {
        return Vec::new(); // FragCount is uint8 on the wire (Go #7591)
    }
    let frag_count = frag_count as u8;
    m.data
        .chunks(max_payload)
        .enumerate()
        .map(|(i, chunk)| UDPMessage {
            session_id: m.session_id,
            packet_id: m.packet_id,
            frag_id: i as u8,
            frag_count,
            address: m.address.clone(),
            data: chunk.to_vec(),
        })
        .collect()
}

/// Go `Defragger`: one packet ID at a time; a new packet discards
/// previous state.
#[derive(Default)]
pub struct Defragger {
    pkt_id: u16,
    frags: Vec<Option<UDPMessage>>,
    count: u8,
    size: usize,
}

impl Defragger {
    pub fn new() -> Self {
        Self::default()
    }
    /// Go `Feed`.
    pub fn feed(&mut self, m: UDPMessage) -> Option<UDPMessage> {
        if m.frag_count <= 1 {
            return Some(m);
        }
        if m.frag_id >= m.frag_count {
            return None;
        }
        let fid = m.frag_id as usize;
        if m.packet_id != self.pkt_id || m.frag_count as usize != self.frags.len() {
            self.pkt_id = m.packet_id;
            self.frags = vec![None; m.frag_count as usize];
            self.count = 1;
            self.size = m.data.len();
            self.frags[fid] = Some(m);
            return None;
        }
        if self.frags[fid].is_none() {
            self.count += 1;
            self.size += m.data.len();
            let complete = self.count as usize == self.frags.len();
            self.frags[fid] = Some(m);
            if complete {
                // Go assembles into the completing fragment and
                // keeps the state, so a retransmitted fragment of
                // the same packet is ignored afterwards.
                // Take (not clone) the completing fragment; its slot
                // stays empty but count is already complete, so a
                // retransmitted fragment is still ignored.
                let mut assembled = self.frags[fid].take().unwrap();
                let mut data = Vec::with_capacity(self.size);
                for (i, frag) in self.frags.iter().enumerate() {
                    match frag {
                        Some(frag) => data.extend_from_slice(&frag.data),
                        None if i == fid => data.extend_from_slice(&assembled.data),
                        None => {}
                    }
                }
                assembled.data = data;
                assembled.frag_id = 0;
                assembled.frag_count = 1;
                return Some(assembled);
            }
        }
        None
    }
}

/// Header size for an address (Go `HeaderSize` without a message).
pub fn udp_header_size(address: &str) -> usize {
    8 + QuicVarint::len(address.len() as u64) + address.len()
}

/// Serialize one datagram directly from parts into a single
/// allocation; the first four bytes are headroom the transport
/// stamps with the session ID.
pub fn serialize_udp_parts(
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    address: &str,
    data: &[u8],
) -> BytesMut {
    let size = udp_header_size(address) + data.len();
    let mut buf = BytesMut::with_capacity(size);
    buf.resize(size, 0);
    buf[4..6].copy_from_slice(&packet_id.to_be_bytes());
    buf[6] = frag_id;
    buf[7] = frag_count;
    let n = QuicVarint::len(address.len() as u64);
    let val = address.len() as u64;
    match n {
        1 => buf[8] = val as u8,
        2 => buf[8..10].copy_from_slice(&(0x4000 | val as u16).to_be_bytes()),
        4 => buf[8..12].copy_from_slice(&(0x8000_0000 | val as u32).to_be_bytes()),
        _ => buf[8..16].copy_from_slice(&(0xc000_0000_0000_0000 | val).to_be_bytes()),
    }
    buf[8 + n..8 + n + address.len()].copy_from_slice(address.as_bytes());
    buf[8 + n + address.len()..].copy_from_slice(data);
    buf
}
