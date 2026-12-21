// Mirrors transport/internet/finalmask/mkcp/header/header_dns.go.
use super::header::Header;
use crate::common::dice::roll_uint16;
use crate::common::errors::{Error, Result};

pub struct Dns {
    header: Vec<u8>,
}

impl Header for Dns {
    fn size(&self) -> usize {
        self.header.len()
    }
    fn serialize(&mut self, b: &mut [u8]) {
        b[..self.header.len()].copy_from_slice(&self.header);
        b[0..2].copy_from_slice(&roll_uint16().to_be_bytes());
    }
}

pub fn new_header_dns(domain: &str) -> Result<Dns> {
    let mut header = Vec::new();
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Transaction ID
    header.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: Standard query
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Questions
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Answer RRs
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Authority RRs
    header.extend_from_slice(&0x0000u16.to_be_bytes()); // Additional RRs
    let mut buf = [0u8; 0x100];
    let off1 = pack_domain_name(&format!("{domain}."), &mut buf)?;
    header.extend_from_slice(&buf[..off1]);
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Type: A
    header.extend_from_slice(&0x0001u16.to_be_bytes()); // Class: IN
    Ok(Dns { header })
}

// Port of Go packDomainName, including escaped dots and its exact
// error texts ("buffer size too small" / "bad rdata").
pub fn pack_domain_name(s: &str, msg: &mut [u8]) -> Result<usize> {
    let mut off = 0usize;
    let mut ls = s.len();
    let mut begin = 0usize;
    let mut bs: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < ls {
        let c = match &bs {
            None => s.as_bytes()[i],
            Some(bs) => bs[i],
        };
        match c {
            b'\\' => {
                if off + 1 > msg.len() {
                    return Err(Error::Message("buffer size too small".into()));
                }
                if bs.is_none() {
                    bs = Some(s.as_bytes().to_vec());
                }
                let bs = bs.as_mut().unwrap();
                bs.copy_within(i + 1..ls, i);
                ls -= 1;
                // Go does not advance past the escaped byte specially;
                // the loop increment re-examines the shifted byte.
            }
            b'.' => {
                let label_len = i - begin;
                if label_len >= 1 << 6 {
                    return Err(Error::Message("bad rdata".into()));
                }
                if off + 1 + label_len > msg.len() {
                    return Err(Error::Message("buffer size too small".into()));
                }
                msg[off] = label_len as u8;
                match &bs {
                    None => {
                        msg[off + 1..off + 1 + label_len].copy_from_slice(&s.as_bytes()[begin..i])
                    }
                    Some(bs) => msg[off + 1..off + 1 + label_len].copy_from_slice(&bs[begin..i]),
                }
                off += 1 + label_len;
                begin = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if off < msg.len() {
        msg[off] = 0;
    }
    Ok(off + 1)
}
