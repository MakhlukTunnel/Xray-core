use crate::common::errors::{Error, Result};
use std::collections::HashMap;
use std::fmt;

pub const COMPRESSION_POINTER_LIMIT: usize = 10;

pub const RR_TYPE_A: u16 = 1;
pub const RR_TYPE_NS: u16 = 2;
pub const RR_TYPE_CNAME: u16 = 5;
pub const RR_TYPE_SOA: u16 = 6;
pub const RR_TYPE_PTR: u16 = 12;
pub const RR_TYPE_MX: u16 = 15;
pub const RR_TYPE_TXT: u16 = 16;
pub const RR_TYPE_AAAA: u16 = 28;
pub const RR_TYPE_OPT: u16 = 41;

pub const CLASS_IN: u16 = 1;

/// Go `dnsmessage.Type.String()`.
pub fn type_string(qtype: u16) -> String {
    match qtype {
        1 => "TypeA".into(),
        2 => "TypeNS".into(),
        5 => "TypeCNAME".into(),
        6 => "TypeSOA".into(),
        11 => "TypeWKS".into(),
        12 => "TypePTR".into(),
        13 => "TypeHINFO".into(),
        14 => "TypeMINFO".into(),
        15 => "TypeMX".into(),
        16 => "TypeTXT".into(),
        28 => "TypeAAAA".into(),
        33 => "TypeSRV".into(),
        41 => "TypeOPT".into(),
        64 => "TypeSVCB".into(),
        65 => "TypeHTTPS".into(),
        252 => "TypeAXFR".into(),
        255 => "TypeALL".into(),
        other => other.to_string(),
    }
}

pub const RCODE_NO_ERROR: u16 = 0;
pub const RCODE_FORMAT_ERROR: u16 = 1;
pub const RCODE_SERVER_FAILURE: u16 = 2;
pub const RCODE_NAME_ERROR: u16 = 3;
pub const RCODE_NOT_IMPLEMENTED: u16 = 4;
pub const RCODE_REFUSED: u16 = 5;
pub const EXTENDED_RCODE_BAD_VERS: u16 = 16;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name {
    pub labels: Vec<Vec<u8>>,
}

impl Name {
    pub fn new(labels: Vec<Vec<u8>>) -> Result<Self> {
        let mut total_len = 1;
        for label in &labels {
            if label.is_empty() {
                return Err(Error::Protocol("name contains a zero-length label".into()));
            }
            if label.len() > 63 {
                return Err(Error::Protocol(
                    "name contains a label longer than 63 octets".into(),
                ));
            }
            total_len += 1 + label.len();
        }
        if total_len > 255 {
            return Err(Error::Protocol("name is longer than 255 octets".into()));
        }
        Ok(Self { labels })
    }
    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim_end_matches('.');
        if trimmed.is_empty() {
            return Ok(Self { labels: Vec::new() });
        }
        let labels: Vec<Vec<u8>> = trimmed.split('.').map(|p| p.as_bytes().to_vec()).collect();
        Self::new(labels)
    }
    pub fn trim_suffix(&self, suffix: &Name) -> Option<Name> {
        if self.labels.len() < suffix.labels.len() {
            return None;
        }
        let split_idx = self.labels.len() - suffix.labels.len();
        let (fore, aft) = self.labels.split_at(split_idx);
        for (a, b) in aft.iter().zip(suffix.labels.iter()) {
            if !a.eq_ignore_ascii_case(b) {
                return None;
            }
        }
        Some(Name {
            labels: fore.to_vec(),
        })
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return write!(f, ".");
        }
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                write!(f, ".")?;
            }
            for &b in label {
                if b == b'-' || b.is_ascii_alphanumeric() {
                    write!(f, "{}", b as char)?;
                } else {
                    write!(f, "\\x{:02x}", b)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    pub name: Name,
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

pub type RR = ResourceRecord;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<RR>,
    pub authority: Vec<RR>,
    pub additional: Vec<RR>,
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0x0F
    }
    pub fn rcode(&self) -> u16 {
        self.flags & 0x0F
    }
    pub fn pack(&self) -> Result<Vec<u8>> {
        self.to_wire_format()
    }
    pub fn to_wire_format(&self) -> Result<Vec<u8>> {
        let mut builder = MessageBuilder::new();
        builder.write_message(self)?;
        Ok(builder.bytes().to_vec())
    }
    pub fn unpack(bytes: &[u8]) -> Result<Self> {
        Self::from_wire_format(bytes)
    }
    pub fn from_wire_format(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 12 {
            return Err(Error::Protocol("DNS message too short".into()));
        }
        let u16_be = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        let (id, flags) = (u16_be(0), u16_be(2));
        let (qdcount, ancount, nscount, arcount) = (
            u16_be(4) as usize,
            u16_be(6) as usize,
            u16_be(8) as usize,
            u16_be(10) as usize,
        );
        let mut offset = 12;
        let mut questions = Vec::with_capacity(qdcount);
        for _ in 0..qdcount {
            let (name, next_off) = Self::read_name(bytes, offset)?;
            offset = next_off;
            if offset + 4 > bytes.len() {
                return Err(Error::Protocol("Truncated DNS question".into()));
            }
            questions.push(Question {
                name,
                qtype: u16_be(offset),
                qclass: u16_be(offset + 2),
            });
            offset += 4;
        }
        let mut read_rrs = |count: usize| -> Result<Vec<ResourceRecord>> {
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let (rr, next_off) = Self::read_rr(bytes, offset)?;
                offset = next_off;
                out.push(rr);
            }
            Ok(out)
        };
        let (answers, authority, additional) =
            (read_rrs(ancount)?, read_rrs(nscount)?, read_rrs(arcount)?);
        if offset < bytes.len() {
            return Err(Error::Protocol("trailing bytes after message".into()));
        }
        Ok(Self {
            id,
            flags,
            questions,
            answers,
            authority,
            additional,
        })
    }
    fn read_name(bytes: &[u8], mut offset: usize) -> Result<(Name, usize)> {
        let (mut labels, mut jumps, mut return_offset) = (Vec::new(), 0, None);
        while offset < bytes.len() {
            let len_byte = bytes[offset];
            offset += 1;
            if len_byte == 0 {
                break;
            }
            match len_byte & 0xC0 {
                0x00 => {
                    let label_len = (len_byte & 0x3F) as usize;
                    let slice = bytes
                        .get(offset..offset + label_len)
                        .ok_or_else(|| Error::Protocol("Label truncated".into()))?;
                    labels.push(slice.to_vec());
                    offset += label_len;
                }
                0xC0 => {
                    let ptr_low = *bytes
                        .get(offset)
                        .ok_or_else(|| Error::Protocol("Truncated compression pointer".into()))?;
                    offset += 1;
                    return_offset.get_or_insert(offset);
                    offset = (((len_byte & 0x3F) as usize) << 8) | ptr_low as usize;
                    jumps += 1;
                    if jumps > COMPRESSION_POINTER_LIMIT {
                        return Err(Error::Protocol("too many compression pointers".into()));
                    }
                }
                _ => return Err(Error::Protocol("reserved label type".into())),
            }
        }
        Ok((Name::new(labels)?, return_offset.unwrap_or(offset)))
    }
    fn read_rr(bytes: &[u8], offset: usize) -> Result<(RR, usize)> {
        let (name, off) = Self::read_name(bytes, offset)?;
        if off + 10 > bytes.len() {
            return Err(Error::Protocol("Truncated RR header".into()));
        }
        let h = &bytes[off..off + 10];
        let rdlength = u16::from_be_bytes([h[8], h[9]]) as usize;
        let data_start = off + 10;
        if data_start + rdlength > bytes.len() {
            return Err(Error::Protocol("Truncated RDATA".into()));
        }
        Ok((
            ResourceRecord {
                name,
                rrtype: u16::from_be_bytes([h[0], h[1]]),
                class: u16::from_be_bytes([h[2], h[3]]),
                ttl: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
                data: bytes[data_start..data_start + rdlength].to_vec(),
            },
            data_start + rdlength,
        ))
    }
}

pub struct MessageBuilder {
    buf: Vec<u8>,
    name_cache: HashMap<String, usize>,
}

impl MessageBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            name_cache: HashMap::new(),
        }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
    pub fn write_name(&mut self, name: &Name) {
        for i in 0..name.labels.len() {
            let key = Name {
                labels: name.labels[i..].to_vec(),
            }
            .to_string();
            if let Some(&ptr) = self.name_cache.get(&key)
                && (ptr & 0x3fff) == ptr
            {
                self.buf
                    .extend_from_slice(&(0xc000 | ptr as u16).to_be_bytes());
                return;
            }
            self.name_cache.insert(key, self.buf.len());
            let label = &name.labels[i];
            self.buf.push(label.len() as u8);
            self.buf.extend_from_slice(label);
        }
        self.buf.push(0);
    }
    pub fn write_question(&mut self, q: &Question) {
        self.write_name(&q.name);
        self.buf.extend_from_slice(&q.qtype.to_be_bytes());
        self.buf.extend_from_slice(&q.qclass.to_be_bytes());
    }
    pub fn write_rr(&mut self, rr: &RR) -> Result<()> {
        self.write_name(&rr.name);
        for v in [rr.rrtype, rr.class] {
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
        self.buf.extend_from_slice(&rr.ttl.to_be_bytes());
        if rr.data.len() > 65535 {
            return Err(Error::Protocol("integer overflow".into()));
        }
        self.buf
            .extend_from_slice(&(rr.data.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(&rr.data);
        Ok(())
    }
    pub fn write_message(&mut self, msg: &Message) -> Result<()> {
        self.buf.extend_from_slice(&msg.id.to_be_bytes());
        self.buf.extend_from_slice(&msg.flags.to_be_bytes());
        for count in [
            msg.questions.len(),
            msg.answers.len(),
            msg.authority.len(),
            msg.additional.len(),
        ] {
            if count > 65535 {
                return Err(Error::Protocol("integer overflow".into()));
            }
            self.buf.extend_from_slice(&(count as u16).to_be_bytes());
        }
        for q in &msg.questions {
            self.write_question(q);
        }
        for rr in msg
            .answers
            .iter()
            .chain(&msg.authority)
            .chain(&msg.additional)
        {
            self.write_rr(rr)?;
        }
        Ok(())
    }
}

impl Default for MessageBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub fn encode_rdata_txt(p: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut remaining = p;
    while remaining.len() > 255 {
        buf.push(255);
        buf.extend_from_slice(&remaining[..255]);
        remaining = &remaining[255..];
    }
    buf.push(remaining.len() as u8);
    buf.extend_from_slice(remaining);
    buf
}

pub fn decode_rdata_txt(p: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut offset = 0;
    if p.is_empty() {
        return Err(Error::Protocol("unexpected eof in TXT RDATA".into()));
    }
    while offset < p.len() {
        let n = p[offset] as usize;
        offset += 1;
        if offset + n > p.len() {
            return Err(Error::Protocol("unexpected eof in TXT RDATA".into()));
        }
        buf.extend_from_slice(&p[offset..offset + n]);
        offset += n;
    }
    Ok(buf)
}

pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u64, 0);
    for &b in data {
        buf = (buf << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Result<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u64, 0);
    for c in s.chars().filter(|c| !c.is_whitespace()) {
        let val = match c {
            'A'..='Z' => (c as u8 - b'A') as u64,
            'a'..='z' => (c as u8 - b'a') as u64,
            '2'..='7' => (c as u8 - b'2' + 26) as u64,
            _ => return Err(Error::Protocol(format!("invalid base32 char: {}", c))),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}
