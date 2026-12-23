//! Port of Go `xdns/domain.go`: base32 label encoding of tunnel
//! payloads under a configured domain, with capacity limits.

use super::dns::Name;
use crate::common::errors::{Error, Result};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;

pub fn type_map(qtype: u16) -> u8 {
    match qtype {
        TYPE_A => 0,
        TYPE_CNAME => 1,
        TYPE_TXT => 2,
        TYPE_AAAA => 3,
        _ => 0,
    }
}

pub fn type_map_rev(v: u8) -> u16 {
    match v {
        0 => TYPE_A,
        1 => TYPE_CNAME,
        2 => TYPE_TXT,
        _ => TYPE_AAAA,
    }
}

/// Go base32 NoPadding lengths.
pub fn decoded_len(n: usize) -> usize {
    n * 5 / 8
}
pub fn encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

const DEFAULT_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_encode(alphabet: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(data.len()));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((acc >> bits) & 31) as usize]);
        }
    }
    if bits > 0 {
        out.push(alphabet[((acc << (5 - bits)) & 31) as usize]);
    }
    out
}

fn base32_decode(alphabet: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    // Go rejects lengths that cannot occur in unpadded base32.
    if matches!(data.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut rev = [255u8; 256];
    for (i, &c) in alphabet.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(decoded_len(data.len()));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in data {
        let v = rev[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct Domain {
    pub name: Name,
    /// Go dnsmessage Name.Length: dotted length incl. trailing dot.
    pub name_len: usize,
    pub len_limit: usize,
    pub label_limit: usize,
    pub types: Vec<u16>,
    pub edns0: u16,
    alphabet: [u8; 32],
    pub cap: usize,
    pub len_max: usize,
}

fn err(s: &str) -> Error {
    Error::Message(s.to_string())
}

impl Domain {
    pub fn new(
        domain: &str,
        len_limit: i32,
        label_limit: i32,
        types: &[u16],
        edns0: u16,
        alphabet: &str,
    ) -> Result<Self> {
        if domain.contains("..") {
            return Err(err("invalid domain"));
        }
        if !(0..=255).contains(&len_limit) {
            return Err(err("lenLimit < 0 || lenLimit > 255"));
        }
        if !(0..=63).contains(&label_limit) {
            return Err(err("labelLimit < 0 || labelLimit > 63"));
        }
        if types.is_empty() {
            return Err(err("empty types"));
        }
        for &t in types {
            if !matches!(t, TYPE_A | TYPE_CNAME | TYPE_TXT | TYPE_AAAA) {
                return Err(err("unknown types"));
            }
        }
        if edns0 != 0 && !(512..=4096).contains(&edns0) {
            return Err(err("edns0 != 0 && (edns0 < 512 || edns0 > 4096)"));
        }
        let mut alpha = *DEFAULT_ALPHABET;
        if !alphabet.is_empty() {
            let lower = alphabet.to_ascii_lowercase();
            if lower.len() != 32 {
                return Err(err("len(alphabet) != 32"));
            }
            let bytes = lower.as_bytes();
            for i in 0..32 {
                let c = bytes[i];
                if !(c.is_ascii_lowercase() || c.is_ascii_digit()) || bytes[..i].contains(&c) {
                    return Err(err("invalid alphabet"));
                }
            }
            alpha.copy_from_slice(bytes);
        }
        // Go idna.ToASCII, then trim dots.
        let ascii = crate::common::url::domain_to_ascii(domain)
            .map_err(|e| Error::Message(e.to_string()))?;
        let ascii = ascii.trim_matches('.');
        if ascii.is_empty() {
            return Err(err("empty domain"));
        }
        let mut labels = Vec::new();
        for label in ascii.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(err("invalid domain"));
            }
            labels.push(label.as_bytes().to_vec());
        }
        let name_len = ascii.len() + 1;
        let len_limit = len_limit as usize;
        let label_limit = label_limit as usize;
        if len_limit < name_len + 1 {
            return Err(err("lenLimit < int(name.Length)+1"));
        }
        // label_limit == 0 would divide by zero in Go; NewDomain is
        // only called with defaults applied (63) from conf/client.
        let label_limit = label_limit.max(1);
        let n = (len_limit - name_len - 1) / (label_limit + 1);
        let left = (len_limit - name_len - 1) % (label_limit + 1);
        let mut total = n * label_limit;
        if left > 1 {
            total += left - 1;
        }
        let cap = decoded_len(total);
        if cap < 17 {
            return Err(err("cap < 17"));
        }
        let total = encoded_len(cap);
        let mut len_max = name_len + 1 + total + total / label_limit;
        if !total.is_multiple_of(label_limit) {
            len_max += 1;
        }
        Ok(Self {
            name: Name { labels },
            name_len,
            len_limit,
            label_limit,
            types: types.to_vec(),
            edns0,
            alphabet: alpha,
            cap,
            len_max,
        })
    }

    pub fn show(&self) -> String {
        let dotted: Vec<String> = self
            .name
            .labels
            .iter()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        format!("{}.{}", dotted.join("."), self.cap)
    }

    pub fn is_domain(&self, name: &Name) -> bool {
        if self.name.labels.len() >= name.labels.len() {
            return false;
        }
        let suffix = &name.labels[name.labels.len() - self.name.labels.len()..];
        suffix
            .iter()
            .zip(&self.name.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn has_type(&self, qtype: u16) -> bool {
        self.types.contains(&qtype)
    }

    pub fn encode(&self, data: &[u8]) -> Name {
        let encoded = base32_encode(&self.alphabet, data);
        let mut labels: Vec<Vec<u8>> = encoded
            .chunks(self.label_limit)
            .map(<[u8]>::to_vec)
            .collect();
        labels.extend(self.name.labels.clone());
        Name { labels }
    }

    /// Returns decoded payload, empty on mismatch/error (Go returns 0).
    pub fn decode(&self, name: &Name) -> Vec<u8> {
        if !self.is_domain(name) {
            return Vec::new();
        }
        let prefix = &name.labels[..name.labels.len() - self.name.labels.len()];
        let mut encoded = Vec::new();
        for label in prefix {
            encoded.extend(label.iter().map(|c| c.to_ascii_lowercase()));
        }
        base32_decode(&self.alphabet, &encoded).unwrap_or_default()
    }
}
