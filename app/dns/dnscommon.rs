use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

pub fn fqdn(domain: &str) -> String {
    if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{}.", domain)
    }
}

#[derive(Debug, Clone)]
pub struct IPRecord {
    pub req_id: u16,
    pub ips: Vec<IpAddr>,
    pub expire: Instant,
    pub rcode: u8,
    pub truncated: bool,
}

impl IPRecord {
    pub fn new(req_id: u16, ips: Vec<IpAddr>, ttl: Duration, rcode: u8) -> Self {
        Self {
            req_id,
            ips,
            expire: Instant::now() + ttl,
            rcode,
            truncated: false,
        }
    }
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expire
    }
    pub fn get_ips(&self) -> Option<&[IpAddr]> {
        if self.is_expired() || self.rcode != 0 || self.ips.is_empty() {
            None
        } else {
            Some(&self.ips)
        }
    }
}

// Wire helpers mirror app/dns/dnscommon.go and x/net/dnsmessage's parser.
use crate::common::errors::{Error, Result, log_info_inner};

impl IPRecord {
    pub fn signed_ttl(&self) -> i32 {
        let now = Instant::now();
        let seconds = if self.expire >= now {
            (self.expire - now).as_secs_f64()
        } else {
            -(now - self.expire).as_secs_f64()
        };
        let ttl = seconds.ceil();
        // The checked Go/amd64 baseline converts an out-of-range float64 to
        // MinInt32. Rust's saturating float cast would return MaxInt32 for
        // large positive wire TTLs, and negating a narrowed duration can panic.
        if ttl < f64::from(i32::MIN) || ttl > f64::from(i32::MAX) {
            i32::MIN
        } else {
            ttl as i32
        }
    }
    pub fn ttl(&self) -> u32 {
        self.expire
            .saturating_duration_since(Instant::now())
            .as_secs_f64()
            .ceil() as u32
    }
    pub fn into_result(self) -> Result<(Vec<IpAddr>, u32)> {
        let ttl = self.ttl();
        if self.rcode != 0 {
            return Err(Error::DnsRCode(self.rcode.into()));
        }
        if self.ips.is_empty() {
            return Err(Error::DnsEmptyResponse);
        }
        Ok((self.ips, ttl))
    }
}

fn malformed() -> Error {
    Error::Protocol("Malformed DNS response".into())
}

// SkipAllQuestions does not follow compression pointers, unlike AnswerHeader.
fn skip_name(message: &[u8], mut offset: usize) -> Result<usize> {
    loop {
        let length = *message.get(offset).ok_or_else(malformed)?;
        offset += 1;
        match length & 0xc0 {
            0 => {
                if length == 0 {
                    return Ok(offset);
                }
                offset += usize::from(length);
                if offset > message.len() {
                    return Err(malformed());
                }
            }
            0xc0 => return Ok(offset + 1),
            _ => return Err(malformed()),
        }
    }
}

fn unpack_name(message: &[u8], offset: usize) -> Result<usize> {
    let mut cursor = offset;
    let mut next = None;
    let mut pointers = 0;
    let mut name_length = 0;
    loop {
        let length = *message.get(cursor).ok_or_else(malformed)?;
        cursor += 1;
        match length & 0xc0 {
            0 => {
                if length == 0 {
                    return Ok(next.unwrap_or(cursor));
                }
                let label = message
                    .get(cursor..cursor + usize::from(length))
                    .ok_or_else(malformed)?;
                if label.contains(&b'.') || name_length + label.len() >= 255 {
                    return Err(malformed());
                }
                name_length += label.len() + 1;
                cursor += label.len();
            }
            0xc0 => {
                let low = *message.get(cursor).ok_or_else(malformed)?;
                cursor += 1;
                next.get_or_insert(cursor);
                pointers += 1;
                if pointers > 10 {
                    return Err(malformed());
                }
                cursor = (usize::from(length ^ 0xc0) << 8) | usize::from(low);
            }
            _ => return Err(malformed()),
        }
    }
}

/// Best-effort dotted name at `offset`, for parse-failure log lines
/// (Go logs the partially parsed `ah.Name`).
fn name_at(message: &[u8], mut offset: usize) -> String {
    let mut name = String::new();
    let mut pointers = 0;
    loop {
        let Some(&length) = message.get(offset) else {
            return name;
        };
        offset += 1;
        match length & 0xc0 {
            0 => {
                if length == 0 {
                    if name.is_empty() {
                        name.push('.');
                    }
                    return name;
                }
                let Some(label) = message.get(offset..offset + usize::from(length)) else {
                    return name;
                };
                name.push_str(&String::from_utf8_lossy(label));
                name.push('.');
                offset += label.len();
            }
            0xc0 => {
                let Some(&low) = message.get(offset) else {
                    return name;
                };
                pointers += 1;
                if pointers > 10 {
                    return name;
                }
                offset = (usize::from(length ^ 0xc0) << 8) | usize::from(low);
            }
            _ => return name,
        }
    }
}

pub fn parse_response(message: &[u8]) -> Result<IPRecord> {
    if message.len() < 12 {
        return Err(malformed());
    }
    let read16 = |position: usize| u16::from_be_bytes([message[position], message[position + 1]]);
    let mut cursor = 12;
    for _ in 0..read16(4) {
        cursor = skip_name(message, cursor)?;
        if cursor + 4 > message.len() {
            return Err(malformed());
        }
        cursor += 4;
    }
    let mut record = IPRecord::new(
        read16(0),
        Vec::new(),
        Duration::from_secs(300),
        message[3] & 15,
    );
    record.truncated = message[2] & 2 != 0;
    let mut minimum_ttl = None;
    for _ in 0..read16(6) {
        let name = name_at(message, cursor);
        let Ok(offset) = unpack_name(message, cursor) else {
            log_info_inner(
                malformed(),
                format!("failed to parse answer section for domain: {name}"),
            );
            break;
        };
        cursor = offset;
        if cursor + 10 > message.len() {
            log_info_inner(
                malformed(),
                format!("failed to parse answer section for domain: {name}"),
            );
            break;
        }
        let kind = read16(cursor);
        let ttl = u32::from_be_bytes(message[cursor + 4..cursor + 8].try_into().unwrap()).max(1);
        minimum_ttl = Some(minimum_ttl.map_or(ttl, |previous: u32| previous.min(ttl)));
        let length = usize::from(read16(cursor + 8));
        cursor += 10;
        // dnsmessage.AResource reads fixed bytes but advances by RDLENGTH,
        // including inconsistent lengths. Preserve that upstream behavior.
        match kind {
            1 => {
                let Some(data) = message.get(cursor..cursor + 4) else {
                    log_info_inner(
                        malformed(),
                        format!("failed to parse A record for domain: {name}"),
                    );
                    break;
                };
                record.ips.push(IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(data).unwrap(),
                )));
            }
            28 => {
                let Some(data) = message.get(cursor..cursor + 16) else {
                    log_info_inner(
                        malformed(),
                        format!("failed to parse AAAA record for domain: {name}"),
                    );
                    break;
                };
                let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap());
                if ip.to_ipv4_mapped().is_none() {
                    record.ips.push(IpAddr::V6(ip));
                }
            }
            _ if cursor + length > message.len() => {
                log_info_inner(malformed(), "failed to skip answer");
                break;
            }
            _ => {}
        }
        cursor += length;
    }
    record.expire = Instant::now() + Duration::from_secs(minimum_ttl.unwrap_or(300).into());
    Ok(record)
}

/// Build one request using Go's uncompressed dnsmessage.Message wire layout.
/// EDNS payload length, extended RCode and DO bit match genEDNS0Options.
pub fn build_query(
    domain: &str,
    qtype: u16,
    id: u16,
    client_ip: Option<IpAddr>,
    padding: usize,
) -> Result<Vec<u8>> {
    let name = fqdn(domain);
    if name.len() > 255 {
        return Err(Error::Protocol("DNS name too long".into()));
    }
    let mut message = id.to_be_bytes().to_vec();
    message.extend_from_slice(&[
        1,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        u8::from(client_ip.is_some() || padding != 0),
    ]);
    if name != "." {
        for label in name[..name.len() - 1].split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(Error::Protocol("Invalid DNS label".into()));
            }
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&[0, 1]);
    if client_ip.is_some() || padding != 0 {
        let mut options = Vec::new();
        if let Some(ip) = client_ip {
            let (family, prefix, bytes): (u16, u8, Vec<u8>) = match ip {
                IpAddr::V4(ip) => (1, 24, ip.octets()[..3].to_vec()),
                IpAddr::V6(ip) => (2, 96, ip.octets()[..12].to_vec()),
            };
            options.extend_from_slice(&8u16.to_be_bytes());
            options.extend_from_slice(&((bytes.len() + 4) as u16).to_be_bytes());
            options.extend_from_slice(&family.to_be_bytes());
            options.extend_from_slice(&[prefix, 0]);
            options.extend_from_slice(&bytes);
        }
        if padding != 0 {
            let count = u16::try_from(padding).map_err(|_| Error::BufferOverflow)?;
            options.extend_from_slice(&12u16.to_be_bytes());
            options.extend_from_slice(&count.to_be_bytes());
            options.resize(options.len() + padding, 0);
        }
        append_edns(&mut message, &options)?;
    }
    Ok(message)
}

fn append_edns(message: &mut Vec<u8>, options: &[u8]) -> Result<()> {
    let size = u16::try_from(options.len()).map_err(|_| Error::BufferOverflow)?;
    message.extend_from_slice(&[0, 0, 41, 5, 70, 0xe0, 0, 0x80, 0]);
    message.extend_from_slice(&size.to_be_bytes());
    message.extend_from_slice(options);
    Ok(())
}

pub fn retry_with_edns(message: &mut Vec<u8>, id: u16) -> Result<()> {
    if message.len() < 12 {
        return Err(malformed());
    }
    message[..2].copy_from_slice(&id.to_be_bytes());
    message[10..12].copy_from_slice(&1u16.to_be_bytes());
    append_edns(message, &[])
}
