use std::{collections::HashMap, io};

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_BADVERS: u8 = 16;

/// Private-use EDNS option (RFC 6891 range 65001..=65534) carrying
/// the original resolver IP (4 or 16 raw bytes) stamped by a local
/// dns-router before forwarding to a SlowDNS backend, whose UDP
/// source would otherwise be the router itself (127.0.0.1). The
/// SlowDNS server only trusts it from a loopback peer, mirroring
/// the X-Forwarded-For trust model; direct public queries carrying
/// it are ignored, so it cannot spoof the online map.
pub const EDNS_OPTION_FORWARDED_RESOLVER: u16 = 65001;

#[derive(Debug, Clone, Default)]
pub struct DnsQuestion {
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    pub has_opt: bool,
    pub edns_payload: usize,
    pub edns_version: u8,
    pub opt_count: usize,
    /// Resolver IP forwarded by a local dns-router via
    /// [`EDNS_OPTION_FORWARDED_RESOLVER`], when present and exact.
    pub forwarded_resolver_ip: Option<std::net::IpAddr>,
    pub questions: Vec<DnsQuestion>,
}

impl DnsQuery {
    /// Adaptive EDNS: the configured MTU is a ceiling, not a minimum.
    /// A resolver advertising less (provider resolvers mix 512 and 1232)
    /// caps this response to its advertised size; no EDNS means the
    /// classic 512-byte DNS limit. Never FORMERR for a small EDNS size.
    pub fn effective_response_limit(&self, ceiling: usize) -> usize {
        ceiling.min(self.edns_payload.max(512))
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        self.questions
            .first()
            .map(|question| question.labels.as_slice())
            .unwrap_or(&[])
    }

    pub fn qtype(&self) -> u16 {
        self.questions
            .first()
            .map(|question| question.qtype)
            .unwrap_or(0)
    }

    pub fn qclass(&self) -> u16 {
        self.questions
            .first()
            .map(|question| question.qclass)
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub query: DnsQuery,
    pub rcode: u8,
    pub extended_rcode: u8,
    pub authoritative: bool,
    pub answer: Option<Vec<u8>>,
}

fn read_u16(buf: &[u8], pos: usize) -> io::Result<u16> {
    let s = buf
        .get(pos..pos + 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "DNS u16"))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}
fn read_u32(buf: &[u8], pos: usize) -> io::Result<u32> {
    let s = buf
        .get(pos..pos + 4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "DNS u32"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_name(buf: &[u8], start: usize) -> io::Result<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next = None;
    let mut jumps = 0usize;
    let mut wire_len = 1usize;
    loop {
        let len = *buf
            .get(pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "DNS name"))?;
        if len & 0xC0 == 0xC0 {
            let second = *buf.get(pos + 1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "DNS compression pointer")
            })?;
            let pointer = (((len & 0x3f) as usize) << 8) | second as usize;
            if pointer >= buf.len() || jumps >= 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DNS compression pointer",
                ));
            }
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = pointer;
            jumps += 1;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS label type",
            ));
        }
        pos += 1;
        if len == 0 {
            break;
        }
        let n = len as usize;
        let label = buf
            .get(pos..pos + n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "DNS label"))?;
        wire_len += n + 1;
        if wire_len > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS name exceeds 255 bytes",
            ));
        }
        labels.push(label.to_vec());
        pos += n;
    }
    Ok((labels, next.unwrap_or(pos)))
}

struct OptInfo {
    payload: usize,
    version: u8,
    forwarded_resolver_ip: Option<std::net::IpAddr>,
}

fn skip_rr(buf: &[u8], mut pos: usize) -> io::Result<(usize, Option<OptInfo>)> {
    let (_, next) = decode_name(buf, pos)?;
    pos = next;
    if pos + 10 > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "DNS RR header",
        ));
    }
    let typ = read_u16(buf, pos)?;
    let class = read_u16(buf, pos + 2)? as usize;
    let ttl = read_u32(buf, pos + 4)?;
    let rdlen = read_u16(buf, pos + 8)? as usize;
    let data_pos = pos + 10;
    if data_pos + rdlen > buf.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DNS RR data"));
    }
    let opt = if typ == 41 {
        // Scan EDNS options tolerantly: a malformed option tail is
        // ignored rather than rejecting the whole query (the Go
        // reference does not validate option bodies either).
        let mut forwarded_resolver_ip = None;
        let mut opt_pos = data_pos;
        let end = data_pos + rdlen;
        while opt_pos + 4 <= end {
            let code = read_u16(buf, opt_pos)?;
            let len = read_u16(buf, opt_pos + 2)? as usize;
            let value = opt_pos + 4;
            if value + len > end {
                break;
            }
            if code == EDNS_OPTION_FORWARDED_RESOLVER {
                forwarded_resolver_ip = match &buf[value..value + len] {
                    bytes @ [_, _, _, _] => {
                        Some(std::net::IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()))
                    }
                    bytes @ [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] => {
                        Some(std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()))
                    }
                    _ => None,
                };
            }
            opt_pos = value + len;
        }
        Some(OptInfo {
            payload: class,
            version: ((ttl >> 16) & 0xff) as u8,
            forwarded_resolver_ip,
        })
    } else {
        None
    };
    Ok((data_pos + rdlen, opt))
}

pub fn parse_query(buf: &[u8]) -> io::Result<DnsQuery> {
    if buf.len() < 12 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DNS header"));
    }
    let id = read_u16(buf, 0)?;
    let flags = read_u16(buf, 2)?;
    if flags & 0x8000 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a DNS query",
        ));
    }
    let qd = read_u16(buf, 4)? as usize;
    let an = read_u16(buf, 6)? as usize;
    let ns = read_u16(buf, 8)? as usize;
    let ar = read_u16(buf, 10)? as usize;
    let mut pos = 12;
    // A normal DNS query has one question. Bound the speculative allocation so
    // a malformed large QDCOUNT cannot reserve the whole packet limit up front.
    let mut questions = Vec::with_capacity(qd.min(4));
    for _ in 0..qd {
        let (labels, next) = decode_name(buf, pos)?;
        let qtype = read_u16(buf, next)?;
        let qclass = read_u16(buf, next + 2)?;
        pos = next + 4;
        questions.push(DnsQuestion {
            labels,
            qtype,
            qclass,
        });
    }
    let mut has_opt = false;
    let mut opt_count = 0usize;
    let mut edns_payload = 0usize;
    let mut edns_version = 0u8;
    let mut forwarded_resolver_ip = None;
    for section in 0..(an + ns + ar) {
        let (next, opt) = skip_rr(buf, pos)?;
        if let Some(opt) = opt
            && section >= an + ns
        {
            has_opt = true;
            if opt_count == 0 {
                edns_payload = opt.payload;
                edns_version = opt.version;
                forwarded_resolver_ip = opt.forwarded_resolver_ip;
            }
            opt_count += 1;
        }
        pos = next;
    }
    if pos != buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after DNS message",
        ));
    }
    Ok(DnsQuery {
        id,
        flags,
        has_opt,
        edns_payload,
        edns_version,
        opt_count,
        forwarded_resolver_ip,
        questions,
    })
}

fn encode_name<'a>(
    labels: &'a [Vec<u8>],
    out: &mut Vec<u8>,
    cache: &mut HashMap<&'a [Vec<u8>], usize>,
) -> io::Result<()> {
    if labels
        .iter()
        .any(|label| label.is_empty() || label.len() > 63)
        || name_wire_len(labels) > 255
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS name",
        ));
    }
    for i in 0..labels.len() {
        if let Some(&pointer) = cache.get(&labels[i..])
            && pointer <= 0x3fff
        {
            out.extend_from_slice(&(0xc000 | pointer as u16).to_be_bytes());
            return Ok(());
        }
        cache.insert(&labels[i..], out.len());
        out.push(labels[i].len() as u8);
        out.extend_from_slice(&labels[i]);
    }
    out.push(0);
    Ok(())
}

fn encode_name_without_cache(labels: &[Vec<u8>], out: &mut Vec<u8>) -> io::Result<()> {
    if labels
        .iter()
        .any(|label| label.is_empty() || label.len() > 63)
        || name_wire_len(labels) > 255
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS name",
        ));
    }
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    Ok(())
}

impl DnsResponse {
    #[cfg(test)]
    pub fn to_wire(&self, max_size: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(512);
        self.to_wire_into(max_size, &mut out)?;
        Ok(out)
    }

    pub fn to_wire_into(&self, max_size: usize, out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        let q = &self.query;
        out.extend_from_slice(&q.id.to_be_bytes());
        let mut flags = 0x8000u16 | (self.rcode as u16 & 0x0f);
        if self.authoritative {
            flags |= 0x0400;
        }
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(q.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answer.is_some() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&(q.has_opt as u16).to_be_bytes());
        if q.questions.len() == 1 {
            encode_name_without_cache(&q.questions[0].labels, out)?;
        } else {
            let mut cache = HashMap::new();
            for question in &q.questions {
                encode_name(&question.labels, out, &mut cache)?;
                out.extend_from_slice(&question.qtype.to_be_bytes());
                out.extend_from_slice(&question.qclass.to_be_bytes());
            }
        }
        if q.questions.len() == 1 {
            let question = &q.questions[0];
            out.extend_from_slice(&question.qtype.to_be_bytes());
            out.extend_from_slice(&question.qclass.to_be_bytes());
        }
        if let Some(rdata) = &self.answer {
            if q.questions.len() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "answer requires one question",
                ));
            }
            // The first question always starts at offset 12. Reuse its name
            // with a pointer instead of allocating a compression map for the
            // common one-question response.
            out.extend_from_slice(&0xc00cu16.to_be_bytes());
            out.extend_from_slice(&q.qtype().to_be_bytes());
            out.extend_from_slice(&q.qclass().to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            if rdata.len() > u16::MAX as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "RDATA too long"));
            }
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        if q.has_opt {
            out.push(0); // root owner
            out.extend_from_slice(&41u16.to_be_bytes());
            out.extend_from_slice(&4096u16.to_be_bytes()); // match the Go reference server response
            let ttl = (self.extended_rcode as u32) << 24;
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        if out.len() > max_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("DNS response {} exceeds limit {}", out.len(), max_size),
            ));
        }
        Ok(())
    }
}

pub fn name_wire_len(labels: &[Vec<u8>]) -> usize {
    labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_with_opt(qtype: u16, qname: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for label in qname {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&41u16.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    #[test]
    fn parses_edns_and_question() {
        let packet = query_with_opt(2, &[b"ABC", b"t", b"example", b"com"]);
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.qtype(), 2);
        assert!(parsed.has_opt);
        assert_eq!(parsed.edns_payload, 1232);
        assert_eq!(parsed.edns_version, 0);
    }

    #[test]
    fn parses_forwarded_resolver_option() {
        // dns-router stamp: private EDNS option with the raw
        // resolver IP, alongside the usual payload size.
        let mut packet = query_with_opt(16, &[b"ABC", b"t"]);
        let rdlen_pos = packet.len() - 2;
        packet[rdlen_pos..].copy_from_slice(&8u16.to_be_bytes());
        packet.extend_from_slice(&EDNS_OPTION_FORWARDED_RESOLVER.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 7]);
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(
            parsed.forwarded_resolver_ip,
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(parsed.edns_payload, 1232);

        // IPv6 stamp.
        let mut packet = query_with_opt(16, &[b"ABC", b"t"]);
        let rdlen_pos = packet.len() - 2;
        packet[rdlen_pos..].copy_from_slice(&20u16.to_be_bytes());
        packet.extend_from_slice(&EDNS_OPTION_FORWARDED_RESOLVER.to_be_bytes());
        packet.extend_from_slice(&16u16.to_be_bytes());
        packet.extend_from_slice(
            &"2001:db8::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(
            parsed.forwarded_resolver_ip,
            Some("2001:db8::7".parse().unwrap())
        );

        // Wrong length and absent option both yield None, query
        // still parses.
        let mut packet = query_with_opt(16, &[b"ABC", b"t"]);
        let rdlen_pos = packet.len() - 2;
        packet[rdlen_pos..].copy_from_slice(&7u16.to_be_bytes());
        packet.extend_from_slice(&EDNS_OPTION_FORWARDED_RESOLVER.to_be_bytes());
        packet.extend_from_slice(&3u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113]);
        assert_eq!(parse_query(&packet).unwrap().forwarded_resolver_ip, None);
        let packet = query_with_opt(16, &[b"ABC", b"t"]);
        assert_eq!(parse_query(&packet).unwrap().forwarded_resolver_ip, None);
    }

    #[test]
    fn builds_ns_response_without_suffix() {
        let packet = query_with_opt(2, &[b"ABC", b"t", b"example", b"com"]);
        let query = parse_query(&packet).unwrap();
        let response = DnsResponse {
            query,
            rcode: RCODE_NOERROR,
            extended_rcode: 0,
            authoritative: true,
            answer: Some(vec![8, b'N', b'B', b'S', b'W', b'Y', b'3', b'D', b'P', 0]),
        }
        .to_wire(1232)
        .unwrap();
        assert!(response.len() < 1232);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert!(
            !response
                .windows(b"dnstt.invalid".len())
                .any(|w| w == b"dnstt.invalid")
        );
    }

    #[test]
    fn compressed_questions_survive_formerr_and_trailing_bytes_are_rejected() {
        let mut wire = query_with_opt(16, &[b"ABC", b"t"]);
        let question_end = wire.len() - 11;
        wire[5] = 2;
        wire.splice(question_end..question_end, [0xc0, 0x0c, 0, 16, 0, 1]);
        let query = parse_query(&wire).unwrap();
        assert_eq!(query.questions.len(), 2);
        let (response, _) = super::super::response_for(query, &[b"t".to_vec()], 1232);
        let response = response.to_wire(1232).unwrap();
        assert_eq!(&response[2..6], &[0x80, 1, 0, 2]);
        assert_eq!(
            &response[question_end..question_end + 6],
            &[0xc0, 0x0c, 0, 16, 0, 1]
        );
        wire.push(0);
        assert!(parse_query(&wire).is_err());
    }

    #[test]
    fn compression_pointer_limit_is_ten_like_go() {
        for count in [10, 11] {
            let mut wire = Vec::new();
            for i in 0..count {
                wire.extend_from_slice(&(0xc000u16 | ((i + 1) * 2)).to_be_bytes());
            }
            wire.push(0);
            assert_eq!(decode_name(&wire, 0).is_ok(), count == 10);
        }
    }
}
