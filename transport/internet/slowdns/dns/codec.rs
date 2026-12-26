use super::base32;
use bytes::Bytes;
use std::io;

pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_NULL: u16 = 10;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_HINFO: u16 = 13;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_NAPTR: u16 = 35;
pub const QTYPE_DNAME: u16 = 39;
pub const QTYPE_RRSIG: u16 = 46;
pub const QTYPE_DNSKEY: u16 = 48;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_SPF: u16 = 99;
pub const QTYPE_URI: u16 = 256;
pub const QTYPE_CAA: u16 = 257;

pub fn supported_qtype(qtype: u16) -> bool {
    matches!(
        qtype,
        QTYPE_NS
            | QTYPE_CNAME
            | QTYPE_SOA
            | QTYPE_NULL
            | QTYPE_PTR
            | QTYPE_HINFO
            | QTYPE_MX
            | QTYPE_TXT
            | QTYPE_SRV
            | QTYPE_NAPTR
            | QTYPE_DNAME
            | QTYPE_SPF
            | QTYPE_URI
            | QTYPE_CAA
            | QTYPE_RRSIG
            | QTYPE_DNSKEY
            | QTYPE_SVCB
    )
}

#[derive(Debug, Clone)]
pub struct DecodedUpload {
    pub client_id: [u8; 8],
    pub packets: Vec<Bytes>,
}

pub(super) fn decode_payload(
    labels: &[Vec<u8>],
    domain_labels: &[Vec<u8>],
    encoded: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    encoded.clear();
    if labels.len() < domain_labels.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QNAME shorter than tunnel domain",
        ));
    }
    let split = labels.len() - domain_labels.len();
    if !labels[split..]
        .iter()
        .zip(domain_labels)
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QNAME outside tunnel domain",
        ));
    }
    for label in &labels[..split] {
        encoded.extend(label.iter().map(u8::to_ascii_uppercase));
    }
    let payload = base32::decode(encoded)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Base32 decode"))?;
    Ok(payload)
}

#[cfg(test)]
pub fn decode_upload(labels: &[Vec<u8>], domain_labels: &[Vec<u8>]) -> io::Result<DecodedUpload> {
    parse_upload(decode_payload(labels, domain_labels, &mut Vec::new())?)
}

pub(super) fn parse_upload(payload: Vec<u8>) -> io::Result<DecodedUpload> {
    if payload.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upload does not contain 8-byte ClientID",
        ));
    }
    let mut client_id = [0u8; 8];
    client_id.copy_from_slice(&payload[..8]);
    // One bounded QNAME backing allocation; each KCP packet shares a slice.
    let payload = Bytes::from(payload);
    let mut packets = Vec::new();
    let mut pos = 8usize;
    while pos < payload.len() {
        let prefix = payload[pos];
        pos += 1;
        if prefix >= 224 {
            let padding = (prefix - 224) as usize;
            if payload.len().saturating_sub(pos) < padding {
                break;
            }
            pos += padding;
            continue;
        }
        let len = prefix as usize;
        if payload.len().saturating_sub(pos) < len {
            break;
        }
        packets.push(payload.slice(pos..pos + len));
        pos += len;
    }
    Ok(DecodedUpload { client_id, packets })
}

/// Encoded RDATA size without allocating a dummy payload or carrier string.
fn rdata_len(qtype: u16, payload_len: usize) -> Option<usize> {
    match qtype {
        QTYPE_TXT | QTYPE_SPF => payload_len.checked_add(payload_len.div_ceil(255).max(1)),
        QTYPE_NULL => Some(payload_len),
        // DNSKEY: flags(2) + protocol(1) + algorithm(1) = 4 byte header
        QTYPE_DNSKEY => payload_len.checked_add(4),
        // RRSIG: type_covered(2) + algorithm(1) + labels(1) + orig_ttl(4)
        //        + expiration(4) + inception(4) + key_tag(2) + signer_name(1 root)
        //        = 19 byte header
        QTYPE_RRSIG => payload_len.checked_add(19),
        QTYPE_NS | QTYPE_CNAME | QTYPE_PTR | QTYPE_DNAME | QTYPE_MX | QTYPE_SRV | QTYPE_SOA
        | QTYPE_NAPTR => {
            let encoded = payload_len.checked_mul(8)?.checked_add(4)? / 5;
            let name = encoded.checked_add(encoded.div_ceil(63))?.checked_add(1)?;
            if name > 255 {
                return None;
            }
            name.checked_add(match qtype {
                QTYPE_MX => 2,
                QTYPE_SRV => 6,
                // An empty RNAME root and five 32-bit counters.
                QTYPE_SOA => 21,
                // Order, preference and three empty character-strings.
                QTYPE_NAPTR => 7,
                _ => 0,
            })
        }
        // Flags, a one-byte tag length and a one-byte tag, then the value.
        QTYPE_CAA => payload_len.checked_add(3),
        // CPU and OS, two character-strings of at most 255 bytes each.
        QTYPE_HINFO if payload_len <= 510 => payload_len.checked_add(2),
        // Priority and weight, then the target.
        QTYPE_URI => payload_len.checked_add(4),
        // SVCB: priority(2) + root target(1) + SvcParam key 0xff00(2)
        // + value length(2), then the raw bundle.
        QTYPE_SVCB if payload_len <= u16::MAX as usize => payload_len.checked_add(7),
        _ => None,
    }
}

pub fn encode_downstream_into(qtype: u16, payload: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    let size = rdata_len(qtype, payload.len())?;
    out.reserve(size);
    match qtype {
        QTYPE_TXT | QTYPE_SPF => {
            if payload.is_empty() {
                out.push(0);
            }
            for chunk in payload.chunks(255) {
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        QTYPE_NULL => out.extend_from_slice(payload),
        // CAA flags (0), tag length (1) and tag "i", then the raw value.
        QTYPE_CAA => {
            out.extend_from_slice(&[0, 1, b'i']);
            out.extend_from_slice(payload);
        }
        // CPU and OS as two raw character-strings.
        QTYPE_HINFO => {
            let split = payload.len().min(255);
            let (cpu, os) = payload.split_at(split);
            out.push(cpu.len() as u8);
            out.extend_from_slice(cpu);
            out.push(os.len() as u8);
            out.extend_from_slice(os);
        }
        // Priority 1 and weight 1, then the target.
        QTYPE_URI => {
            out.extend_from_slice(&[0, 1, 0, 1]);
            out.extend_from_slice(payload);
        }
        // SVCB ServiceMode: priority 1, root target, private-use
        // SvcParamKey 0xff00 carrying the raw bundle. This is the
        // framing provider resolvers that drop TXT answers (XL)
        // pass through for qtype 64.
        QTYPE_SVCB => {
            let len = u16::try_from(payload.len()).ok()?;
            out.extend_from_slice(&[0, 1, 0, 0xff, 0x00]);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
        }
        // DNSKEY: flags=256 (ZONE), protocol=3, algorithm=0 (placeholder), lalu key
        QTYPE_DNSKEY => {
            out.extend_from_slice(&[0x01, 0x00, 0x03, 0x00]);
            out.extend_from_slice(payload);
        }
        // RRSIG: header 19 byte, signer_name = root, lalu signature
        QTYPE_RRSIG => {
            out.extend_from_slice(&[
                0x00, 0x00, // type_covered = 0 (placeholder)
                0x00, // algorithm
                0x00, // labels
                0x00, 0x00, 0x00, 0x00, // original TTL
                0x00, 0x00, 0x00, 0x00, // expiration
                0x00, 0x00, 0x00, 0x00, // inception
                0x00, 0x00, // key tag
                0x00, // signer_name = root
            ]);
            out.extend_from_slice(payload);
        }
        QTYPE_NS | QTYPE_CNAME | QTYPE_PTR | QTYPE_DNAME | QTYPE_MX | QTYPE_SRV | QTYPE_SOA
        | QTYPE_NAPTR => {
            match qtype {
                QTYPE_MX => out.extend_from_slice(&[0, 10]),
                QTYPE_SRV => out.extend_from_slice(&[0; 6]),
                // Order, preference and three empty character-strings.
                QTYPE_NAPTR => out.extend_from_slice(&[0; 7]),
                _ => {}
            }
            // A DNS name is at most 255 bytes; its Base32 text fits this scratch.
            let mut encoded = [0u8; 250];
            let len = base32::encode_len(payload.len());
            base32::encode_mut(payload, &mut encoded[..len]);
            for label in encoded[..len].chunks(63) {
                out.push(label.len() as u8);
                out.extend_from_slice(label);
            }
            out.push(0);
            if qtype == QTYPE_SOA {
                // An empty RNAME (the root) and the five counters, as dnstt's
                // Go encoder writes them.
                out.push(0);
                out.extend_from_slice(&[0; 20]);
            }
        }
        _ => return None,
    }
    Some(())
}

/// Decodes one authoritative DNS answer into the framed KCP datagrams it
/// carries. The checks intentionally mirror the client decoder in the
/// xray-rust baseline: one question, one matching answer, matching QTYPE and
/// tunnel suffix, and a complete two-byte datagram framing.
pub fn decode_downstream(response: &[u8], qtype: u16, domain: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    if response.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || flags & 0x000f != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([response[4], response[5]]);
    let answers = u16::from_be_bytes([response[6], response[7]]);
    if questions != 1 || answers != 1 {
        return None;
    }
    let (question_name, mut offset) = read_name(response, 12)?;
    if !name_under(&question_name, domain) {
        return None;
    }
    let question_type = read_u16(response, offset)?;
    offset += 2;
    let _question_class = read_u16(response, offset)?;
    offset += 2;
    if question_type != qtype {
        return None;
    }
    let (answer_name, next) = read_name(response, offset)?;
    offset = next;
    if !name_under(&answer_name, domain) {
        return None;
    }
    let answer_type = read_u16(response, offset)?;
    offset += 2;
    let _answer_class = read_u16(response, offset)?;
    offset += 2;
    let _ttl = read_u32(response, offset)?;
    offset += 4;
    let length = usize::from(read_u16(response, offset)?);
    offset += 2;
    let end = offset.checked_add(length)?;
    let rdata = response.get(offset..end)?;
    if answer_type != qtype {
        return None;
    }
    let payload = decode_rdata(response, qtype, offset, rdata)?;
    decode_framed(payload)
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        buf.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_name(buf: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut next = None;
    let mut jumps = 0;
    loop {
        let length = *buf.get(offset)?;
        if length & 0xc0 == 0xc0 {
            let second = *buf.get(offset + 1)?;
            let pointer = usize::from(((u16::from(length & 0x3f)) << 8) | u16::from(second));
            if pointer >= buf.len() || jumps >= 10 {
                return None;
            }
            next.get_or_insert(offset + 2);
            offset = pointer;
            jumps += 1;
            continue;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        offset += 1;
        if length == 0 {
            return Some((labels, next.unwrap_or(offset)));
        }
        let end = offset.checked_add(usize::from(length))?;
        labels.push(buf.get(offset..end)?.to_vec());
        offset = end;
    }
}

fn name_under(name: &[Vec<u8>], domain: &[Vec<u8>]) -> bool {
    name.len() >= domain.len()
        && name[name.len() - domain.len()..]
            .iter()
            .zip(domain)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn decode_rdata<'a>(
    message: &'a [u8],
    qtype: u16,
    offset: usize,
    rdata: &'a [u8],
) -> Option<Vec<u8>> {
    let raw = match qtype {
        QTYPE_TXT | QTYPE_SPF => {
            let mut out = Vec::new();
            let mut at = 0;
            while at < rdata.len() {
                let size = usize::from(*rdata.get(at)?);
                at += 1;
                out.extend_from_slice(rdata.get(at..at + size)?);
                at += size;
            }
            out
        }
        QTYPE_NULL => rdata.to_vec(),
        QTYPE_DNSKEY => rdata.get(4..)?.to_vec(),
        QTYPE_RRSIG => rdata.get(19..)?.to_vec(),
        QTYPE_CAA => {
            let tag_len = usize::from(*rdata.get(1)?);
            rdata.get(2 + tag_len..)?.to_vec()
        }
        QTYPE_URI => rdata.get(4..)?.to_vec(),
        QTYPE_SVCB => {
            // Priority(2), then an uncompressed target name, then
            // SvcParams; the bundle rides in private-use key 0xff00.
            // Other keys are skipped so a resolver that rewrites or
            // adds params does not break decoding.
            let mut at = 2usize;
            loop {
                let size = usize::from(*rdata.get(at)?);
                if size & 0xc0 != 0 {
                    return None;
                }
                at = at.checked_add(1 + size)?;
                if size == 0 {
                    break;
                }
                if at > rdata.len() {
                    return None;
                }
            }
            loop {
                let key = read_u16(rdata, at)?;
                let size = usize::from(read_u16(rdata, at + 2)?);
                let value = rdata.get(at + 4..at + 4 + size)?;
                if key == 0xff00 {
                    break value.to_vec();
                }
                at = at.checked_add(4 + size)?;
            }
        }
        QTYPE_HINFO => {
            let first = usize::from(*rdata.first()?);
            let first_end = 1 + first;
            let second = usize::from(*rdata.get(first_end)?);
            let second_end = first_end + 1 + second;
            let mut out = Vec::with_capacity(first + second);
            out.extend_from_slice(rdata.get(1..first_end)?);
            out.extend_from_slice(rdata.get(first_end + 1..second_end)?);
            out
        }
        QTYPE_NS | QTYPE_CNAME | QTYPE_PTR | QTYPE_DNAME | QTYPE_MX | QTYPE_SRV | QTYPE_SOA
        | QTYPE_NAPTR => {
            let prefix = match qtype {
                QTYPE_MX => 2,
                QTYPE_SRV => 6,
                QTYPE_NAPTR => 4,
                _ => 0,
            };
            let mut at = offset + prefix;
            if qtype == QTYPE_NAPTR {
                for _ in 0..3 {
                    let size = usize::from(*message.get(at)?);
                    at = at.checked_add(1 + size)?;
                }
            }
            let (labels, next) = read_name(message, at)?;
            if qtype == QTYPE_SOA {
                let (_, after_rname) = read_name(message, next)?;
                let _ = message.get(after_rname..after_rname + 20)?;
            }
            let mut encoded = Vec::new();
            for label in labels {
                encoded.extend(label.into_iter().map(|b| b.to_ascii_uppercase()));
            }
            base32::decode(&encoded).ok()?
        }
        _ => return None,
    };
    Some(raw)
}

fn decode_framed(payload: Vec<u8>) -> Option<Vec<Vec<u8>>> {
    let mut offset = 0;
    let mut packets = Vec::new();
    while offset < payload.len() {
        let length = usize::from(u16::from_be_bytes([
            *payload.get(offset)?,
            *payload.get(offset + 1)?,
        ]));
        offset += 2;
        let end = offset.checked_add(length)?;
        packets.push(payload.get(offset..end)?.to_vec());
        offset = end;
    }
    Some(packets)
}

#[cfg(test)]
pub fn encode_downstream(qtype: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    encode_downstream_into(qtype, payload, &mut out)?;
    Some(out)
}

/// Computes the maximum framed downstream payload for a conservative 255-octet
/// question name, including the response OPT record. KCP MTU is capacity - 2.
pub fn compute_capacity(qtype: u16, udp_limit: usize) -> usize {
    let fixed = 12 + 255 + 4 + 2 + 10 + 11;
    let mut low = 0usize;
    let mut high = 32768usize;
    while low + 1 < high {
        let mid = (low + high) / 2;
        let fits = rdata_len(qtype, mid)
            .map(|len| fixed + len <= udp_limit)
            .unwrap_or(false);
        if fits {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ns_has_no_compatibility_suffix() {
        let rdata = encode_downstream(QTYPE_NS, b"hello").unwrap();
        assert_eq!(rdata, b"\x08NBSWY3DP\0");
    }

    #[test]
    fn empty_name_carrier_is_root() {
        assert_eq!(encode_downstream(QTYPE_NS, b"").unwrap(), vec![0]);
        assert_eq!(encode_downstream(QTYPE_CNAME, b"").unwrap(), vec![0]);
    }

    #[test]
    fn empty_txt_is_one_empty_character_string() {
        assert_eq!(encode_downstream(QTYPE_TXT, b"").unwrap(), vec![0]);
        assert_eq!(
            encode_downstream(QTYPE_NULL, b"").unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn dnskey_and_rrsig_headers_are_fixed() {
        // DNSKEY: flags=0x0100 (256/ZONE), protocol=3, algorithm=0, lalu key
        let dnskey = encode_downstream(QTYPE_DNSKEY, b"key").unwrap();
        assert_eq!(&dnskey[..4], &[0x01, 0x00, 0x03, 0x00]);
        assert_eq!(&dnskey[4..], b"key");
        // Empty DNSKEY tetap punya header 4 byte
        assert_eq!(
            encode_downstream(QTYPE_DNSKEY, b"").unwrap(),
            vec![0x01, 0x00, 0x03, 0x00]
        );

        // RRSIG: 19 byte header, signer_name = root, lalu signature
        let rrsig = encode_downstream(QTYPE_RRSIG, b"sig").unwrap();
        assert_eq!(rrsig.len(), 19 + 3);
        assert_eq!(&rrsig[..19], &[0u8; 19]);
        assert_eq!(&rrsig[19..], b"sig");
        // Empty RRSIG tetap punya header 19 byte
        assert_eq!(encode_downstream(QTYPE_RRSIG, b"").unwrap(), vec![0u8; 19]);
    }

    #[test]
    fn svcb_header_and_capacity_match_provider_framing() {
        // Priority 1, root target, SvcParam 0xff00 + uint16 length.
        assert_eq!(
            encode_downstream(QTYPE_SVCB, b"hi").unwrap(),
            vec![0, 1, 0, 0xff, 0x00, 0, 2, b'h', b'i']
        );
        assert_eq!(
            encode_downstream(QTYPE_SVCB, b"").unwrap(),
            vec![0, 1, 0, 0xff, 0x00, 0, 0]
        );
        // 512-byte budget: 211 framed bytes (KCP MTU 209); 1232: 931 (MTU 929).
        assert_eq!(compute_capacity(QTYPE_SVCB, 512), 211);
        assert_eq!(compute_capacity(QTYPE_SVCB, 1232), 931);
    }

    #[test]
    fn carrier_capacities_match_modified_go_wire_budget() {
        for (qtype, expected) in [
            (QTYPE_TXT, 934),
            (QTYPE_NULL, 938),
            (QTYPE_NS, 156),
            (QTYPE_CNAME, 156),
            (QTYPE_PTR, 156),
            (QTYPE_DNAME, 156),
            (QTYPE_MX, 156),
            (QTYPE_SRV, 156),
            (QTYPE_SOA, 156),
            (QTYPE_NAPTR, 156),
            (QTYPE_SPF, 934),
            (QTYPE_CAA, 935),
            (QTYPE_HINFO, 510),
            (QTYPE_URI, 934),
            (QTYPE_DNSKEY, 934),
            (QTYPE_RRSIG, 919),
            (QTYPE_SVCB, 931),
        ] {
            assert_eq!(compute_capacity(qtype, 1232), expected);
            let fixed = 12 + 255 + 4 + 2 + 10 + 11;
            assert!(fixed + encode_downstream(qtype, &vec![0; expected]).unwrap().len() <= 1232);
            assert!(
                encode_downstream(qtype, &vec![0; expected + 1])
                    .map(|encoded| fixed + encoded.len() > 1232)
                    .unwrap_or(true)
            );
        }
    }

    #[test]
    fn soa_is_a_name_then_a_root_rname_and_five_counters() {
        let rdata = encode_downstream(QTYPE_SOA, b"hello").unwrap();
        let mut expected = b"\x08NBSWY3DP\x00".to_vec();
        expected.push(0);
        expected.extend_from_slice(&[0; 20]);
        assert_eq!(rdata, expected);
        // An empty payload is the root MNAME, the root RNAME and the counters.
        let empty = encode_downstream(QTYPE_SOA, b"").unwrap();
        assert_eq!(empty.len(), 22);
        assert_eq!(&empty[..2], &[0, 0]);
        assert_eq!(&empty[2..], &[0; 20]);
    }

    #[test]
    fn mx_srv_prefixes_are_fixed() {
        assert_eq!(&encode_downstream(QTYPE_MX, b"").unwrap()[..2], &[0, 10]);
        assert_eq!(&encode_downstream(QTYPE_SRV, b"").unwrap()[..6], &[0; 6]);
    }

    #[test]
    fn upload_decoder_extracts_client_id_and_kcp_packet() {
        let raw = vec![1, 2, 3, 4, 5, 6, 7, 8, 3, 9, 10, 11];
        let encoded = base32::encode(&raw);
        let mut labels: Vec<Vec<u8>> = encoded.as_bytes().chunks(10).map(|v| v.to_vec()).collect();
        labels.extend([b"t".to_vec(), b"example".to_vec(), b"com".to_vec()]);
        let decoded = decode_upload(
            &labels,
            &[b"t".to_vec(), b"example".to_vec(), b"com".to_vec()],
        )
        .unwrap();
        assert_eq!(decoded.client_id, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(decoded.packets, vec![vec![9, 10, 11]]);
    }

    #[test]
    fn supported_qtype_covers_all_constants() {
        for qtype in [
            QTYPE_NS,
            QTYPE_CNAME,
            QTYPE_SOA,
            QTYPE_NULL,
            QTYPE_PTR,
            QTYPE_HINFO,
            QTYPE_MX,
            QTYPE_TXT,
            QTYPE_SRV,
            QTYPE_NAPTR,
            QTYPE_DNAME,
            QTYPE_RRSIG,
            QTYPE_DNSKEY,
            QTYPE_SPF,
            QTYPE_URI,
            QTYPE_CAA,
            QTYPE_SVCB,
        ] {
            assert!(supported_qtype(qtype), "qtype {qtype} should be supported");
        }
        assert!(!supported_qtype(0));
        assert!(!supported_qtype(1)); // A
        assert!(!supported_qtype(28)); // AAAA
        assert!(!supported_qtype(9999));
    }
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    #[test]
    fn carrier_scratch_matches_independent_expected_wire_at_boundaries() {
        let mut scratch = Vec::with_capacity(2048);
        let pointer = scratch.as_ptr();
        for len in [0, 1, 5, 39, 40, 78, 156, 157, 255, 256, 511, 919, 934, 938] {
            let payload = vec![0xa5; len];
            for qtype in [
                QTYPE_TXT,
                QTYPE_NULL,
                QTYPE_NS,
                QTYPE_CNAME,
                QTYPE_PTR,
                QTYPE_DNAME,
                QTYPE_MX,
                QTYPE_SRV,
                QTYPE_SOA,
                QTYPE_NAPTR,
                QTYPE_SPF,
                QTYPE_CAA,
                QTYPE_HINFO,
                QTYPE_URI,
                QTYPE_DNSKEY,
                QTYPE_RRSIG,
                QTYPE_SVCB,
            ] {
                let mut expected = Vec::new();
                let valid = match qtype {
                    QTYPE_TXT | QTYPE_SPF => {
                        if payload.is_empty() {
                            expected.push(0);
                        }
                        for chunk in payload.chunks(255) {
                            expected.push(chunk.len() as u8);
                            expected.extend_from_slice(chunk);
                        }
                        true
                    }
                    QTYPE_NULL => {
                        expected.extend_from_slice(&payload);
                        true
                    }
                    QTYPE_CAA => {
                        expected.extend_from_slice(&[0, 1, b'i']);
                        expected.extend_from_slice(&payload);
                        true
                    }
                    QTYPE_HINFO => {
                        let split = payload.len().min(255);
                        let (cpu, os) = payload.split_at(split);
                        expected.push(cpu.len() as u8);
                        expected.extend_from_slice(cpu);
                        expected.push(os.len() as u8);
                        expected.extend_from_slice(os);
                        payload.len() <= 510
                    }
                    QTYPE_URI => {
                        expected.extend_from_slice(&[0, 1, 0, 1]);
                        expected.extend_from_slice(&payload);
                        true
                    }
                    QTYPE_DNSKEY => {
                        expected.extend_from_slice(&[0x01, 0x00, 0x03, 0x00]);
                        expected.extend_from_slice(&payload);
                        true
                    }
                    QTYPE_RRSIG => {
                        expected.extend_from_slice(&[
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        ]);
                        expected.extend_from_slice(&payload);
                        true
                    }
                    QTYPE_SVCB => {
                        expected.extend_from_slice(&[0, 1, 0, 0xff, 0x00]);
                        expected.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        expected.extend_from_slice(&payload);
                        true
                    }
                    _ => {
                        let text = base32::encode(&payload);
                        let mut name = Vec::new();
                        for label in text.as_bytes().chunks(63) {
                            name.push(label.len() as u8);
                            name.extend_from_slice(label);
                        }
                        name.push(0);
                        match qtype {
                            QTYPE_MX => expected.extend_from_slice(&[0, 10]),
                            QTYPE_SRV => expected.extend_from_slice(&[0; 6]),
                            QTYPE_NAPTR => expected.extend_from_slice(&[0; 7]),
                            _ => {}
                        }
                        expected.extend_from_slice(&name);
                        if qtype == QTYPE_SOA {
                            expected.push(0);
                            expected.extend_from_slice(&[0; 20]);
                        }
                        name.len() <= 255
                    }
                };
                assert_eq!(
                    encode_downstream_into(qtype, &payload, &mut scratch).is_some(),
                    valid
                );
                if valid {
                    assert_eq!(scratch, expected);
                    assert_eq!(scratch.as_ptr(), pointer);
                }
            }
        }
        assert!(encode_downstream_into(9999, b"x", &mut scratch).is_none());
        assert!(scratch.is_empty());
    }

    #[test]
    fn upload_slices_share_the_original_payload_and_preserve_padding_rules() {
        let payload = vec![
            1, 2, 3, 4, 5, 6, 7, 8, 3, 9, 10, 11, 226, 0, 0, 2, 12, 13, 4, 14,
        ];
        let ptr = payload.as_ptr();
        let upload = parse_upload(payload).unwrap();
        assert_eq!(upload.client_id, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(upload.packets.len(), 2);
        assert_eq!(upload.packets[0].as_ref(), &[9, 10, 11]);
        assert_eq!(upload.packets[1].as_ref(), &[12, 13]);
        assert_eq!(upload.packets[0].as_ptr(), ptr.wrapping_add(9));
        let first = upload.packets[0].clone();
        drop(upload);
        assert_eq!(first.as_ref(), &[9, 10, 11]);
    }
}
