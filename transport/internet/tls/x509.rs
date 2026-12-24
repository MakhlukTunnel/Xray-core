//! Minimal X.509 certificate DER parser replacing the
//! `x509-parser` crate. Only the fields this project reads are
//! decoded: serial, issuer/subject RDN counts and common name,
//! validity, the raw SubjectPublicKeyInfo, and the
//! basic-constraints / key-usage / extended-key-usage /
//! subject-alternative-name extensions. Everything else is
//! validated as well-formed TLV structure and skipped, mirroring
//! the observable behavior of the previous parser: a malformed
//! known extension does not fail the certificate parse, it makes
//! that extension accessor fail (basic constraints report
//! not-a-CA instead, as before).

/// Extension OID content bytes (2.5.29.19).
pub(crate) const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// Extension OID content bytes (2.5.29.15).
pub(crate) const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// Extension OID content bytes (2.5.29.37).
pub(crate) const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// Extension OID content bytes (2.5.29.17).
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// Attribute OID content bytes (2.5.4.3).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// Algorithm OID content bytes (1.2.840.113549.1.1.1).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// EKU OID content bytes (2.5.29.37.0).
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
/// EKU OID content bytes (1.3.6.1.5.5.7.3.1).
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// EKU OID content bytes (1.3.6.1.5.5.7.3.2).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

/// Read one DER TLV. Indefinite lengths and multi-byte tags are
/// rejected; non-minimal length encodings are accepted, as the
/// previous parser accepted them.
fn read_tlv<'a>(input: &mut &'a [u8]) -> Result<Tlv<'a>, ()> {
    let (&tag, rest) = input.split_first().ok_or(())?;
    if tag & 0x1f == 0x1f {
        return Err(());
    }
    let (&first_len, rest) = rest.split_first().ok_or(())?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 8 || rest.len() < count {
            return Err(());
        }
        let mut len: usize = 0;
        for &byte in &rest[..count] {
            len = len.checked_shl(8).ok_or(())? | byte as usize;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err(());
    }
    let (content, rest) = rest.split_at(len);
    let raw = &input[..input.len() - rest.len()];
    *input = rest;
    Ok(Tlv { tag, content, raw })
}

fn expect<'a>(input: &mut &'a [u8], tag: u8) -> Result<Tlv<'a>, ()> {
    let tlv = read_tlv(input)?;
    if tlv.tag != tag {
        return Err(());
    }
    Ok(tlv)
}

/// Parse `content` as exactly one TLV of `tag` with nothing after.
fn parse_exact<'a>(content: &'a [u8], tag: u8) -> Result<Tlv<'a>, ()> {
    let mut input = content;
    let tlv = expect(&mut input, tag)?;
    if !input.is_empty() {
        return Err(());
    }
    Ok(tlv)
}

fn check_oid(content: &[u8]) -> Result<(), ()> {
    if content.is_empty() || content[content.len() - 1] & 0x80 != 0 {
        return Err(());
    }
    Ok(())
}

fn check_integer(content: &[u8]) -> Result<(), ()> {
    if content.is_empty() {
        return Err(());
    }
    Ok(())
}

fn check_bit_string(content: &[u8]) -> Result<(), ()> {
    let (&unused, data) = content.split_first().ok_or(())?;
    if unused > 7 || (data.is_empty() && unused != 0) {
        return Err(());
    }
    Ok(())
}

/// AlgorithmIdentifier ::= SEQUENCE { algorithm OID,
/// parameters ANY OPTIONAL }. Returns the OID content bytes.
fn parse_algorithm<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let seq = expect(input, TAG_SEQUENCE)?;
    let mut inner = seq.content;
    let oid = expect(&mut inner, TAG_OID)?;
    check_oid(oid.content)?;
    if !inner.is_empty() {
        read_tlv(&mut inner)?;
    }
    if !inner.is_empty() {
        return Err(());
    }
    Ok(oid.content)
}

fn decode_name_string(tag: u8, content: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, TeletexString, IA5String,
        // VisibleString: the previous parser decoded these as
        // UTF-8 and reported an error otherwise.
        0x0c | 0x13 | 0x14 | 0x16 | 0x1a => std::str::from_utf8(content).ok().map(str::to_owned),
        // BMPString: UTF-16BE.
        0x1e => {
            if !content.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = content
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        // UniversalString: UTF-32BE.
        0x1c => {
            if !content.len().is_multiple_of(4) {
                return None;
            }
            content
                .chunks_exact(4)
                .map(|quad| {
                    char::from_u32(u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]))
                })
                .collect()
        }
        _ => None,
    }
}

/// Name ::= SEQUENCE OF SET OF SEQUENCE { OID, value }.
/// Returns the RDN count and the first common name, if any. A
/// common name that does not decode yields an empty string,
/// matching the previous caller's handling.
fn parse_name(content: &[u8]) -> Result<(usize, Option<String>), ()> {
    let mut input = content;
    let mut rdns = 0usize;
    let mut common_name: Option<String> = None;
    while !input.is_empty() {
        let set = expect(&mut input, TAG_SET)?;
        rdns += 1;
        let mut attrs = set.content;
        if attrs.is_empty() {
            return Err(());
        }
        while !attrs.is_empty() {
            let attr = expect(&mut attrs, TAG_SEQUENCE)?;
            let mut inner = attr.content;
            let oid = expect(&mut inner, TAG_OID)?;
            check_oid(oid.content)?;
            let value = read_tlv(&mut inner)?;
            if !inner.is_empty() {
                return Err(());
            }
            if oid.content == OID_COMMON_NAME && common_name.is_none() {
                common_name =
                    Some(decode_name_string(value.tag, value.content).unwrap_or_default());
            }
        }
    }
    Ok((rdns, common_name))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// UTCTime / GeneralizedTime to a Unix timestamp (seconds).
/// Fractional seconds are accepted and truncated, as before.
fn parse_time(tag: u8, content: &[u8]) -> Result<i64, ()> {
    let text = std::str::from_utf8(content).map_err(|_| ())?;
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let digits = |pos: &mut usize, count: usize| -> Result<i64, ()> {
        if bytes.len() < *pos + count {
            return Err(());
        }
        let mut value: i64 = 0;
        for &byte in &bytes[*pos..*pos + count] {
            if !byte.is_ascii_digit() {
                return Err(());
            }
            value = value * 10 + (byte - b'0') as i64;
        }
        *pos += count;
        Ok(value)
    };
    let year = match tag {
        TAG_UTC_TIME => {
            let short = digits(&mut pos, 2)?;
            if short < 50 {
                2000 + short
            } else {
                1900 + short
            }
        }
        TAG_GENERALIZED_TIME => digits(&mut pos, 4)?,
        _ => return Err(()),
    };
    let month = digits(&mut pos, 2)?;
    let day = digits(&mut pos, 2)?;
    let hour = digits(&mut pos, 2)?;
    let minute = digits(&mut pos, 2)?;
    // Seconds are required by RFC 5280 but the previous parser
    // accepted their absence in both forms.
    let second = if pos + 1 < bytes.len() && bytes[pos].is_ascii_digit() {
        digits(&mut pos, 2)?
    } else {
        0
    };
    if pos < bytes.len() && (bytes[pos] == b'.' || bytes[pos] == b',') {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return Err(());
        }
    }
    let offset = match bytes.get(pos) {
        Some(b'Z') => {
            pos += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let sign = if *sign == b'-' { -1 } else { 1 };
            pos += 1;
            let offset_hour = digits(&mut pos, 2)?;
            let offset_minute = digits(&mut pos, 2)?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(());
            }
            sign * (offset_hour * 3600 + offset_minute * 60)
        }
        _ => return Err(()),
    };
    if pos != bytes.len() {
        return Err(());
    }
    const DAYS_IN_MONTH: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(());
    }
    let mut max_day = DAYS_IN_MONTH[(month - 1) as usize];
    if month == 2 && is_leap(year) {
        max_day += 1;
    }
    if day < 1 || day > max_day {
        return Err(());
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Extension<'a> {
    pub(crate) oid: &'a [u8],
    #[allow(dead_code)]
    pub(crate) critical: bool,
    pub(crate) value: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyUsage {
    pub(crate) flags: u16,
}

impl KeyUsage {
    // Asserted in certificate tests; production checks key_cert_sign.
    #[allow(dead_code)]
    pub(crate) fn digital_signature(&self) -> bool {
        self.flags & 1 == 1
    }
    #[allow(dead_code)]
    pub(crate) fn key_encipherment(&self) -> bool {
        (self.flags >> 2) & 1 == 1
    }
    pub(crate) fn key_cert_sign(&self) -> bool {
        (self.flags >> 5) & 1 == 1
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExtendedKeyUsage {
    pub(crate) any: bool,
    pub(crate) server_auth: bool,
    pub(crate) client_auth: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeneralName<'a> {
    Dns(&'a str),
    Ip(&'a [u8]),
    Other(u8),
}

#[derive(Debug, Clone)]
pub(crate) struct Certificate<'a> {
    serial: &'a [u8],
    // Asserted in certificate tests.
    #[allow(dead_code)]
    pub(crate) issuer_rdn_count: usize,
    #[allow(dead_code)]
    pub(crate) subject_rdn_count: usize,
    pub(crate) common_name: Option<String>,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    /// The complete SubjectPublicKeyInfo TLV.
    pub(crate) spki_raw: &'a [u8],
    spki_algorithm: &'a [u8],
    /// BIT STRING content of the subject public key, including
    /// the unused-bits byte.
    spki_key: &'a [u8],
    pub(crate) extensions: Vec<Extension<'a>>,
}

impl<'a> Certificate<'a> {
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, ()> {
        let outer = parse_exact(der, TAG_SEQUENCE)?;
        let mut input = outer.content;
        let tbs = expect(&mut input, TAG_SEQUENCE)?;
        parse_algorithm(&mut input)?;
        let signature = expect(&mut input, TAG_BIT_STRING)?;
        check_bit_string(signature.content)?;
        if !input.is_empty() {
            return Err(());
        }

        let mut tbs = tbs.content;
        // version [0] EXPLICIT INTEGER DEFAULT v1
        if tbs.first() == Some(&0xa0) {
            let version = read_tlv(&mut tbs)?;
            let integer = parse_exact(version.content, TAG_INTEGER)?;
            check_integer(integer.content)?;
            let mut value: i64 = 0;
            if integer.content.len() > 4 {
                return Err(());
            }
            for &byte in integer.content {
                value = (value << 8) | byte as i64;
            }
            if !(0..=2).contains(&value) {
                return Err(());
            }
        }
        let serial = expect(&mut tbs, TAG_INTEGER)?;
        check_integer(serial.content)?;
        parse_algorithm(&mut tbs)?;
        let issuer = expect(&mut tbs, TAG_SEQUENCE)?;
        let (issuer_rdn_count, _) = parse_name(issuer.content)?;
        let validity = expect(&mut tbs, TAG_SEQUENCE)?;
        let (not_before, not_after) = {
            let mut inner = validity.content;
            let before = read_tlv(&mut inner)?;
            let after = read_tlv(&mut inner)?;
            if !inner.is_empty() {
                return Err(());
            }
            (
                parse_time(before.tag, before.content)?,
                parse_time(after.tag, after.content)?,
            )
        };
        let subject = expect(&mut tbs, TAG_SEQUENCE)?;
        let (subject_rdn_count, common_name) = parse_name(subject.content)?;
        let spki = expect(&mut tbs, TAG_SEQUENCE)?;
        let (spki_algorithm, spki_key) = {
            let mut inner = spki.content;
            let algorithm = parse_algorithm(&mut inner)?;
            let key = expect(&mut inner, TAG_BIT_STRING)?;
            check_bit_string(key.content)?;
            if !inner.is_empty() {
                return Err(());
            }
            (algorithm, key.content)
        };
        // issuerUniqueID [1] / subjectUniqueID [2] IMPLICIT.
        for tag in [0x81u8, 0x82] {
            if tbs.first() == Some(&tag) {
                let uid = read_tlv(&mut tbs)?;
                check_bit_string(uid.content)?;
            }
        }
        let mut extensions = Vec::new();
        if !tbs.is_empty() {
            // extensions [3] EXPLICIT SEQUENCE OF Extension
            let explicit = expect(&mut tbs, 0xa3)?;
            if !tbs.is_empty() {
                return Err(());
            }
            let sequence = parse_exact(explicit.content, TAG_SEQUENCE)?;
            let mut inner = sequence.content;
            while !inner.is_empty() {
                let extension = expect(&mut inner, TAG_SEQUENCE)?;
                let mut fields = extension.content;
                let oid = expect(&mut fields, TAG_OID)?;
                check_oid(oid.content)?;
                let mut critical = false;
                if fields.first() == Some(&TAG_BOOLEAN) {
                    let boolean = read_tlv(&mut fields)?;
                    if boolean.content.len() != 1 {
                        return Err(());
                    }
                    critical = boolean.content[0] != 0;
                }
                let value = expect(&mut fields, TAG_OCTET_STRING)?;
                if !fields.is_empty() {
                    return Err(());
                }
                extensions.push(Extension {
                    oid: oid.content,
                    critical,
                    value: value.content,
                });
            }
        }
        Ok(Self {
            serial: serial.content,
            issuer_rdn_count,
            subject_rdn_count,
            common_name,
            not_before,
            not_after,
            spki_raw: spki.raw,
            spki_algorithm,
            spki_key,
            extensions,
        })
    }

    /// Serial as unsigned big-endian bytes, like the previous
    /// parser's `serial.to_bytes_be()`.
    #[allow(dead_code)]
    pub(crate) fn serial_be(&self) -> Vec<u8> {
        let trimmed: &[u8] = {
            let mut bytes = self.serial;
            while bytes.len() > 1 && bytes[0] == 0 {
                bytes = &bytes[1..];
            }
            bytes
        };
        trimmed.to_vec()
    }

    /// RSA modulus length in bytes (sign byte excluded), when
    /// the subject key is an RSA key.
    #[allow(dead_code)]
    pub(crate) fn rsa_modulus_len(&self) -> Option<usize> {
        if self.spki_algorithm != OID_RSA_ENCRYPTION {
            return None;
        }
        let (&unused, key) = self.spki_key.split_first()?;
        if unused != 0 {
            return None;
        }
        let sequence = parse_exact(key, TAG_SEQUENCE).ok()?;
        let mut inner = sequence.content;
        let modulus = expect(&mut inner, TAG_INTEGER).ok()?;
        check_integer(modulus.content).ok()?;
        let exponent = expect(&mut inner, TAG_INTEGER).ok()?;
        check_integer(exponent.content).ok()?;
        if !inner.is_empty() {
            return None;
        }
        Some(
            modulus
                .content
                .iter()
                .skip_while(|byte| **byte == 0)
                .count()
                .max(1),
        )
    }

    pub(crate) fn has_duplicate_extensions(&self) -> bool {
        self.extensions
            .iter()
            .enumerate()
            .any(|(index, extension)| {
                self.extensions[..index]
                    .iter()
                    .any(|other| other.oid == extension.oid)
            })
    }

    /// The unique extension with `oid`: `Err` when present more
    /// than once, like the previous parser's unique lookup.
    pub(crate) fn extension(&self, oid: &[u8]) -> Result<Option<&Extension<'a>>, ()> {
        let mut found = None;
        for extension in &self.extensions {
            if extension.oid == oid {
                if found.is_some() {
                    return Err(());
                }
                found = Some(extension);
            }
        }
        Ok(found)
    }

    /// BasicConstraints cA flag: `Ok(None)` without the
    /// extension, `Err` when duplicated or malformed.
    pub(crate) fn basic_constraints_ca(&self) -> Result<Option<bool>, ()> {
        let Some(extension) = self.extension(OID_BASIC_CONSTRAINTS)? else {
            return Ok(None);
        };
        let sequence = parse_exact(extension.value, TAG_SEQUENCE)?;
        let mut inner = sequence.content;
        let mut ca = false;
        if inner.first() == Some(&TAG_BOOLEAN) {
            let boolean = read_tlv(&mut inner)?;
            if boolean.content.len() != 1 {
                return Err(());
            }
            ca = boolean.content[0] != 0;
        }
        if !inner.is_empty() {
            let path_len = expect(&mut inner, TAG_INTEGER)?;
            check_integer(path_len.content)?;
        }
        if !inner.is_empty() {
            return Err(());
        }
        Ok(Some(ca))
    }

    pub(crate) fn is_ca(&self) -> bool {
        self.basic_constraints_ca().ok().flatten().unwrap_or(false)
    }

    pub(crate) fn key_usage(&self) -> Result<Option<KeyUsage>, ()> {
        let Some(extension) = self.extension(OID_KEY_USAGE)? else {
            return Ok(None);
        };
        let bit_string = parse_exact(extension.value, TAG_BIT_STRING)?;
        check_bit_string(bit_string.content)?;
        let data = &bit_string.content[1..];
        // Bit i of the BIT STRING (from the first byte's MSB)
        // becomes flag bit i, for the first two bytes; further
        // bytes fell off the previous parser's u16 fold.
        let mut flags: u16 = 0;
        for (index, byte) in data.iter().take(2).enumerate() {
            flags |= (byte.reverse_bits() as u16) << (8 * index);
        }
        Ok(Some(KeyUsage { flags }))
    }

    pub(crate) fn extended_key_usage(&self) -> Result<Option<ExtendedKeyUsage>, ()> {
        let Some(extension) = self.extension(OID_EXTENDED_KEY_USAGE)? else {
            return Ok(None);
        };
        let sequence = parse_exact(extension.value, TAG_SEQUENCE)?;
        let mut inner = sequence.content;
        let mut usage = ExtendedKeyUsage::default();
        while !inner.is_empty() {
            let oid = expect(&mut inner, TAG_OID)?;
            check_oid(oid.content)?;
            match oid.content {
                OID_EKU_ANY => usage.any = true,
                OID_EKU_SERVER_AUTH => usage.server_auth = true,
                OID_EKU_CLIENT_AUTH => usage.client_auth = true,
                _ => {}
            }
        }
        Ok(Some(usage))
    }

    pub(crate) fn subject_alt_names(&self) -> Result<Option<Vec<GeneralName<'a>>>, ()> {
        let Some(extension) = self.extension(OID_SUBJECT_ALT_NAME)? else {
            return Ok(None);
        };
        let sequence = parse_exact(extension.value, TAG_SEQUENCE)?;
        let mut inner = sequence.content;
        let mut names = Vec::new();
        while !inner.is_empty() {
            let name = read_tlv(&mut inner)?;
            names.push(match name.tag {
                // dNSName [2] IA5String
                0x82 => GeneralName::Dns(std::str::from_utf8(name.content).map_err(|_| ())?),
                // iPAddress [7] OCTET STRING
                0x87 => GeneralName::Ip(name.content),
                // rfc822Name [1] / uniformResourceIdentifier [6]
                0x81 | 0x86 => {
                    std::str::from_utf8(name.content).map_err(|_| ())?;
                    GeneralName::Other(name.tag & 0x1f)
                }
                // registeredID [8] OID
                0x88 => {
                    check_oid(name.content)?;
                    GeneralName::Other(8)
                }
                // otherName [0]: SEQUENCE content in implicit
                // form, OID then [0] explicit value.
                0xa0 => {
                    let mut fields = name.content;
                    let oid = expect(&mut fields, TAG_OID)?;
                    check_oid(oid.content)?;
                    let value = expect(&mut fields, 0xa0)?;
                    let mut value_inner = value.content;
                    read_tlv(&mut value_inner)?;
                    if !value_inner.is_empty() || !fields.is_empty() {
                        return Err(());
                    }
                    GeneralName::Other(0)
                }
                // directoryName [4]: explicit Name.
                0xa4 => {
                    let directory = parse_exact(name.content, TAG_SEQUENCE)?;
                    parse_name(directory.content)?;
                    GeneralName::Other(4)
                }
                // x400Address [3] / ediPartyName [5]: contents
                // are not read by any caller; TLV bounds were
                // already validated.
                0xa3 | 0xa5 => GeneralName::Other(name.tag & 0x1f),
                _ => return Err(()),
            });
        }
        Ok(Some(names))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generated() -> Vec<u8> {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "example.test");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = rcgen::date_time_ymd(2025, 1, 2);
        params.not_after = rcgen::date_time_ymd(2026, 1, 2);
        params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .to_vec()
    }

    #[test]
    fn parses_generated_certificate() {
        let der = generated();
        let cert = Certificate::parse(&der).unwrap();
        assert_eq!(cert.common_name.as_deref(), Some("example.test"));
        assert_eq!(cert.subject_rdn_count, 1);
        assert_eq!(cert.issuer_rdn_count, 1);
        assert_eq!(cert.not_after - cert.not_before, 365 * 86400);
        assert!(cert.is_ca());
        assert_eq!(cert.basic_constraints_ca(), Ok(Some(true)));
        let usage = cert.key_usage().unwrap().unwrap();
        assert!(usage.digital_signature());
        assert!(usage.key_cert_sign());
        assert!(!usage.key_encipherment());
        let extended = cert.extended_key_usage().unwrap().unwrap();
        assert!(extended.server_auth);
        assert!(!extended.client_auth);
        assert!(!extended.any);
        let names = cert.subject_alt_names().unwrap().unwrap();
        assert!(names.contains(&GeneralName::Dns("localhost")));
        assert!(names.contains(&GeneralName::Ip(&[127, 0, 0, 1])));
        assert!(!cert.has_duplicate_extensions());
        assert!(!cert.spki_raw.is_empty());
    }

    #[test]
    fn rejects_trailing_and_truncated_input() {
        let der = generated();
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(Certificate::parse(&trailing).is_err());
        assert!(Certificate::parse(&der[..der.len() - 1]).is_err());
        assert!(Certificate::parse(&[1, 2, 3]).is_err());
        assert!(Certificate::parse(&[]).is_err());
    }

    #[test]
    fn time_forms() {
        // 2025-09-09T10:31:56Z, UTCTime and GeneralizedTime.
        assert_eq!(parse_time(TAG_UTC_TIME, b"250909103156Z"), Ok(1757413916));
        assert_eq!(
            parse_time(TAG_GENERALIZED_TIME, b"20250909103156Z"),
            Ok(1757413916)
        );
        assert_eq!(
            parse_time(TAG_GENERALIZED_TIME, b"20250909123156+0200"),
            Ok(1757413916)
        );
        assert_eq!(
            parse_time(TAG_GENERALIZED_TIME, b"20250909103156.789Z"),
            Ok(1757413916)
        );
        // UTCTime year pivot: 49 -> 2049, 50 -> 1950.
        assert!(parse_time(TAG_UTC_TIME, b"490101000000Z").unwrap() > 0);
        assert!(parse_time(TAG_UTC_TIME, b"500101000000Z").unwrap() < 0);
        assert!(parse_time(TAG_UTC_TIME, b"250229000000Z").is_err()); // 2025 not leap
        assert!(parse_time(TAG_UTC_TIME, b"240229000000Z").is_ok()); // 2024 leap
        assert!(parse_time(TAG_UTC_TIME, b"251301000000Z").is_err());
        assert!(parse_time(TAG_UTC_TIME, b"250909103156").is_err());
    }
}
