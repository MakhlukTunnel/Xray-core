//! Direct IPv4/IPv6/TCP/UDP header parsing and serialization for the
//! TUN ipstack (replaces the `etherparse` crate; only the surface the
//! ipstack used is implemented, with the same wire semantics):
//!
//! * IPv4: IHL/options, `total_len` bounds the payload, an AH
//!   (protocol 51) extension header is stripped, fragmented payloads
//!   are not decoded as transport.
//! * IPv6: `payload_length` bounds the payload (0 with trailing
//!   bytes means "rest of slice", the jumbogram fallback), hop-by-hop
//!   must come first, destination-options/routing/fragment/AH
//!   extension headers are stripped, fragmented payloads are not
//!   decoded as transport.
//! * TCP: data-offset bounds the header (options kept raw).
//! * UDP: the length field bounds the payload; length 0 falls back
//!   to the remaining slice, lengths 1..8 are invalid.
//! * ICMP/ICMPv6 payloads are validated (minimum 8 bytes, ICMPv4
//!   timestamp types exactly 20) but surfaced as unknown transport
//!   with the full IP payload, like before.
//! * Checksums: IPv4 header checksum is recalculated on write;
//!   TCP/UDP checksums are computed over the pseudo-header (UDP
//!   zero checksum is sent as 0xffff).

use std::fmt;

/// IP protocol number (`etherparse::IpNumber` equivalent).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord, Default)]
pub struct IpNumber(pub u8);

impl IpNumber {
    pub const ICMP: IpNumber = IpNumber(1);
    pub const TCP: IpNumber = IpNumber(6);
    pub const UDP: IpNumber = IpNumber(17);
}

impl fmt::Display for IpNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u8> for IpNumber {
    fn from(value: u8) -> Self {
        IpNumber(value)
    }
}

/// A length that does not fit its header field
/// (`etherparse::err::ValueTooBigError` equivalent, same message).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ValueTooBigError<T> {
    pub actual: T,
    pub max_allowed: T,
    pub value_type: &'static str,
}

impl<T: fmt::Display> fmt::Display for ValueTooBigError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Error '{}' is too big to be a '{}' (maximum allowed value is '{}')",
            self.actual, self.value_type, self.max_allowed
        )
    }
}

impl<T: fmt::Debug + fmt::Display> std::error::Error for ValueTooBigError<T> {}

const IPV4_PAYLOAD: &str = "IPv4 Header 'Payload Length' (sets 'Total Length')";
const IPV6_PAYLOAD: &str = "IPv6 Header 'Payload Length'";
const UDP_PAYLOAD_V4: &str = "UDP Payload Length (in IPv4 checksum calculation)";
const UDP_PAYLOAD_V6: &str = "UDP Payload Length (in IPv6 checksum calculation)";
const TCP_PAYLOAD_V4: &str = "TCP Payload Length (in IPv4 checksum calculation)";
const TCP_PAYLOAD_V6: &str = "TCP Payload Length (in IPv6 checksum calculation)";

/// One's-complement checksum over 16-bit big-endian words.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut pending: Option<u8> = None;
    for part in parts {
        for &byte in *part {
            match pending.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, byte])),
                None => pending = Some(byte),
            }
        }
    }
    if let Some(hi) = pending {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Ipv4Header {
    pub dscp: u8,
    pub ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    /// 13-bit fragment offset.
    pub fragment_offset: u16,
    pub time_to_live: u8,
    pub protocol: IpNumber,
    pub header_checksum: u16,
    pub source: [u8; 4],
    pub destination: [u8; 4],
    /// Raw options, a multiple of 4 bytes, at most 40.
    pub options: Vec<u8>,
}

impl Default for Ipv4Header {
    fn default() -> Self {
        Ipv4Header {
            dscp: 0,
            ecn: 0,
            total_len: 0,
            identification: 0,
            dont_fragment: false,
            more_fragments: false,
            fragment_offset: 0,
            time_to_live: 0,
            protocol: IpNumber(0),
            header_checksum: 0,
            source: [0; 4],
            destination: [0; 4],
            options: Vec::new(),
        }
    }
}

impl Ipv4Header {
    pub const MIN_LEN: usize = 20;

    /// Header with `dont_fragment` set and a zero checksum (the
    /// checksum is recalculated by [`Ipv4Header::write`]).
    pub fn new(
        payload_len: u16,
        time_to_live: u8,
        protocol: IpNumber,
        source: [u8; 4],
        destination: [u8; 4],
    ) -> Result<Ipv4Header, ValueTooBigError<u16>> {
        const MAX_PAYLOAD: u16 = u16::MAX - Ipv4Header::MIN_LEN as u16;
        if payload_len > MAX_PAYLOAD {
            return Err(ValueTooBigError {
                actual: payload_len,
                max_allowed: MAX_PAYLOAD,
                value_type: IPV4_PAYLOAD,
            });
        }
        Ok(Ipv4Header {
            total_len: payload_len + Ipv4Header::MIN_LEN as u16,
            dont_fragment: true,
            time_to_live,
            protocol,
            source,
            destination,
            ..Default::default()
        })
    }

    pub fn header_len(&self) -> usize {
        Ipv4Header::MIN_LEN + self.options.len()
    }

    pub fn set_payload_len(&mut self, value: usize) -> Result<(), ValueTooBigError<usize>> {
        let max_allowed = usize::from(u16::MAX) - self.header_len();
        if value > max_allowed {
            return Err(ValueTooBigError {
                actual: value,
                max_allowed,
                value_type: IPV4_PAYLOAD,
            });
        }
        self.total_len = (self.header_len() + value) as u16;
        Ok(())
    }

    fn is_fragmenting_payload(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    /// Serialize with a freshly calculated header checksum.
    pub fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let ihl = (self.header_len() / 4) as u8;
        out.push((4 << 4) | ihl);
        out.push((self.dscp << 2) | (self.ecn & 0b11));
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.identification.to_be_bytes());
        let mut flags_offset = self.fragment_offset & 0x1fff;
        if self.dont_fragment {
            flags_offset |= 0x4000;
        }
        if self.more_fragments {
            flags_offset |= 0x2000;
        }
        out.extend_from_slice(&flags_offset.to_be_bytes());
        out.push(self.time_to_live);
        out.push(self.protocol.0);
        out.extend_from_slice(&[0, 0]); // checksum, filled below
        out.extend_from_slice(&self.source);
        out.extend_from_slice(&self.destination);
        out.extend_from_slice(&self.options);
        let sum = checksum(&[&out[start..]]);
        out[start + 10..start + 12].copy_from_slice(&sum.to_be_bytes());
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Default)]
pub struct Ipv6Header {
    pub traffic_class: u8,
    /// 20-bit flow label.
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: IpNumber,
    pub hop_limit: u8,
    pub source: [u8; 16],
    pub destination: [u8; 16],
}

impl Ipv6Header {
    pub const LEN: usize = 40;

    pub fn header_len(&self) -> usize {
        Ipv6Header::LEN
    }

    pub fn set_payload_length(&mut self, size: usize) -> Result<(), ValueTooBigError<usize>> {
        if size > usize::from(u16::MAX) {
            return Err(ValueTooBigError {
                actual: size,
                max_allowed: usize::from(u16::MAX),
                value_type: IPV6_PAYLOAD,
            });
        }
        self.payload_length = size as u16;
        Ok(())
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let first =
            (6u32 << 28) | (u32::from(self.traffic_class) << 20) | (self.flow_label & 0x000f_ffff);
        out.extend_from_slice(&first.to_be_bytes());
        out.extend_from_slice(&self.payload_length.to_be_bytes());
        out.push(self.next_header.0);
        out.push(self.hop_limit);
        out.extend_from_slice(&self.source);
        out.extend_from_slice(&self.destination);
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Default)]
pub struct TcpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub ns: bool,
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
    pub window_size: u16,
    pub checksum: u16,
    pub urgent_pointer: u16,
    /// Raw options, a multiple of 4 bytes, at most 40.
    pub options: Vec<u8>,
}

impl TcpHeader {
    pub const MIN_LEN: usize = 20;

    pub fn new(
        source_port: u16,
        destination_port: u16,
        sequence_number: u32,
        window_size: u16,
    ) -> TcpHeader {
        TcpHeader {
            source_port,
            destination_port,
            sequence_number,
            window_size,
            ..Default::default()
        }
    }

    pub fn header_len(&self) -> usize {
        TcpHeader::MIN_LEN + self.options.len()
    }

    /// Set MSS options (the only options the ipstack emits), each
    /// 4 bytes, concatenated. More than 40 option bytes errors with
    /// the `TcpOptionWriteError::NotEnoughSpace` message.
    pub fn set_mss_options(&mut self, values: &[u16]) -> Result<(), String> {
        let required = values.len() * 4;
        if required > 40 {
            return Err(format!(
                "TcpOptionWriteError: Not enough memory to store all options in the options section of a tcp header (maximum 40 bytes can be stored, the options would have needed {required} bytes)."
            ));
        }
        let mut options = Vec::with_capacity(required);
        for value in values {
            options.extend_from_slice(&[2, 4]);
            options.extend_from_slice(&value.to_be_bytes());
        }
        self.options = options;
        Ok(())
    }

    fn flags_byte(&self) -> u8 {
        let mut value = 0;
        if self.fin {
            value |= 1;
        }
        if self.syn {
            value |= 2;
        }
        if self.rst {
            value |= 4;
        }
        if self.psh {
            value |= 8;
        }
        if self.ack {
            value |= 16;
        }
        if self.urg {
            value |= 32;
        }
        if self.ece {
            value |= 64;
        }
        if self.cwr {
            value |= 128;
        }
        value
    }

    fn offset_ns_byte(&self) -> u8 {
        let data_offset = (self.header_len() / 4) as u8;
        let value = (data_offset << 4) & 0xf0;
        if self.ns { value | 1 } else { value }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.source_port.to_be_bytes());
        out.extend_from_slice(&self.destination_port.to_be_bytes());
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
        out.extend_from_slice(&self.acknowledgment_number.to_be_bytes());
        out.push(self.offset_ns_byte());
        out.push(self.flags_byte());
        out.extend_from_slice(&self.window_size.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.urgent_pointer.to_be_bytes());
        out.extend_from_slice(&self.options);
    }

    fn calc_checksum(&self, pseudo: &[u8], payload: &[u8]) -> u16 {
        // Stack header (20 + up to 40 option bytes); no clone/alloc.
        let mut header = [0u8; 60];
        let len = self.header_len().min(header.len());
        header[..2].copy_from_slice(&self.source_port.to_be_bytes());
        header[2..4].copy_from_slice(&self.destination_port.to_be_bytes());
        header[4..8].copy_from_slice(&self.sequence_number.to_be_bytes());
        header[8..12].copy_from_slice(&self.acknowledgment_number.to_be_bytes());
        if len >= 20 {
            header[12] = self.offset_ns_byte();
            header[13] = self.flags_byte();
            header[14..16].copy_from_slice(&self.window_size.to_be_bytes());
            // checksum bytes 16..18 stay zero
            header[18..20].copy_from_slice(&self.urgent_pointer.to_be_bytes());
            let options = &self.options[..self.options.len().min(len - 20)];
            header[20..20 + options.len()].copy_from_slice(options);
        }
        checksum(&[pseudo, &header[..len], payload])
    }

    pub fn calc_checksum_ipv4(
        &self,
        ip: &Ipv4Header,
        payload: &[u8],
    ) -> Result<u16, ValueTooBigError<usize>> {
        let max_payload = usize::from(u16::MAX) - self.header_len();
        if payload.len() > max_payload {
            return Err(ValueTooBigError {
                actual: payload.len(),
                max_allowed: max_payload,
                value_type: TCP_PAYLOAD_V4,
            });
        }
        let tcp_len = (self.header_len() + payload.len()) as u16;
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&ip.source);
        pseudo[4..8].copy_from_slice(&ip.destination);
        pseudo[9] = IpNumber::TCP.0;
        pseudo[10..].copy_from_slice(&tcp_len.to_be_bytes());
        Ok(self.calc_checksum(&pseudo, payload))
    }

    pub fn calc_checksum_ipv6(
        &self,
        ip: &Ipv6Header,
        payload: &[u8],
    ) -> Result<u16, ValueTooBigError<usize>> {
        let max_payload = (u32::MAX as usize) - self.header_len();
        if payload.len() > max_payload {
            return Err(ValueTooBigError {
                actual: payload.len(),
                max_allowed: max_payload,
                value_type: TCP_PAYLOAD_V6,
            });
        }
        let tcp_len = (self.header_len() + payload.len()) as u32;
        let mut pseudo = [0u8; 40];
        pseudo[..16].copy_from_slice(&ip.source);
        pseudo[16..32].copy_from_slice(&ip.destination);
        pseudo[32..36].copy_from_slice(&tcp_len.to_be_bytes());
        pseudo[39] = IpNumber::TCP.0;
        Ok(self.calc_checksum(&pseudo, payload))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Default)]
pub struct UdpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
    pub checksum: u16,
}

impl UdpHeader {
    pub const LEN: usize = 8;

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.source_port.to_be_bytes());
        out.extend_from_slice(&self.destination_port.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
    }

    fn with_checksum(
        source_port: u16,
        destination_port: u16,
        pseudo: &[u8],
        payload: &[u8],
        value_type: &'static str,
    ) -> Result<UdpHeader, ValueTooBigError<usize>> {
        let max_payload = usize::from(u16::MAX) - UdpHeader::LEN;
        if payload.len() > max_payload {
            return Err(ValueTooBigError {
                actual: payload.len(),
                max_allowed: max_payload,
                value_type,
            });
        }
        let mut header = UdpHeader {
            source_port,
            destination_port,
            length: (UdpHeader::LEN + payload.len()) as u16,
            checksum: 0,
        };
        let mut bytes = [0u8; UdpHeader::LEN];
        bytes[..2].copy_from_slice(&header.source_port.to_be_bytes());
        bytes[2..4].copy_from_slice(&header.destination_port.to_be_bytes());
        bytes[4..6].copy_from_slice(&header.length.to_be_bytes());
        let sum = checksum(&[pseudo, &bytes, payload]);
        // A computed zero checksum is transmitted as all-ones.
        header.checksum = if sum == 0 { 0xffff } else { sum };
        Ok(header)
    }

    pub fn with_ipv4_checksum(
        source_port: u16,
        destination_port: u16,
        ip: &Ipv4Header,
        payload: &[u8],
    ) -> Result<UdpHeader, ValueTooBigError<usize>> {
        let length = (UdpHeader::LEN + payload.len().min(usize::from(u16::MAX))) as u16;
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&ip.source);
        pseudo[4..8].copy_from_slice(&ip.destination);
        pseudo[9] = IpNumber::UDP.0;
        pseudo[10..].copy_from_slice(&length.to_be_bytes());
        Self::with_checksum(
            source_port,
            destination_port,
            &pseudo,
            payload,
            UDP_PAYLOAD_V4,
        )
    }

    pub fn with_ipv6_checksum(
        source_port: u16,
        destination_port: u16,
        ip: &Ipv6Header,
        payload: &[u8],
    ) -> Result<UdpHeader, ValueTooBigError<usize>> {
        let length = (UdpHeader::LEN + payload.len().min(usize::from(u16::MAX))) as u32;
        let mut pseudo = [0u8; 40];
        pseudo[..16].copy_from_slice(&ip.source);
        pseudo[16..32].copy_from_slice(&ip.destination);
        pseudo[32..36].copy_from_slice(&length.to_be_bytes());
        pseudo[39] = IpNumber::UDP.0;
        Self::with_checksum(
            source_port,
            destination_port,
            &pseudo,
            payload,
            UDP_PAYLOAD_V6,
        )
    }
}

#[derive(Debug, Clone)]
pub(crate) enum IpHeader {
    Ipv4(Ipv4Header),
    Ipv6(Ipv6Header),
}

#[derive(Debug, Clone)]
pub(crate) enum TransportHeader {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Unknown,
}

pub(crate) struct ParsedPacket<'a> {
    pub ip: IpHeader,
    pub transport: TransportHeader,
    pub payload: &'a [u8],
}

const AUTH: u8 = 51;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTE: u8 = 43;
const IPV6_FRAG: u8 = 44;
const IPV6_ICMP: u8 = 58;
const IPV6_DEST_OPTIONS: u8 = 60;

/// Strip an AH header: next-header byte, payload-length byte
/// (length = (value + 2) * 4, value must be >= 1), at least 12
/// bytes. Returns (next protocol, rest).
fn strip_auth(payload: &[u8]) -> Option<(u8, &[u8])> {
    if payload.len() < 12 || payload[1] < 1 {
        return None;
    }
    let len = (usize::from(payload[1]) + 2) * 4;
    if payload.len() < len {
        return None;
    }
    Some((payload[0], &payload[len..]))
}

/// Strip a generic IPv6 extension header (hop-by-hop, destination
/// options, routing): length = (value + 1) * 8, at least 8 bytes.
fn strip_raw_ext(payload: &[u8]) -> Option<(u8, &[u8])> {
    if payload.len() < 8 {
        return None;
    }
    let len = (usize::from(payload[1]) + 1) * 8;
    if payload.len() < len {
        return None;
    }
    Some((payload[0], &payload[len..]))
}

fn parse_ipv4(buf: &[u8]) -> Option<(Ipv4Header, u8, bool, &[u8])> {
    let ihl = buf[0] & 0x0f;
    if ihl < 5 {
        return None;
    }
    let header_len = usize::from(ihl) * 4;
    if buf.len() < header_len {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if total_len < header_len || buf.len() < total_len {
        return None;
    }
    let flags_offset = u16::from_be_bytes([buf[6], buf[7]]);
    let header = Ipv4Header {
        dscp: buf[1] >> 2,
        ecn: buf[1] & 0b11,
        total_len: total_len as u16,
        identification: u16::from_be_bytes([buf[4], buf[5]]),
        dont_fragment: flags_offset & 0x4000 != 0,
        more_fragments: flags_offset & 0x2000 != 0,
        fragment_offset: flags_offset & 0x1fff,
        time_to_live: buf[8],
        protocol: IpNumber(buf[9]),
        header_checksum: u16::from_be_bytes([buf[10], buf[11]]),
        source: [buf[12], buf[13], buf[14], buf[15]],
        destination: [buf[16], buf[17], buf[18], buf[19]],
        options: buf[20..header_len].to_vec(),
    };
    let fragmented = header.is_fragmenting_payload();
    let payload = &buf[header_len..total_len];
    if header.protocol.0 == AUTH {
        let (next, rest) = strip_auth(payload)?;
        Some((header, next, fragmented, rest))
    } else {
        let protocol = header.protocol.0;
        Some((header, protocol, fragmented, payload))
    }
}

fn parse_ipv6(buf: &[u8]) -> Option<(Ipv6Header, u8, bool, &[u8])> {
    if buf.len() < Ipv6Header::LEN {
        return None;
    }
    let first = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let header = Ipv6Header {
        traffic_class: ((first >> 20) & 0xff) as u8,
        flow_label: first & 0x000f_ffff,
        payload_length: u16::from_be_bytes([buf[4], buf[5]]),
        next_header: IpNumber(buf[6]),
        hop_limit: buf[7],
        source: buf[8..24].try_into().ok()?,
        destination: buf[24..40].try_into().ok()?,
    };
    let payload = if header.payload_length == 0 && buf.len() > Ipv6Header::LEN {
        // Jumbogram fallback: the rest of the slice is the payload.
        &buf[Ipv6Header::LEN..]
    } else {
        let end = Ipv6Header::LEN + usize::from(header.payload_length);
        if buf.len() < end {
            return None;
        }
        &buf[Ipv6Header::LEN..end]
    };
    let mut next = header.next_header.0;
    let mut rest = payload;
    let mut fragmented = false;
    // Hop-by-hop is only valid directly after the IPv6 header.
    if next == IPV6_HOP_BY_HOP {
        (next, rest) = strip_raw_ext(rest)?;
    }
    loop {
        match next {
            IPV6_HOP_BY_HOP => return None,
            IPV6_DEST_OPTIONS | IPV6_ROUTE => {
                (next, rest) = strip_raw_ext(rest)?;
            }
            IPV6_FRAG => {
                if rest.len() < 8 {
                    return None;
                }
                let offset_more = u16::from_be_bytes([rest[2], rest[3]]);
                fragmented = fragmented || offset_more >> 3 != 0 || offset_more & 1 != 0;
                next = rest[0];
                rest = &rest[8..];
            }
            AUTH => {
                (next, rest) = strip_auth(rest)?;
            }
            _ => break,
        }
    }
    Some((header, next, fragmented, rest))
}

fn parse_tcp(payload: &[u8]) -> Option<(TcpHeader, &[u8])> {
    if payload.len() < TcpHeader::MIN_LEN {
        return None;
    }
    let header_len = usize::from(payload[12] & 0xf0) >> 2;
    if header_len < TcpHeader::MIN_LEN || payload.len() < header_len {
        return None;
    }
    let flags = payload[13];
    let header = TcpHeader {
        source_port: u16::from_be_bytes([payload[0], payload[1]]),
        destination_port: u16::from_be_bytes([payload[2], payload[3]]),
        sequence_number: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        acknowledgment_number: u32::from_be_bytes([
            payload[8],
            payload[9],
            payload[10],
            payload[11],
        ]),
        ns: payload[12] & 1 != 0,
        fin: flags & 1 != 0,
        syn: flags & 2 != 0,
        rst: flags & 4 != 0,
        psh: flags & 8 != 0,
        ack: flags & 16 != 0,
        urg: flags & 32 != 0,
        ece: flags & 64 != 0,
        cwr: flags & 128 != 0,
        window_size: u16::from_be_bytes([payload[14], payload[15]]),
        checksum: u16::from_be_bytes([payload[16], payload[17]]),
        urgent_pointer: u16::from_be_bytes([payload[18], payload[19]]),
        options: payload[20..header_len].to_vec(),
    };
    Some((header, &payload[header_len..]))
}

fn parse_udp(payload: &[u8]) -> Option<(UdpHeader, &[u8])> {
    if payload.len() < UdpHeader::LEN {
        return None;
    }
    let header = UdpHeader {
        source_port: u16::from_be_bytes([payload[0], payload[1]]),
        destination_port: u16::from_be_bytes([payload[2], payload[3]]),
        length: u16::from_be_bytes([payload[4], payload[5]]),
        checksum: u16::from_be_bytes([payload[6], payload[7]]),
    };
    let len = usize::from(header.length);
    if payload.len() < len {
        return None;
    }
    if len == 0 {
        // Length 0 falls back to the remaining slice.
        Some((header, &payload[UdpHeader::LEN..]))
    } else if len < UdpHeader::LEN {
        None
    } else {
        Some((header, &payload[UdpHeader::LEN..len]))
    }
}

/// Parse a whole IP packet. `None` is an invalid packet; unknown or
/// fragmented transports come back as
/// [`TransportHeader::Unknown`] with the IP payload (extension
/// headers stripped) as the payload.
pub(crate) fn parse_ip(buf: &[u8]) -> Option<ParsedPacket<'_>> {
    if buf.is_empty() {
        return None;
    }
    let (ip, protocol, fragmented, ip_payload) = match buf[0] >> 4 {
        4 => {
            let (header, protocol, fragmented, payload) = parse_ipv4(buf)?;
            (IpHeader::Ipv4(header), protocol, fragmented, payload)
        }
        6 => {
            let (header, protocol, fragmented, payload) = parse_ipv6(buf)?;
            (IpHeader::Ipv6(header), protocol, fragmented, payload)
        }
        _ => return None,
    };
    if fragmented {
        return Some(ParsedPacket {
            ip,
            transport: TransportHeader::Unknown,
            payload: ip_payload,
        });
    }
    let (transport, payload) = match protocol {
        p if p == IpNumber::TCP.0 => {
            let (header, payload) = parse_tcp(ip_payload)?;
            (TransportHeader::Tcp(header), payload)
        }
        p if p == IpNumber::UDP.0 => {
            let (header, payload) = parse_udp(ip_payload)?;
            (TransportHeader::Udp(header), payload)
        }
        p if p == IpNumber::ICMP.0 => {
            // Validated like etherparse, surfaced as unknown.
            if ip_payload.len() < 8 {
                return None;
            }
            if (ip_payload[0] == 13 || ip_payload[0] == 14)
                && ip_payload[1] == 0
                && ip_payload.len() != 20
            {
                return None;
            }
            (TransportHeader::Unknown, ip_payload)
        }
        IPV6_ICMP => {
            if ip_payload.len() < 8 {
                return None;
            }
            (TransportHeader::Unknown, ip_payload)
        }
        _ => (TransportHeader::Unknown, ip_payload),
    };
    Some(ParsedPacket {
        ip,
        transport,
        payload,
    })
}

/// Build a UDP/IP packet with correct lengths and checksums
/// (test helper replacing `etherparse::PacketBuilder`).
#[cfg(test)]
pub(crate) fn build_udp_packet(
    src: std::net::IpAddr,
    dst: std::net::IpAddr,
    ttl: u8,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    match (src, dst) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
            let mut ip = Ipv4Header::new(0, ttl, IpNumber::UDP, src.octets(), dst.octets())
                .expect("test packet");
            ip.set_payload_len(UdpHeader::LEN + payload.len())
                .expect("test packet");
            let udp = UdpHeader::with_ipv4_checksum(source_port, destination_port, &ip, payload)
                .expect("test packet");
            ip.write(&mut out);
            udp.write(&mut out);
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            let mut ip = Ipv6Header {
                payload_length: 0,
                next_header: IpNumber::UDP,
                hop_limit: ttl,
                source: src.octets(),
                destination: dst.octets(),
                ..Default::default()
            };
            ip.set_payload_length(UdpHeader::LEN + payload.len())
                .expect("test packet");
            let udp = UdpHeader::with_ipv6_checksum(source_port, destination_port, &ip, payload)
                .expect("test packet");
            ip.write(&mut out);
            udp.write(&mut out);
        }
        _ => panic!("IP version mismatch in test packet"),
    }
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp4(payload: &[u8]) -> Vec<u8> {
        build_udp_packet(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            64,
            12345,
            53,
            payload,
        )
    }

    #[test]
    fn ipv4_udp_roundtrip_and_checksums() {
        let bytes = udp4(b"query");
        // IPv4 header checksum verifies (sum incl. checksum is 0).
        assert_eq!(checksum(&[&bytes[..20]]), 0);
        // UDP checksum verifies over pseudo-header + segment.
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&bytes[12..20]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(bytes.len() as u16 - 20).to_be_bytes());
        assert_eq!(checksum(&[&pseudo, &bytes[20..]]), 0);
        let parsed = parse_ip(&bytes).unwrap();
        assert_eq!(parsed.payload, b"query");
        match parsed.transport {
            TransportHeader::Udp(udp) => {
                assert_eq!((udp.source_port, udp.destination_port), (12345, 53));
            }
            _ => panic!("not udp"),
        }
        // Trailing bytes beyond total_len are ignored.
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0xaa; 4]);
        assert_eq!(parse_ip(&padded).unwrap().payload, b"query");
        // Truncation and bad version/IHL are invalid.
        assert!(parse_ip(&bytes[..bytes.len() - 1]).is_none());
        let mut bad = bytes.clone();
        bad[0] = 0x44;
        assert!(parse_ip(&bad).is_none());
        bad[0] = 0x54;
        assert!(parse_ip(&bad).is_none());
        assert!(parse_ip(&[]).is_none());
    }

    #[test]
    fn udp_length_field_bounds_payload() {
        let mut bytes = udp4(b"query");
        // Length 0: fall back to the remaining slice.
        bytes[24] = 0;
        bytes[25] = 0;
        assert_eq!(parse_ip(&bytes).unwrap().payload, b"query");
        // Length shorter than the header is invalid.
        bytes[25] = 7;
        assert!(parse_ip(&bytes).is_none());
        // Length beyond the slice is invalid.
        bytes[24] = 0xff;
        bytes[25] = 0xff;
        assert!(parse_ip(&bytes).is_none());
    }

    #[test]
    fn ipv4_options_fragment_and_auth() {
        // Options (IHL 6) are kept and skipped.
        let mut bytes = udp4(b"hi");
        bytes.splice(20..20, [1, 1, 1, 0]);
        bytes[0] = 0x46;
        let total = (bytes.len()) as u16;
        bytes[2..4].copy_from_slice(&total.to_be_bytes());
        let parsed = parse_ip(&bytes).unwrap();
        assert_eq!(parsed.payload, b"hi");
        match &parsed.ip {
            IpHeader::Ipv4(ip) => assert_eq!(ip.options, vec![1, 1, 1, 0]),
            _ => panic!("not ipv4"),
        }
        // More-fragments: transport is not decoded.
        let mut frag = udp4(b"hi");
        frag[6] |= 0x20;
        let parsed = parse_ip(&frag).unwrap();
        assert!(matches!(parsed.transport, TransportHeader::Unknown));
        assert_eq!(parsed.payload.len(), 10);
        // AH header stripped, inner protocol decoded.
        let mut auth = udp4(b"hi");
        auth[9] = AUTH;
        let ah = [17u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        auth.splice(20..20, ah);
        let total = auth.len() as u16;
        auth[2..4].copy_from_slice(&total.to_be_bytes());
        let parsed = parse_ip(&auth).unwrap();
        assert!(matches!(parsed.transport, TransportHeader::Udp(_)));
        assert_eq!(parsed.payload, b"hi");
        // AH with zero payload-length field is invalid.
        auth[21] = 0;
        assert!(parse_ip(&auth).is_none());
    }

    #[test]
    fn ipv6_ext_headers_and_fragment() {
        let bytes = build_udp_packet(
            "fd00::2".parse().unwrap(),
            "fd00::1".parse().unwrap(),
            64,
            12345,
            53,
            b"query",
        );
        assert_eq!(parse_ip(&bytes).unwrap().payload, b"query");
        // Hop-by-hop (next=UDP) stripped.
        let mut hbh = bytes.clone();
        hbh[6] = IPV6_HOP_BY_HOP;
        hbh.splice(40..40, [17u8, 0, 0, 0, 0, 0, 0, 0]);
        let plen = (hbh.len() - 40) as u16;
        hbh[4..6].copy_from_slice(&plen.to_be_bytes());
        assert_eq!(parse_ip(&hbh).unwrap().payload, b"query");
        // Hop-by-hop not at start is invalid.
        let mut bad = hbh.clone();
        bad[6] = IPV6_DEST_OPTIONS;
        bad[40] = IPV6_HOP_BY_HOP;
        assert!(parse_ip(&bad).is_none());
        // Fragment header with more-fragments: unknown transport.
        let mut frag = bytes.clone();
        frag[6] = IPV6_FRAG;
        frag.splice(40..40, [17u8, 0, 0, 1, 0, 0, 0, 7]);
        let plen = (frag.len() - 40) as u16;
        frag[4..6].copy_from_slice(&plen.to_be_bytes());
        let parsed = parse_ip(&frag).unwrap();
        assert!(matches!(parsed.transport, TransportHeader::Unknown));
        // Whole-datagram fragment header still decodes transport.
        frag[43] = 0;
        assert!(matches!(
            parse_ip(&frag).unwrap().transport,
            TransportHeader::Udp(_)
        ));
        // Payload length 0 with trailing bytes: rest of slice.
        let mut jumbo = bytes.clone();
        jumbo[4] = 0;
        jumbo[5] = 0;
        assert_eq!(parse_ip(&jumbo).unwrap().payload, b"query");
    }

    #[test]
    fn tcp_options_and_icmp_validation() {
        let mut tcp = TcpHeader::new(1234, 80, 7, 64240);
        tcp.syn = true;
        tcp.set_mss_options(&[1460]).unwrap();
        let mut ip = Ipv4Header::new(0, 64, IpNumber::TCP, [10, 0, 0, 2], [10, 0, 0, 1]).unwrap();
        ip.set_payload_len(tcp.header_len()).unwrap();
        tcp.checksum = tcp.calc_checksum_ipv4(&ip, &[]).unwrap();
        let mut bytes = Vec::new();
        ip.write(&mut bytes);
        tcp.write(&mut bytes);
        let parsed = parse_ip(&bytes).unwrap();
        match parsed.transport {
            TransportHeader::Tcp(h) => {
                assert!(h.syn);
                assert_eq!(h.options, vec![2, 4, 0x05, 0xb4]);
                assert_eq!(h.checksum, tcp.checksum);
            }
            _ => panic!("not tcp"),
        }
        // Data offset below the minimum is invalid.
        let mut bad = bytes.clone();
        bad[32] = 0x40;
        assert!(parse_ip(&bad).is_none());
        // ICMP shorter than 8 bytes is invalid; timestamp must be 20.
        let icmp_packet = |payload: &[u8]| {
            let mut packet = udp4(&[]);
            packet.truncate(20);
            packet[9] = 1;
            packet.extend_from_slice(payload);
            let total = packet.len() as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet
        };
        assert!(parse_ip(&icmp_packet(&[8, 0, 0, 0])).is_none());
        assert!(parse_ip(&icmp_packet(&[13, 0, 0, 0, 0, 0, 0, 0])).is_none());
        assert!(
            parse_ip(&icmp_packet(&[
                13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]))
            .is_some()
        );
        let packet = icmp_packet(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let parsed = parse_ip(&packet).unwrap();
        assert!(matches!(parsed.transport, TransportHeader::Unknown));
        assert_eq!(parsed.payload.len(), 8);
    }
}
