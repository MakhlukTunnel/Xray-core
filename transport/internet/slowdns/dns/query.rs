//! Client-side DNS query encoder for the dnstt-compatible SlowDNS wire.
//!
//! The query name carries an eight-byte client id, random cache-busting
//! padding, and at most one length-prefixed KCP datagram. The encoder keeps
//! its buffers between calls so polling does not allocate per DNS packet.

use super::base32;
use rand::Rng;
use std::io;

pub const CLIENT_ID_LEN: usize = 8;
const MAX_DATAGRAM: usize = 223;
const MAX_PADDING: usize = 31;
const MAX_UPLOAD: usize = CLIENT_ID_LEN + 1 + MAX_PADDING + 1 + MAX_DATAGRAM;
const MAX_ENCODED: usize = (MAX_UPLOAD * 8).div_ceil(5);
const MAX_QUERY: usize = 12 + 255 + 4 + 11;

/// Maximum KCP datagram that fits in an upload QNAME for this tunnel domain.
pub fn max_datagram(domain: &[Vec<u8>], padding: u8) -> usize {
    let suffix_len = domain.iter().map(|label| label.len() + 1).sum::<usize>() + 1;
    let fixed = CLIENT_ID_LEN + 1 + usize::from(padding) + 1;
    let mut low = 0usize;
    let mut high = MAX_DATAGRAM + 1;
    while low + 1 < high {
        let mid = (low + high) / 2;
        let encoded = base32::encode_len(fixed + mid);
        let name_len = encoded + encoded.div_ceil(63) + suffix_len;
        if name_len <= 255 {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

/// Reusable encoder for one authenticated DNS carrier session.
pub struct QueryEncoder {
    domain: Vec<u8>,
    payload: [u8; MAX_UPLOAD],
    encoded: [u8; MAX_ENCODED],
    wire: Vec<u8>,
}

impl QueryEncoder {
    /// `domain` contains labels in wire order, without a root label.
    pub fn new(client_id: [u8; CLIENT_ID_LEN], domain: &[Vec<u8>]) -> Self {
        let mut suffix =
            Vec::with_capacity(domain.iter().map(|label| label.len() + 1).sum::<usize>() + 1);
        for label in domain {
            suffix.push(label.len() as u8);
            suffix.extend_from_slice(label);
        }
        suffix.push(0);
        let mut payload = [0; MAX_UPLOAD];
        payload[..CLIENT_ID_LEN].copy_from_slice(&client_id);
        Self {
            domain: suffix,
            payload,
            encoded: [0; MAX_ENCODED],
            wire: Vec::with_capacity(MAX_QUERY),
        }
    }

    /// Encodes one DNS query. Empty `datagram` is a poll and still receives
    /// random padding so recursive caches do not replay an old response.
    pub fn encode(
        &mut self,
        id: u16,
        qtype: u16,
        datagram: &[u8],
        padding: u8,
        edns: u16,
        rng: &mut impl Rng,
    ) -> io::Result<&[u8]> {
        if datagram.len() > MAX_DATAGRAM || usize::from(padding) > MAX_PADDING {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SlowDNS datagram or padding too long",
            ));
        }
        let mut length = CLIENT_ID_LEN + 1 + usize::from(padding);
        if !datagram.is_empty() {
            length += 1 + datagram.len();
        }
        let encoded_len = base32::encode_len(length);
        let name_len = encoded_len + encoded_len.div_ceil(63) + self.domain.len();
        if name_len > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SlowDNS query name exceeds 255 bytes",
            ));
        }

        self.payload[CLIENT_ID_LEN] = 224 + padding;
        let after_padding = CLIENT_ID_LEN + 1 + usize::from(padding);
        rng.fill_bytes(&mut self.payload[CLIENT_ID_LEN + 1..after_padding]);
        if !datagram.is_empty() {
            self.payload[after_padding] = datagram.len() as u8;
            self.payload[after_padding + 1..length].copy_from_slice(datagram);
        }
        let encoded = &mut self.encoded[..encoded_len];
        base32::encode_mut(&self.payload[..length], encoded);
        encoded.make_ascii_lowercase();

        self.wire.clear();
        self.wire.extend_from_slice(&id.to_be_bytes());
        self.wire.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        for label in encoded.chunks(63) {
            self.wire.push(label.len() as u8);
            self.wire.extend_from_slice(label);
        }
        self.wire.extend_from_slice(&self.domain);
        self.wire.extend_from_slice(&qtype.to_be_bytes());
        self.wire.extend_from_slice(&[0, 1, 0, 0, 41]);
        self.wire.extend_from_slice(&edns.to_be_bytes());
        self.wire.extend_from_slice(&[0; 6]);
        Ok(&self.wire)
    }

    /// Last encoded query, for sending without copying it out.
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::internet::slowdns::dns::codec::decode_upload;
    use rand::{SeedableRng, rngs::StdRng};

    fn labels(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut offset = 12;
        let mut result = Vec::new();
        loop {
            let length = wire[offset] as usize;
            offset += 1;
            if length == 0 {
                break;
            }
            result.push(wire[offset..offset + length].to_vec());
            offset += length;
        }
        result
    }

    #[test]
    fn query_matches_server_decoder_and_preserves_dns_header() {
        let client_id = [0xab; CLIENT_ID_LEN];
        let domain = vec![b"t".to_vec(), b"example".to_vec(), b"com".to_vec()];
        let mut encoder = QueryEncoder::new(client_id, &domain);
        let mut rng = StdRng::seed_from_u64(7);
        let query = encoder
            .encode(0xbeef, 16, b"kcp", 3, 1232, &mut rng)
            .unwrap();
        assert_eq!(&query[..2], &0xbeefu16.to_be_bytes());
        assert_eq!(&query[2..12], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        let decoded = decode_upload(&labels(query), &domain).unwrap();
        assert_eq!(decoded.client_id, client_id);
        assert_eq!(&decoded.packets[0][..], b"kcp");
    }

    #[test]
    fn poll_padding_changes_wire_and_limits_are_rejected() {
        let domain = vec![b"t".to_vec()];
        let mut encoder = QueryEncoder::new([7; CLIENT_ID_LEN], &domain);
        let mut rng = StdRng::seed_from_u64(42);
        let first = encoder
            .encode(1, 16, &[], 8, 512, &mut rng)
            .unwrap()
            .to_vec();
        let second = encoder.encode(1, 16, &[], 8, 512, &mut rng).unwrap();
        assert_ne!(first, second);
        assert!(encoder.encode(1, 16, &[0; 224], 3, 1232, &mut rng).is_err());
        assert!(encoder.encode(1, 16, &[], 32, 1232, &mut rng).is_err());
        assert!(encoder.encode(1, 16, b"ok", 3, 1232, &mut rng).is_ok());
    }

    #[test]
    fn upload_capacity_tracks_domain_and_dns_label_limits() {
        let short = vec![b"t".to_vec(), b"example".to_vec(), b"com".to_vec()];
        let long = vec![b"a".repeat(50), b"b".repeat(50), b"example".to_vec()];
        assert!(max_datagram(&short, 3) > 80);
        assert!(max_datagram(&long, 3) < max_datagram(&short, 3));
        assert_eq!(max_datagram(&short, 255), 0);
    }
}
