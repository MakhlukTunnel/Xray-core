use super::{
    codec::{decode_payload, parse_upload},
    *,
};

/// The complete responseFor + ClientID check from the supplied dnstt-mod
/// server, including its ordering and extended-RCODE behavior.
#[cfg(test)]
pub fn response_for(
    query: DnsQuery,
    domain: &[Vec<u8>],
    udp_limit: usize,
) -> (DnsResponse, Option<DecodedUpload>) {
    response_for_with_scratch(query, domain, udp_limit, &mut Vec::new())
}

pub fn response_for_with_scratch(
    query: DnsQuery,
    domain: &[Vec<u8>],
    udp_limit: usize,
    encoded: &mut Vec<u8>,
) -> (DnsResponse, Option<DecodedUpload>) {
    let mut response = DnsResponse {
        query,
        rcode: RCODE_NOERROR,
        extended_rcode: 0,
        authoritative: false,
        answer: None,
    };
    let q = &response.query;
    // Go stops at an unsupported version on the first OPT, before seeing a
    // duplicate OPT. Its recvLoop subsequently adds NXDOMAIN to low RCODE=0
    // because this error has no ClientID. Preserve that baseline quirk.
    if q.has_opt && q.edns_version != 0 {
        response.extended_rcode = RCODE_BADVERS >> 4;
        response.rcode = RCODE_NXDOMAIN;
        return (response, None);
    }
    if q.opt_count > 1 || q.questions.len() != 1 {
        response.rcode = RCODE_FORMERR;
        return (response, None);
    }
    let labels = q.labels();
    let authoritative = labels.len() >= domain.len()
        && labels[labels.len() - domain.len()..]
            .iter()
            .zip(domain)
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
    if !authoritative {
        response.rcode = RCODE_NXDOMAIN;
        return (response, None);
    }
    response.authoritative = true;
    if q.opcode() != 0 {
        response.rcode = RCODE_NOTIMP;
        return (response, None);
    }
    if !supported_qtype(q.qtype()) {
        response.rcode = RCODE_NXDOMAIN;
        return (response, None);
    }
    let payload = match decode_payload(labels, domain, encoded) {
        Ok(payload) => payload,
        Err(_) => {
            response.rcode = RCODE_NXDOMAIN;
            return (response, None);
        }
    };
    // Adaptive EDNS: udp_limit is a ceiling. Queries advertising a
    // smaller EDNS payload (or none, meaning 512) are accepted; the
    // send loop caps each response to the advertised limit and stashes
    // packets that do not fit for a later, larger poll. FORMERR here
    // broke every query through provider resolvers mixing 512/1232.
    let _ = udp_limit;
    match parse_upload(payload) {
        Ok(decoded) => (response, Some(decoded)),
        Err(_) => {
            response.rcode = RCODE_NXDOMAIN;
            (response, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(
        prefix: &[u8],
        domain: &[u8],
        qtype: u16,
        flags: u16,
        opts: &[(u16, u8)],
        questions: u16,
    ) -> DnsQuery {
        let mut wire = Vec::new();
        for n in [7, flags, questions, 0, 0, opts.len() as u16] {
            wire.extend_from_slice(&n.to_be_bytes());
        }
        for _ in 0..questions {
            if !prefix.is_empty() {
                wire.push(prefix.len() as u8);
                wire.extend_from_slice(prefix);
            }
            wire.push(domain.len() as u8);
            wire.extend_from_slice(domain);
            wire.push(0);
            wire.extend_from_slice(&qtype.to_be_bytes());
            wire.extend_from_slice(&1u16.to_be_bytes());
        }
        for &(payload, version) in opts {
            wire.extend_from_slice(&[0, 0, 41]);
            wire.extend_from_slice(&payload.to_be_bytes());
            wire.extend_from_slice(&((version as u32) << 16).to_be_bytes());
            wire.extend_from_slice(&[0, 0]);
        }
        parse_query(&wire).unwrap()
    }

    #[test]
    fn response_flags_and_error_priority_follow_supplied_go_server() {
        let valid = data_encoding::BASE32_NOPAD.encode(&[1; 8]);
        // Expected flags are derived from dnstt-mod's complete server path,
        // not from an upstream DNSTT implementation or RFC defaults.
        let cases = [
            (
                valid.as_bytes(),
                b"t".as_slice(),
                16,
                0x100,
                vec![(1232, 0)],
                1,
                1232,
                0x8400,
                0,
                true,
            ),
            (
                valid.as_bytes(),
                b"x",
                16,
                0x100,
                vec![(512, 0)],
                1,
                1232,
                0x8003,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"x",
                16,
                0x900,
                vec![(1232, 0)],
                1,
                1232,
                0x8003,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x900,
                vec![(1232, 0)],
                1,
                1232,
                0x8404,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                1,
                0x100,
                vec![(512, 0)],
                1,
                1232,
                0x8403,
                0,
                false,
            ),
            (
                b"!",
                b"t",
                16,
                0x100,
                vec![(512, 0)],
                1,
                1232,
                0x8403,
                0,
                false,
            ),
            (
                b"",
                b"t",
                16,
                0x100,
                vec![(512, 0)],
                1,
                1232,
                0x8403,
                0,
                false,
            ),
            (
                b"",
                b"t",
                16,
                0x100,
                vec![(1232, 0)],
                1,
                1232,
                0x8403,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![],
                1,
                1232,
                0x8400,
                0,
                true,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![],
                1,
                512,
                0x8400,
                0,
                true,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![(1232, 1)],
                1,
                1232,
                0x8003,
                1,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![(1232, 1), (1232, 0)],
                1,
                1232,
                0x8003,
                1,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![(1232, 0), (1232, 1)],
                1,
                1232,
                0x8001,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![(1232, 0)],
                0,
                1232,
                0x8001,
                0,
                false,
            ),
            (
                valid.as_bytes(),
                b"t",
                16,
                0x100,
                vec![(1232, 0)],
                2,
                1232,
                0x8001,
                0,
                false,
            ),
        ];
        for (prefix, domain, qtype, flags, opts, questions, limit, expected, extended, valid) in
            cases
        {
            let q = query(prefix, domain, qtype, flags, &opts, questions);
            let (response, decoded) = response_for(q, &[b"t".to_vec()], limit);
            let wire = response.to_wire(limit).unwrap();
            assert_eq!(
                u16::from_be_bytes([wire[2], wire[3]]),
                expected,
                "{response:?}"
            );
            assert_eq!(response.extended_rcode, extended);
            assert_eq!(decoded.is_some(), valid);
            assert_eq!(u16::from_be_bytes([wire[4], wire[5]]), questions);
            assert_eq!(
                u16::from_be_bytes([wire[10], wire[11]]),
                (!opts.is_empty()) as u16
            );
            if !opts.is_empty() {
                assert_eq!(wire[wire.len() - 6], extended);
            }
        }
    }

    #[test]
    fn small_or_missing_edns_is_accepted_and_caps_the_response() {
        // Provider resolvers mix EDNS 512 and 1232; the configured MTU is
        // a ceiling, so a valid poll must be admitted at either size and
        // without EDNS, with the response capped per query.
        let valid = data_encoding::BASE32_NOPAD.encode(&[1; 8]);
        for (opts, expected_limit) in [
            (vec![(512, 0)], 512),
            (vec![(1232, 0)], 1232),
            (vec![(4096, 0)], 1232),
            (vec![], 512),
        ] {
            let q = query(valid.as_bytes(), b"t", 16, 0x100, &opts, 1);
            assert_eq!(q.effective_response_limit(1232), expected_limit);
            let (response, decoded) = response_for(q, &[b"t".to_vec()], 1232);
            assert_eq!(response.rcode, RCODE_NOERROR, "{opts:?}");
            assert!(decoded.is_some(), "{opts:?}");
        }
    }

    #[test]
    fn all_six_carriers_accept_the_same_client_identity() {
        let prefix = data_encoding::BASE32_NOPAD.encode(&[7; 8]);
        for qtype in [16, 10, 2, 5, 15, 33] {
            let (response, decoded) = response_for(
                query(prefix.as_bytes(), b"t", qtype, 0, &[(1232, 0)], 1),
                &[b"t".to_vec()],
                1232,
            );
            assert_eq!(response.rcode, 0);
            assert_eq!(decoded.unwrap().client_id, [7; 8]);
        }
    }
}
