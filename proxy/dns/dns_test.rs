#[cfg(test)]
mod tests {
    use super::super::{DefaultDnsHandler, DnsOutbound};
    use crate::app::dns::DnsClient;
    use crate::common::net::{Address, Destination, Network};
    use crate::common::protocol::SessionContext;
    use crate::features::outbound::OutboundHandler;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    #[test]
    fn test_dns_proxy_creation() {
        let h = DefaultDnsHandler::new("dns-out");
        assert_eq!(h.tag, "dns-out");
    }

    fn build_query(id: u16, domain: &str, rtype: u16) -> Vec<u8> {
        crate::app::dns::dnscommon::build_query(domain, rtype, id, None, 0).unwrap()
    }
    // Minimal DNS wire helper (own codec, no external resolver crate).
    #[allow(dead_code)]
    pub(super) struct Answer {
        pub ttl: u32,
        pub rtype: u16,
    }
    #[allow(dead_code)]
    pub(super) struct Message {
        pub id: u16,
        pub response_code: u16,
        pub answers: Vec<Answer>,
        pub additionals: Vec<Answer>,
    }
    impl Message {
        pub(super) fn from_vec(wire: &[u8]) -> std::result::Result<Self, ()> {
            if wire.len() < 12 {
                return Err(());
            }
            let read16 = |p: usize| u16::from_be_bytes([wire[p], wire[p + 1]]);
            let mut cursor = 12;
            let skip_name = |wire: &[u8], mut cursor: usize| -> std::result::Result<usize, ()> {
                loop {
                    let len = *wire.get(cursor).ok_or(())? as usize;
                    cursor += 1;
                    if len == 0 {
                        return Ok(cursor);
                    }
                    if len & 0xc0 == 0xc0 {
                        return Ok(cursor + 1);
                    }
                    cursor += len;
                }
            };
            for _ in 0..read16(4) {
                cursor = skip_name(wire, cursor)? + 4;
            }
            let mut sections = Vec::new();
            for count in [read16(6), read16(8), read16(10)] {
                let mut records = Vec::new();
                for _ in 0..count {
                    cursor = skip_name(wire, cursor)?;
                    if cursor + 10 > wire.len() {
                        return Err(());
                    }
                    let rtype = read16(cursor);
                    let ttl = u32::from_be_bytes(wire[cursor + 4..cursor + 8].try_into().unwrap());
                    let len = usize::from(read16(cursor + 8));
                    cursor += 10 + len;
                    records.push(Answer { ttl, rtype });
                }
                sections.push(records);
            }
            let mut sections = sections.into_iter();
            Ok(Self {
                id: read16(0),
                response_code: u16::from(wire[3] & 15),
                answers: sections.next().unwrap(),
                additionals: {
                    sections.next();
                    sections.next().unwrap()
                },
            })
        }
    }

    #[tokio::test]
    async fn test_dns_outbound_a_aaaa_https_multi_query() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "example.test".to_string(),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ],
        );
        let dns_client = Arc::new(DnsClient::with_hosts(hosts));
        let outbound = DnsOutbound::new("dns".into(), dns_client);

        let dest = Destination {
            network: Network::Udp,
            address: Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 53,
        };
        let connection = outbound
            .connect_packet(&SessionContext::new("test", dest))
            .await
            .unwrap();

        let q_a = build_query(0x1111, "example.test.", 1);
        connection.send(&q_a).await.unwrap();
        let resp_a = Message::from_vec(&connection.recv().await.unwrap()).unwrap();
        assert_eq!(resp_a.id, 0x1111);
        assert_eq!(resp_a.response_code, 0);
        assert_eq!(resp_a.additionals.len(), 0);
        assert_eq!(resp_a.answers.len(), 1);
        assert_eq!(resp_a.answers[0].rtype, 1);

        let q_aaaa = build_query(0x2222, "example.test.", 28);
        connection.send(&q_aaaa).await.unwrap();
        let resp_aaaa = Message::from_vec(&connection.recv().await.unwrap()).unwrap();
        assert_eq!(resp_aaaa.id, 0x2222);
        assert_eq!(resp_aaaa.response_code, 0);
        assert_eq!(resp_aaaa.answers.len(), 1);
        assert_eq!(resp_aaaa.answers[0].rtype, 28);

        let q_https = build_query(0x3333, "example.test.", 65);
        connection.send(&q_https).await.unwrap();
        let resp_https = Message::from_vec(&connection.recv().await.unwrap()).unwrap();
        assert_eq!(resp_https.id, 0x3333);
        assert_eq!(resp_https.response_code, 0);
        assert_eq!(resp_https.answers.len(), 0);

        connection.close();
    }
}

mod differential {
    use super::super::dns::{Reply, ip_response, parse_query, reject_response};
    use crate::common::{
        buf::Buffer,
        errors::{Error, MultiError},
        protocol::dns::{DnsTcpReader, DnsTcpWriter},
    };
    fn fixtures() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../testing/interop/dns-proxy/testdata/xray_proxy_dns.json"
        ))
        .unwrap()
    }
    fn error(state: &str) -> Option<Error> {
        match state {
            "empty" => Some(Error::DnsEmptyResponse),
            "rcode3" | "rcode-ips" => Some(Error::DnsRCode(3)),
            "wrap3" => Some(Error::DnsRCode(3).context("proxy/dns: wrapper")),
            "wrapempty" => Some(Error::DnsEmptyResponse.context("proxy/dns: wrapper")),
            "multi3" => {
                let mut errors = MultiError::new();
                errors.add(Error::DnsRCode(3));
                errors.add(Error::DnsRCode(3));
                Some(Error::Multi(errors))
            }
            "timeout" => Some(Error::Timeout),
            _ => None,
        }
    }
    #[test]
    fn first_question_parser_matches_actual_go_parser() {
        for row in fixtures()["queries"].as_array().unwrap() {
            let wire = crate::common::hex::decode(row["wire"].as_str().unwrap()).unwrap();
            let query = parse_query(&wire);
            assert_eq!(query.is_some(), row["ok"].as_bool().unwrap(), "{row}");
            if let Some(query) = query {
                assert_eq!(u64::from(query.id), row["id"].as_u64().unwrap(), "{row}");
                assert_eq!(
                    u64::from(query.qtype),
                    row["qtype"].as_u64().unwrap(),
                    "{row}"
                );
                assert_eq!(query.domain, row["domain"].as_str().unwrap(), "{row}");
            }
        }
    }
    #[test]
    fn response_wire_matches_290_actual_go_handle_ip_query_cases() {
        for row in fixtures()["responses"].as_array().unwrap() {
            let query =
                parse_query(&crate::common::hex::decode(row["query"].as_str().unwrap()).unwrap())
                    .unwrap();
            let ips: Vec<_> = row["ips"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().parse().unwrap())
                .collect();
            let error = error(row["state"].as_str().unwrap());
            let reply = ip_response(
                &query,
                &ips,
                row["ttl"].as_u64().unwrap() as u32,
                error.as_ref(),
            );
            let (wire, closed) = match reply {
                Reply::Ignore => (vec![], false),
                Reply::Message(wire) => (wire, false),
                Reply::Close => (vec![], true),
            };
            assert_eq!(
                crate::common::hex::encode(wire),
                row["wire"].as_str().unwrap(),
                "{row}"
            );
            assert_eq!(closed, row["closed"].as_bool().unwrap(), "{row}");
        }
    }
    #[test]
    fn rejected_response_matches_60_actual_go_cases() {
        for row in fixtures()["rejects"].as_array().unwrap() {
            let query =
                parse_query(&crate::common::hex::decode(row["query"].as_str().unwrap()).unwrap())
                    .unwrap();
            let result = reject_response(&query, row["rcode"].as_u64().unwrap() as u16);
            let (wire, error) = match result {
                Ok(wire) => (crate::common::hex::encode(wire), String::new()),
                Err(error) => (String::new(), error.to_string()),
            };
            assert_eq!(wire, row["wire"].as_str().unwrap(), "{row}");
            assert_eq!(error, row["error"].as_str().unwrap(), "{row}");
        }
    }
    #[tokio::test]
    async fn tcp_frames_match_actual_go_reader_and_writer() {
        for row in fixtures()["frames"].as_array().unwrap() {
            let wire = crate::common::hex::decode(row["wire"].as_str().unwrap()).unwrap();
            let mut source = wire.as_slice();
            let mut sizes = Vec::new();
            let error = loop {
                match DnsTcpReader::read_message(&mut source).await {
                    Ok(message) => sizes.push(message.len()),
                    Err(Error::Eof) => break "EOF".to_owned(),
                    Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                        break "unexpected EOF".to_owned();
                    }
                    Err(error) => break error.to_string(),
                }
            };
            assert_eq!(serde_json::json!(sizes), row["lengths"]);
            assert_eq!(error, row["error"].as_str().unwrap());
        }
        let mut writer = Vec::new();
        for message in [b"".as_slice(), b"one", b"", b"two"] {
            DnsTcpWriter::write_message(&mut writer, &Buffer::from_bytes(message))
                .await
                .unwrap();
        }
        assert_eq!(
            crate::common::hex::encode(writer),
            fixtures()["writer"].as_str().unwrap()
        );
    }
}
