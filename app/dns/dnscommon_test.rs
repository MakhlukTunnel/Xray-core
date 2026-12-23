#[cfg(test)]
mod tests {
    use super::super::dnscommon::{IPRecord, fqdn};
    use std::time::Duration;

    #[test]
    fn test_fqdn_and_ip_record() {
        assert_eq!(fqdn("example.com"), "example.com.");
        assert_eq!(fqdn("example.com."), "example.com.");

        let rec = IPRecord::new(
            1,
            vec!["1.1.1.1".parse().unwrap()],
            Duration::from_secs(60),
            0,
        );
        assert!(!rec.is_expired());
        assert_eq!(rec.get_ips().unwrap().len(), 1);
    }
}

#[test]
fn parse_response_matches_actual_go_private_function_fixtures() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/xray_wire.json"
    ))
    .unwrap();
    for row in fixtures["responses"].as_array().unwrap() {
        let message = crate::common::hex::decode(row["wire"].as_str().unwrap()).unwrap();
        let result = super::dnscommon::parse_response(&message);
        assert_eq!(result.is_err(), row["error"].as_bool().unwrap(), "{row}");
        if let Ok(record) = result {
            assert_eq!(
                u64::from(record.req_id),
                row["id"].as_u64().unwrap(),
                "{row}"
            );
            assert_eq!(
                u64::from(record.rcode),
                row["rcode"].as_u64().unwrap(),
                "{row}"
            );
            assert_eq!(record.truncated, row["tc"].as_bool().unwrap(), "{row}");
            assert_eq!(
                u64::from(record.ttl()),
                row["ttl"].as_u64().unwrap(),
                "{row}"
            );
            let expected: Vec<std::net::IpAddr> = row["ips"]
                .as_array()
                .map(|ips| {
                    ips.iter()
                        .map(|ip| ip.as_str().unwrap().parse().unwrap())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(record.ips, expected, "{row}");
        }
    }
}

#[test]
fn queries_match_actual_go_build_req_msgs_and_edns_fixtures() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/xray_wire.json"
    ))
    .unwrap();
    for row in fixtures["queries"].as_array().unwrap() {
        let domain = row["domain"].as_str().unwrap();
        let client = row["client"].as_str().unwrap();
        let mut actual = Vec::new();
        let mut error = domain.len() > 255;
        let mut id = 0;
        for (enabled, qtype) in [
            (row["v4"].as_bool().unwrap(), 1),
            (row["v6"].as_bool().unwrap(), 28),
        ] {
            if !enabled || error {
                continue;
            }
            id += 1;
            match super::dnscommon::build_query(
                domain,
                qtype,
                id,
                (!client.is_empty()).then(|| client.parse().unwrap()),
                row["padding"].as_u64().unwrap() as usize,
            ) {
                Ok(message) => actual.push(crate::common::hex::encode(message)),
                Err(_) => error = true,
            }
        }
        assert_eq!(error, row["error"].as_bool().unwrap(), "{row}");
        if !error {
            let expected: Vec<_> = row["wire"]
                .as_array()
                .map(|wires| {
                    wires
                        .iter()
                        .map(|wire| wire.as_str().unwrap().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(actual, expected, "{row}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn signed_record_ttl_matches_21_actual_go_cases() {
    use super::dnscommon::IPRecord;
    use std::time::Duration;
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/xray_resolution.json"
    ))
    .unwrap();
    for row in fixture["record_ttls"].as_array().unwrap() {
        let offset = row["offset_ms"].as_i64().unwrap();
        let mut record = IPRecord::new(0, vec!["192.0.2.8".parse().unwrap()], Duration::ZERO, 0);
        record.expire = if offset >= 0 {
            tokio::time::Instant::now() + Duration::from_millis(offset as u64)
        } else {
            tokio::time::Instant::now() - Duration::from_millis(offset.unsigned_abs())
        };
        assert_eq!(
            i64::from(record.signed_ttl()),
            row["ttl"].as_i64().unwrap(),
            "{row}"
        );
    }
}
