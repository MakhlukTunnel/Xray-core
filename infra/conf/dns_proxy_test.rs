#[cfg(test)]
mod tests {
    use super::super::dns_proxy::DnsProxyConfig;

    #[test]
    fn test_dns_proxy_config() {
        let cfg = DnsProxyConfig {
            network: Some("tcp".into()),
            address: Some("8.8.8.8".into()),
            port: Some(53),
            user_level: None,
            ..Default::default()
        };
        assert_eq!(cfg.port, Some(53));
    }
}

#[test]
fn config_builder_matches_actual_go_protobuf_fixtures() {
    use super::dns_proxy::DnsProxyConfig;
    use prost::Message;
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../testing/interop/dns-proxy/testdata/xray_proxy_dns_config.json"
    ))
    .unwrap();
    for (index, row) in rows.iter().enumerate() {
        let result = serde_json::from_value::<DnsProxyConfig>(row["input"].clone())
            .map_err(|error| error.to_string())
            .and_then(|config| config.build().map_err(|error| error.to_string()));
        if row["error"].as_str().unwrap().is_empty() {
            assert_eq!(
                crate::common::hex::encode(
                    result
                        .unwrap_or_else(|error| panic!("case {index}: {}: {error}", row["input"]))
                        .encode_to_vec()
                ),
                row["wire"].as_str().unwrap(),
                "case {index}: {}",
                row["input"]
            );
        } else {
            assert!(
                result.is_err(),
                "case {index} accepted: {}, Go: {}",
                row["input"],
                row["error"]
            );
        }
    }
}
