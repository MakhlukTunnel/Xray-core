#[cfg(test)]
mod tests {
    use super::super::dns::DnsConfig;

    #[test]
    fn test_dns_config_parsing() {
        let json = r#"{"client_ip": "1.1.1.1", "query_strategy": "UseIP"}"#;
        let cfg: DnsConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.client_ip, Some("1.1.1.1".into()));
    }
}

#[test]
fn system_hosts_group_aliases_strip_comments_and_parse_rules() {
    let text=b"# test\n192.0.2.1 One.TEST. two.test # comment\n::1 one.test\ninvalid ignored.test\n192.0.2.5 domain:suffix.test\n";
    let rows = super::dns::read_system_hosts(&text[..]).unwrap();
    let table = crate::app::dns::StaticHosts::from_protobuf(rows).unwrap();
    assert_eq!(table.lookup("one.test").unwrap().len(), 2);
    assert_eq!(
        table.lookup("two.test").unwrap()[0].to_string(),
        "192.0.2.1"
    );
    assert_eq!(
        table.lookup("sub.suffix.test").unwrap()[0].to_string(),
        "192.0.2.5"
    );
    assert_eq!(table.lookup("ignored.test"), None);
    assert_eq!(table.lookup("comment"), None);
}

#[test]
fn primary_dns_builder_and_runtime_wire() {
    use crate::app::dns::{DnsClient, config_pb::Config};
    use prost::Message;
    #[derive(serde::Deserialize)]
    struct Case {
        input: serde_json::Value,
        wire: Option<Vec<u8>>,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../testing/interop/dns/testdata/config.json"
    ))
    .unwrap();
    for Case { input, wire } in cases {
        let built = super::dns::build(&input);
        let Some(bytes) = wire else {
            assert!(built.is_err(), "accepted {input}");
            continue;
        };
        let config = built.unwrap_or_else(|e| panic!("{input}: {e}"));
        let go = Config::decode(&bytes[..]).unwrap();
        assert_eq!(config, go, "{input}");
        assert_eq!(config.encode_to_vec(), bytes, "{input}");
        let invalid =
            go.static_hosts.iter().any(|m| m.proxied_domain == "#bad") || !go.script.is_empty();
        let result = DnsClient::from_protobuf(go);
        assert_eq!(result.is_err(), invalid, "{input}: {:?}", result.err());
    }
}

#[test]
fn direct_dns_wire_rejects_invalid_root_but_inherits_invalid_server_ip() {
    use crate::app::dns::DnsClient;
    let mut cfg = super::dns::build(
        &serde_json::json!({"tag":"default","clientIp":"::1","servers":["localhost"]}),
    )
    .unwrap();
    cfg.name_server[0].client_ip = vec![1, 2, 3];
    assert!(
        DnsClient::from_protobuf(cfg.clone())
            .unwrap()
            .is_own_link("default")
    );
    cfg.query_strategy = 5;
    assert!(DnsClient::from_protobuf(cfg.clone()).is_err());
    cfg.query_strategy = 0;
    cfg.client_ip = vec![1, 2, 3];
    assert!(DnsClient::from_protobuf(cfg).is_err());
}
