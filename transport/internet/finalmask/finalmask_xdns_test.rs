#[cfg(test)]
mod tests {
    use crate::transport::internet::finalmask::xdns::config_pb::{Config, DomainProto};
    use crate::transport::internet::finalmask::xdns::domain::Domain;

    #[test]
    fn test_finalmask_xdns_flow() {
        // Config -> domain encode/decode (runtime conn flow is in
        // xdns/xdns_test.rs, needs UDP).
        let config = Config {
            domains: vec![DomainProto {
                name: "t.example.com".into(),
                len_limit: 255,
                label_limit: 63,
                types: vec![16],
                edns0: 0,
                alphabet: String::new(),
            }],
            resolvers: Vec::new(),
            extra_poll: 0,
        };
        let d = &config.domains[0];
        let domain = Domain::new(&d.name, d.len_limit, d.label_limit, &[16], 0, "").unwrap();
        let payload = b"hello from scenario test";
        let name = domain.encode(payload);
        assert!(domain.is_domain(&name));
        assert_eq!(domain.decode(&name), payload);
    }
}
