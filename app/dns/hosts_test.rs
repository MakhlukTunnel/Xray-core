#[cfg(test)]
mod tests {
    use super::super::hosts::StaticHosts;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_static_hosts_exact_and_domain() {
        let hosts = StaticHosts::new();
        let target_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

        hosts.add_exact("example.com", vec![target_ip]);
        let res = hosts.lookup("example.com");
        assert_eq!(res, Some(vec![target_ip]));

        let not_found = hosts.lookup("google.com");
        assert_eq!(not_found, None);
    }
}

#[test]
fn primary_static_hosts_aliases_codes_and_families() {
    use super::hosts::Response;
    use crate::{common::errors::Error, infra::conf::dns::build};
    let config = build(&serde_json::json!({"hosts":{
        "domain:lan":"#3", "example.com":"1.1.1.1",
        "proxy.xray.com":["1.2.3.4","::1","another-proxy.xray.com"],
        "proxy2.xray.com":"proxy.xray.com", "domain:example.cn":"2.2.2.2",
        "domain:baidu.com":["127.0.0.1","::1"],"empty.test":[],"zero.test":"#0",
        "a":"b","b":"c","c":"d","d":"e","e":"f","f":"g","g":"192.0.2.1"
    }}))
    .unwrap();
    let table = super::StaticHosts::from_protobuf(config.static_hosts).unwrap();
    assert!(matches!(
        table.resolve("example.com.lan"),
        Err(Error::DnsRCode(3))
    ));
    assert!(matches!(
        table.resolve("zero.test"),
        Err(Error::DnsEmptyResponse)
    ));
    assert_eq!(table.lookup("empty.test"), Some(vec![]));
    for name in ["proxy.xray.com", "proxy2.xray.com"] {
        assert_eq!(
            table.resolve(name).unwrap(),
            Some(Response::Domain("another-proxy.xray.com".into()))
        );
    }
    assert_eq!(
        table.resolve("a").unwrap(),
        Some(Response::Domain("g".into()))
    );
    for (domain, expected) in [
        ("example.com", "1.1.1.1"),
        ("WWW.EXAMPLE.CN", "2.2.2.2"),
        ("b", "192.0.2.1"),
    ] {
        assert_eq!(
            table.lookup(domain).unwrap(),
            vec![expected.parse::<std::net::IpAddr>().unwrap()]
        );
    }
    assert_eq!(table.lookup("baidu.com").unwrap().len(), 2);
}
