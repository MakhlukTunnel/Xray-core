use super::{DnsClient, DnsServerConfig};

// app/dns/dns_internal_test.go TestMayUseSystemResolver, including the
// difference between a local transport dial and a localhost resolver.
#[test]
fn may_use_system_resolver() {
    for (addresses, expected) in [
        (vec![], true),
        (vec!["localhost"], true),
        (vec!["192.0.2.1", "localhost"], true),
        (vec!["192.0.2.1"], false),
        (vec!["h2c+local://127.0.0.1/dns-query"], false),
        (vec!["h2c://127.0.0.1", "LOCALHOST"], true),
    ] {
        let mut client = DnsClient::new();
        for address in &addresses {
            client
                .add_server(DnsServerConfig {
                    address: address.to_string(),
                    ..Default::default()
                })
                .unwrap();
        }
        assert_eq!(client.may_use_system_resolver(), expected, "{addresses:?}");
    }
}
