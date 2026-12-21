use super::dns_skip::{TEST_LOCK, is_skipped_dns_server, skip_dns_servers};

// transport/internet/dns_skip_test.go TestSkipDNSServers
#[tokio::test]
async fn skip_dns_servers_by_unmapped_ip_until_replaced() {
    let _lock = TEST_LOCK.lock().await;
    skip_dns_servers(&[
        "::ffff:203.0.113.53".parse().unwrap(),
        "2001:db8::53".parse().unwrap(),
    ]);
    for (address, expected) in [
        ("203.0.113.53:53", true),
        ("[2001:db8::53]:53", true),
        ("[2001:db8::53%3]:53", false),
        ("[::ffff:203.0.113.53]:5353", true),
        ("198.51.100.53:53", false),
        ("localhost:53", false),
        ("203.0.113.53", false),
        ("203.0.113.53:65536", false),
    ] {
        assert_eq!(is_skipped_dns_server(address), expected, "{address}");
    }
    skip_dns_servers(&["198.51.100.53".parse().unwrap()]);
    assert!(!is_skipped_dns_server("203.0.113.53:53"));
    assert!(is_skipped_dns_server("198.51.100.53:53"));
    skip_dns_servers(&[]);
    assert!(!is_skipped_dns_server("198.51.100.53:53"));
}
