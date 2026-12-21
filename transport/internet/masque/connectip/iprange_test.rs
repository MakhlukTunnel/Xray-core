use super::Prefix;
use super::iprange::range_to_prefixes;
use std::net::IpAddr;

fn prefixes(start: &str, end: &str) -> Vec<String> {
    range_to_prefixes(
        start.parse::<IpAddr>().unwrap(),
        end.parse::<IpAddr>().unwrap(),
    )
    .iter()
    .map(|p: &Prefix| p.to_string())
    .collect()
}

#[test]
fn test_range_to_prefixes() {
    assert_eq!(prefixes("192.0.2.1", "192.0.2.1"), ["192.0.2.1/32"]);
    assert_eq!(prefixes("192.0.2.0", "192.0.2.255"), ["192.0.2.0/24"]);
    assert_eq!(
        prefixes("192.0.2.1", "192.0.2.6"),
        [
            "192.0.2.1/32",
            "192.0.2.2/31",
            "192.0.2.4/31",
            "192.0.2.6/32"
        ]
    );
    assert_eq!(prefixes("0.0.0.0", "255.255.255.255"), ["0.0.0.0/0"]);
    assert_eq!(prefixes("2001:db8::", "2001:db8::ffff"), ["2001:db8::/112"]);
    assert_eq!(
        prefixes("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ["::/0"]
    );
    assert_eq!(
        prefixes("2001:db8::1", "2001:db8::2"),
        ["2001:db8::1/128", "2001:db8::2/128"]
    );
}
