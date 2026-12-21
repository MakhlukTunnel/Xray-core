use super::wfp_block::{blocks_system_dns, expand_wfp_block_leak};
#[test]
fn test_expand_wfp_block_leak() {
    for (raw, expanded, blocks) in [
        ("", "", false),
        ("DNS MisconfigTUN", "53 853 windnsclient misconfigtun", true),
        ("tcp/853 dns TCP/0853", "tcp/853 53 853 windnsclient", true),
        (
            "udp/10-20 udp/53-53 tcp/50-60",
            "udp/10-20 udp/53 tcp/50-60",
            true,
        ),
        ("tcp/54-60 udp/1-52", "tcp/54-60 udp/1-52", false),
        ("1-65535 tcp/1-65535 UDP", "1-65535 tcp udp", true),
        (
            "[2001:DB8::1/32]:udp/10-20 1.1.1.1/24:TCP/853",
            "[2001:db8::/32]:udp/10-20 1.1.1.0/24:tcp/853",
            false,
        ),
        (
            "0.0.0.0/0:allexceptlan",
            "0.0.0.0/0:allexceptlan 0.0.0.0/0:53 0.0.0.0/0:853 0.0.0.0/0:windnsclient",
            true,
        ),
        ("icmp 853 tcp/853", "icmp 853 tcp/853", false),
    ] {
        let out = expand_wfp_block_leak(
            &raw.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(out.join(" "), expanded);
        assert_eq!(blocks_system_dns(&out), blocks);
    }
    for value in [
        "",
        " ip",
        "dns/53",
        "tcp/0",
        "tcp/+53",
        "udp/65536",
        "udp/53-50",
        "53/tcp",
        "[::1]:53",
        "1.1.1.1:53",
        "::/0:all",
        "[::ffff:1.1.1.0/120]:53",
        "[fe80::%1/64]:53",
        "[1.1.1.0/24]:53",
        "[::/129]:53",
        "geoip:cn:53",
    ] {
        assert!(expand_wfp_block_leak(&[value.into()]).is_err(), "{value}");
    }
}
