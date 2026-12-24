//! Counterpart of `tun_windows_test.go`. The WFP structure-layout,
//! leak-filter, LAN-prefix and DNS-outside-TUN scenarios run
//! everywhere; the scenarios that add filters through the WFP engine,
//! look up the DNS Client SID, or flush the resolver cache need a
//! real (elevated) Windows host and are not ported — `block_leaks`
//! and `flush_dns_cache` return `Unsupported` (see
//! `tun_windows_wfp`).

use super::tun_windows_wfp::{
    DNS_CLIENT_SID, FwpByteBlob, FwpRange0, FwpV4AddrAndMask, FwpV6AddrAndMask, FwpValue0,
    FwpmAction0, FwpmDisplayData0, FwpmFilter0, FwpmFilterCondition0, FwpmSession0, FwpmSublayer0,
    LeakFilters, block_leaks, dns_client_uses_any_port, dns_outside_tun, flush_dns_cache,
    lan_within, new_leak_filters,
};
use super::wfp_block::{expand_wfp_block_leak, parse_leak};
use crate::common::ipnet::IpNet;
use std::mem::{offset_of, size_of};
use std::net::IpAddr;

/// The WFP structures are handed to fwpuclnt.dll as they are, so their
/// layout has to match what MSVC produces. On a 64-bit host the sizes
/// and offsets are the Go test's want64 column.
#[test]
fn wfp_struct_layout() {
    if size_of::<usize>() != 8 {
        return; // the 32-bit column is not exercised here
    }
    assert_eq!(
        (size_of::<FwpByteBlob>(), offset_of!(FwpByteBlob, data)),
        (16, 8)
    );
    assert_eq!(
        (size_of::<FwpValue0>(), offset_of!(FwpValue0, value)),
        (16, 8)
    );
    assert_eq!(
        (size_of::<FwpRange0>(), offset_of!(FwpRange0, high)),
        (32, 16)
    );
    assert_eq!(
        (
            size_of::<FwpV4AddrAndMask>(),
            offset_of!(FwpV4AddrAndMask, mask)
        ),
        (8, 4)
    );
    assert_eq!(
        (
            size_of::<FwpV6AddrAndMask>(),
            offset_of!(FwpV6AddrAndMask, prefix_length)
        ),
        (17, 16)
    );
    assert_eq!(
        (
            size_of::<FwpmDisplayData0>(),
            offset_of!(FwpmDisplayData0, description)
        ),
        (16, 8)
    );
    assert_eq!(
        (
            size_of::<FwpmAction0>(),
            offset_of!(FwpmAction0, filter_type)
        ),
        (20, 4)
    );
    assert_eq!(
        (
            size_of::<FwpmFilterCondition0>(),
            offset_of!(FwpmFilterCondition0, match_type),
            offset_of!(FwpmFilterCondition0, condition_value)
        ),
        (40, 16, 24)
    );
    assert_eq!(
        (
            size_of::<FwpmSession0>(),
            offset_of!(FwpmSession0, display_data),
            offset_of!(FwpmSession0, flags),
            offset_of!(FwpmSession0, txn_wait_timeout_in_msec),
            offset_of!(FwpmSession0, process_id),
            offset_of!(FwpmSession0, sid),
            offset_of!(FwpmSession0, username),
            offset_of!(FwpmSession0, kernel_mode)
        ),
        (72, 16, 32, 36, 40, 48, 56, 64)
    );
    assert_eq!(
        (
            size_of::<FwpmSublayer0>(),
            offset_of!(FwpmSublayer0, display_data),
            offset_of!(FwpmSublayer0, flags),
            offset_of!(FwpmSublayer0, provider_key),
            offset_of!(FwpmSublayer0, provider_data),
            offset_of!(FwpmSublayer0, weight)
        ),
        (72, 16, 32, 40, 48, 64)
    );
    assert_eq!(
        [
            size_of::<FwpmFilter0>(),
            offset_of!(FwpmFilter0, display_data),
            offset_of!(FwpmFilter0, flags),
            offset_of!(FwpmFilter0, provider_key),
            offset_of!(FwpmFilter0, provider_data),
            offset_of!(FwpmFilter0, layer_key),
            offset_of!(FwpmFilter0, sub_layer_key),
            offset_of!(FwpmFilter0, weight),
            offset_of!(FwpmFilter0, num_filter_conditions),
            offset_of!(FwpmFilter0, filter_condition),
            offset_of!(FwpmFilter0, action),
            offset_of!(FwpmFilter0, provider_context_key),
            offset_of!(FwpmFilter0, reserved),
            offset_of!(FwpmFilter0, filter_id),
            offset_of!(FwpmFilter0, effective_weight),
        ],
        [
            200, 16, 32, 40, 48, 64, 80, 96, 112, 120, 128, 152, 168, 176, 184
        ]
    );
}

#[test]
fn new_leak_filters_cases() {
    for (values, route4, route6, blocked, system_dns) in [
        (
            vec!["dns", "misconfigtun"],
            true,
            false,
            "53, 853, windnsclient, [::/0]:misconfigtun",
            true,
        ),
        (
            vec!["tcp/853", "udp/853", "misconfigtun"],
            true,
            true,
            "tcp/853, udp/853",
            false,
        ),
        (vec!["all"], true, true, "all", true),
        (vec!["all", "misconfigtun"], true, true, "all", true),
        (
            vec!["misconfigtun"],
            true,
            false,
            "[::/0]:misconfigtun",
            false,
        ),
        (
            vec!["misconfigtun"],
            false,
            true,
            "0.0.0.0/0:misconfigtun",
            false,
        ),
        (vec!["misconfigtun"], false, false, "misconfigtun", false),
        (
            vec!["tcp/10-20", "udp", "icmp"],
            true,
            true,
            "tcp/10-20, udp, icmp",
            true,
        ),
        (
            vec!["tcp/54-60", "icmp", "54-60"],
            true,
            true,
            "tcp/54-60, icmp, 54-60",
            false,
        ),
        (
            vec!["allexceptlan"],
            true,
            true,
            "allexceptlan, 53, 853, windnsclient",
            true,
        ),
        (
            vec!["allexceptlan", "all"],
            true,
            true,
            "allexceptlan, 53, 853, windnsclient, all",
            true,
        ),
        (
            vec!["misconfigtun", "allexceptlan"],
            true,
            false,
            "[::/0]:misconfigtun, allexceptlan, 53, 853, windnsclient",
            true,
        ),
        (
            vec!["0.0.0.0/0:TCP/10-20", "[::/0]:udp", "0.0.0.0/0:icmp"],
            true,
            true,
            "0.0.0.0/0:tcp/10-20, [::/0]:udp, 0.0.0.0/0:icmp",
            true,
        ),
        (
            vec!["[::/0]:tcp/54-60", "[::/0]:icmp"],
            true,
            true,
            "[::/0]:tcp/54-60, [::/0]:icmp",
            false,
        ),
        (
            vec!["0.0.0.0/0:windnsclient"],
            true,
            true,
            "0.0.0.0/0:windnsclient",
            true,
        ),
        (vec!["1.1.1.0/24:53"], true, true, "1.1.1.0/24:53", true),
        (vec!["[::/0]:all"], true, false, "[::/0]:all", true),
        (
            vec!["0.0.0.0/0:allexceptlan", "[::/0]:all"],
            true,
            true,
            "0.0.0.0/0:allexceptlan, 0.0.0.0/0:53, 0.0.0.0/0:853, 0.0.0.0/0:windnsclient, [::/0]:all",
            true,
        ),
        (vec!["0.0.0.0/0:misconfigtun"], true, false, "", false),
        (
            vec!["[::/0]:misconfigtun"],
            true,
            false,
            "[::/0]:misconfigtun",
            false,
        ),
        (
            vec!["[2000::/3]:misconfigtun", "1.0.0.0/8:misconfigtun"],
            true,
            false,
            "[2000::/3]:misconfigtun",
            false,
        ),
        (
            vec!["misconfigtun", "[::/0]:misconfigtun"],
            true,
            false,
            "[::/0]:misconfigtun",
            false,
        ),
        (
            vec!["0.0.0.0/0:misconfigtun", "[::/0]:allexceptlan"],
            false,
            true,
            "0.0.0.0/0:misconfigtun, [::/0]:allexceptlan, [::/0]:53, [::/0]:853, [::/0]:windnsclient",
            true,
        ),
    ] {
        let values: Vec<String> = values.iter().map(|s| s.to_string()).collect();
        let leaks = expand_wfp_block_leak(&values).unwrap();
        let block = new_leak_filters(&leaks, route4, route6);
        assert_eq!(block.to_string(), blocked, "{values:?}");
        assert_eq!(block.system_dns(), system_dns, "{values:?}");
    }
    // Without the port 53 values "allexceptlan" brings along, a
    // resolver on the local network, like the router's, stays reachable.
    let block = LeakFilters(vec![parse_leak("allexceptlan").unwrap()]);
    assert!(!block.system_dns());
}

#[test]
fn lan_within_cases() {
    let prefixes =
        |cidrs: &[&str]| -> Vec<IpNet> { cidrs.iter().map(|s| s.parse().unwrap()).collect() };
    for (within, lan) in [
        (vec![], vec![]),
        (
            prefixes(&["0.0.0.0/0"]),
            prefixes(&[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ]),
        ),
        (
            prefixes(&["::/0"]),
            prefixes(&["fc00::/7", "fe80::/10", "ff00::/8"]),
        ),
        (
            prefixes(&["1.0.0.0/8", "10.1.0.0/16"]),
            prefixes(&["10.1.0.0/16"]),
        ),
        (
            prefixes(&["192.0.0.0/2"]),
            prefixes(&["192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]),
        ),
        (
            prefixes(&["2000::/3", "fe80::/64", "fe80::/10"]),
            prefixes(&["fe80::/64", "fe80::/10"]),
        ),
        (prefixes(&["8.8.8.8/32", "2001:db8::/32"]), vec![]),
    ] {
        assert_eq!(lan_within(&within), lan, "{within:?}");
    }
}

#[test]
fn dns_client_sid_and_build_gate() {
    // The SID itself can only be verified against Windows' account
    // database; pin the constant and the build gate instead.
    assert_eq!(
        DNS_CLIENT_SID,
        "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682"
    );
    assert!(!dns_client_uses_any_port(19045));
    assert!(dns_client_uses_any_port(20348));
    assert!(dns_client_uses_any_port(26100));
}

#[test]
fn dns_outside_tun_cases() {
    let prefixes: Vec<IpNet> = ["198.51.100.1/30", "203.0.113.0/24"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let servers: Vec<IpAddr> = [
        "198.51.100.2",
        "203.0.113.53",
        "::ffff:203.0.113.54",
        "8.8.8.8",
        "2001:db8::53",
        "127.0.0.1",
        "::ffff:127.0.0.53",
        "::1",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    for (values, route4, route6, want) in [
        (vec!["dns"], true, true, vec!["8.8.8.8", "2001:db8::53"]),
        (vec!["0.0.0.0/0:53"], true, true, vec!["8.8.8.8"]),
        (
            vec!["8.8.8.0/24:windnsclient", "[2001:db8::/32]:tcp/853"],
            true,
            true,
            vec!["8.8.8.8"],
        ),
        (
            vec!["[2001:db8::53/128]:all", "9.9.9.9/32:53"],
            true,
            true,
            vec!["2001:db8::53"],
        ),
        (vec!["misconfigtun"], true, false, vec!["2001:db8::53"]),
        (vec!["misconfigtun"], true, true, vec![]),
        (
            vec!["tcp/853", "udp/5353", "icmp", "10.0.0.0/8:all"],
            true,
            true,
            vec![],
        ),
        (
            vec!["[::/0]:allexceptlan"],
            true,
            true,
            vec!["2001:db8::53"],
        ),
    ] {
        let values: Vec<String> = values.iter().map(|s| s.to_string()).collect();
        let leaks = expand_wfp_block_leak(&values).unwrap();
        let want: Vec<IpAddr> = want.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(
            dns_outside_tun(
                &servers,
                &prefixes,
                &new_leak_filters(&leaks, route4, route6)
            ),
            want,
            "{values:?}"
        );
    }
}

#[test]
fn wfp_engine_calls_are_honestly_unsupported() {
    // Until the fwpuclnt.dll calls are ported these must fail, not
    // report success.
    assert!(block_leaks(0, &LeakFilters::default()).is_err());
    assert!(flush_dns_cache().is_err());
}
