use super::{ip_matcher::IpMatcher, ip_registry::IpRegistry, rule_parser::parse_ip_rules};
use serde::Deserialize;
use std::{net::IpAddr, path::Path, sync::Arc};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Fixture {
    lists: Vec<Vec<IpAddr>>,
    groups: Vec<Group>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Group {
    rules: Vec<String>,
    results: Vec<Vec<Row>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    any: bool,
    all: bool,
    panic: bool,
    matched: Option<Vec<String>>,
    unmatched: Option<Vec<String>>,
}
fn sorted(ips: Vec<IpAddr>) -> Vec<String> {
    let mut v: Vec<_> = ips
        .into_iter()
        .map(|ip| ip.to_canonical().to_string())
        .collect();
    v.sort_unstable();
    v
}
#[test]
fn primary_bulk_ip_and_reversal_after_reload() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../testing/interop/routing_api/ip_matcher.json"
    ))
    .unwrap();
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testing/interop/freedom-firewall/testdata");
    let registry = IpRegistry::new(Some(dir.clone()));
    let mut count = 0;
    let mut panics = 0;
    for group in fixture.groups {
        let rules = parse_ip_rules(&group.rules, Some(&dir)).unwrap();
        let matcher = registry.build_ip_matcher(&rules).unwrap();
        for (stage, rows) in group.results.into_iter().enumerate() {
            match stage {
                0 => {}
                1 | 4 => matcher.toggle_reverse(),
                2 => matcher.set_reverse(false),
                3 => matcher.set_reverse(true),
                _ => unreachable!(),
            }
            registry.reload().unwrap();
            assert_eq!(rows.len(), fixture.lists.len());
            for (row, ips) in rows.into_iter().zip(&fixture.lists) {
                count += 1;
                let case = format!("{:?} stage {stage}, {ips:?}", group.rules);
                assert_eq!(matcher.any_match(ips), row.any, "{case}");
                assert_eq!(matcher.matches_all(ips), row.all, "{case}");
                let filtered = matcher.filter_ips(ips);
                if row.panic {
                    panics += 1;
                    assert!(
                        filtered
                            .unwrap_err()
                            .to_string()
                            .contains("overlapping GeoIP views"),
                        "{case}"
                    );
                    continue;
                }
                let (a, b) = filtered.unwrap();
                assert_eq!(sorted(a), row.matched.unwrap(), "{case}");
                assert_eq!(sorted(b), row.unmatched.unwrap(), "{case}");
            }
        }
    }
    assert_eq!((count, panics), (405, 25));
}
fn build(inputs: &[&str]) -> IpMatcher {
    let rules = parse_ip_rules(
        &inputs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        None,
    )
    .unwrap();
    IpMatcher::build(&rules, None).unwrap()
}
fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}
#[test]
fn primary_ip_boundaries_and_reverse() {
    let m = build(&[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "192.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "8.8.8.8/32",
        "91.108.4.0/16",
    ]);
    for addr in [
        "192.168.1.1",
        "192.0.0.0",
        "0.1.0.0",
        "8.8.8.8",
        "91.108.255.254",
    ] {
        assert!(m.matches(ip(addr)), "{addr}");
    }
    for addr in ["192.0.1.0", "1.0.0.1", "8.8.8.7", "2001:cdba::3257:9652"] {
        assert!(!m.matches(ip(addr)), "{addr}");
    }
    let overlap = build(&["98.108.20.0/22", "98.108.20.0/23"]);
    assert!(overlap.matches(ip("98.108.22.11")));
    assert!(!overlap.matches(ip("98.108.25.0")));
    for (net, v4) in [("0.0.0.0/0", true), ("::0/0", false)] {
        let m = build(&[net]);
        for addr in [
            "192.168.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "2001:cdba::3257:9652",
            "::0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ]
        .map(ip)
        {
            assert_eq!(m.matches(addr), addr.is_ipv4() == v4);
        }
    }
    for with_v6 in [true, false] {
        let mut rules = vec!["8.8.8.8/32", "91.108.4.0/16"];
        if with_v6 {
            rules.push("fe80::");
        }
        let mut m = build(&rules);
        m.set_reverse(true);
        assert!(!m.matches(ip("8.8.8.8")));
        assert!(!m.matches(ip("91.108.255.254")));
        assert_eq!(m.matches(ip("2001:cdba::3257:9652")), with_v6);
    }
    let m = build(&["!8.8.8.8/32"]);
    assert!(m.matches(ip("1.1.1.1")));
    assert!(!m.matches(ip("8.8.8.8")));
    assert!(!m.matches(ip("2001:cdba::3257:9652")));
}
#[test]
fn failed_reload_preserves_all_live_sets() {
    use crate::core::wire::common::geodata::{Cidr, GeoIp, GeoIpList};
    use prost::Message;
    use std::fs;
    let dir = std::env::temp_dir().join(format!(
        "xray-ip-reload-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let write = |name: &str, first: u8| {
        fs::write(
            dir.join(name),
            GeoIpList {
                entry: vec![GeoIp {
                    code: "TEST".into(),
                    cidr: vec![Cidr {
                        ip: vec![first, 0, 0, 0],
                        prefix: 8,
                    }],
                    reverse_match: false,
                }],
            }
            .encode_to_vec(),
        )
        .unwrap()
    };
    write("a.dat", 10);
    write("b.dat", 11);
    let registry = IpRegistry::new(Some(dir.clone()));
    let make = |name: &str| {
        registry
            .build_ip_matcher(&parse_ip_rules(&[format!("ext:{name}:TEST")], Some(&dir)).unwrap())
            .unwrap()
    };
    let a = make("a.dat");
    let b = make("b.dat");
    let weak = Arc::downgrade(&b);
    write("a.dat", 12);
    fs::remove_file(dir.join("b.dat")).unwrap();
    assert!(registry.reload().is_err());
    assert!(a.matches(ip("10.1.1.1")));
    assert!(!a.matches(ip("12.1.1.1")));
    assert!(b.matches(ip("11.1.1.1")));
    drop(b);
    assert!(weak.upgrade().is_none());
    registry.reload().unwrap();
    assert!(!a.matches(ip("10.1.1.1")));
    assert!(a.matches(ip("12.1.1.1")));
}
