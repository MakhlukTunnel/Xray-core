//! Mirrors Go `proxy/masque/pool_test.go`.

use std::net::IpAddr;

use super::pool::AddressPool;

fn make_pool(s: &str) -> AddressPool {
    AddressPool::new(s.parse().unwrap()).unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn allocate_ipv4_round_robin_and_release() {
    let pool = make_pool("10.0.0.1/29");
    let mut got = Vec::new();
    while let Some(addr) = pool.allocate() {
        got.push(addr);
    }
    assert_eq!(
        got,
        ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"].map(ip)
    );
    pool.release(ip("10.0.0.4"));
    assert_eq!(pool.allocate(), Some(ip("10.0.0.4")));
    assert_eq!(pool.allocate(), None);
}

#[test]
fn allocate_ipv6_and_small_prefix() {
    let pool = make_pool("fd00::1/126");
    assert_eq!(pool.allocate(), Some(ip("fd00::2")));
    assert_eq!(pool.allocate(), Some(ip("fd00::3")));
    assert_eq!(pool.allocate(), None);

    let pool = make_pool("10.0.0.2/30");
    assert_eq!(pool.allocate(), Some(ip("10.0.0.1")));
    assert_eq!(pool.allocate(), None);
}

#[test]
fn invalid_pools() {
    for s in [
        "10.0.0.0/24",
        "10.0.0.255/24",
        "10.0.0.1/31",
        "10.0.0.1/32",
        "fd00::1/127",
        "fd00::1/128",
        "::ffff:10.0.0.1/120",
    ] {
        assert!(AddressPool::new(s.parse().unwrap()).is_err(), "{s}");
    }
}

#[test]
fn contains_cases() {
    let pool = make_pool("10.0.0.1/29");
    assert!(pool.contains(ip("10.0.0.1")));
    assert!(pool.contains(ip("10.0.0.7")));
    assert!(!pool.contains(ip("10.0.0.8")));
    assert!(!pool.contains(ip("fd00::1")));
}
