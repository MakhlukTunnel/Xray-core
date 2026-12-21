//! Counterpart of `tun_darwin_test.go`. The gateway-selection
//! scenarios run everywhere; the kqueue wait and setinterface
//! scenarios need a real macOS utun/kqueue and are not ported (the
//! device itself is not ported either, see `tun_darwin`).

use super::tun_darwin::{
    DEFAULT_DARWIN_GATEWAY, build_darwin_system_routes, default_route_family,
    next_darwin_local_ipv4, prefix_mask4, prefix_mask6, select_darwin_gateway,
};
use std::net::IpAddr;

fn configured(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| s.to_string()).collect()
}

#[test]
fn select_darwin_gateway_default() {
    let gateway = select_darwin_gateway(&[]).unwrap();
    assert_eq!(gateway.to_string(), DEFAULT_DARWIN_GATEWAY);
}

#[test]
fn select_darwin_gateway_configured_ipv4() {
    let gateway = select_darwin_gateway(&configured(&["198.18.0.1/15"])).unwrap();
    assert_eq!(gateway.to_string(), "198.18.0.1/15");
}

#[test]
fn select_darwin_gateway_skips_ipv6() {
    let gateway = select_darwin_gateway(&configured(&["fc00::1/64", "198.18.0.1/15"])).unwrap();
    assert_eq!(gateway.to_string(), "198.18.0.1/15");
}

#[test]
fn select_darwin_gateway_requires_ipv4() {
    assert!(select_darwin_gateway(&configured(&["fc00::1/64"])).is_err());
}

#[test]
fn select_darwin_gateway_requires_usable_local_address() {
    assert!(select_darwin_gateway(&configured(&["198.18.0.1/32"])).is_err());
    assert!(select_darwin_gateway(&configured(&["not-a-prefix"])).is_err());
}

#[test]
fn next_darwin_local_ipv4_wraps_octets() {
    let local = next_darwin_local_ipv4("169.254.10.1/30".parse().unwrap()).unwrap();
    assert_eq!(local.to_string(), "169.254.10.2");
    let local = next_darwin_local_ipv4("10.0.0.255/8".parse().unwrap()).unwrap();
    assert_eq!(local.to_string(), "10.0.1.0");
    assert!(next_darwin_local_ipv4("255.255.255.255/32".parse().unwrap()).is_none());
}

#[test]
fn build_darwin_system_routes_splits_and_deduplicates() {
    let routes =
        build_darwin_system_routes(&configured(&["10.0.0.0/8", "10.1.2.3/8", "0.0.0.0/0"]))
            .unwrap();
    assert_eq!(routes.len(), 9);
    assert_eq!(routes[0].to_string(), "10.0.0.0/8");
    assert_eq!(routes[8].to_string(), "128.0.0.0/1");
    let routes = build_darwin_system_routes(&configured(&["::/0"])).unwrap();
    assert_eq!(routes.len(), 8);
    assert_eq!(routes[7].to_string(), "8000::/1");
    assert!(build_darwin_system_routes(&configured(&["10.0.0.0/33"])).is_err());
}

#[test]
fn default_route_family_matches_only_default() {
    let zero4: IpAddr = "0.0.0.0".parse().unwrap();
    let zero6: IpAddr = "::".parse().unwrap();
    assert_eq!(default_route_family(Some(zero4), Some(zero4)), Some(2));
    assert_eq!(default_route_family(Some(zero6), Some(zero6)), Some(30));
    assert_eq!(
        default_route_family(Some("10.0.0.0".parse().unwrap()), Some(zero4)),
        None
    );
    assert_eq!(
        default_route_family(Some(zero4), Some("255.0.0.0".parse().unwrap())),
        None
    );
    assert_eq!(default_route_family(None, None), None);
}

#[test]
fn prefix_masks() {
    assert_eq!(prefix_mask4(0), [0, 0, 0, 0]);
    assert_eq!(prefix_mask4(24), [255, 255, 255, 0]);
    assert_eq!(prefix_mask4(32), [255, 255, 255, 255]);
    assert_eq!(prefix_mask6(64)[..8], [255; 8]);
    assert_eq!(prefix_mask6(64)[8..], [0; 8]);
    assert_eq!(prefix_mask6(128), [255; 16]);
}
