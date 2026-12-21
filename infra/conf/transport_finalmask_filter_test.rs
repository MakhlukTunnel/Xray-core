//! Mirrors Go infra/conf/transport_finalmask_filter_test.go.
use super::transport_finalmask::{BuiltMask, build_mask};
use crate::core::wire::common::geodata::ip_rule::Value;

#[test]
fn finalmask_filter_builds_like_go() {
    for tcp in [true, false] {
        for (name, settings, blocked, allowed) in [
            (
                "blacklist",
                r#"{"blockedSourceIPs":["192.0.2.0/24"]}"#,
                1,
                0,
            ),
            (
                "whitelist",
                r#"{"allowedSourceIPs":["192.0.2.0/24"]}"#,
                0,
                1,
            ),
            (
                "both",
                r#"{"blockedSourceIPs":["192.0.2.0/24"],"allowedSourceIPs":["192.0.2.0/24"]}"#,
                1,
                1,
            ),
            ("empty_whitelist", r#"{"allowedSourceIPs":[]}"#, 0, 0),
            ("empty_blacklist", r#"{"blockedSourceIPs":[]}"#, 0, 0),
        ] {
            let settings: serde_json::Value = serde_json::from_str(settings).unwrap();
            let built = build_mask("filter", Some(&settings), tcp)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let BuiltMask::Filter(filter) = built else {
                panic!("{name}: unexpected mask {built:?}");
            };
            assert_eq!(filter.blocked_source_ips.len(), blocked, "{name}");
            assert_eq!(filter.allowed_source_ips.len(), allowed, "{name}");
            for rule in filter
                .blocked_source_ips
                .iter()
                .chain(filter.allowed_source_ips.iter())
            {
                let Some(Value::Custom(custom)) = &rule.value else {
                    panic!("{name}: expected custom CIDR rule {rule:?}");
                };
                let cidr = custom.cidr.as_ref().unwrap();
                assert_eq!(cidr.prefix, 24, "{name}");
                assert_eq!(cidr.ip, vec![192, 0, 2, 0], "{name}");
            }
        }
    }
    for field in ["blockedSourceIPs", "allowedSourceIPs"] {
        let settings = serde_json::json!({field: ["192.0.2.0/33"]});
        let err = build_mask("filter", Some(&settings), true).unwrap_err();
        assert!(err.to_string().contains(field), "{field}: {err}");
    }
}
