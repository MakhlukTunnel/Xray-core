use super::matchergroup_full::FullMatcherGroup;
pub(super) const PATTERNS: &[(&str, u32)] = &[
    ("example.com", 1),
    ("google.com", 2),
    ("x.a.com", 3),
    ("x.y.com", 4),
    ("x.y.com", 6),
];
pub(super) const CASES: &[(&str, &[u32])] =
    &[("example.com", &[1]), ("y.com", &[]), ("x.y.com", &[4, 6])];
#[test]
fn ordered_full_matches() {
    let mut group = FullMatcherGroup::default();
    assert!(group.matches("example.com").is_empty());
    for &(p, value) in PATTERNS {
        group.add_full_matcher(p.into(), value);
    }
    for &(s, expected) in CASES {
        assert_eq!(group.matches(s), expected, "{s}");
        assert_eq!(group.match_any(s), !expected.is_empty(), "{s}");
    }
}
