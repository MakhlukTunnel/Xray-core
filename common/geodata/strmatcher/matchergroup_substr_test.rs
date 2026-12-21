use super::matchergroup_substr::SubstrMatcherGroup;
pub(super) const PATTERNS: &[(&str, u32)] = &[("apis", 0), ("google", 1), ("apis", 2)];
pub(super) const CASES: &[(&str, &[u32])] = &[
    ("google.com", &[1]),
    ("apis.com", &[0, 2]),
    ("googleapis.com", &[1, 0, 2]),
    ("fonts.googleapis.com", &[1, 0, 2]),
    ("apis.googleapis.com", &[0, 2, 1, 0, 2]),
    ("baidu.com", &[]),
    ("goog", &[]),
    ("api", &[]),
];
#[test]
fn ordered_substr_matches() {
    let mut group = SubstrMatcherGroup::default();
    assert!(group.matches("example.com").is_empty());
    for &(p, value) in PATTERNS {
        group.add_substr_matcher(p.into(), value);
    }
    for &(s, expected) in CASES {
        assert_eq!(group.matches(s), expected, "{s}");
        assert_eq!(group.match_any(s), !expected.is_empty(), "{s}");
    }
}
