use super::matchergroup_domain::DomainMatcherGroup;
pub(super) const PATTERNS: &[(&str, u32)] = &[
    ("example.com", 1),
    ("google.com", 2),
    ("x.a.com", 3),
    ("a.b.com", 4),
    ("c.a.b.com", 5),
    ("x.y.com", 4),
    ("x.y.com", 6),
];
pub(super) const CASES: &[(&str, &[u32])] = &[
    ("x.example.com", &[1]),
    ("y.com", &[]),
    ("a.b.com", &[4]),
    ("c.a.b.com", &[5, 4]),
    ("c.a..b.com", &[]),
    (".com", &[]),
    ("com", &[]),
    ("", &[]),
    ("x.y.com", &[4, 6]),
];
#[test]
fn ordered_domain_matches() {
    let mut group = DomainMatcherGroup::default();
    assert!(group.matches("example.com").is_empty());
    for &(p, value) in PATTERNS {
        group.add_domain_matcher(p, value);
    }
    for &(s, expected) in CASES {
        assert_eq!(group.matches(s), expected, "{s}");
        assert_eq!(group.match_any(s), !expected.is_empty(), "{s}");
    }
}
