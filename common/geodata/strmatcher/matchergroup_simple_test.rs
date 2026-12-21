use super::matchergroup_simple::SimpleMatcherGroup;
pub(super) const PATTERNS: &[(super::Type, u32)] = &[
    (super::Type::Domain, 0),
    (super::Type::Full, 1),
    (super::Type::Regex, 2),
];
pub(super) const CASES: &[(&str, &[u32])] = &[
    ("www.example.com", &[0, 2]),
    ("example.com", &[0, 1, 2]),
    ("www.e3ample.com", &[]),
    ("xample.com", &[]),
    ("xexample.com", &[2]),
    ("examplexcom", &[2]),
];
#[test]
fn ordered_simple_matches() {
    let mut group = SimpleMatcherGroup::default();
    assert!(group.matches("example.com").is_empty());
    for &(p, value) in PATTERNS {
        group.add_matcher(p.matcher("example.com").unwrap(), value);
    }
    for &(s, expected) in CASES {
        assert_eq!(group.matches(s), expected, "{s}");
        assert_eq!(group.match_any(s), !expected.is_empty(), "{s}");
    }
}
