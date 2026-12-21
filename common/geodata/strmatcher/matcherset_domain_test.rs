use super::{
    matchergroup_domain_test::{CASES, PATTERNS},
    matcherset_domain::DomainMatcherSet,
};
#[test]
fn domain_membership() {
    let mut set = DomainMatcherSet::default();
    assert!(!set.match_any("example.com"));
    for &(p, _) in PATTERNS {
        set.add_domain_matcher(p);
    }
    for &(s, expected) in CASES {
        assert_eq!(set.match_any(s), !expected.is_empty(), "{s}");
    }
}
