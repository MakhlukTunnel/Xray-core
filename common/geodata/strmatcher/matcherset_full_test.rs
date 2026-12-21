use super::{
    matchergroup_full_test::{CASES, PATTERNS},
    matcherset_full::FullMatcherSet,
};
#[test]
fn full_membership() {
    let mut set = FullMatcherSet::default();
    assert!(!set.match_any("example.com"));
    for &(p, _) in PATTERNS {
        set.add_full_matcher(p.into());
    }
    for &(s, expected) in CASES {
        assert_eq!(set.match_any(s), !expected.is_empty(), "{s}");
    }
}
