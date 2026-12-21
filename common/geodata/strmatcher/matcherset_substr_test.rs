use super::{
    matchergroup_substr_test::{CASES, PATTERNS},
    matcherset_substr::SubstrMatcherSet,
};
#[test]
fn substr_membership() {
    let mut set = SubstrMatcherSet::default();
    assert!(!set.match_any("example.com"));
    for &(p, _) in PATTERNS {
        set.add_substr_matcher(p.into());
    }
    for &(s, expected) in CASES {
        assert_eq!(set.match_any(s), !expected.is_empty(), "{s}");
    }
}
