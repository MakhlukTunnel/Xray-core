use super::{
    matchergroup_simple_test::{CASES, PATTERNS},
    matcherset_simple::SimpleMatcherSet,
};
#[test]
fn simple_membership() {
    let mut set = SimpleMatcherSet::default();
    assert!(!set.match_any("example.com"));
    for &(p, _) in PATTERNS {
        set.add_matcher(p.matcher("example.com").unwrap());
    }
    for &(s, expected) in CASES {
        assert_eq!(set.match_any(s), !expected.is_empty(), "{s}");
    }
}
