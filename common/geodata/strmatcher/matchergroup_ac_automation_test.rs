use super::matchergroup_ac_automation::ACAutomatonMatcherGroup;
#[test]
fn suffix_requires_direct_path_and_dot() {
    let mut ac = ACAutomatonMatcherGroup::new();
    ac.add_full_matcher("foo.com", 1);
    ac.add_domain_matcher("foo.com", 2);
    ac.add_domain_matcher("com", 3);
    ac.add_substr_matcher("oo", 4);
    ac.build();
    assert_eq!(ac.matches("FOO.COM"), [1, 2, 3, 4]);
    assert_eq!(ac.matches("x.foo.com"), [2, 3, 4]);
    assert_eq!(ac.matches("xfoo.com"), [3, 4]);
    assert_eq!(ac.matches("foo.com.org"), [4]);
    assert!(!ac.match_any("xcom"));
}
