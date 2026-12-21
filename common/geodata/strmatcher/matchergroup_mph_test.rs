use super::matchergroup_mph::MphMatcherGroup;
#[test]
fn empty_single_value_and_long_parent_records() {
    let mut empty = MphMatcherGroup::default();
    empty.build().unwrap();
    assert!(!empty.match_any(""));
    assert!(empty.matches("none").is_empty());
    assert!(empty.build().is_err());
    let mut g = MphMatcherGroup::default();
    let name = "a".repeat(256);
    g.add_domain_matcher(&name, 0);
    g.add_domain_matcher(&name, 0);
    g.add_full_matcher(&name, 0);
    g.add_full_matcher(".example", 0);
    g.build().unwrap();
    assert_eq!(g.matches(&name), [0, 0]);
    assert_eq!(g.matches(&format!("x.{name}")), [0]);
    assert!(!g.match_any("example"));
    assert!(g.match_any("x.example"));
    assert!(g.build().is_err());
}
