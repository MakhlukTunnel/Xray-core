use super::{
    Matcher, MphIndexMatcher, MphValueMatcher, matchergroup_ac_automation::ACAutomatonMatcherGroup,
};

use super::fixture::Fixture;
#[test]
fn ordered_matches_and_match_any_agree_with_primary_go() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testing/interop/routing_api/strmatcher.json"
    ))
    .unwrap();
    let mut index = MphIndexMatcher::default();
    let mut values = MphValueMatcher::default();
    let mut ac = ACAutomatonMatcherGroup::new();
    for (i, r) in fixture.rules.into_iter().enumerate() {
        let p = r.pattern;
        let matcher = match r.kind {
            0 => {
                ac.add_full_matcher(&p, r.value);
                Matcher::Full(p)
            }
            1 => {
                ac.add_domain_matcher(&p, r.value);
                Matcher::Domain(p)
            }
            2 => {
                ac.add_substr_matcher(&p, r.value);
                Matcher::Substr(p)
            }
            3 => Matcher::Regex(super::RegexMatcher::new(&p).unwrap()),
            _ => unreachable!(),
        };
        assert_eq!(index.add(matcher.clone()), i as u32 + 1);
        values.add(matcher, r.value);
    }
    index.build().unwrap();
    values.build().unwrap();
    ac.build();
    assert_eq!(index.size(), 153);
    assert_eq!(fixture.rows.len(), 411);
    for r in fixture.rows {
        let s = &r.input;
        assert_eq!(index.matches(s), r.index.unwrap_or_default(), "index {s}");
        assert_eq!(
            values.matches(s),
            r.values.unwrap_or_default(),
            "values {s}"
        );
        assert_eq!(ac.matches(s), r.ac.unwrap_or_default(), "ac {s}");
        assert_eq!(
            (index.match_any(s), values.match_any(s), ac.match_any(s)),
            (r.index_any, r.value_any, r.ac_any),
            "{s}"
        );
    }
}
