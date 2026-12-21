use super::{LinearAnyMatcher, LinearIndexMatcher, LinearValueMatcher, Matcher, fixture::Fixture};
#[test]
fn ordered_linear_results_and_sets_against_primary_go() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testing/interop/routing_api/strmatcher.json"
    ))
    .unwrap();
    let mut indices = LinearIndexMatcher::default();
    let mut values = LinearValueMatcher::default();
    let mut any = LinearAnyMatcher::default();
    for (i, r) in fixture.rules.into_iter().enumerate() {
        let m = match r.kind {
            0 => Matcher::Full(r.pattern),
            1 => Matcher::Domain(r.pattern),
            2 => Matcher::Substr(r.pattern),
            3 => Matcher::Regex(super::RegexMatcher::new(&r.pattern).unwrap()),
            _ => unreachable!(),
        };
        assert_eq!(indices.add(m.clone()), i as u32 + 1);
        values.add(m.clone(), r.value);
        any.add(m);
    }
    indices.build().unwrap();
    values.build().unwrap();
    assert_eq!(indices.size(), 153);
    assert_eq!(fixture.rows.len(), 411);
    for r in fixture.rows {
        let s = &r.input;
        assert_eq!(
            indices.matches(s),
            r.linear_index.unwrap_or_default(),
            "index {s}"
        );
        assert_eq!(
            values.matches(s),
            r.linear_values.unwrap_or_default(),
            "values {s}"
        );
        assert_eq!(
            (indices.match_any(s), values.match_any(s), any.match_any(s)),
            (r.linear_index_any, r.linear_value_any, r.linear_any),
            "{s}"
        );
    }
}
