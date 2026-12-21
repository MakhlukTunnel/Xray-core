use super::*;
#[test]
fn collision_retries_next_multiplier_and_fails_when_all_collide() {
    let mut group = MphMatcherGroup::default();
    group.add_full_matcher("ab.com", 1);
    group.add_domain_matcher("ba.com", 2);
    group.add_domain_matcher("com", 3);
    group.build_with(&[1, MULTIPLIERS[1]]).unwrap();
    assert_eq!(group.mul, MULTIPLIERS[1]);
    assert!(group.match_any_hashed(&SuffixHashes::new("ab.com")));
    assert!(!group.match_any_hashed(&SuffixHashes::new("none.invalid")));
    let deep = "a.".repeat(20) + "test";
    let mut deep_group = MphMatcherGroup::default();
    deep_group.add_domain_matcher(&deep, 9);
    deep_group.build().unwrap();
    assert!(deep_group.match_any_hashed(&SuffixHashes::new(&format!("x.{deep}"))));
    assert_eq!(group.matches("ab.com"), [1, 3]);
    assert_eq!(group.matches("x.ba.com"), [2, 3]);
    assert_eq!(group.matches("x.ab.com"), [3]);
    let mut group = MphMatcherGroup::default();
    for flip in [0, 1] {
        let key: String = (0..2048u32)
            .map(|i| if i.count_ones() % 2 == flip { 'a' } else { 'b' })
            .collect();
        group.add_full_matcher(&key, 1);
    }
    assert!(
        group
            .build()
            .unwrap_err()
            .to_string()
            .contains("suffix hash collision")
    );
}
