//! Mirrors Go benchmark_indexmatcher_test.go scenarios as correctness
//! loops (Rust has no bench harness in this suite): linear and MPH index
//! matchers over the same Match/MatchAny type combinations.
use super::benchmark_matchers_test::{BenchGroup, benchmark_match, benchmark_match_any};
use super::{LinearIndexMatcher, Matcher, MphIndexMatcher, Type};

impl BenchGroup for LinearIndexMatcher {
    fn add(&mut self, kind: Type, pattern: &str, _value: u32) {
        // IndexMatcher.Add assigns the index itself.
        LinearIndexMatcher::add(self, kind.matcher(pattern).unwrap());
    }
    fn build(&mut self) {
        LinearIndexMatcher::build(self).unwrap();
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        LinearIndexMatcher::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        LinearIndexMatcher::match_any(self, input)
    }
}

impl BenchGroup for MphIndexMatcher {
    fn add(&mut self, kind: Type, pattern: &str, _value: u32) {
        MphIndexMatcher::add(self, kind.matcher(pattern).unwrap());
    }
    fn build(&mut self) {
        MphIndexMatcher::build(self).unwrap();
    }
    fn matches(&self, input: &str) -> Vec<u32> {
        MphIndexMatcher::matches(self, input)
    }
    fn match_any(&self, input: &str) -> bool {
        MphIndexMatcher::match_any(self, input)
    }
}

macro_rules! bench_index {
    ($ctor:expr) => {{
        // Match
        benchmark_match(&mut $ctor, &[(Type::Domain, true)], 1);
        benchmark_match(&mut $ctor, &[(Type::Domain, true), (Type::Full, true)], 2);
        benchmark_match(
            &mut $ctor,
            &[
                (Type::Domain, true),
                (Type::Full, true),
                (Type::Substr, true),
            ],
            3,
        );
        benchmark_match(
            &mut $ctor,
            &[
                (Type::Domain, false),
                (Type::Full, false),
                (Type::Substr, false),
            ],
            0,
        );
        // Match/Dotless: the dotless regex never matches a dotted input,
        // so success comes from the other three types alone.
        benchmark_match(
            &mut $ctor,
            &[
                (Type::Domain, true),
                (Type::Full, true),
                (Type::Substr, true),
                (Type::Regex, true),
            ],
            3,
        );
        benchmark_match(
            &mut $ctor,
            &[
                (Type::Domain, false),
                (Type::Full, false),
                (Type::Substr, false),
                (Type::Regex, false),
            ],
            0,
        );
        // MatchAny
        benchmark_match_any(
            &mut $ctor,
            &[
                (Type::Full, true),
                (Type::Domain, true),
                (Type::Substr, true),
            ],
            true,
        );
        benchmark_match_any(
            &mut $ctor,
            &[
                (Type::Full, false),
                (Type::Domain, true),
                (Type::Substr, true),
            ],
            true,
        );
        benchmark_match_any(
            &mut $ctor,
            &[
                (Type::Full, false),
                (Type::Domain, false),
                (Type::Substr, true),
            ],
            true,
        );
        benchmark_match_any(
            &mut $ctor,
            &[
                (Type::Full, false),
                (Type::Domain, false),
                (Type::Substr, false),
            ],
            false,
        );
    }};
}

#[test]
fn benchmark_linear_index_matcher() {
    bench_index!(LinearIndexMatcher::default());
    // The matcher value is its 1-based index, as in Go.
    let mut index = LinearIndexMatcher::default();
    assert_eq!(index.add(Matcher::Domain("example.com".into())), 1);
    index.build().unwrap();
    assert_eq!(index.matches("0.example.com"), vec![1]);
}

#[test]
fn benchmark_mph_index_matcher() {
    bench_index!(MphIndexMatcher::default());
}
