use super::{
    Matcher, matcherset_domain::DomainMatcherSet, matcherset_full::FullMatcherSet,
    matcherset_simple::SimpleMatcherSet, matcherset_substr::SubstrMatcherSet,
};
#[derive(Debug, Default)]
pub struct LinearAnyMatcher {
    full: FullMatcherSet,
    domain: DomainMatcherSet,
    substr: SubstrMatcherSet,
    regex: SimpleMatcherSet,
}
impl LinearAnyMatcher {
    pub fn add(&mut self, m: Matcher) {
        match m {
            Matcher::Full(p) => self.full.add_full_matcher(p),
            Matcher::Domain(p) => self.domain.add_domain_matcher(&p),
            Matcher::Substr(p) => self.substr.add_substr_matcher(p),
            m => self.regex.add_matcher(m),
        }
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.full.match_any(input)
            || self.domain.match_any(input)
            || self.substr.match_any(input)
            || self.regex.match_any(input)
    }
}
