use super::{
    Matcher, matchergroup_domain::DomainMatcherGroup, matchergroup_full::FullMatcherGroup,
    matchergroup_simple::SimpleMatcherGroup, matchergroup_substr::SubstrMatcherGroup,
};
#[derive(Debug, Default)]
pub struct LinearValueMatcher {
    full: FullMatcherGroup,
    domain: DomainMatcherGroup,
    substr: SubstrMatcherGroup,
    regex: SimpleMatcherGroup,
}
impl LinearValueMatcher {
    pub fn add(&mut self, m: Matcher, value: u32) {
        match m {
            Matcher::Full(p) => self.full.add_full_matcher(p, value),
            Matcher::Domain(p) => self.domain.add_domain_matcher(&p, value),
            Matcher::Substr(p) => self.substr.add_substr_matcher(p, value),
            m => self.regex.add_matcher(m, value),
        }
    }
    pub fn build(&mut self) -> crate::common::errors::Result<()> {
        Ok(())
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let mut hits = self.full.matches(input);
        hits.extend(self.domain.matches(input));
        hits.extend(self.substr.matches(input));
        hits.extend(self.regex.matches(input));
        hits
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.full.match_any(input)
            || self.domain.match_any(input)
            || self.substr.match_any(input)
            || self.regex.match_any(input)
    }
}
