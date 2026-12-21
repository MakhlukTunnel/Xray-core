use super::{
    Matcher,
    matchergroup_ac_automation::ACAutomatonMatcherGroup,
    matchergroup_mph::{MphMatcherGroup, SuffixHashes},
    matchergroup_simple::SimpleMatcherGroup,
};
use crate::common::errors::Result;
use std::sync::Arc;
#[derive(Debug, Default)]
pub struct MphValueMatcher {
    mph: Option<MphMatcherGroup>,
    ac: Option<ACAutomatonMatcherGroup>,
    regex: SimpleMatcherGroup,
}
impl MphValueMatcher {
    pub fn add(&mut self, matcher: Matcher, value: u32) {
        match matcher {
            Matcher::Domain(k) => self
                .mph
                .get_or_insert_default()
                .add_domain_matcher(&k, value),
            Matcher::Full(k) => self.mph.get_or_insert_default().add_full_matcher(&k, value),
            Matcher::Substr(k) => self
                .ac
                .get_or_insert_default()
                .add_substr_matcher(&k, value),
            m => self.regex.add_matcher(m, value),
        }
    }
    pub fn build(&mut self) -> Result<()> {
        if let Some(m) = &mut self.mph {
            m.build()?;
        }
        if let Some(ac) = &mut self.ac {
            ac.build();
        }
        Ok(())
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let mut out = self
            .mph
            .as_ref()
            .map(|m| m.matches(input))
            .unwrap_or_default();
        if let Some(ac) = &self.ac {
            out.extend(ac.matches(input));
        }
        out.extend(self.regex.matches(input));
        out
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.mph.as_ref().is_some_and(|m| m.match_any(input)) || self.match_other(input)
    }
    fn match_other(&self, input: &str) -> bool {
        self.ac.as_ref().is_some_and(|m| m.match_any(input)) || self.regex.match_any(input)
    }
}

#[derive(Debug, Default)]
pub struct MphValueMatcherCombiner(Vec<(Arc<MphValueMatcher>, u32)>);
impl MphValueMatcherCombiner {
    pub fn add(&mut self, matcher: Arc<MphValueMatcher>, value: u32) {
        self.0.push((matcher, value));
    }
    fn hits<'a>(&'a self, input: &'a str) -> impl Iterator<Item = u32> + 'a {
        let hashes = SuffixHashes::new(input);
        self.0.iter().filter_map(move |(m, value)| {
            (m.mph.as_ref().is_some_and(|g| g.match_any_hashed(&hashes)) || m.match_other(input))
                .then_some(*value)
        })
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        if self.0.is_empty() {
            return Vec::new();
        }
        self.hits(input).collect()
    }
    pub fn match_any(&self, input: &str) -> bool {
        match self.0.as_slice() {
            [] => false,
            [(m, _)] => m.match_any(input),
            _ => self.hits(input).next().is_some(),
        }
    }
}
