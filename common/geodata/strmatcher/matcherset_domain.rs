use super::matchergroup_domain::LabelTrie;
#[derive(Debug, Default)]
pub struct DomainMatcherSet(LabelTrie<bool>);
impl DomainMatcherSet {
    pub fn add_domain_matcher(&mut self, pattern: &str) {
        *self.0.insert(pattern) = true;
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.suffixes(input).any(|&hit| hit)
    }
}
