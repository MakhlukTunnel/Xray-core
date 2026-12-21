use std::collections::HashSet;
#[derive(Debug, Default)]
pub struct FullMatcherSet(HashSet<String>);
impl FullMatcherSet {
    pub fn add_full_matcher(&mut self, pattern: String) {
        self.0.insert(pattern);
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.contains(input)
    }
}
