use std::collections::HashMap;
#[derive(Debug, Default)]
pub struct FullMatcherGroup(HashMap<String, Vec<u32>>);
impl FullMatcherGroup {
    pub fn add_full_matcher(&mut self, pattern: String, value: u32) {
        self.0.entry(pattern).or_default().push(value);
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        self.0.get(input).cloned().unwrap_or_default()
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.contains_key(input)
    }
}
