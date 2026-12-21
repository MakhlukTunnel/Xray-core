use super::Matcher;
#[derive(Debug, Default)]
pub struct SimpleMatcherSet(Vec<Matcher>);
impl SimpleMatcherSet {
    pub fn add_matcher(&mut self, m: Matcher) {
        self.0.push(m);
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.iter().any(|m| m.matches(input))
    }
}
