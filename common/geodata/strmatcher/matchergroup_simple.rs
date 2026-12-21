use super::Matcher;
#[derive(Debug, Default)]
pub struct SimpleMatcherGroup(Vec<(Matcher, u32)>);
impl SimpleMatcherGroup {
    pub fn add_matcher(&mut self, m: Matcher, value: u32) {
        self.0.push((m, value))
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        self.0
            .iter()
            .filter_map(|(m, v)| m.matches(input).then_some(*v))
            .collect()
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.iter().any(|(m, _)| m.matches(input))
    }
}
