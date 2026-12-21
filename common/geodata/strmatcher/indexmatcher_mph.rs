use super::{Matcher, MphValueMatcher};
#[derive(Default, Debug)]
pub struct MphIndexMatcher {
    count: u32,
    group: MphValueMatcher,
}
impl MphIndexMatcher {
    pub fn add(&mut self, matcher: Matcher) -> u32 {
        self.count += 1;
        self.group.add(matcher, self.count);
        self.count
    }
    pub fn size(&self) -> u32 {
        self.count
    }
    pub fn build(&mut self) -> crate::common::errors::Result<()> {
        self.group.build()
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        self.group.matches(input)
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.group.match_any(input)
    }
}
