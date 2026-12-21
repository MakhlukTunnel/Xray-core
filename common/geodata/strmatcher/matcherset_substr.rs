#[derive(Debug, Default)]
pub struct SubstrMatcherSet(Vec<String>);
impl SubstrMatcherSet {
    pub fn add_substr_matcher(&mut self, pattern: String) {
        self.0.push(pattern);
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.iter().any(|pattern| input.contains(pattern))
    }
}
