#[derive(Debug, Default)]
pub struct SubstrMatcherGroup(Vec<(String, u32)>);
impl SubstrMatcherGroup {
    pub fn add_substr_matcher(&mut self, pattern: String, value: u32) {
        self.0.push((pattern, value));
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let mut hits = Vec::new();
        for (i, (pattern, _)) in self.0.iter().enumerate() {
            // Go packs the byte offset and insertion index into a u32.
            // An empty pattern cannot advance Go's LastIndex loop. Keep one hit.
            let idx = i as u32 & 0xffff;
            if pattern.is_empty() {
                hits.push((input.len() as u32) << 16 | idx);
                continue;
            }
            hits.extend(
                input
                    .rmatch_indices(pattern.as_str())
                    .map(|(pos, _)| (pos as u32) << 16 | idx),
            );
        }
        hits.sort_unstable();
        for hit in &mut hits {
            *hit = self.0[(*hit & 0xffff) as usize].1;
        }
        hits
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.iter().any(|(pattern, _)| input.contains(pattern))
    }
}
