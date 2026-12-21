//! Reverse Aho-Corasick trie from Xray-core (MPL-2.0).
//! Byte classes deliberately preserve upstream's restricted LDH alphabet.
use std::collections::VecDeque;
const CHARS: usize = 39;
#[derive(Debug)]
struct Node {
    next: [usize; CHARS],
    fail: usize,
    trie: u64,
    values: usize,
}
impl Default for Node {
    fn default() -> Self {
        Self {
            next: [0; CHARS],
            fail: 0,
            trie: 0,
            values: 0,
        }
    }
}
#[derive(Debug)]
pub struct ACAutomatonMatcherGroup {
    values: Vec<[Vec<u32>; 3]>,
    built: bool,
    nodes: Vec<Node>,
}
fn edge(byte: u8) -> usize {
    match byte {
        b'A'..=b'Z' => usize::from(byte - b'A' + 1),
        b'a'..=b'z' => usize::from(byte - b'a' + 1),
        b'-' => 27,
        b'.' => 28,
        b'0'..=b'9' => usize::from(byte - b'0' + 29),
        _ => 0,
    }
}
impl ACAutomatonMatcherGroup {
    pub fn new() -> Self {
        Self {
            nodes: vec![Node::default()],
            values: vec![Default::default()],
            built: false,
        }
    }
    pub fn add_full_matcher(&mut self, pattern: &str, value: u32) {
        self.add(0, pattern, 0, value);
    }
    pub fn add_domain_matcher(&mut self, pattern: &str, value: u32) {
        let n = self.add(0, pattern, 1, value);
        self.add(n, ".", 1, value);
    }
    pub fn add_substr_matcher(&mut self, pattern: &str, value: u32) {
        self.add(0, pattern, 2, value);
    }
    fn add(&mut self, mut node: usize, pattern: &str, kind: usize, value: u32) -> usize {
        assert!(!self.built);
        for byte in pattern.bytes().rev() {
            let edge = edge(byte);
            if self.nodes[node].next[edge] == 0 {
                let next = self.nodes.len();
                self.nodes.push(Node::default());
                self.nodes[node].next[edge] = next;
                self.nodes[node].trie |= 1 << edge;
            }
            node = self.nodes[node].next[edge];
        }
        if self.nodes[node].values == 0 {
            self.nodes[node].values = self.values.len();
            self.values.push(Default::default());
        }
        self.values[self.nodes[node].values][kind].push(value);
        node
    }
    pub fn build(&mut self) {
        assert!(!self.built);
        self.built = true;
        let mut fail = vec![0; self.nodes.len()];
        let mut queue = VecDeque::new();
        for edge in 0..CHARS {
            let next = self.nodes[0].next[edge];
            if next != 0 {
                queue.push_back(next);
            }
        }
        while let Some(current) = queue.pop_front() {
            for edge in 0..CHARS {
                let next = self.nodes[current].next[edge];
                let fallback = self.nodes[fail[current]].next[edge];
                if next != 0 {
                    queue.push_back(next);
                    fail[next] = fallback;
                    self.nodes[next].fail =
                        if !self.values[self.nodes[fallback].values][2].is_empty() {
                            fallback
                        } else {
                            self.nodes[fallback].fail
                        };
                } else {
                    self.nodes[current].next[edge] = fallback;
                }
            }
        }
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let mut node = 0;
        let mut direct = true;
        let mut suffix = Vec::new();
        let mut substr = Vec::new();
        for byte in input.bytes().rev() {
            let idx = edge(byte);
            direct &= self.nodes[node].trie & (1 << idx) != 0;
            node = self.nodes[node].next[idx];
            // The primary loop assigns failIdx and failNode simultaneously.
            // Its next node uses the previous index, so a multi-node path
            // can emit a substring twice. Preserve both order and multiplicity.
            let mut fail_idx = self.nodes[node].fail;
            let mut fail_node = &self.nodes[fail_idx];
            while fail_idx != 0 {
                substr.push(&self.values[fail_node.values][2]);
                (fail_idx, fail_node) = (fail_node.fail, &self.nodes[fail_idx]);
            }
            let values = &self.values[self.nodes[node].values];
            if !values[2].is_empty() {
                substr.push(&values[2]);
            }
            if direct && byte == b'.' && !values[1].is_empty() {
                suffix.push(&values[1]);
            }
        }
        if direct {
            let values = &self.values[self.nodes[node].values];
            suffix.push(&values[1]);
            suffix.push(&values[0]);
        }
        suffix
            .into_iter()
            .rev()
            .chain(substr.into_iter().rev())
            .flatten()
            .copied()
            .collect()
    }
    pub fn match_any(&self, input: &str) -> bool {
        let mut node = 0;
        let mut direct = true;
        for byte in input.bytes().rev() {
            let idx = edge(byte);
            direct &= self.nodes[node].trie & (1 << idx) != 0;
            node = self.nodes[node].next[idx];
            let values = &self.values[self.nodes[node].values];
            if self.nodes[node].fail != 0
                || !values[2].is_empty()
                || (direct && byte == b'.' && !values[1].is_empty())
            {
                return true;
            }
        }
        direct && self.nodes[node].values != 0
    }
}

impl Default for ACAutomatonMatcherGroup {
    fn default() -> Self {
        Self::new()
    }
}
