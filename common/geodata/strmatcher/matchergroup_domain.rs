use std::collections::HashMap;
// Indices avoid recursive drops when the trie has many levels.
#[derive(Debug, Default)]
struct Node<T> {
    children: HashMap<String, usize>,
    value: T,
}
#[derive(Debug, Default)]
pub(super) struct LabelTrie<T>(Vec<Node<T>>);
fn labels(mut input: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        let (rest, label) = input.rsplit_once('.').unwrap_or(("", input));
        input = rest;
        Some(label)
    })
}
impl<T: Default> LabelTrie<T> {
    pub(super) fn insert(&mut self, pattern: &str) -> &mut T {
        if self.0.is_empty() {
            self.0.push(Node::default());
        }
        let mut node = 0;
        for label in labels(pattern) {
            node = if let Some(&next) = self.0[node].children.get(label) {
                next
            } else {
                let next = self.0.len();
                self.0[node].children.insert(label.to_owned(), next);
                self.0.push(Node::default());
                next
            };
        }
        &mut self.0[node].value
    }
    pub(super) fn suffixes<'a>(&'a self, input: &'a str) -> impl Iterator<Item = &'a T> {
        labels(input).scan(0, |node, label| {
            *node = *self.0.get(*node)?.children.get(label)?;
            Some(&self.0[*node].value)
        })
    }
}
#[derive(Debug, Default)]
pub struct DomainMatcherGroup(LabelTrie<Vec<u32>>);
impl DomainMatcherGroup {
    pub fn add_domain_matcher(&mut self, pattern: &str, value: u32) {
        self.0.insert(pattern).push(value);
    }
    pub fn matches(&self, input: &str) -> Vec<u32> {
        let groups: Vec<_> = self.0.suffixes(input).filter(|g| !g.is_empty()).collect();
        groups.into_iter().rev().flatten().copied().collect()
    }
    pub fn match_any(&self, input: &str) -> bool {
        self.0.suffixes(input).any(|g| !g.is_empty())
    }
}
