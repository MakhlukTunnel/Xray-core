pub use super::strategy_leastload::LeastLoadStrategy;
use crate::app::observatory::Observatory;
use crate::common::errors::log_info_fmt;
use crate::features::outbound::HandlerSelector;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};

pub trait BalancingStrategy: Send + Sync {
    fn name(&self) -> &str;
    fn pick_outbound(&self, tags: &[String]) -> Option<String>;
    /// Borrowed-candidate variant: no Vec<String> clone per pick.
    fn pick_outbound_refs(&self, tags: &[&String]) -> Option<String> {
        let owned: Vec<String> = tags.iter().map(|t| (*t).clone()).collect();
        self.pick_outbound(&owned)
    }
    fn principle_target(&self, _tags: &[String]) -> Option<Vec<String>> {
        None
    }
}

/// Go RandomStrategy: when a fallback tag is configured the observatory
/// is injected and known-dead candidates are filtered out (unknown
/// candidates count as alive). An empty candidate list yields no pick;
/// the balancer then applies its fallback tag.
pub struct RandomStrategy {
    pub fallback_tag: Option<String>,
    pub observatory: Option<Arc<Observatory>>,
}

impl RandomStrategy {
    pub fn new() -> Self {
        Self {
            fallback_tag: None,
            observatory: None,
        }
    }
    pub fn with_fallback(
        fallback_tag: Option<String>,
        observatory: Option<Arc<Observatory>>,
    ) -> Self {
        Self {
            fallback_tag,
            observatory,
        }
    }
}

impl Default for RandomStrategy {
    fn default() -> Self {
        Self::new()
    }
}

/// Filter known-dead candidates using the observatory, as Go's random
/// and round-robin strategies do. Candidates without a status are
/// considered alive.
pub(crate) fn filter_alive<'a>(
    observatory: &Option<Arc<Observatory>>,
    tags: &[&'a String],
) -> Vec<&'a String> {
    let Some(obs) = observatory else {
        return tags.to_vec();
    };
    tags.iter()
        .copied()
        .filter(|tag| {
            obs.get_status(tag)
                .map(|status| status.alive)
                .unwrap_or(true)
        })
        .collect()
}

impl BalancingStrategy for RandomStrategy {
    fn name(&self) -> &str {
        "random"
    }
    fn principle_target(&self, tags: &[String]) -> Option<Vec<String>> {
        Some(tags.to_vec())
    }
    fn pick_outbound(&self, tags: &[String]) -> Option<String> {
        self.pick_outbound_refs(&tags.iter().collect::<Vec<_>>())
    }
    fn pick_outbound_refs(&self, tags: &[&String]) -> Option<String> {
        let alive_tags = filter_alive(&self.observatory, tags);
        if alive_tags.is_empty() {
            return None;
        }
        let idx = rand_index(alive_tags.len());
        Some(alive_tags[idx].clone())
    }
}

/// Go RoundRobinStrategy: same observatory filtering as random (only
/// injected when a fallback tag is configured), then a rotating index
/// over the surviving candidates.
pub struct RoundRobinStrategy {
    index: AtomicUsize,
    fallback_tag: Option<String>,
    observatory: Option<Arc<Observatory>>,
}

impl RoundRobinStrategy {
    pub fn new(fallback_tag: Option<String>) -> Self {
        Self {
            index: AtomicUsize::new(0),
            fallback_tag,
            observatory: None,
        }
    }
    pub fn with_observatory(
        fallback_tag: Option<String>,
        observatory: Option<Arc<Observatory>>,
    ) -> Self {
        Self {
            index: AtomicUsize::new(0),
            fallback_tag,
            observatory,
        }
    }
    pub fn fallback_tag(&self) -> Option<&str> {
        self.fallback_tag.as_deref()
    }
}

impl BalancingStrategy for RoundRobinStrategy {
    fn name(&self) -> &str {
        "roundRobin"
    }
    fn principle_target(&self, tags: &[String]) -> Option<Vec<String>> {
        Some(tags.to_vec())
    }
    fn pick_outbound(&self, tags: &[String]) -> Option<String> {
        self.pick_outbound_refs(&tags.iter().collect::<Vec<_>>())
    }
    fn pick_outbound_refs(&self, tags: &[&String]) -> Option<String> {
        let alive_tags = filter_alive(&self.observatory, tags);
        if alive_tags.is_empty() {
            return None;
        }
        let cur = self
            .index
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |index| {
                Some((index + 1) % alive_tags.len())
            })
            .unwrap();
        Some(alive_tags[cur % alive_tags.len()].clone())
    }
}

/// Go LeastPingStrategy: the alive candidate with the smallest observed
/// delay; no alive candidate yields no pick.
pub struct LeastPingStrategy {
    observatory: Arc<Observatory>,
    fallback_tag: Option<String>,
}

impl LeastPingStrategy {
    pub fn new(observatory: Arc<Observatory>, fallback_tag: Option<String>) -> Self {
        Self {
            observatory,
            fallback_tag,
        }
    }
    pub fn fallback_tag(&self) -> Option<&str> {
        self.fallback_tag.as_deref()
    }
}

impl BalancingStrategy for LeastPingStrategy {
    fn name(&self) -> &str {
        "leastPing"
    }
    fn principle_target(&self, tags: &[String]) -> Option<Vec<String>> {
        // Go returns []string{PickOutbound(strings)}, even when empty.
        Some(vec![self.pick_outbound(tags).unwrap_or_default()])
    }
    fn pick_outbound(&self, tags: &[String]) -> Option<String> {
        self.observatory.select_best_outbound(tags)
    }
}

pub struct Balancer {
    pub tag: String,
    pub selectors: Vec<String>,
    pub candidates: Vec<String>,
    pub strategy: Arc<dyn BalancingStrategy>,
    pub fallback_tag: Option<String>,
    override_target: RwLock<String>,
    outbound_selector: RwLock<Option<Weak<dyn HandlerSelector>>>,
}

impl Balancer {
    pub fn new(
        tag: impl Into<String>,
        selectors: Vec<String>,
        strategy: Arc<dyn BalancingStrategy>,
        fallback_tag: Option<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            selectors,
            candidates: Vec::new(),
            strategy,
            fallback_tag,
            override_target: RwLock::new(String::new()),
            outbound_selector: RwLock::new(None),
        }
    }
    pub fn with_candidates(
        tag: impl Into<String>,
        selectors: Vec<String>,
        candidates: Vec<String>,
        strategy: Arc<dyn BalancingStrategy>,
        fallback_tag: Option<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            selectors,
            candidates,
            strategy,
            fallback_tag,
            override_target: RwLock::new(String::new()),
            outbound_selector: RwLock::new(None),
        }
    }
    pub fn attach_selector(&self, selector: Weak<dyn HandlerSelector>) {
        *self.outbound_selector.write().unwrap() = Some(selector);
    }
    pub fn set_override(&self, target: &str) {
        *self.override_target.write().unwrap() = target.into();
    }
    pub fn get_override(&self) -> String {
        self.override_target.read().unwrap().clone()
    }
    fn select(&self) -> Vec<String> {
        if let Some(selector) = self
            .outbound_selector
            .read()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
        {
            return selector.select(&self.selectors);
        }
        self.filter(&self.candidates).into_iter().cloned().collect()
    }
    fn filter<'a>(&self, candidates: &'a [String]) -> Vec<&'a String> {
        let mut selected: Vec<_> = candidates
            .iter()
            .filter(|tag| self.selectors.iter().any(|prefix| tag.starts_with(prefix)))
            .collect();
        selected.sort();
        selected.dedup();
        selected
    }
    pub fn principle_target(&self) -> crate::common::errors::Result<Vec<String>> {
        self.strategy
            .principle_target(&self.select())
            .ok_or_else(|| {
                crate::common::errors::Error::Message(
                    "app/router: unsupported GetPrincipleTarget".into(),
                )
            })
    }
    fn pick_selected(&self, candidates: &[&String]) -> Option<String> {
        let target = self.get_override();
        if !target.is_empty() {
            return Some(target);
        }
        self.strategy.pick_outbound_refs(candidates).or_else(|| {
            self.fallback_tag
                .clone()
                .filter(|tag| !tag.is_empty())
                .inspect(|tag| {
                    log_info_fmt(format_args!(
                        "fallback to [{tag}], due to empty tag returned"
                    ));
                })
        })
    }
    pub fn pick(&self) -> Option<String> {
        // Selector path owns its candidate list; the static path
        // picks straight from borrowed candidates.
        let selector = self
            .outbound_selector
            .read()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade);
        match selector {
            Some(selector) => {
                let selected = selector.select(&self.selectors);
                self.pick_selected(&selected.iter().collect::<Vec<_>>())
            }
            None => self.pick_selected(&self.filter(&self.candidates)),
        }
    }
    pub fn pick_outbound(&self, candidates: &[String]) -> Option<String> {
        self.pick_selected(&self.filter(candidates))
    }
}

fn rand_index(len: usize) -> usize {
    use rand::RngExt;
    rand::rng().random_range(0..len)
}
