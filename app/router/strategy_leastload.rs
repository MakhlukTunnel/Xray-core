use super::balancing::BalancingStrategy;
use super::weight::{StrategyWeight, WeightManager};
use crate::app::observatory::Observatory;
use crate::common::{
    errors::{log_debug_fmt, log_error, log_info},
    log::dns::go_duration,
};
use std::sync::Arc;
use std::time::Duration;

/// Go router.StrategyLeastLoadConfig after infra/conf normalization:
/// tolerance clamped to [0,1], expected/maxRTT clamped at 0, non-positive
/// baselines dropped. Durations are nanoseconds, as in the proto.
#[derive(Debug, Clone, Default)]
pub struct StrategyLeastLoadConfig {
    pub costs: Vec<StrategyWeight>,
    pub baselines_ns: Vec<i64>,
    pub expected: i32,
    pub max_rtt_ns: i64,
    pub tolerance: f32,
}

impl StrategyLeastLoadConfig {
    pub fn normalized(mut self) -> Self {
        self.tolerance = self.tolerance.clamp(0.0, 1.0);
        if self.expected < 0 {
            self.expected = 0;
        }
        if self.max_rtt_ns < 0 {
            self.max_rtt_ns = 0;
        }
        self.baselines_ns.retain(|baseline| *baseline > 0);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeastLoadNode {
    pub tag: String,
    pub count_all: usize,
    pub count_fail: usize,
    pub rtt_average: Duration,
    pub rtt_deviation: Duration,
    pub rtt_deviation_cost: Duration,
}

impl LeastLoadNode {
    pub fn new(tag: impl Into<String>, rtt_ms: u64, deviation_cost_ms: u64) -> Self {
        Self {
            tag: tag.into(),
            // Go getNodes defaults CountAll=1 and CountFail=1 when no
            // health-ping measurement is present.
            count_all: 1,
            count_fail: 1,
            rtt_average: Duration::from_millis(rtt_ms),
            rtt_deviation: Duration::from_millis(rtt_ms),
            rtt_deviation_cost: Duration::from_millis(deviation_cost_ms),
        }
    }
}

pub fn leastload_sort(nodes: &mut [LeastLoadNode]) {
    nodes.sort_by(|left, right| {
        if left.rtt_deviation_cost != right.rtt_deviation_cost {
            left.rtt_deviation_cost.cmp(&right.rtt_deviation_cost)
        } else if left.rtt_average != right.rtt_average {
            left.rtt_average.cmp(&right.rtt_average)
        } else if left.count_fail != right.count_fail {
            left.count_fail.cmp(&right.count_fail)
        } else if left.count_all != right.count_all {
            right.count_all.cmp(&left.count_all)
        } else {
            left.tag.cmp(&right.tag)
        }
    });
}

/// Go selectLeastLoad: bandwidth priority (expected count), advanced
/// baselines, or speed priority (baselines with expected <= 0 selects
/// only nodes under a baseline, possibly none).
pub fn select_least_load(
    nodes: &[LeastLoadNode],
    baselines: &[Duration],
    expected_count: i32,
) -> Vec<LeastLoadNode> {
    if nodes.is_empty() {
        log_info("least load: no qualified outbound");
        return Vec::new();
    }
    let expected = if expected_count <= 0 {
        1
    } else {
        expected_count as usize
    };
    if expected > nodes.len() {
        return nodes.to_vec();
    }
    if baselines.is_empty() {
        return nodes[..expected].to_vec();
    }
    let mut count = 0;
    for &baseline in baselines {
        while count < nodes.len() && nodes[count].rtt_deviation_cost < baseline {
            count += 1;
        }
        if count >= expected {
            log_debug_fmt(format_args!("applied baseline: {}", go_duration(baseline)));
            break;
        }
    }
    if expected_count > 0 && count < expected {
        count = expected;
    }
    nodes[..count.min(nodes.len())].to_vec()
}

/// Go LeastLoadStrategy: nodes come from the observatory report; the
/// pick is random among the selected least-load nodes.
pub struct LeastLoadStrategy {
    pub settings: StrategyLeastLoadConfig,
    costs: WeightManager,
    pub observatory: Option<Arc<Observatory>>,
    pub fallback_tag: Option<String>,
}

impl LeastLoadStrategy {
    pub fn new(observatory: Arc<Observatory>, fallback_tag: Option<String>) -> Self {
        Self::with_config(
            StrategyLeastLoadConfig::default(),
            fallback_tag,
            Some(observatory),
        )
    }
    pub fn with_config(
        settings: StrategyLeastLoadConfig,
        fallback_tag: Option<String>,
        observatory: Option<Arc<Observatory>>,
    ) -> Self {
        let settings = settings.normalized();
        // Go NewLeastLoadStrategy: value * sqrt(cost), default weight 1.
        let costs = WeightManager::new(settings.costs.clone(), 1.0, |value, cost| {
            value * cost.sqrt()
        });
        Self {
            settings,
            costs,
            observatory,
            fallback_tag,
        }
    }

    fn get_nodes(&self, candidates: &[String]) -> Vec<LeastLoadNode> {
        let Some(observatory) = &self.observatory else {
            log_error("observer is nil");
            return Vec::new();
        };
        let max_rtt_ms = if self.settings.max_rtt_ns > 0 {
            Some(Duration::from_nanos(self.settings.max_rtt_ns as u64).as_millis() as u64)
        } else {
            None
        };
        let mut nodes = Vec::new();
        for status in observatory.all_statuses() {
            if !status.alive {
                continue;
            }
            if let Some(max_rtt_ms) = max_rtt_ms
                && status.delay_ms >= max_rtt_ms
            {
                continue;
            }
            if !candidates.iter().any(|tag| tag == &status.outbound_tag) {
                continue;
            }
            if let Some(health_ping) = status.health_ping
                && health_ping.all > 0
                && self.settings.tolerance > 0.0
                && health_ping.fail as f64 / health_ping.all as f64 > self.settings.tolerance as f64
            {
                continue;
            }
            let mut node = LeastLoadNode {
                tag: status.outbound_tag.clone(),
                count_all: 1,
                count_fail: 1,
                rtt_average: Duration::from_millis(status.delay_ms),
                rtt_deviation: Duration::from_millis(status.delay_ms),
                rtt_deviation_cost: Duration::from_nanos(self.costs.apply(
                    &status.outbound_tag,
                    Duration::from_millis(status.delay_ms).as_nanos() as f64,
                ) as u64),
            };
            if let Some(health_ping) = status.health_ping {
                node.rtt_average = Duration::from_nanos(health_ping.average_ns.max(0) as u64);
                node.rtt_deviation = Duration::from_nanos(health_ping.deviation_ns.max(0) as u64);
                node.rtt_deviation_cost = Duration::from_nanos(
                    self.costs
                        .apply(&status.outbound_tag, health_ping.deviation_ns as f64)
                        as u64,
                );
                node.count_all = health_ping.all.max(0) as usize;
                node.count_fail = health_ping.fail.max(0) as usize;
            }
            nodes.push(node);
        }
        leastload_sort(&mut nodes);
        nodes
    }

    fn pick_outbounds(&self, candidates: &[String]) -> Vec<LeastLoadNode> {
        let nodes = self.get_nodes(candidates);
        let baselines: Vec<Duration> = self
            .settings
            .baselines_ns
            .iter()
            .map(|ns| Duration::from_nanos(*ns as u64))
            .collect();
        select_least_load(&nodes, &baselines, self.settings.expected)
    }
}

impl BalancingStrategy for LeastLoadStrategy {
    fn name(&self) -> &str {
        "leastLoad"
    }
    fn principle_target(&self, tags: &[String]) -> Option<Vec<String>> {
        Some(
            self.pick_outbounds(tags)
                .into_iter()
                .map(|node| node.tag)
                .collect(),
        )
    }
    fn pick_outbound(&self, tags: &[String]) -> Option<String> {
        let selects = self.pick_outbounds(tags);
        if selects.is_empty() {
            return None;
        }
        use rand::RngExt;
        let index = rand::rng().random_range(0..selects.len());
        Some(selects[index].tag.clone())
    }
}
