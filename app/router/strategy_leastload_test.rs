#[cfg(test)]
mod tests {
    use super::super::balancing::BalancingStrategy;
    use super::super::strategy_leastload::{
        LeastLoadNode, LeastLoadStrategy, StrategyLeastLoadConfig, leastload_sort,
        select_least_load,
    };
    use crate::app::observatory::Observatory;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn test_least_load_selection() {
        let obs = Arc::new(Observatory::new(
            "http://example.com",
            Duration::from_secs(10),
            vec![],
        ));
        obs.record_status("node-1", true, 100, None);
        obs.record_status("node-2", true, 20, None);
        let strat = LeastLoadStrategy::new(obs, Some("fallback-node".into()));
        assert_eq!(strat.name(), "leastLoad");
        let chosen = strat.pick_outbound(&["node-1".into(), "node-2".into()]);
        assert_eq!(chosen, Some("node-2".into()));
    }

    #[test]
    fn test_least_load_sorting_and_baselines() {
        let mut nodes = vec![
            LeastLoadNode::new("slow", 500, 500),
            LeastLoadNode::new("fast", 50, 50),
            LeastLoadNode::new("medium", 200, 200),
        ];

        leastload_sort(&mut nodes);
        assert_eq!(nodes[0].tag, "fast");
        assert_eq!(nodes[1].tag, "medium");
        assert_eq!(nodes[2].tag, "slow");

        let baselines = vec![Duration::from_millis(100), Duration::from_millis(300)];
        let selected = select_least_load(&nodes, &baselines, 2);
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].tag, "fast");
        assert_eq!(selected[1].tag, "medium");
    }

    #[test]
    fn test_least_load_fallback_when_empty() {
        // Go PickOutbound returns "" with no qualified node; the balancer
        // applies the fallback tag.
        let strat = LeastLoadStrategy::with_config(
            StrategyLeastLoadConfig::default(),
            Some("my-fallback".into()),
            None,
        );
        assert_eq!(strat.pick_outbound(&[]), None);
        let balancer = super::super::balancing::Balancer::new(
            "pool",
            vec!["node-".into()],
            std::sync::Arc::new(strat),
            Some("my-fallback".into()),
        );
        assert_eq!(
            balancer.pick_outbound(&["node-1".into()]),
            Some("my-fallback".into())
        );
    }

    #[test]
    fn test_least_load_settings_filter_and_costs() {
        use super::super::strategy_leastload::StrategyLeastLoadConfig;
        use super::super::weight::StrategyWeight;
        use crate::app::observatory::HealthPingMeasurement;

        let obs = Arc::new(Observatory::new(
            "http://example.com",
            Duration::from_secs(10),
            vec![],
        ));
        obs.record_status("node-slow", true, 900, None);
        obs.record_status("node-dead", false, 0, Some("down".into()));
        obs.record_status("node-fast", true, 100, None);
        obs.record_status("node-flaky", true, 50, None);
        obs.record_health_ping(
            "node-flaky",
            HealthPingMeasurement {
                all: 10,
                fail: 9,
                deviation_ns: 50_000_000,
                average_ns: 50_000_000,
                ..Default::default()
            },
        );
        let tags: Vec<String> = ["node-slow", "node-dead", "node-fast", "node-flaky"]
            .iter()
            .map(|tag| tag.to_string())
            .collect();

        // maxRTT filters the slow node, tolerance filters the flaky node,
        // dead nodes never qualify.
        let strat = LeastLoadStrategy::with_config(
            StrategyLeastLoadConfig {
                max_rtt_ns: 500_000_000,
                tolerance: 0.5,
                ..Default::default()
            },
            None,
            Some(obs.clone()),
        );
        assert_eq!(strat.pick_outbound(&tags), Some("node-fast".into()));
        assert_eq!(
            strat.principle_target(&tags),
            Some(vec!["node-fast".to_string()])
        );

        // Speed priority: baselines without expected select only nodes
        // under a baseline; none qualify here, so no pick.
        let strat = LeastLoadStrategy::with_config(
            StrategyLeastLoadConfig {
                baselines_ns: vec![10_000_000],
                expected: 0,
                ..Default::default()
            },
            None,
            Some(obs.clone()),
        );
        assert_eq!(strat.pick_outbound(&tags), None);

        // Costs scale deviation by sqrt(cost): a heavy cost on the fast
        // node makes the slow node win the principle target ordering.
        let strat = LeastLoadStrategy::with_config(
            StrategyLeastLoadConfig {
                costs: vec![StrategyWeight::new("node-fast", 10_000.0)],
                expected: 2,
                ..Default::default()
            },
            None,
            Some(obs),
        );
        let principle = strat.principle_target(&tags).unwrap();
        assert_eq!(principle.first().map(String::as_str), Some("node-flaky"));
        assert!(principle.contains(&"node-slow".to_string()));
    }
}
