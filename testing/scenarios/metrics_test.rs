#[cfg(test)]
mod tests {
    use crate::app::metrics::{Config, MetricsHandler};
    use crate::app::stats::StatsManager;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_scenario_metrics_service() {
        let stats = Arc::new(StatsManager::new());
        stats
            .register_counter("inbound>>>socks-in>>>traffic>>>uplink")
            .unwrap()
            .add(1048576);
        stats
            .register_counter("inbound>>>socks-in>>>traffic>>>downlink")
            .unwrap()
            .add(2097152);

        let handler = MetricsHandler::new(
            &Config::new("metrics-in", "127.0.0.1:9090"),
            stats,
            None,
            None,
        );
        let payload: serde_json::Value = serde_json::from_str(&handler.debug_vars_json()).unwrap();
        assert_eq!(payload["stats"]["inbound"]["socks-in"]["uplink"], 1048576);
        assert_eq!(payload["stats"]["inbound"]["socks-in"]["downlink"], 2097152);
    }
}
