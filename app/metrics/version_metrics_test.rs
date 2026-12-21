#[cfg(test)]
mod tests {
    use crate::app::metrics::MetricsHandler;
    use crate::app::stats::StatsManager;
    use crate::app::version::{compare_versions, validate_version};
    use std::sync::Arc;

    #[test]
    fn test_version_compare_and_validate() {
        assert_eq!(compare_versions("1.8.0", "1.8.0").unwrap(), 0);
        assert_eq!(compare_versions("1.8.1", "1.8.0").unwrap(), 1);
        assert_eq!(compare_versions("1.7.9", "1.8.0").unwrap(), -1);
        assert_eq!(compare_versions("1.8", "1.8.0").unwrap(), 0);

        assert!(validate_version("1.8.23", "1.8.0", "1.9.0").is_ok());
        assert!(validate_version("1.7.0", "1.8.0", "1.9.0").is_err());
        assert!(validate_version("1.9.5", "1.8.0", "1.9.0").is_err());
    }

    #[tokio::test]
    async fn test_metrics_debug_vars_json() {
        let stats = Arc::new(StatsManager::new());
        let in_counter = stats
            .register_counter("inbound>>>socks_in>>>traffic>>>downlink")
            .unwrap();
        in_counter.add(1024);

        let handler = MetricsHandler::new(
            &crate::app::metrics::Config::new("metrics", "127.0.0.1:8080"),
            stats,
            None,
            None,
        );
        let payload: serde_json::Value = serde_json::from_str(&handler.debug_vars_json()).unwrap();
        assert_eq!(payload["stats"]["inbound"]["socks_in"]["downlink"], 1024);
        assert!(payload["observatory"].is_null());
    }
}
