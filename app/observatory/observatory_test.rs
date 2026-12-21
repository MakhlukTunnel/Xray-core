#[cfg(test)]
mod tests {
    use super::super::{DEAD_DELAY_MS, Observatory};
    use crate::common::errors::Result;
    use crate::common::net::BoxStream;
    use crate::common::protocol::SessionContext;
    use crate::features::feature::{Feature, TYPE_DISPATCHER};
    use crate::features::outbound::HandlerSelector;
    use crate::features::routing::Dispatcher;
    use async_trait::async_trait;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_observatory_records() {
        let obs = Observatory::new(
            "https://www.google.com/gen_204",
            Duration::from_secs(10),
            vec![],
        );
        assert_eq!(obs.probe_url(), "https://www.google.com/gen_204");
        obs.record_status("tag-1", true, 50, None);
        let statuses = obs.all_statuses();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].outbound_tag, "tag-1");
        assert!(statuses[0].alive);
        assert_eq!(statuses[0].last_seen_time, statuses[0].last_try_time);

        // Go updateStatusForResult: dead records delay 99999999 and keeps
        // the previous lastSeenTime.
        let seen = statuses[0].last_seen_time;
        obs.record_status("tag-1", false, 5, Some("down".into()));
        let status = obs.get_status("tag-1").unwrap();
        assert!(!status.alive);
        assert_eq!(status.delay_ms, DEAD_DELAY_MS);
        assert_eq!(status.last_seen_time, seen);
        assert_eq!(status.last_error_reason.as_deref(), Some("down"));

        // No alive candidate yields no pick, not the first candidate.
        assert_eq!(obs.select_best_outbound(&["tag-1".into()]), None);
        assert_eq!(obs.select_best_outbound(&["unknown".into()]), None);

        obs.prune_removed(&["other".into()]);
        assert!(obs.all_statuses().is_empty());
    }

    struct ProbeDispatcher;

    impl Feature for ProbeDispatcher {
        fn feature_type(&self) -> &'static str {
            TYPE_DISPATCHER
        }
    }

    #[async_trait]
    impl Dispatcher for ProbeDispatcher {
        async fn dispatch(&self, session: SessionContext, mut stream: BoxStream) -> Result<()> {
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await;
            if session.forced_outbound_tag.as_deref() == Some("out-good") {
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            // out-bad: close without a response, like a dead outbound.
            Ok(())
        }
    }

    struct Tags;

    impl HandlerSelector for Tags {
        fn select(&self, selectors: &[String]) -> Vec<String> {
            ["out-good", "out-bad", "other"]
                .iter()
                .filter(|tag| selectors.iter().any(|prefix| tag.starts_with(prefix)))
                .map(|tag| tag.to_string())
                .collect()
        }
    }

    #[tokio::test]
    async fn test_observatory_probe_loop() {
        let observatory = Arc::new(Observatory::with_concurrency(
            "http://127.0.0.1:9/generate_204",
            Duration::from_millis(50),
            vec!["out-".into()],
            true,
        ));
        let selector: Arc<dyn HandlerSelector> = Arc::new(Tags);
        observatory.start(Arc::new(ProbeDispatcher), Arc::downgrade(&selector));
        let mut statuses = Vec::new();
        for _ in 0..100 {
            statuses = observatory.all_statuses();
            if statuses.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        observatory.close();
        assert_eq!(statuses.len(), 2, "{statuses:?}");
        let good = observatory.get_status("out-good").unwrap();
        assert!(good.alive, "{good:?}");
        assert!(good.delay_ms < DEAD_DELAY_MS);
        let bad = observatory.get_status("out-bad").unwrap();
        assert!(!bad.alive, "{bad:?}");
        assert_eq!(bad.delay_ms, DEAD_DELAY_MS);
        assert!(
            bad.last_error_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("out-bad is dead")),
            "{bad:?}"
        );
        assert_eq!(
            observatory.select_best_outbound(&["out-bad".into(), "out-good".into()]),
            Some("out-good".into())
        );
    }
}
