//! Mirror of Go `app/observatory/observer_test.go`: pruning statuses
//! of outbounds that are no longer selected
//! (`clearRemovedOutbounds`, called at the top of every background
//! probe round).

#[cfg(test)]
mod tests {
    use super::super::{Observatory, OutboundStatus};
    use std::time::Duration;

    fn observer_with(statuses: Vec<OutboundStatus>) -> Observatory {
        let observer = Observatory::new("", Duration::from_secs(10), vec![]);
        observer.seed_statuses(statuses);
        observer
    }

    #[test]
    fn observer_update_status_prunes_stale_outbounds() {
        let observer = observer_with(vec![
            OutboundStatus {
                outbound_tag: "keep".into(),
                alive: true,
                delay_ms: 42,
                last_error_reason: None,
                last_seen_time: 111,
                last_try_time: 222,
                health_ping: None,
            },
            OutboundStatus {
                outbound_tag: "drop".into(),
                alive: false,
                delay_ms: 99_999_999,
                last_error_reason: Some("probe failed".into()),
                last_seen_time: 333,
                last_try_time: 444,
                health_ping: None,
            },
        ]);

        observer.prune_removed(&["keep".to_string()]);

        let statuses = observer.all_statuses();
        assert_eq!(statuses.len(), 1, "expected 1 status after pruning");
        let got = &statuses[0];
        assert_eq!(got.outbound_tag, "keep");
        assert!(got.alive, "remaining status preserves Alive field");
        assert_eq!(got.delay_ms, 42, "remaining status preserves Delay");
        assert_eq!(got.last_seen_time, 111, "preserves LastSeenTime");
        assert_eq!(got.last_try_time, 222, "preserves LastTryTime");
        assert_eq!(got.last_error_reason, None);
    }

    #[test]
    fn observer_update_status_clears_when_no_outbounds_remain() {
        let observer = observer_with(vec![
            OutboundStatus::new("drop-1"),
            OutboundStatus::new("drop-2"),
        ]);

        observer.prune_removed(&[]);

        assert!(
            observer.all_statuses().is_empty(),
            "expected all statuses to be removed"
        );
    }
}
