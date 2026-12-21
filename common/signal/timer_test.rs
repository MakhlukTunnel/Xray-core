#[cfg(test)]
mod tests {
    use super::super::timer::{ActivityTimer, cancel_after_inactivity};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn interval_checks_and_timeout_changes_match_go_traces() {
        use std::sync::atomic::AtomicU32;
        let traces: serde_json::Value = serde_json::from_str(include_str!(
            "../../testing/interop/activity-timer/testdata/xray_activity_timer.json"
        ))
        .unwrap();
        for trace in traces.as_array().unwrap() {
            let count = Arc::new(AtomicU32::new(0));
            let observed = count.clone();
            let mut timer = Some(cancel_after_inactivity(
                move || {
                    observed.fetch_add(1, Ordering::SeqCst);
                },
                Duration::from_millis(trace["timeout"].as_u64().unwrap()),
            ));
            for event in trace["events"].as_array().unwrap() {
                let duration = Duration::from_millis(event["millis"].as_u64().unwrap());
                match event["op"].as_str().unwrap() {
                    "wait" => tokio::time::advance(duration).await,
                    "update" => timer.as_ref().unwrap().update(),
                    "update_many" => {
                        for _ in 0..256 {
                            timer.as_ref().unwrap().update();
                        }
                    }
                    "set" => timer.as_ref().unwrap().set_timeout(duration),
                    "drop" => {
                        timer.take();
                    }
                    op => panic!("unknown fixture operation {op}"),
                }
                // Let scheduled checks run at the newly advanced instant.
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    count.load(Ordering::SeqCst) as u64,
                    event["count"].as_u64().unwrap(),
                    "trace {} event {event}",
                    trace["name"]
                );
            }
        }
    }

    #[tokio::test]
    async fn test_activity_timer_flow() {
        let timer = ActivityTimer::new(Duration::from_millis(50));
        timer.update();
        assert!(!timer.is_timeout());

        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(timer.is_timeout());

        timer.update();
        assert!(!timer.is_timeout());
    }

    #[tokio::test]
    async fn test_activity_timer_cancel() {
        let canceled = Arc::new(AtomicBool::new(false));
        let c = canceled.clone();

        let _timer = cancel_after_inactivity(
            move || {
                c.store(true, Ordering::SeqCst);
            },
            Duration::from_millis(50),
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(canceled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_activity_timer_zero_timeout() {
        let canceled = Arc::new(AtomicBool::new(false));
        let c = canceled.clone();

        let _timer = cancel_after_inactivity(
            move || {
                c.store(true, Ordering::SeqCst);
            },
            Duration::ZERO,
        );

        assert!(canceled.load(Ordering::SeqCst));
    }
}
