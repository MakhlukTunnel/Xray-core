use super::carrier::{ActiveChild, CarrierActivity};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(start_paused = true)]
async fn server_idle_sampling_and_admission_counts_match_go_virtual_time_traces() {
    let traces: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_idle.json"
    ))
    .unwrap();
    for trace in traces.as_array().unwrap() {
        let activity = Arc::new(CarrierActivity::default());
        let monitor = tokio::spawn(activity.idle_monitor().wait());
        let mut children = HashMap::<u16, ActiveChild>::new();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        for event in trace["events"].as_array().unwrap() {
            let id = event["id"].as_u64().unwrap_or_default() as u16;
            match event["op"].as_str().unwrap() {
                "new" => {
                    if let Some(previous) = children.remove(&id) {
                        previous.release();
                    }
                    children.insert(id, activity.admit());
                }
                "local_end" | "peer_end" => {
                    if let Some(child) = children.get(&id) {
                        child.release();
                    }
                }
                "cycle" => {
                    for _ in 0..event["repeat"].as_u64().unwrap() {
                        activity.admit().release();
                    }
                }
                "wait" => {
                    tokio::time::advance(Duration::from_millis(event["millis"].as_u64().unwrap()))
                        .await
                }
                op => panic!("unknown fixture operation {op}"),
            }
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            let state = activity.snapshot();
            assert_eq!(
                state.active as u64,
                event["active"].as_u64().unwrap(),
                "{} {event}",
                trace["name"]
            );
            assert_eq!(
                state.admissions as u64,
                event["admissions"].as_u64().unwrap(),
                "{} {event}",
                trace["name"]
            );
            assert_eq!(
                monitor.is_finished(),
                event["closed"].as_bool().unwrap(),
                "{} {event}",
                trace["name"]
            );
        }
        monitor.abort();
        let _ = monitor.await;
    }
}
