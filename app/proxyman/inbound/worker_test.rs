use super::*;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn key() -> (SocketAddr, SocketAddr) {
    (
        "127.0.0.1:1234".parse().unwrap(),
        "127.0.0.1:4567".parse().unwrap(),
    )
}

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../testing/interop/udp-worker/testdata/xray_udp_worker.json"
    ))
    .unwrap()
}

#[tokio::test]
async fn udp_worker_admission_and_clean_match_go_fixture() {
    let expected = fixture();
    let worker = Arc::new(UdpWorker::default());
    let stopped = CancellationToken::new();
    let up = Arc::new(Counter::new());
    let down = Arc::new(Counter::new());
    let counters = crate::app::stats::TrafficCounters {
        uplink: Some(up.clone()),
        downlink: Some(down.clone()),
    };
    let snapshot = || [up.value(), down.value()];
    let mut source = None;
    let mut queue = Vec::new();
    for size in [8192, 8192, 8192, 1] {
        if let Some(new) = worker
            .enqueue(key(), vec![0; size], &counters, stopped.clone())
            .await
            .unwrap()
        {
            assert!(source.is_none());
            source = Some(new);
        }
        queue.push(source.as_ref().unwrap().writer.len().await);
    }
    assert_eq!(serde_json::json!(queue), expected["queue"]);
    let source = source.unwrap();
    let mut traffic = vec![snapshot()];
    let lengths: Vec<_> = source
        .read()
        .await
        .unwrap()
        .buffers()
        .iter()
        .map(|b| b.len())
        .collect();
    assert_eq!(serde_json::json!(lengths), expected["packets"]);
    traffic.push(snapshot());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    source.write(&socket, remote, b"response").await.unwrap();
    traffic.push(snapshot());
    let last_activity = *source.last_activity.lock().unwrap();
    assert!(source.write(&socket, remote, &[0; 65536]).await.is_err());
    assert_eq!(*source.last_activity.lock().unwrap(), last_activity);
    traffic.push(snapshot());
    assert_eq!(serde_json::json!(traffic), expected["traffic"]);
    stopped.cancel();
    let mut clean = Vec::new();
    for seconds in [119, 120, 121] {
        let worker = Arc::new(UdpWorker::default());
        let stop = CancellationToken::new();
        let source = worker
            .enqueue(key(), vec![1], &Default::default(), stop.clone())
            .await
            .unwrap()
            .unwrap();
        *source.last_activity.lock().unwrap() =
            tokio::time::Instant::now() - Duration::from_secs(seconds);
        let generation = worker.state.lock().await.generation;
        worker.clean(generation).await;
        clean.push(worker.state.lock().await.sources.contains_key(&key()));
        stop.cancel();
    }
    assert_eq!(serde_json::json!(clean), expected["clean"]);
}

#[tokio::test(start_paused = true)]
async fn udp_worker_periodic_sweep_and_restart_release_old_generation() {
    let expected = fixture();
    let worker = Arc::new(UdpWorker::default());
    let stop = CancellationToken::new();
    let source = worker
        .enqueue(key(), vec![1], &Default::default(), stop.clone())
        .await
        .unwrap()
        .unwrap();
    tokio::task::yield_now().await;
    let mut sweep = Vec::new();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        sweep.push(!source.stopped.is_cancelled());
    }
    assert_eq!(serde_json::json!(sweep), expected["sweep"]);
    let replacement = worker
        .enqueue(key(), vec![2], &Default::default(), stop.clone())
        .await
        .unwrap()
        .unwrap();
    worker.remove(key(), &source).await;
    assert!(Arc::ptr_eq(
        worker.state.lock().await.sources.get(&key()).unwrap(),
        &replacement
    ));
    worker.reset().await;
    assert!(replacement.stopped.is_cancelled());
    let next_stop = CancellationToken::new();
    let next = worker
        .enqueue(key(), vec![3], &Default::default(), next_stop.clone())
        .await
        .unwrap()
        .unwrap();
    stop.cancel();
    tokio::task::yield_now().await;
    assert!(!next.stopped.is_cancelled());
    assert!(Arc::ptr_eq(
        worker.state.lock().await.sources.get(&key()).unwrap(),
        &next
    ));
    next_stop.cancel();
    tokio::task::yield_now().await;
    assert!(next.stopped.is_cancelled());
    assert!(worker.state.lock().await.sources.is_empty());
}

#[tokio::test]
async fn udp_worker_updates_activity_on_admission_even_if_overflow_drops_packet() {
    let worker = Arc::new(UdpWorker::default());
    let stopped = CancellationToken::new();
    let source = worker
        .enqueue(key(), vec![0; 16385], &Default::default(), stopped.clone())
        .await
        .unwrap()
        .unwrap();
    *source.last_activity.lock().unwrap() = tokio::time::Instant::now() - Duration::from_secs(121);
    assert!(
        worker
            .enqueue(key(), vec![9], &Default::default(), stopped.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(source.writer.len().await, 16385);
    let generation = worker.state.lock().await.generation;
    assert!(worker.clean(generation).await);
    assert!(!source.stopped.is_cancelled());
    stopped.cancel();
}
