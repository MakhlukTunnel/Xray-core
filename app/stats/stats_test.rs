#[cfg(test)]
mod tests {
    use super::super::StatsManager;
    use super::super::online_map::OnlineMap;
    use super::super::stats::*;

    #[test]
    fn test_stats_metric_names() {
        assert_eq!(STATS_INBOUND_UPLINK, "inbound>>>uplink");
        assert_eq!(STATS_INBOUND_DOWNLINK, "inbound>>>downlink");
        assert_eq!(STATS_OUTBOUND_UPLINK, "outbound>>>uplink");
        assert_eq!(STATS_OUTBOUND_DOWNLINK, "outbound>>>downlink");

        assert_eq!(
            inbound_uplink_name("http_in"),
            "inbound>>>http_in>>>traffic>>>uplink"
        );
        assert_eq!(
            outbound_downlink_name("proxy_out"),
            "outbound>>>proxy_out>>>traffic>>>downlink"
        );
        assert_eq!(
            user_uplink_name("user@test.com"),
            "user>>>user@test.com>>>traffic>>>uplink"
        );
    }

    #[test]
    fn test_stats_manager_counters_and_channels() {
        let mgr = StatsManager::new();
        let counter = mgr.register_counter("test_metric").unwrap();
        counter.add(100);
        assert_eq!(counter.value(), 100);

        let retrieved = mgr.get_counter("test_metric");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().value(), 100);

        let chan = mgr.register_channel("test_chan").unwrap();
        assert_eq!(chan.subscriber_count(), 0);
        assert!(mgr.get_channel("test_chan").is_some());

        mgr.unregister_counter("test_metric").unwrap();
        assert!(mgr.get_counter("test_metric").is_none());

        mgr.unregister_channel("test_chan").unwrap();
        assert!(mgr.get_channel("test_chan").is_none());
    }

    #[test]
    fn test_online_map_lifecycle() {
        let map = OnlineMap::new();
        assert_eq!(map.count(), 0);

        map.add_ip("127.0.0.1");
        map.add_ip("[::1]");
        assert_eq!(map.count(), 2);

        map.add_ip("192.168.1.100");
        assert_eq!(map.count(), 3);
        map.add_ip("192.168.1.100");
        assert_eq!(map.count(), 3);

        map.add_ip("10.0.0.1");
        assert_eq!(map.count(), 4);

        let list = map.list();
        assert_eq!(list.len(), 4);
        assert!(list.contains(&"192.168.1.100".to_string()));

        map.remove_ip("192.168.1.100");
        assert_eq!(map.count(), 4);

        map.remove_ip("192.168.1.100");
        assert_eq!(map.count(), 3);

        let times = map.ip_time_map();
        assert_eq!(times.len(), 3);
        assert!(times.contains_key("10.0.0.1"));
    }
}

#[tokio::test]
async fn manager_channels_match_independent_go_fixture() {
    use crate::features::stats::{
        Channel, DefaultStatsManager, NoopStatsManager, StatsManagerTrait, StatsSubscription,
    };
    use serde_json::json;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    async fn receive(sub: &mut StatsSubscription) -> serde_json::Value {
        match tokio::time::timeout(std::time::Duration::from_secs(1), sub.recv())
            .await
            .unwrap()
        {
            Ok(value) => json!(*value.downcast_ref::<i64>().unwrap()),
            Err(_) => json!("closed"),
        }
    }
    let m = DefaultStatsManager::new();
    let mut result = serde_json::Map::new();
    let first = m.register_channel("first").unwrap();
    result.insert("before_start".into(), json!(first.is_running()));
    let error = match m.register_channel("first") {
        Ok(_) => panic!("duplicate accepted"),
        Err(error) => error,
    };
    result.insert("duplicate".into(), json!(error.to_string()));
    let same = m.get_or_register_channel("first").unwrap();
    result.insert("same_identity".into(), json!(Arc::ptr_eq(&first, &same)));
    let mut sub = first.subscribe().unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    for i in 0..64i64 {
        first.publish_with_cancel(Arc::new(i), cancel.clone()).await;
    }
    m.start().unwrap();
    result.insert("first_started".into(), json!(first.is_running()));
    let mut values = Vec::new();
    for _ in 0..64 {
        values.push(receive(&mut sub).await);
    }
    result.insert("queued_64".into(), json!(values));
    let second = m.register_channel("second").unwrap();
    result.insert("register_while_running".into(), json!(second.is_running()));
    let third = m.get_or_register_channel("third").unwrap();
    result.insert(
        "get_or_register_while_running".into(),
        json!(third.is_running()),
    );
    result.insert(
        "empty_name_accepted".into(),
        json!(m.register_channel("").is_ok()),
    );
    m.register_counter("keep").unwrap().add(7);
    m.register_online_map("active").unwrap().add_ip("192.0.2.1");
    m.register_online_map("inactive").unwrap();
    let mut users = m.get_all_online_users();
    users.sort();
    result.insert("active_users_only".into(), json!(users));
    m.unregister_channel("second").unwrap();
    m.unregister_channel("absent").unwrap();
    result.insert(
        "unregister_closes".into(),
        json!([m.get_channel("second").is_none(), !second.is_running()]),
    );
    m.close().unwrap();
    result.insert(
        "manager_close".into(),
        json!([
            m.get_channel("first").is_none(),
            !first.is_running(),
            m.get_online_map("active").is_none(),
            m.get_counter("keep").unwrap().value(),
            receive(&mut sub).await
        ]),
    );
    let after = m.register_channel("after").unwrap();
    result.insert("register_after_close".into(), json!(after.is_running()));
    let fresh = m.register_channel("first").unwrap();
    result.insert(
        "new_identity_after_close".into(),
        json!(!Arc::ptr_eq(&first, &fresh)),
    );
    m.start().unwrap();
    result.insert("restart".into(), json!(after.is_running()));
    m.close().unwrap();
    let concurrent = Arc::new(DefaultStatsManager::new());
    let barrier = Arc::new(std::sync::Barrier::new(32));
    let mut workers = Vec::new();
    for _ in 0..32 {
        let manager = concurrent.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            manager.get_or_register_channel("shared").unwrap()
        }));
    }
    let items: Vec<Arc<dyn Channel>> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    result.insert(
        "concurrent_single_identity".into(),
        json!(items.iter().all(|item| Arc::ptr_eq(item, &items[0]))),
    );
    concurrent.close().unwrap();
    let noop = NoopStatsManager;
    let error = match noop.register_channel("unused") {
        Ok(_) => panic!("noop registered"),
        Err(error) => error,
    };
    result.insert("noop_register".into(), json!(error.to_string()));
    let error = match noop.get_or_register_channel("unused") {
        Ok(_) => panic!("noop registered"),
        Err(error) => error,
    };
    result.insert("noop_get_or_register".into(), json!(error.to_string()));
    result.insert(
        "noop_lookup".into(),
        json!(noop.get_channel("unused").is_none()),
    );
    noop.unregister_channel("unused").unwrap();
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/stats_channel/manager.json"
    ))
    .unwrap();
    assert_eq!(serde_json::Value::Object(result), expected);

    // The application manager uses the exact same registry and channel contract.
    let application = crate::app::stats::StatsManager::new();
    let channel = application.register_channel("shared").unwrap();
    assert!(!channel.is_running());
    application.start().unwrap();
    assert!(channel.is_running());
    let mut subscriber = channel.subscribe().unwrap();
    channel
        .publish_with_cancel(
            Arc::new(String::from("heterogeneous")),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(
        subscriber
            .recv()
            .await
            .unwrap()
            .downcast_ref::<String>()
            .unwrap(),
        "heterogeneous"
    );
    application.unregister_channel("shared").unwrap();
    assert!(!channel.is_running());
    assert!(subscriber.recv().await.is_err());
    application.close().unwrap();
}

#[tokio::test]
async fn instance_lifecycle_starts_and_closes_shared_stats_channels() {
    use crate::{core::Instance, infra::conf::Config};
    let instance = Instance::new(Config {
        stats: Some(Default::default()),
        ..Config::default()
    })
    .unwrap();
    let before = instance.stats_manager.register_channel("before").unwrap();
    assert!(!before.is_running());
    let tasks = instance.start().await.unwrap();
    assert!(before.is_running());
    let during = instance
        .stats_manager
        .get_or_register_channel("during")
        .unwrap();
    assert!(during.is_running());
    let mut subscriber = during.subscribe().unwrap();
    instance.close().unwrap();
    assert!(!before.is_running());
    assert!(!during.is_running());
    assert!(instance.stats_manager.get_channel("during").is_none());
    assert!(subscriber.recv().await.is_err());
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[test]
fn manager_registration_preserves_primary_start_failure_order() {
    use crate::features::stats::DefaultStatsManager;
    // Empty Start can run without Tokio; creating an async channel afterwards
    // fails Start. Primary Register retains it, GetOrRegister does not expose it.
    let manager = DefaultStatsManager::new();
    manager.start().unwrap();
    assert!(manager.register_channel("registered").is_err());
    assert!(manager.get_channel("registered").is_some());
    assert!(manager.get_or_register_channel("atomic").is_err());
    assert!(manager.get_channel("atomic").is_none());
    manager.close().unwrap();
}

#[cfg(not(feature = "client-only"))]
#[test]
fn manager_counter_online_contract_matches_independent_go_fixture() {
    use crate::features::stats::{
        DefaultStatsManager, NoopStatsManager, OnlineMap, StatsManagerTrait,
    };
    use serde_json::json;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    fn unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
    let manager = Arc::new(DefaultStatsManager::new());
    let m = manager.as_ref();
    let mut result = serde_json::Map::new();
    let counter = m.register_counter("bytes").unwrap();
    result.insert(
        "counter_operations".into(),
        json!([
            counter.value(),
            counter.add(7),
            counter.add(-2),
            counter.set(11),
            counter.value(),
            counter.set(i64::MAX),
            counter.add(1),
            counter.add(-1)
        ]),
    );
    result.insert(
        "counter_duplicate".into(),
        json!(m.register_counter("bytes").unwrap_err().to_string()),
    );
    result.insert(
        "counter_identity".into(),
        json!(Arc::ptr_eq(
            &counter,
            &m.get_or_register_counter("bytes").unwrap()
        )),
    );
    result.insert(
        "empty_counter".into(),
        json!(m.register_counter("").unwrap().value()),
    );
    let mut visits = 0;
    m.visit_counters(&mut |_, _| {
        visits += 1;
        false
    });
    result.insert("counter_visitor_stop".into(), json!(visits));
    let mut names = Vec::new();
    m.visit_counters(&mut |name, _| {
        names.push(name.to_owned());
        true
    });
    names.sort();
    result.insert("counter_names".into(), json!(names));
    m.unregister_counter("bytes").unwrap();
    m.unregister_counter("bytes").unwrap();
    let fresh = m.get_or_register_counter("bytes").unwrap();
    result.insert(
        "counter_unregister".into(),
        json!([
            !Arc::ptr_eq(&counter, &fresh),
            fresh.value(),
            counter.value()
        ]),
    );
    let online = m.register_online_map("user").unwrap();
    let err = match m.register_online_map("user") {
        Err(e) => e,
        Ok(_) => panic!("duplicate accepted"),
    };
    result.insert("online_duplicate".into(), json!(err.to_string()));
    result.insert(
        "online_identity".into(),
        json!(Arc::ptr_eq(
            &online,
            &m.get_or_register_online_map("user").unwrap()
        )),
    );
    m.register_online_map("").unwrap();
    result.insert("empty_online".into(), json!(m.get_online_map("").is_some()));
    let before = unix();
    for ip in [
        "127.0.0.1",
        "[::1]",
        "::1",
        "::ffff:127.0.0.1",
        "127.0.0.2",
        "",
        "not-an-ip",
        "192.0.2.1",
        "192.0.2.1",
    ] {
        online.add_ip(ip);
    }
    let mut ips = Vec::new();
    let mut timestamps = true;
    let mut stamp = 0;
    online.for_each(&mut |ip, seen| {
        ips.push(ip.to_owned());
        timestamps = timestamps && seen >= before && seen <= unix();
        if ip == "192.0.2.1" {
            stamp = seen;
        }
        true
    });
    ips.sort();
    result.insert("online_ips".into(), json!(ips));
    result.insert("online_unix_timestamp".into(), json!(timestamps));
    let mut counts = vec![online.count()];
    online.remove_ip("192.0.2.1");
    counts.push(online.count());
    online.remove_ip("192.0.2.1");
    counts.push(online.count());
    online.remove_ip("absent");
    counts.push(online.count());
    online.add_ip("192.0.2.1");
    counts.push(online.count());
    result.insert("online_refcounts".into(), json!(counts));
    while unix() <= stamp {
        std::thread::sleep(Duration::from_millis(1));
    }
    online.add_ip("192.0.2.1");
    let mut refreshed = false;
    online.for_each(&mut |ip, seen| {
        if ip == "192.0.2.1" {
            refreshed = seen > stamp;
        }
        true
    });
    result.insert("online_refresh_timestamp".into(), json!(refreshed));
    visits = 0;
    online.for_each(&mut |_, _| {
        visits += 1;
        assert_eq!(online.count(), 8);
        false
    });
    result.insert("online_visitor_stop".into(), json!(visits));
    visits = 0;
    m.visit_online_maps(&mut |_, _| {
        visits += 1;
        false
    });
    result.insert("manager_online_visitor_stop".into(), json!(visits));
    let mut users = m.get_all_online_users();
    users.sort();
    result.insert("active_users".into(), json!(users));
    m.unregister_online_map("user").unwrap();
    m.unregister_online_map("user").unwrap();
    let replacement = m.get_or_register_online_map("user").unwrap();
    result.insert(
        "online_unregister".into(),
        json!([
            !Arc::ptr_eq(&replacement, &online),
            replacement.count(),
            online.count()
        ]),
    );
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let visitor_manager = manager.clone();
    let visitor = std::thread::spawn(move || {
        visitor_manager.visit_counters(&mut |_, _| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            false
        });
    });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let (attempted_tx, attempted) = mpsc::channel();
    let (mutated_tx, mutated) = mpsc::channel();
    let mutator_manager = manager.clone();
    let mutator = std::thread::spawn(move || {
        attempted_tx.send(()).unwrap();
        mutator_manager.register_online_map("locked").unwrap();
        mutated_tx.send(()).unwrap();
    });
    attempted.recv_timeout(Duration::from_secs(2)).unwrap();
    let blocked = mutated.recv_timeout(Duration::from_millis(25)).is_err();
    release.send(()).unwrap();
    visitor.join().unwrap();
    mutator.join().unwrap();
    result.insert("manager_visitor_holds_shared_lock".into(), json!(blocked));
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let visitor_map = online.clone();
    let visitor = std::thread::spawn(move || {
        visitor_map.for_each(&mut |_, _| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            false
        });
    });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let (attempted_tx, attempted) = mpsc::channel();
    let (mutated_tx, mutated) = mpsc::channel();
    let mutator_map = online.clone();
    let mutator = std::thread::spawn(move || {
        attempted_tx.send(()).unwrap();
        mutator_map.remove_ip("not-an-ip");
        mutated_tx.send(()).unwrap();
    });
    attempted.recv_timeout(Duration::from_secs(2)).unwrap();
    let blocked = mutated.recv_timeout(Duration::from_millis(25)).is_err();
    release.send(()).unwrap();
    visitor.join().unwrap();
    mutator.join().unwrap();
    result.insert("online_visitor_holds_lock".into(), json!(blocked));
    let gate = Arc::new(std::sync::Barrier::new(32));
    let mut workers = Vec::new();
    for _ in 0..32 {
        let manager = manager.clone();
        let gate = gate.clone();
        workers.push(std::thread::spawn(move || {
            gate.wait();
            let counter = manager.get_or_register_counter("shared").unwrap();
            let map = manager.get_or_register_online_map("shared").unwrap();
            for _ in 0..100 {
                counter.add(1);
                map.add_ip("198.51.100.1");
            }
            (counter, map)
        }));
    }
    let values: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    let same = values
        .iter()
        .all(|(c, o)| Arc::ptr_eq(c, &values[0].0) && Arc::ptr_eq(o, &values[0].1));
    result.insert(
        "concurrent_identity_and_count".into(),
        json!([same, values[0].0.value(), values[0].1.count()]),
    );
    for _ in 0..3200 {
        values[0].1.remove_ip("198.51.100.1");
    }
    result.insert(
        "concurrent_online_refcount_balance".into(),
        json!(values[0].1.count()),
    );
    m.close().unwrap();
    result.insert(
        "close_retains_counter_clears_online".into(),
        json!([
            m.get_counter("shared").unwrap().value(),
            m.get_online_map("shared").is_none()
        ]),
    );
    let noop = NoopStatsManager;
    result.insert(
        "noop_counter_register".into(),
        json!(noop.register_counter("x").unwrap_err().to_string()),
    );
    result.insert(
        "noop_counter_get_or_register".into(),
        json!(noop.get_or_register_counter("x").unwrap_err().to_string()),
    );
    for (key, error) in [
        ("noop_online_register", noop.register_online_map("x")),
        (
            "noop_online_get_or_register",
            noop.get_or_register_online_map("x"),
        ),
    ] {
        let err = match error {
            Err(e) => e,
            Ok(_) => panic!("noop registered"),
        };
        result.insert(key.into(), json!(err.to_string()));
    }
    noop.unregister_counter("x").unwrap();
    noop.unregister_online_map("x").unwrap();
    visits = 0;
    noop.visit_counters(&mut |_, _| {
        visits += 1;
        true
    });
    noop.visit_online_maps(&mut |_, _| {
        visits += 1;
        true
    });
    result.insert(
        "noop_queries".into(),
        json!([
            noop.get_counter("x").is_none(),
            noop.get_online_map("x").is_none(),
            visits,
            noop.get_all_online_users().len()
        ]),
    );
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/stats_channel/registry.json"
    ))
    .unwrap();
    assert_eq!(serde_json::Value::Object(result), expected);
    // Both public module paths now expose the very same concrete manager and values.
    let application: &crate::app::stats::StatsManager = m;
    let application_counter: Arc<crate::app::stats::Counter> = m.get_counter("shared").unwrap();
    let service = crate::app::stats::command::StatsService::new(manager.clone());
    assert_eq!(
        service.get_stat("shared", false),
        application_counter.value()
    );
    assert!(Arc::ptr_eq(
        &application.get_counter("shared").unwrap(),
        &application_counter
    ));
    let feature_map: Arc<dyn OnlineMap> = Arc::new(crate::app::stats::OnlineMap::new());
    feature_map.add_ip("::1");
    assert_eq!(feature_map.count(), 1);
}
