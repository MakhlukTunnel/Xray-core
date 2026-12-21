#[cfg(test)]
mod tests {
    use super::super::command::StatsCommandServer;
    use crate::app::stats::StatsManager;
    use std::sync::Arc;

    #[test]
    fn test_stats_service_query() {
        let sm = Arc::new(StatsManager::new());
        let c1 = sm
            .register_counter("inbound>>>in-1>>>traffic>>>downlink")
            .unwrap();
        c1.add(500);
        let c2 = sm
            .register_counter("outbound>>>out-1>>>traffic>>>uplink")
            .unwrap();
        c2.add(100);

        let svc = StatsCommandServer::new(sm);
        assert_eq!(
            svc.get_stat_value("inbound>>>in-1>>>traffic>>>downlink"),
            500
        );
        let queried = svc.query_stats("traffic>>>downlink");
        assert_eq!(queried.len(), 1);
        assert_eq!(
            queried.get("inbound>>>in-1>>>traffic>>>downlink"),
            Some(&500)
        );
    }
}

#[tokio::test]
#[ignore = "requires the independent primary Go stats API peer"]
async fn independent_go_client_queries_runtime_stats_service() {
    use crate::{core::Instance, infra::conf::Config};
    use serde_json::json;
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let config: Config = serde_json::from_value(
            json!({"stats":{},"api":{"tag":"api","listen":"127.0.0.1:0","services":["StatsService"]}}),
        )
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let manager = &instance.stats_manager;
        for (name, value) in [
            ("plain", -7),
            ("", i64::MAX),
            ("你好%\n", i64::MIN),
            ("user>>>alice>>>traffic>>>uplink", 11),
            ("user>>>alice>>>traffic>>>downlink", 22),
            ("user>>>bob>>>traffic>>>uplink", 33),
            ("user>>>bob>>>traffic>>>downlink", 44),
            ("user>>>offline>>>traffic>>>uplink", 55),
            ("strang>odd>>>traffic>>>uplink", 66),
            ("xxxxxxx>>>traffic>>>uplink", 77),
        ] {
            manager.register_counter(name).unwrap().set(value);
        }
        for i in 0..256 {
            manager
                .register_counter(&format!("large>>>{i:03}>>>{}", "x".repeat(512)))
                .unwrap()
                .set(i);
        }
        for (name, ips) in [
            (
                "user>>>alice>>>online",
                vec!["192.0.2.1", "192.0.2.1", "2001:db8::1"],
            ),
            ("user>>>bob>>>online", vec![]),
            ("user>>>offline>>>online", vec!["127.0.0.1", "[::1]"]),
            ("other>>>odd>>>online", vec!["::ffff:192.0.2.9"]),
            ("literal", vec!["::1"]),
        ] {
            let map = manager.register_online_map(name).unwrap();
            for ip in ips {
                map.add_ip(ip);
            }
        }
        let tasks = instance.start().await.unwrap();
        let peer = std::env::var("XRAY_STATS_API_PEER").expect("XRAY_STATS_API_PEER required");
        let result = tokio::process::Command::new(peer)
            .arg(format!("-api={}", instance.handler_api_addr().unwrap()))
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        instance.close().unwrap();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        eprintln!("{}", String::from_utf8_lossy(&result.stdout));
        assert_eq!(manager.get_counter("plain").unwrap().value(), 0);
    })
    .await
    .unwrap();
}

#[test]
fn noop_stats_rpc_preserves_empty_and_not_found_contracts() {
    use crate::app::stats::command::{StatsService, command_pb::*};
    use crate::features::stats::NoopStatsManager;
    use prost::Message;
    let service = StatsService::new(std::sync::Arc::new(NoopStatsManager));
    for method in ["GetStats", "GetStatsOnline", "GetStatsOnlineIpList"] {
        let body = GetStatsRequest {
            name: "missing%你好".into(),
            reset: true,
        }
        .encode_to_vec();
        let error = match service.call_rpc(method, &body) {
            Err(e) => e,
            Ok(_) => panic!("missing stat accepted"),
        };
        assert_eq!(error.code, 5);
        assert_eq!(error.message, "missing%你好 not found.");
    }
    for method in ["QueryStats", "GetAllOnlineUsers", "GetUsersStats"] {
        assert!(
            service
                .call_rpc(method, &[])
                .unwrap_or_else(|e| panic!("{}", e.message))
                .is_empty()
        );
    }
}

// Mirrors app/stats/command/command_test.go in the primary checkout.
#[test]
fn test_get_stats() {
    use super::{
        StatsService,
        command_pb::{GetStatsRequest, Stat},
    };
    let manager = std::sync::Arc::new(crate::app::stats::StatsManager::new());
    manager.register_counter("test_counter").unwrap().set(1);
    let service = StatsService::new(manager);
    for (name, reset, expected) in [
        ("counterNotExist", false, None),
        ("test_counter", true, Some(1)),
        ("test_counter", false, Some(0)),
    ] {
        let result = service.get_stats(GetStatsRequest {
            name: name.into(),
            reset,
        });
        match expected {
            None => assert_eq!(result.unwrap_err().code, 5),
            Some(value) => assert_eq!(
                result.unwrap().stat,
                Some(Stat {
                    name: name.into(),
                    value
                })
            ),
        }
    }
}

#[test]
fn test_query_stats() {
    use super::{
        StatsService,
        command_pb::{QueryStatsRequest, Stat},
    };
    let manager = std::sync::Arc::new(crate::app::stats::StatsManager::new());
    for (name, value) in [
        ("test_counter", 1),
        ("test_counter_2", 2),
        ("test_counter_3", 3),
    ] {
        manager.register_counter(name).unwrap().set(value);
    }
    let mut result = StatsService::new(manager)
        .query_stats_request(QueryStatsRequest {
            pattern: "counter_".into(),
            reset: false,
        })
        .stat;
    result.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        result,
        [
            Stat {
                name: "test_counter_2".into(),
                value: 2
            },
            Stat {
                name: "test_counter_3".into(),
                value: 3
            }
        ]
    );
}
