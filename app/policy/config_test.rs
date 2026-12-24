use super::config::default_policy;
use super::config_pb::{Config, Policy, SystemPolicy};
use super::manager::Instance;
use crate::features::policy::{DefaultManager, PolicyManager, SessionPolicy};
use serde_json::{Value, json};

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum ProbeCase {
    Direct {
        policy: Policy,
    },
    Override {
        #[serde(default)]
        base: Policy,
        #[serde(default)]
        default_base: bool,
        overrides: Vec<Policy>,
    },
    System {
        system: SystemPolicy,
    },
    Manager {
        #[serde(deserialize_with = "decode_config")]
        config: Config,
    },
    DefaultManager,
}

fn decode_config<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Config, D::Error> {
    // Internally tagged enums buffer map keys as strings. Re-enter JSON's
    // map-key deserializer so the protobuf map's uint32 levels are parsed.
    let value = <Value as serde::Deserialize>::deserialize(deserializer)?;
    serde_json::from_value(value).map_err(serde::de::Error::custom)
}

fn session_value(policy: SessionPolicy) -> Value {
    json!({
        "timeouts": [
            policy.timeouts.handshake.as_secs(),
            policy.timeouts.connection_idle.as_secs(),
            policy.timeouts.uplink_only.as_secs(),
            policy.timeouts.downlink_only.as_secs(),
        ],
        "stats": [policy.stats.user_uplink, policy.stats.user_downlink, policy.stats.user_online],
        "buffer": policy.buffer.per_connection,
    })
}

fn system_value(policy: crate::features::policy::SystemPolicy) -> Value {
    json!({
        "stats": [policy.stats.inbound_uplink, policy.stats.inbound_downlink, policy.stats.outbound_uplink, policy.stats.outbound_downlink],
        "buffer": policy.buffer.per_connection,
    })
}

fn manager_value(manager: &dyn PolicyManager) -> Value {
    let levels = [0, 1, 7, 99, u32::MAX]
        .into_iter()
        .map(|level| (level.to_string(), session_value(manager.for_level(level))))
        .collect::<serde_json::Map<_, _>>();
    json!({
        "levels": levels,
        "system": system_value(manager.for_system()),
        "start_ok": manager.start().is_ok(),
        "close_ok": manager.close().is_ok(),
        "is_manager": manager.feature_type() == crate::features::feature::TYPE_POLICY_MANAGER,
    })
}

fn observe(case: ProbeCase) -> Value {
    match case {
        ProbeCase::Direct { policy } => session_value(policy.to_core_policy()),
        ProbeCase::Override {
            base,
            default_base,
            overrides,
        } => {
            let mut policy = if default_base { default_policy() } else { base };
            for next in overrides {
                policy.override_with(&next);
            }
            session_value(policy.to_core_policy())
        }
        ProbeCase::System { system } => system_value(system.to_core_policy()),
        case @ (ProbeCase::Manager { .. } | ProbeCase::DefaultManager) => {
            let manager: Box<dyn PolicyManager> = match case {
                ProbeCase::Manager { config } => Box::new(Instance::new(&config).unwrap()),
                ProbeCase::DefaultManager => Box::new(DefaultManager::new()),
                _ => unreachable!(),
            };
            let before = manager_value(manager.as_ref());
            // The Go probe changes environment and reloads here. Rust seeds
            // the same refreshed cache in its isolated child, without unsafe
            // process-global environment mutation. Check retained manager
            // defaults versus fallback reads of the current global default.
            crate::features::policy::policy::set_cached_buffer_for_test(7 * 1024 * 1024);
            json!({"before": before, "after": manager_value(manager.as_ref())})
        }
    }
}

#[test]
fn policy_manager_probe_child() {
    let Ok(row) = std::env::var("XRAY_RS_POLICY_MANAGER_CASE") else {
        return;
    };
    let row: Value = serde_json::from_str(&row).unwrap();
    assert_eq!(
        crate::features::policy::session_default()
            .buffer
            .per_connection,
        2 * 1024 * 1024
    );
    assert_eq!(
        crate::features::policy::SystemPolicy::default()
            .buffer
            .per_connection,
        0
    );
    // Decode outside catch_unwind: malformed test input cannot stand in for
    // the baseline's expected conversion panic.
    let case: ProbeCase = serde_json::from_value(row["case"].clone()).unwrap();
    let observed = match std::panic::catch_unwind(|| observe(case)) {
        Ok(value) => json!({"panic": false, "value": value}),
        Err(_) => json!({"panic": true}),
    };
    assert_eq!(observed, row["observed"], "case: {}", row["case"]["name"]);
}

#[test]
fn policy_conversions_and_manager_snapshots_match_go() {
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "../../testing/interop/policy/testdata/xray_manager.json"
    ))
    .unwrap();
    assert_eq!(rows.len(), 53);
    for row in rows {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "app::policy::config_test::policy_manager_probe_child",
                "--nocapture",
            ])
            .env_remove("XRAY_RAY_BUFFER_SIZE")
            .env("xray.ray.buffer.size", "2")
            .env("XRAY_RS_POLICY_MANAGER_CASE", row.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "case: {}\n{}\n{}",
            row["case"]["name"],
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn core_policy_probe_child() {
    let Ok(row) = std::env::var("XRAY_RS_POLICY_CORE_CASE") else {
        return;
    };
    let row: Value = serde_json::from_str(&row).unwrap();
    let config: crate::infra::conf::Config = serde_json::from_value(row["config"].clone()).unwrap();
    let built = config.clone().build().unwrap();
    let instance = crate::core::xray::Instance::from_config(config).unwrap();
    assert!(
        instance
            .get_feature(crate::features::feature::TYPE_POLICY_MANAGER)
            .is_some()
    );
    for level in [0, 1, 7] {
        let policy = built.policy_manager.for_level(level);
        let timeouts = policy.timeouts.clone();
        assert_eq!(
            json!({"timeouts": [timeouts.handshake.as_secs(), timeouts.connection_idle.as_secs(), timeouts.uplink_only.as_secs(), timeouts.downlink_only.as_secs()], "buffer": policy.buffer.per_connection}),
            row["levels"][level.to_string()],
            "config: {} level: {level}",
            row["config"],
        );
        let session = crate::common::protocol::SessionContext::new(
            "policy-probe",
            crate::common::net::Destination::udp(
                crate::common::net::Address::Domain("example.invalid".into()),
                53,
            ),
        )
        .with_user(crate::common::protocol::User::with_email(
            crate::common::uuid::Uuid::nil(),
            "",
            level,
        ));
        assert_eq!(instance.dispatcher.packet_timeouts(&session), timeouts);
    }
    let system = built.policy_manager.for_system();
    assert_eq!(json!(system.buffer.per_connection), row["system_buffer"]);
    assert_eq!(
        json!(system.stats.outbound_uplink),
        row["system_outbound_uplink"]
    );
}

#[test]
fn json_policy_presence_selects_the_same_core_manager_as_go() {
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "../../testing/interop/policy/testdata/xray_core.json"
    ))
    .unwrap();
    assert_eq!(rows.len(), 4);
    for row in rows {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "app::policy::config_test::core_policy_probe_child",
                "--nocapture",
            ])
            .env_remove("XRAY_RAY_BUFFER_SIZE")
            .env("xray.ray.buffer.size", "2")
            .env("XRAY_RS_POLICY_CORE_CASE", row.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{row}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
