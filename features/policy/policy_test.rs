use super::policy::{Buffer, DEFAULT_BUFFER_SIZE, buffer_size_for_arch, session_default};
use crate::common::platform::reload_env_settings;
use std::process::Command;
use std::sync::atomic::Ordering;

#[test]
fn policy_environment_probe_child() {
    let Ok(case) = std::env::var("XRAY_RS_POLICY_CASE") else {
        return;
    };
    let case: serde_json::Value = serde_json::from_str(&case).unwrap();
    assert_eq!(case["initial"], case["cached"]);
    assert_eq!(case["reloaded"].as_i64().unwrap(), 7 * 1024 * 1024);
    let expected = case["initial"].as_i64().unwrap() as i32;
    assert_eq!(Buffer::default().per_connection, expected);
    assert_eq!(session_default().buffer.per_connection, expected);
    assert_eq!(
        crate::app::policy::config::default_policy()
            .buffer
            .unwrap()
            .connection,
        expected
    );
    // Simulate a stale cache without mutating process environment from a
    // multithreaded Rust test (set_var would require unsafe in edition 2024).
    DEFAULT_BUFFER_SIZE.store(123, Ordering::SeqCst);
    assert_eq!(Buffer::default().per_connection, 123);
    assert_eq!(session_default().buffer.per_connection, 123);
    reload_env_settings().unwrap();
    assert_eq!(Buffer::default().per_connection, expected);
    let config = crate::infra::conf::Config::default();
    DEFAULT_BUFFER_SIZE.store(456, Ordering::SeqCst);
    // Even an invalid instance config executes the environment reload first.
    let _ = crate::core::xray::Instance::from_config(config);
    assert_eq!(Buffer::default().per_connection, expected);
    for limit in [-1, 0, 17] {
        let config = crate::app::policy::config_pb::Config {
            level: std::collections::HashMap::from([(
                3,
                crate::app::policy::config_pb::Policy {
                    buffer: Some(crate::app::policy::config_pb::PolicyBuffer { connection: limit }),
                    ..Default::default()
                },
            )]),
            system: None,
        };
        let manager = crate::app::policy::manager::Instance::new(&config).unwrap();
        assert_eq!(manager.for_level(3).buffer.per_connection, limit);
        assert_eq!(manager.for_level(4).buffer.per_connection, expected);
    }
    if expected == 0 {
        // A Go-recorded 4096 MiB setting wraps to zero. With no explicit
        // session override, the real worker must inherit that soft limit.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(
                crate::proxy::vless::multiplex::server_test::assert_native_input_policy_blocks(
                    None,
                ),
            );
    }
    verify_reload_registry();
}

fn verify_reload_registry() {
    use std::sync::atomic::AtomicBool;
    static FAIL: AtomicBool = AtomicBool::new(false);
    fn first() -> crate::common::errors::Result<()> {
        if FAIL.load(Ordering::SeqCst) {
            Err(crate::common::errors::Error::Other(
                "first reload error".into(),
            ))
        } else {
            Ok(())
        }
    }
    fn second() -> crate::common::errors::Result<()> {
        if FAIL.load(Ordering::SeqCst) {
            Err(crate::common::errors::Error::Other(
                "second reload error".into(),
            ))
        } else {
            Ok(())
        }
    }
    crate::common::platform::register_env_reload(first);
    crate::common::platform::register_env_reload(second);
    FAIL.store(true, Ordering::SeqCst);
    let error = reload_env_settings().unwrap_err().to_string();
    assert!(error.contains("first reload error"));
    assert!(error.contains("second reload error"));
    FAIL.store(false, Ordering::SeqCst);
    reload_env_settings().unwrap();
}

#[test]
fn buffer_environment_values_and_precedence_match_go_in_isolated_processes() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../testing/interop/policy/testdata/xray_buffer.json"
    ))
    .unwrap();
    // Go executed the recorded host; only its default-sentinel expectation is
    // remapped for another Rust target, with branch tests labeled source-derived.
    for recorded in fixture["cases"].as_array().unwrap() {
        let mut case = recorded.clone();
        if recorded["initial"].as_i64().unwrap() == 512 * 1024 {
            let expected = buffer_size_for_arch(-17, std::env::consts::ARCH);
            case["initial"] = expected.into();
            case["cached"] = expected.into();
        }
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "features::policy::policy_test::policy_environment_probe_child",
            "--nocapture",
        ]);
        command
            .env_remove("xray.ray.buffer.size")
            .env_remove("XRAY_RAY_BUFFER_SIZE");
        if let Some(value) = case["name"].as_str() {
            command.env("xray.ray.buffer.size", value);
        }
        if let Some(value) = case["alt"].as_str() {
            command.env("XRAY_RAY_BUFFER_SIZE", value);
        }
        let output = command
            .env("XRAY_RS_POLICY_CASE", case.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{case}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn architecture_defaults_and_wrapping_policy_units_follow_go_source() {
    for arch in ["arm", "mips", "mipsle", "mips32r6"] {
        assert_eq!(buffer_size_for_arch(-17, arch), 0);
    }
    for arch in ["aarch64", "arm64", "mips64", "mips64le", "mips64r6"] {
        assert_eq!(buffer_size_for_arch(-17, arch), 4096);
    }
    for arch in ["x86_64", "x86", "riscv64", "powerpc64", "s390x", "wasm32"] {
        assert_eq!(buffer_size_for_arch(-17, arch), 512 * 1024);
    }
    assert_eq!(buffer_size_for_arch(0, "x86_64"), -1);
    assert_eq!(buffer_size_for_arch(2048, "x86_64"), i32::MIN);
    assert_eq!(buffer_size_for_arch(4096, "x86_64"), 0);
}
