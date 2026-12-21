//! Port of Go `main/run_test.go` `TestRunConfigCommands`.
//!
//! Go re-executes its test binary; here the scenarios run the built
//! `xray` binary (CARGO_BIN_EXE_xray) as a subprocess with the same
//! fixtures, stdin modes, exit codes, and output expectations.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

struct Scenario {
    name: &'static str,
    args: &'static [&'static str],
    stdin_file: bool,
    want_exit: i32,
    want_output: Option<&'static str>,
}

#[test]
fn run_config_commands() {
    // Go re-executes the test binary with XRAY_TEST_CONFIG_COMMAND=1;
    // the child runs the real CLI dispatch for one scenario and exits
    // with its code.
    if std::env::var_os("XRAY_TEST_CONFIG_COMMAND").is_some() {
        let args: Vec<std::ffi::OsString> = std::env::var("XRAY_TEST_CONFIG_ARGS")
            .unwrap_or_default()
            .split('\u{1f}')
            .filter(|arg| !arg.is_empty())
            .map(std::ffi::OsString::from)
            .collect();
        let code = if args.first().is_some_and(|arg| arg == "convert") {
            crate::main::commands::all::convert::dispatch_stdio(&args).unwrap_or(2)
        } else {
            let run_args: &[std::ffi::OsString] = if args.first().is_some_and(|arg| arg == "run") {
                &args[1..]
            } else {
                &args
            };
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(crate::main::run::execute_run(run_args))
        };
        std::process::exit(code);
    }
    let dir = std::env::temp_dir().join(format!("xray-run-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("config.yaml"), "{}").unwrap();
    fs::write(dir.join("config.lua"), "{}").unwrap();
    fs::write(dir.join("config.pb"), []).unwrap();
    fs::write(
        dir.join("user.tmsg"),
        r#"{"type":"xray.app.dispatcher.Config","value":""}"#,
    )
    .unwrap();

    let scenarios = [
        Scenario {
            name: "run yaml as json",
            args: &["run", "-test", "-format", "json", "-c", "config.yaml"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "run lua as json",
            args: &["run", "-test", "-format", "json", "-c", "config.lua"],
            stdin_file: false,
            want_exit: 23,
            want_output: Some("failed to load config files"),
        },
        Scenario {
            name: "default command lua as json",
            args: &["-test", "-format", "json", "-c", "config.lua"],
            stdin_file: false,
            want_exit: 23,
            want_output: Some("failed to load config files"),
        },
        Scenario {
            name: "run protobuf",
            args: &["run", "-test", "-c", "config.pb"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "run lua as protobuf",
            args: &["run", "-test", "-format", "protobuf", "-c", "config.lua"],
            stdin_file: false,
            want_exit: 23,
            want_output: Some("failed to load config files"),
        },
        Scenario {
            name: "merged yaml and lua",
            args: &[
                "run",
                "-test",
                "-format",
                "json",
                "-c",
                "config.yaml",
                "-c",
                "config.lua",
            ],
            stdin_file: false,
            want_exit: 23,
            want_output: Some("failed to load config files"),
        },
        Scenario {
            name: "dump yaml",
            args: &["run", "-dump", "-c", "config.yaml"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "stdin pipe",
            args: &["run", "-test", "-c", "stdin:"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "stdin file",
            args: &["run", "-test", "-c", "stdin:"],
            stdin_file: true,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "convert json",
            args: &["convert", "json", "user.tmsg"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "convert protobuf debug yaml",
            args: &["convert", "pb", "-debug", "config.yaml"],
            stdin_file: false,
            want_exit: 0,
            want_output: None,
        },
        Scenario {
            name: "convert protobuf debug stdin file",
            args: &["convert", "pb", "-debug", "stdin:"],
            stdin_file: true,
            want_exit: 0,
            want_output: None,
        },
    ];

    let binary = std::env::current_exe().unwrap();
    for scenario in scenarios {
        let mut command = Command::new(&binary);
        command
            .args([
                "--exact",
                "main::run_test::run_config_commands",
                "--nocapture",
            ])
            .env("XRAY_TEST_CONFIG_COMMAND", "1")
            .env("XRAY_TEST_CONFIG_ARGS", scenario.args.join("\u{1f}"))
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if scenario.stdin_file {
            command.stdin(fs::File::open(dir.join("config.lua")).unwrap());
        } else {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().unwrap();
        if !scenario.stdin_file {
            child.stdin.take().unwrap().write_all(b"{}").unwrap();
        }
        let output = child.wait_with_output().unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.status.code(),
            Some(scenario.want_exit),
            "{}: output: {combined}",
            scenario.name
        );
        if let Some(want) = scenario.want_output {
            assert!(
                combined.contains(want),
                "{}: output {combined:?} does not contain {want:?}",
                scenario.name
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
