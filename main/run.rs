//! Port of Go `main/run.go`: the `run` command (also the default
//! command), its Go-flag parsing, config file resolution, `-test` and
//! `-dump` modes, and exit codes (23 for configuration errors).

use crate::common::errors::{Error, Result};
use crate::core::Instance;
use crate::infra::conf::Config;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

pub const RUN_USAGE: &str =
    "usage: xray run [-c config.json] [-confdir dir]\nRun 'xray help run' for details.\n";

pub const RUN_HELP: &str = "usage: xray run [-c config.json] [-confdir dir]\n\nRun Xray with config, the default command.\n\nThe -config=file, -c=file flags set the config files for\nXray. Multiple assign is accepted.\n\nThe -confdir=dir flag sets a dir with multiple json config\n\nThe -format=json flag sets the format of config files.\nDefault \"auto\".\n\nThe -test flag tells Xray to test config files only,\nwithout launching the server.\n\nThe -dump flag tells Xray to print the merged config.\n";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunFlags {
    pub config_files: Vec<String>,
    pub config_dir: String,
    pub dump: bool,
    pub test: bool,
    pub format: String,
}

/// Go `flag` package parsing for the run command: `-flag`, `--flag`,
/// `-flag=value`, `-flag value` for non-bools, parsing stops at the
/// first non-flag argument or `--`. Errors carry the exact Go text
/// (without the usage lines, which the caller appends).
pub fn parse_run_flags(args: &[OsString]) -> std::result::Result<RunFlags, String> {
    let mut flags = RunFlags {
        format: "auto".to_string(),
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let body = arg.trim_start_matches('-');
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            return Err(format!("bad flag syntax: {arg}\n"));
        }
        let (name, inline_value) = match body.split_once('=') {
            Some((name, value)) => (name.to_string(), Some(value.to_string())),
            None => (body.to_string(), None),
        };
        let take_value = |i: &mut usize| -> std::result::Result<String, String> {
            if let Some(value) = &inline_value {
                return Ok(value.clone());
            }
            if *i + 1 >= args.len() {
                return Err(format!("flag needs an argument: -{name}\n"));
            }
            *i += 1;
            Ok(args[*i].to_string_lossy().into_owned())
        };
        match name.as_str() {
            "config" | "c" => flags.config_files.push(take_value(&mut i)?),
            "confdir" => flags.config_dir = take_value(&mut i)?,
            "format" => flags.format = take_value(&mut i)?,
            "dump" | "test" => {
                let value = match &inline_value {
                    None => true,
                    Some(value) => parse_go_bool(value).ok_or_else(|| {
                        format!("invalid boolean value \"{value}\" for -{name}: parse error\n")
                    })?,
                };
                if name == "dump" {
                    flags.dump = value;
                } else {
                    flags.test = value;
                }
            }
            "h" | "help" => return Err(String::new()),
            _ => return Err(format!("flag provided but not defined: -{name}\n")),
        }
        i += 1;
    }
    Ok(flags)
}

fn parse_go_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn file_exists(file: &Path) -> bool {
    std::fs::metadata(file).is_ok_and(|info| !info.is_dir())
}

fn dir_exists(file: &str) -> bool {
    !file.is_empty() && std::fs::metadata(file).is_ok_and(|info| info.is_dir())
}

fn regexp_by_format(format: &str) -> &'static [&'static str] {
    match format.to_lowercase().as_str() {
        "json" => &[".json", ".jsonc"],
        "toml" => &[".toml"],
        "yaml" | "yml" => &[".yaml", ".yml"],
        _ => &[".json", ".jsonc", ".toml", ".yaml", ".yml"],
    }
}

fn read_conf_dir(dir_path: &str, format: &str, config_files: &mut Vec<String>) {
    let entries = match std::fs::read_dir(dir_path) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!("{} {err}", log_timestamp());
            std::process::exit(1);
        }
    };
    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let suffixes = regexp_by_format(format);
    for name in names {
        // Go regexp `^.+\.(json|jsonc)$` etc.: at least one char
        // before the dot, case-sensitive.
        let matched = suffixes
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix));
        if matched {
            config_files.push(format!("{dir_path}/{name}"));
        }
    }
}

fn log_timestamp() -> String {
    crate::common::log::log_timestamp()
}

/// Port of Go `getConfigFilePath`.
pub fn get_config_file_path(flags: &mut RunFlags, verbose: bool) -> Vec<String> {
    if dir_exists(&flags.config_dir.clone()) {
        if verbose {
            eprintln!(
                "{} Using confdir from arg: {}",
                log_timestamp(),
                flags.config_dir
            );
        }
        let dir = flags.config_dir.clone();
        let format = flags.format.clone();
        read_conf_dir(&dir, &format, &mut flags.config_files);
    } else {
        let env_conf_dir = crate::common::platform::get_conf_dir_path();
        if dir_exists(&env_conf_dir) {
            if verbose {
                eprintln!("{} Using confdir from env: {env_conf_dir}", log_timestamp());
            }
            let format = flags.format.clone();
            read_conf_dir(&env_conf_dir, &format, &mut flags.config_files);
        }
    }
    if !flags.config_files.is_empty() {
        return flags.config_files.clone();
    }
    if let Ok(working_dir) = std::env::current_dir() {
        for suffix in [".json", ".jsonc", ".toml", ".yaml", ".yml"] {
            let config_file = working_dir.join(format!("config{suffix}"));
            if file_exists(&config_file) {
                if verbose {
                    eprintln!(
                        "{} Using default config:  {}",
                        log_timestamp(),
                        config_file.display()
                    );
                }
                return vec![config_file.to_string_lossy().into_owned()];
            }
        }
    }
    let config_file = crate::common::platform::get_configuration_path();
    if file_exists(&config_file) {
        if verbose {
            eprintln!(
                "{} Using config from env:  {}",
                log_timestamp(),
                config_file.display()
            );
        }
        return vec![config_file.to_string_lossy().into_owned()];
    }
    if verbose {
        eprintln!("{} Using config from STDIN", log_timestamp());
    }
    vec!["stdin:".to_string()]
}

fn get_config_format(format: &str) -> String {
    let resolved = crate::core::get_format_by_extension(format);
    if resolved.is_empty() {
        "auto".to_string()
    } else {
        resolved
    }
}

fn load_merged_config(flags: &mut RunFlags) -> Result<Config> {
    let files = get_config_file_path(flags, true);
    let format = get_config_format(&flags.format.clone());
    let config = crate::core::load_config_files(
        &format,
        &files,
        crate::main::confloader::external::config_loader,
    )
    .map_err(|err| {
        Error::Message(format!(
            "main: failed to load config files: [{}] > {}",
            files.join(" "),
            err
        ))
    })?;
    // Go BuildConfig builds the conf.Config inside LoadConfig, so
    // build errors carry the same wrap; Instance creation is separate.
    config.clone().build().map_err(|err| {
        Error::Message(format!(
            "main: failed to load config files: [{}] > {}",
            files.join(" "),
            err
        ))
    })?;
    Ok(config)
}

fn dump_config(flags: &mut RunFlags) -> i32 {
    let files = get_config_file_path(flags, false);
    match crate::core::get_merged_config_files(
        &files,
        crate::main::confloader::external::config_loader,
    ) {
        Ok(config) => {
            print!("{config}");
            let _ = std::io::stdout().flush();
            0
        }
        Err(err) => {
            println!("{err}");
            std::thread::sleep(std::time::Duration::from_secs(1));
            23
        }
    }
}

/// Execute the run command; returns the process exit code.
pub async fn execute_run(args: &[OsString]) -> i32 {
    // Go common/log init: default stdout handler, replaced by the
    // app/log instance once the config is built.
    crate::common::log::register_handler(crate::common::log::new_logger(
        crate::common::log::create_stdout_log_writer(),
    ));
    crate::main::commands::base::set_command_name("run");
    crate::main::confloader::external::init_external_loader();
    let mut flags = match parse_run_flags(args) {
        Ok(flags) => flags,
        Err(message) => {
            eprint!("{message}{RUN_USAGE}");
            return 2;
        }
    };
    if flags.dump {
        crate::common::log::replace_with_severity_logger(crate::common::log::Severity::Warning);
        return dump_config(&mut flags);
    }
    super::version::print_version_lines();
    let config = match load_merged_config(&mut flags) {
        Ok(config) => config,
        Err(err) => {
            println!("Failed to start: {err}");
            return 23;
        }
    };
    let instance = match Instance::from_config(config) {
        Ok(instance) => instance,
        Err(err) => {
            println!("Failed to start: main: failed to create server > {err}");
            return 23;
        }
    };
    if flags.test {
        println!("Configuration OK.");
        return 0;
    }
    if let Err(err) = instance.start().await {
        println!("Failed to start: {err}");
        return -1;
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(terminate) => terminate,
            Err(_) => return -1,
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    let _ = instance.close();
    0
}

pub async fn run_server(config: Config) -> Result<()> {
    let instance = Instance::from_config(config)?;
    let handles = instance.start().await?;
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}
