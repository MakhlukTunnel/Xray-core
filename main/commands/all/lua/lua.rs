use super::sign::cmd_sign;
use crate::main::commands::base::command::Command;
use std::ffi::OsString;
use std::io::Write;

pub(super) const GROUP_HELP: &str = "xray lua provides tools for local Lua scripts.\n\nUsage:\n\n\txray lua <command> [arguments]\n\nThe commands are:\n\n\tsign         Sign a local Lua script for privileged execution\n\nUse \"xray help lua <command>\" for more information about a command.\n";

/// `CmdLua` in upstream `main/commands/all/lua/lua.go`.
///
/// NOTE: upstream does not register this command in the root list (the import
/// and entry are commented out with a TODO to restore them when Lua
/// privileged signature authorization is re-enabled), and neither do we:
/// `all_commands` and the binary entry point intentionally omit it, so
/// `xray lua ...` is an unknown command exactly as in the official binary.
pub fn cmd_lua() -> Command {
    Command::new("lua", "xray lua", "Manage Lua scripts")
        .with_long("xray lua provides tools for local Lua scripts.")
        .with_subcommands(vec![cmd_sign()])
}

#[derive(Debug)]
pub(crate) struct Failure {
    pub code: i32,
    pub message: String,
}

impl Failure {
    pub(crate) fn fatal(message: String) -> Self {
        Self { code: 1, message }
    }
    pub(crate) fn usage(prefix: &str) -> Self {
        Self {
            code: 2,
            message: format!(
                "{prefix}usage: xray lua sign [-key seed] [-o output-file] <input-file>\nRun 'xray help lua sign' for details.\n"
            ),
        }
    }
}

fn help(args: &[OsString], output: &mut dyn Write) -> Result<(), Failure> {
    if let Some(topic) = args.first() {
        if topic == "sign" && args.len() == 1 {
            return write!(output, "{}", super::sign::SIGN_HELP)
                .map_err(|error| Failure::fatal(format!("writing output: {error}")));
        }
        let known = if topic == "sign" { "lua sign" } else { "lua" };
        let topic = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(Failure {
            code: 2,
            message: format!(
                "xray help lua {topic}: unknown help topic. Run 'xray help {known}'.\n"
            ),
        });
    }
    output
        .write_all(GROUP_HELP.as_bytes())
        .map_err(|error| Failure::fatal(format!("writing output: {error}")))
}

pub(super) fn execute(args: &[OsString], output: &mut dyn Write) -> Result<(), Failure> {
    let Some(operation) = args.first() else {
        return Err(Failure {
            code: 2,
            message: GROUP_HELP.into(),
        });
    };
    if operation == "help" {
        return help(&args[1..], output);
    }
    if operation != "sign" {
        return Err(Failure {
            code: 2,
            message: format!(
                "xray lua {}: unknown command\nRun 'xray help lua' for usage.\n",
                operation.to_string_lossy()
            ),
        });
    }
    super::sign::execute_sign(&args[1..], output)
}

/// Stdio dispatch in the style of the base64/api commands. Deliberately not
/// wired into the binary entry point while upstream keeps the command
/// unregistered; see [`cmd_lua`].
#[allow(dead_code)]
pub fn dispatch_stdio(args: &[OsString]) -> Option<i32> {
    let is_help = args.first().is_some_and(|arg| arg == "help")
        && args.get(1).is_some_and(|arg| arg == "lua");
    if !is_help && !args.first().is_some_and(|arg| arg == "lua") {
        return None;
    }
    let mut output = std::io::stdout().lock();
    let result = if is_help {
        help(&args[2..], &mut output)
    } else {
        execute(&args[1..], &mut output)
    }
    .and_then(|()| {
        output
            .flush()
            .map_err(|error| Failure::fatal(format!("writing output: {error}")))
    });
    Some(match result {
        Ok(()) => 0,
        Err(error) => {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(error.message.as_bytes());
            if !error.message.ends_with('\n') {
                let _ = stderr.write_all(b"\n");
            }
            error.code
        }
    })
}

/// While upstream keeps `lua`/`ed25519` unregistered, the official binary
/// rejects them as unknown commands. Mirror that exactly at the entry point
/// instead of falling through to the generic argument parser. Returns the
/// process exit code when the arguments target a disabled command.
pub fn disabled_command_exit(args: &[OsString]) -> Option<i32> {
    let first = args.first()?.to_str()?;
    let message = match first {
        "lua" | "ed25519" => {
            format!("xray {first}: unknown command\nRun 'xray help' for usage.\n")
        }
        "help" => {
            let topic = args.get(1)?.to_str()?;
            if topic != "lua" && topic != "ed25519" {
                return None;
            }
            let rest = args[1..]
                .iter()
                .map(|value| value.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            format!("xray help {rest}: unknown help topic. Run 'xray help'.\n")
        }
        _ => return None,
    };
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(message.as_bytes());
    Some(2)
}

#[cfg(test)]
mod disabled_command_tests {
    use super::*;

    #[test]
    fn disabled_commands_match_go_binary() {
        // Message text is verified against the official binary in the
        // increment notes; here we pin which argument shapes are intercepted.
        for argv in [
            vec!["lua"],
            vec!["lua", "sign", "x.lua"],
            vec!["ed25519"],
            vec!["help", "lua"],
            vec!["help", "lua", "sign"],
            vec!["help", "ed25519"],
        ] {
            let args = argv.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(disabled_command_exit(&args), Some(2), "{argv:?}");
        }
        for argv in [vec!["run"], vec!["help"], vec!["help", "base64"], vec![]] {
            let args = argv.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(disabled_command_exit(&args), None, "{argv:?}");
        }
    }
}
