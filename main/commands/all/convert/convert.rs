use super::json::{JSON_HELP, cmd_convert_json, execute_convert_json};
use super::protobuf::{PB_HELP, cmd_convert_pb, execute_convert_pb};
use crate::main::commands::base::command::Command;
use std::ffi::OsString;
use std::io::Write;

pub const CONVERT_COMMAND_NAME: &str = "convert";

pub const CONVERT_HELP: &str = "xray convert provides tools to convert config.\n\nUsage:\n\n\txray convert <command> [arguments]\n\nThe commands are:\n\n\tpb           Convert multiple json configs to protobuf\n\tjson         Convert typedMessage to json\n\nUse \"xray help convert <command>\" for more information about a command.\n";

pub fn cmd_convert() -> Command {
    Command::new("convert", "xray convert", "Convert configs")
        .with_long("xray convert provides tools to convert config.")
        .with_subcommands(vec![cmd_convert_pb(), cmd_convert_json()])
}

fn help(
    args: &[OsString],
    output: &mut dyn Write,
) -> std::result::Result<(), super::json::Failure> {
    let text = match args.first().map(|arg| arg.to_string_lossy().into_owned()) {
        None => CONVERT_HELP,
        Some(topic) if topic == "pb" && args.len() == 1 => PB_HELP,
        Some(topic) if topic == "json" && args.len() == 1 => JSON_HELP,
        Some(_) => {
            let known = match args.first().map(|arg| arg.to_string_lossy().into_owned()) {
                Some(topic) if topic == "pb" => "convert pb",
                Some(topic) if topic == "json" => "convert json",
                _ => "convert",
            };
            let topic = args
                .iter()
                .map(|value| value.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(super::json::Failure {
                code: 2,
                message: format!(
                    "xray help convert {topic}: unknown help topic. Run 'xray help {known}'.\n"
                ),
            });
        }
    };
    output
        .write_all(text.as_bytes())
        .map_err(|err| super::json::fatal(format!("writing output: {err}")))
}

fn execute(
    args: &[OsString],
    output: &mut dyn Write,
) -> std::result::Result<(), super::json::Failure> {
    let Some(operation) = args.first() else {
        return Err(super::json::Failure {
            code: 2,
            message: CONVERT_HELP.into(),
        });
    };
    if operation == "help" {
        return help(&args[1..], output);
    }
    if operation == "pb" {
        return execute_convert_pb(&args[1..], output);
    }
    if operation == "json" {
        return execute_convert_json(&args[1..], output);
    }
    Err(super::json::Failure {
        code: 2,
        message: format!(
            "xray convert {}: unknown command\nRun 'xray help convert' for usage.\n",
            operation.to_string_lossy()
        ),
    })
}

/// Stdio dispatch in the style of the base64/api commands.
pub fn dispatch_stdio(args: &[OsString]) -> Option<i32> {
    let is_help = args.first().is_some_and(|arg| arg == "help")
        && args.get(1).is_some_and(|arg| arg == "convert");
    if !is_help && !args.first().is_some_and(|arg| arg == "convert") {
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
            .map_err(|err| super::json::fatal(format!("writing output: {err}")))
    });
    Some(match result {
        Ok(()) => 0,
        Err(failure) => {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(failure.message.as_bytes());
            if !failure.message.ends_with('\n') {
                let _ = stderr.write_all(b"\n");
            }
            failure.code
        }
    })
}
