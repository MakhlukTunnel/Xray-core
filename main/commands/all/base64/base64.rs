use crate::main::commands::base::Command;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};

const GROUP_HELP: &str = "xray base64 provides tools to encode and decode arbitrary bytes.\n\nUsage:\n\n\txray base64 <command> [arguments]\n\nThe commands are:\n\n\tencode       Encode as Base64\n\tdecode       Decode Base64\n\nUse \"xray help base64 <command>\" for more information about a command.\n";
const ENCODE_USAGE: &str = "xray base64 encode [-gzip] <input-file | - | stdin:>";
const DECODE_USAGE: &str = "xray base64 decode [-gzip] <value | - | stdin:> [output-file]";
const ENCODE_LONG: &str = "Encode input-file as Base64 with the base64: prefix.\nPass \"-\" or \"stdin:\" to read stdin.\nUse -gzip to compress and output base64+gzip:.\n\nExamples:\n\n\txray base64 encode input.bin\n\txray base64 encode -gzip input.bin\n";
const DECODE_LONG: &str = "Decode a Base64 value, or pass \"-\" or \"stdin:\" to read stdin.\nWrite to output-file, or stdout if omitted.\nAccepts base64:, base64+gzip:, or no prefix; gzip is enabled by base64+gzip: or -gzip.\n\nExamples:\n\n\txray base64 decode eA== out.bin\n\txray base64 decode -gzip H4sIAAAAAAAC/6sAAIMW3IwBAAAA out.bin\n";

pub(super) struct Failure {
    pub code: i32,
    pub message: String,
}

impl Failure {
    pub(super) fn fatal(message: String) -> Self {
        Self { code: 1, message }
    }
    fn usage(operation: &str, prefix: &str) -> Self {
        let usage = if operation == "encode" {
            ENCODE_USAGE
        } else {
            DECODE_USAGE
        };
        Self {
            code: 2,
            message: format!(
                "{prefix}usage: {usage}\nRun 'xray help base64 {operation}' for details.\n"
            ),
        }
    }
}

pub(super) fn read_stdin(input: &mut dyn Read) -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    input
        .read_to_end(&mut data)
        .map_err(|error| Failure::fatal(format!("failed to read input: {error}")))?;
    Ok(data)
}

pub(super) fn file_error(operation: &str, path: &OsStr, error: &std::io::Error) -> String {
    let message = match error.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::IsADirectory => "is a directory".into(),
        std::io::ErrorKind::NotADirectory => "not a directory".into(),
        _ => error.to_string(),
    };
    format!("{operation} {}: {message}", path.to_string_lossy())
}

fn flags<'a>(operation: &str, mut args: &'a [OsString]) -> Result<(bool, &'a [OsString]), Failure> {
    let mut gzip = false;
    while let Some(arg) = args.first() {
        let arg = arg.to_string_lossy();
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        args = &args[1..];
        if arg == "--" {
            break;
        }
        let name = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if name.is_empty() || name.starts_with(['-', '=']) {
            return Err(Failure::usage(
                operation,
                &format!("bad flag syntax: {arg}\n"),
            ));
        }
        let (name, value) = name
            .split_once('=')
            .map_or((name, None), |(key, value)| (key, Some(value)));
        if name == "h" || name == "help" {
            return Err(Failure::usage(operation, ""));
        }
        if name != "gzip" {
            return Err(Failure::usage(
                operation,
                &format!("flag provided but not defined: -{name}\n"),
            ));
        }
        gzip = match value {
            None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
            Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
            Some(value) => {
                return Err(Failure::usage(
                    operation,
                    &format!("invalid boolean value {value:?} for -gzip: parse error\n"),
                ));
            }
        };
    }
    Ok((gzip, args))
}

fn help(args: &[OsString], output: &mut dyn Write) -> Result<(), Failure> {
    let mut known = "base64".to_string();
    if let Some(operation) = args.first() {
        if operation == "encode" || operation == "decode" {
            known.push(' ');
            known.push_str(&operation.to_string_lossy());
            if args.len() == 1 {
                let (usage, long) = if operation == "encode" {
                    (ENCODE_USAGE, ENCODE_LONG)
                } else {
                    (DECODE_USAGE, DECODE_LONG)
                };
                return write!(output, "usage: {usage}\n\n{long}")
                    .map_err(|error| Failure::fatal(format!("writing output: {error}")));
            }
        }
        let topic = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(Failure {
            code: 2,
            message: format!(
                "xray help base64 {topic}: unknown help topic. Run 'xray help {known}'.\n"
            ),
        });
    }
    output
        .write_all(GROUP_HELP.as_bytes())
        .map_err(|error| Failure::fatal(format!("writing output: {error}")))
}

fn execute(args: &[OsString], input: &mut dyn Read, output: &mut dyn Write) -> Result<(), Failure> {
    let Some(operation) = args.first() else {
        return Err(Failure {
            code: 2,
            message: GROUP_HELP.into(),
        });
    };
    if operation == "help" {
        return help(&args[1..], output);
    }
    if operation != "encode" && operation != "decode" {
        return Err(Failure {
            code: 2,
            message: format!(
                "xray base64 {}: unknown command\nRun 'xray help base64' for usage.\n",
                operation.to_string_lossy()
            ),
        });
    }
    let operation = operation.to_str().unwrap();
    let (gzip, args) = flags(operation, &args[1..])?;
    if (operation == "encode" && args.len() != 1)
        || (operation == "decode" && (args.is_empty() || args.len() > 2))
    {
        return Err(Failure::usage(operation, ""));
    }
    if operation == "encode" {
        super::encode::execute(args, gzip, input, output)
    } else {
        super::decode::execute(args, gzip, input, output)
    }
}

/// Return None for another command; this route writes bytes without UTF-8 conversion.
pub fn dispatch_stdio(args: &[OsString]) -> Option<i32> {
    let is_help = args.first().is_some_and(|arg| arg == "help")
        && args.get(1).is_some_and(|arg| arg == "base64");
    if !is_help && !args.first().is_some_and(|arg| arg == "base64") {
        return None;
    }
    let mut output = std::io::stdout().lock();
    let result = if is_help {
        help(&args[2..], &mut output)
    } else {
        execute(&args[1..], &mut std::io::stdin().lock(), &mut output)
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

pub fn cmd_base64() -> Command {
    let command =
        |name: &'static str, usage: &'static str, short: &'static str, long: &'static str| {
            Command::new(name, usage, short)
                .with_long(long)
                .with_run(move |args| {
                    let args = std::iter::once(OsString::from(name))
                        .chain(args.iter().map(|arg| OsString::from(*arg)))
                        .collect::<Vec<_>>();
                    execute(
                        &args,
                        &mut std::io::stdin().lock(),
                        &mut std::io::stdout().lock(),
                    )
                    .map_err(|error| crate::common::errors::Error::Message(error.message))?;
                    Ok(String::new())
                })
        };
    Command::new("base64", "xray base64", "Encode and decode Base64")
        .with_long("xray base64 provides tools to encode and decode arbitrary bytes.")
        .with_subcommands(vec![
            command("encode", ENCODE_USAGE, "Encode as Base64", ENCODE_LONG),
            command("decode", DECODE_USAGE, "Decode Base64", DECODE_LONG),
        ])
}
