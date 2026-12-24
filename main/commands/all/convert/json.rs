use crate::common::base64::{Engine as _, engine::general_purpose::STANDARD};
use crate::common::errors::{Error, Result};
use crate::main::commands::base::command::Command;
use prost::Message;
use serde_json::{Map, Value};
use std::ffi::OsString;
use std::io::Write;

pub const JSON_USAGE: &str = "usage: xray convert json [-type] [stdin:] [typedMessage file] \nRun 'xray help convert json' for details.\n";

pub const JSON_HELP: &str = "usage: xray convert json [-type] [stdin:] [typedMessage file] \n\nConvert ONE typedMessage to json.\n\nWhere typedMessage file need to be in the following format:\n\n{\n  \"type\": \"xray.proxy.shadowsocks.Account\",\n  \"value\": \"CgMxMTEQBg==\"\n}\n\nArguments:\n\n\t-t, -type\n\t\tInject type infomation.\n\nExamples:\n\n    xray convert json user.tmsg\n";

pub fn format_json(raw: &str) -> Result<String> {
    let v: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| Error::Config(format!("Invalid JSON: {}", e)))?;
    serde_json::to_string_pretty(&v).map_err(|e| Error::Config(format!("Format JSON error: {}", e)))
}

fn strip_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter_map(|(key, value)| {
                    let value = strip_nulls(value);
                    match &value {
                        Value::Null => None,
                        Value::Array(items) if items.is_empty() => None,
                        Value::String(s) if s.is_empty() => None,
                        _ => Some((key, value)),
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(strip_nulls).collect()),
        other => other,
    }
}

fn decode_to_value<T>(value: &[u8]) -> Option<Value>
where
    T: Message + Default + serde::Serialize,
{
    let message = T::decode(value).ok()?;
    serde_json::to_value(message).ok()
}

/// Decode a TypedMessage instance to its JSON object form, mirroring
/// Go `reflect.MarshalToJson` over the registered proto types.
/// Unknown types return None (Go: marshal failure).
pub fn typed_message_to_json(type_name: &str, value: &[u8]) -> Option<Value> {
    let object = match type_name {
        "xray.app.dispatcher.Config" => {
            if value.is_empty() {
                Value::Object(Map::new())
            } else {
                return None;
            }
        }
        "xray.app.log.Config" => decode_log_config(value)?,
        "xray.app.proxyman.InboundConfig" | "xray.app.proxyman.OutboundConfig" => {
            if value.is_empty() {
                Value::Object(Map::new())
            } else {
                return None;
            }
        }
        "xray.app.stats.Config" => decode_to_value::<crate::app::stats::config_pb::Config>(value)?,
        "xray.app.observatory.Config" => {
            decode_to_value::<crate::app::observatory::config_pb::Config>(value)?
        }
        "xray.app.metrics.Config" => decode_to_value::<crate::app::metrics::config::Config>(value)?,
        "xray.app.geodata.Config" => {
            decode_to_value::<crate::app::geodata::config_pb::Config>(value)?
        }
        "xray.proxy.shadowsocks.Account" => {
            let account = crate::proxy::shadowsocks::config_pb::Account::decode(value).ok()?;
            let cipher = match account.cipher_type {
                0 => "UNKNOWN",
                5 => "AES_128_GCM",
                6 => "AES_256_GCM",
                7 => "CHACHA20_POLY1305",
                8 => "XCHACHA20_POLY1305",
                _ => return None,
            };
            let mut map = Map::new();
            if account.cipher_type != 0 {
                map.insert("cipherType".into(), Value::String(cipher.into()));
            }
            if account.iv_check {
                map.insert("ivCheck".into(), Value::Bool(true));
            }
            if !account.password.is_empty() {
                map.insert("password".into(), Value::String(account.password));
            }
            Value::Object(map)
        }
        _ => return None,
    };
    Some(strip_nulls(object))
}

fn decode_log_config(value: &[u8]) -> Option<Value> {
    // xray.app.log.Config fields: 1 errorLogType, 2 errorLogLevel,
    // 3 errorLogPath, 4 accessLogType, 5 accessLogPath,
    // 6 enableDnsLog, 7 maskAddress.
    let mut map = Map::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (tag, consumed) = read_varint(rest)?;
        rest = &rest[consumed..];
        let field = tag >> 3;
        match tag & 7 {
            0 => {
                let (number, consumed) = read_varint(rest)?;
                rest = &rest[consumed..];
                let (name, text) = match field {
                    1 => (
                        "errorLogType",
                        match number {
                            0 => "None",
                            1 => "Console",
                            2 => "File",
                            3 => "Event",
                            _ => return None,
                        },
                    ),
                    2 => (
                        "errorLogLevel",
                        match number {
                            0 => "Unknown",
                            1 => "Error",
                            2 => "Warning",
                            3 => "Info",
                            4 => "Debug",
                            _ => return None,
                        },
                    ),
                    4 => (
                        "accessLogType",
                        match number {
                            0 => "None",
                            1 => "Console",
                            2 => "File",
                            3 => "Event",
                            _ => return None,
                        },
                    ),
                    6 => {
                        if number != 0 {
                            map.insert("enableDnsLog".into(), Value::Bool(true));
                        }
                        continue;
                    }
                    _ => continue,
                };
                map.insert(name.into(), Value::String(text.into()));
            }
            2 => {
                let (len, consumed) = read_varint(rest)?;
                rest = &rest[consumed..];
                let len = usize::try_from(len).ok()?;
                if rest.len() < len {
                    return None;
                }
                let text = std::str::from_utf8(&rest[..len]).ok()?.to_string();
                rest = &rest[len..];
                let name = match field {
                    3 => "errorLogPath",
                    5 => "accessLogPath",
                    7 => "maskAddress",
                    _ => continue,
                };
                if !text.is_empty() {
                    map.insert(name.into(), Value::String(text));
                }
            }
            _ => return None,
        }
    }
    Some(Value::Object(map))
}

fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in data.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

pub struct Failure {
    pub code: i32,
    pub message: String,
}

pub fn fatal(message: String) -> Failure {
    Failure {
        code: 1,
        message: format!("{message}\n"),
    }
}

/// Go flag parsing shared by convert subcommands: bool/string flags,
/// stop at first non-flag. Returns (flags, positional args).
pub fn parse_flags(
    args: &[OsString],
    bool_flags: &[&str],
    string_flags: &[&str],
    usage: &str,
) -> std::result::Result<(Vec<(String, Option<String>)>, Vec<String>), Failure> {
    let mut flags = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let body = arg.trim_start_matches('-');
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            return Err(Failure {
                code: 2,
                message: format!("bad flag syntax: {arg}\n{usage}"),
            });
        }
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name.to_string(), Some(value.to_string())),
            None => (body.to_string(), None),
        };
        if bool_flags.contains(&name.as_str()) {
            if let Some(value) = &inline {
                match value.as_str() {
                    "1" | "t" | "T" | "true" | "TRUE" | "True" => {
                        flags.push((name, Some("true".into())))
                    }
                    "0" | "f" | "F" | "false" | "FALSE" | "False" => {
                        flags.push((name, Some("false".into())))
                    }
                    _ => {
                        return Err(Failure {
                            code: 2,
                            message: format!(
                                "invalid boolean value \"{value}\" for -{name}: parse error\n{usage}"
                            ),
                        });
                    }
                }
            } else {
                flags.push((name, Some("true".into())));
            }
        } else if string_flags.contains(&name.as_str()) {
            let value = match inline {
                Some(value) => value,
                None => {
                    if i + 1 >= args.len() {
                        return Err(Failure {
                            code: 2,
                            message: format!("flag needs an argument: -{name}\n{usage}"),
                        });
                    }
                    i += 1;
                    args[i].to_string_lossy().into_owned()
                }
            };
            flags.push((name, Some(value)));
        } else if name == "h" || name == "help" {
            return Err(Failure {
                code: 2,
                message: usage.to_string(),
            });
        } else {
            return Err(Failure {
                code: 2,
                message: format!("flag provided but not defined: -{name}\n{usage}"),
            });
        }
        i += 1;
    }
    let positional = args[i..]
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    Ok((flags, positional))
}

pub fn execute_convert_json(
    args: &[OsString],
    output: &mut dyn Write,
) -> std::result::Result<(), Failure> {
    crate::main::commands::base::set_command_name("convert json");
    crate::main::confloader::external::init_external_loader();
    let (flags, positional) = parse_flags(args, &["t", "type"], &[], JSON_USAGE)?;
    let inject_type = flags
        .iter()
        .any(|(name, value)| (name == "t" || name == "type") && value.as_deref() == Some("true"));
    let Some(input) = positional.first() else {
        return Err(fatal("empty input list".into()));
    };
    let data = crate::main::confloader::external::config_loader(input)
        .map_err(|err| fatal(format!("failed to load config: {err}")))?;
    let parsed: Value = serde_json::from_slice(&data).map_err(|err| {
        fatal(format!(
            "failed to unmarshal config: {}",
            crate::infra::conf::serial::loader::go_json_error_message(&data, &err)
        ))
    })?;
    let type_name = parsed
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let value = match parsed.get("value") {
        Some(Value::String(encoded)) => STANDARD
            .decode(encoded)
            .map_err(|err| fatal(format!("failed to unmarshal config: {err}")))?,
        _ => Vec::new(),
    };
    let Some(mut object) = typed_message_to_json(&type_name, &value) else {
        return Err(fatal("marshal TypedMessage to json failed".into()));
    };
    if inject_type && let Value::Object(map) = &mut object {
        map.insert("_TypedMessage_".into(), Value::String(type_name));
    }
    let bytes = crate::common::reflect::marshal::json_marshal_without_escape(&object)
        .map_err(|_| fatal("marshal TypedMessage to json failed".into()))?;
    output
        .write_all(&bytes)
        .and_then(|()| output.write_all(b"\n"))
        .map_err(|err| fatal(format!("writing output: {err}")))
}

pub fn cmd_convert_json() -> Command {
    Command::new(
        "json",
        "xray convert json [-type] [stdin:] [typedMessage file] ",
        "Convert typedMessage to json",
    )
    .with_long(JSON_HELP)
    .with_run(|args| {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut output = Vec::new();
        execute_convert_json(&args, &mut output)
            .map_err(|failure| Error::Message(failure.message))?;
        Ok(String::from_utf8_lossy(&output).into_owned())
    })
}
