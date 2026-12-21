use super::shared::load_arg;
use super::{
    client::Client,
    json::{self, schema},
};
use crate::app::proxyman::command::command_pb as handler;
use prost::Message;
use serde_json::Value;
use std::{collections::HashMap, ffi::OsString, io::Write};

pub(super) struct Failure {
    code: i32,
    message: String,
}
impl Failure {
    pub(super) fn fatal(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }
    pub(super) fn with_decode_source(mut self, source: &str) -> Self {
        if self.message.starts_with("infra/conf/serial:") {
            self.message = format!("failed to decode {source}: {}", self.message);
        }
        self
    }
    fn usage(name: &str, prefix: &str) -> Self {
        let command = metadata(name).unwrap();
        Self {
            code: 2,
            message: format!(
                "{prefix}usage: {}\nRun 'xray help api {name}' for details.\n",
                command["usage"].as_str().unwrap()
            ),
        }
    }
}

pub(super) fn metadata(name: &str) -> Option<&'static Value> {
    schema()["commands"]
        .as_object()
        .unwrap()
        .values()
        .find(|value| value["name"] == name)
}

fn group_help() -> String {
    let order = [
        "restartlogger",
        "stats",
        "statsquery",
        "statssys",
        "bi",
        "bo",
        "adi",
        "ado",
        "rmi",
        "rmo",
        "lsi",
        "lso",
        "adu",
        "rmu",
        "inbounduser",
        "inboundusercount",
        "adrules",
        "rmrules",
        "lsrules",
        "sib",
        "statsonline",
        "statsonlineiplist",
        "statsgetallonlineusers",
    ];
    let mut text="xray api provides tools to manipulate Xray via its API.\n\nUsage:\n\n\txray api <command> [arguments]\n\nThe commands are:\n".to_owned();
    for name in order {
        text.push_str(&format!(
            "\n\t{name:22} {}",
            metadata(name).unwrap()["short"].as_str().unwrap()
        ));
    }
    text.push_str("\n\nUse \"xray help api <command>\" for more information about a command.\n");
    text
}

fn help(args: &[String]) -> Result<String, Failure> {
    if args.is_empty() {
        return Ok(group_help());
    }
    if args.len() == 1
        && let Some(command) = metadata(&args[0])
    {
        return Ok(format!(
            "usage: {}\n\n{}\n",
            command["usage"].as_str().unwrap(),
            command["long"].as_str().unwrap()
        ));
    }
    let known = if metadata(&args[0]).is_some() {
        format!("api {}", args[0])
    } else {
        "api".into()
    };
    Err(Failure {
        code: 2,
        message: format!(
            "xray help api {}: unknown help topic. Run 'xray help {known}'.\n",
            args.join(" ")
        ),
    })
}

pub(super) struct Options {
    values: HashMap<String, String>,
    pub(super) server: String,
    pub(super) seconds: i64,
    pub(super) rest: Vec<String>,
}
impl Options {
    pub(super) fn get(&self, name: &str) -> &str {
        self.values.get(name).map(String::as_str).unwrap_or("")
    }
    pub(super) fn boolean(&self, name: &str) -> bool {
        self.get(name) == "true"
    }
}

fn flags(name: &str, args: &[String]) -> Result<Options, Failure> {
    let mut types: HashMap<&str, bool> = [
        ("s", false),
        ("server", false),
        ("t", false),
        ("timeout", false),
        ("json", true),
    ]
    .into();
    for (key, boolean) in match name {
        "adrules" => vec![("append", true)],
        "sib" => vec![
            ("inbound", false),
            ("outbound", false),
            ("ruletag", false),
            ("reset", true),
        ],
        "lsi" => vec![("isOnlyTags", false)],
        "bo" => vec![
            ("b", false),
            ("balancer", false),
            ("r", true),
            ("remove", true),
        ],
        "inbounduser" => vec![("tag", false), ("email", false)],
        "inboundusercount" | "rmu" => vec![("tag", false)],
        "stats" => vec![("name", false), ("reset", true)],
        "statsquery" => vec![("pattern", false), ("reset", true)],
        "statsonline" => vec![("email", false)],
        "statsonlineiplist" => vec![
            ("email", false),
            ("all", true),
            ("include-traffic", true),
            ("reset", true),
        ],
        _ => vec![],
    } {
        types.insert(key, boolean);
    }
    let mut options = Options {
        values: HashMap::new(),
        server: "127.0.0.1:8080".into(),
        seconds: 3,
        rest: Vec::new(),
    };
    if name == "sib" {
        options
            .values
            .insert("ruletag".into(), "sourceIpBlock".into());
    }
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        index += 1;
        if arg == "--" {
            break;
        }
        let key = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if key.is_empty() || key.starts_with(['-', '=']) {
            return Err(Failure::usage(name, &format!("bad flag syntax: {arg}\n")));
        }
        let (key, value) = key
            .split_once('=')
            .map_or((key, None), |(key, value)| (key, Some(value)));
        if key == "h" || key == "help" {
            return Err(Failure::usage(name, ""));
        }
        let boolean = *types.get(key).ok_or_else(|| {
            Failure::usage(name, &format!("flag provided but not defined: -{key}\n"))
        })?;
        let value = if boolean {
            match value {
                None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => "true".into(),
                Some("0" | "f" | "F" | "false" | "FALSE" | "False") => "false".into(),
                Some(value) => {
                    return Err(Failure::usage(
                        name,
                        &format!("invalid boolean value {value:?} for -{key}: parse error\n"),
                    ));
                }
            }
        } else if let Some(value) = value {
            value.to_owned()
        } else {
            let value = args.get(index).ok_or_else(|| {
                Failure::usage(name, &format!("flag needs an argument: -{key}\n"))
            })?;
            index += 1;
            value.clone()
        };
        match key {
            "s" | "server" => options.server = value,
            "t" | "timeout" => {
                // Go flag.Int uses strconv.ParseInt(base=0, bitSize=64).
                options.seconds = parse_integer(&value).ok_or_else(|| {
                    Failure::usage(
                        name,
                        &format!("invalid value {value:?} for flag -{key}: parse error\n"),
                    )
                })?;
            }
            _ => {
                let key = if name == "bo" {
                    match key {
                        "b" => "balancer",
                        "r" => "remove",
                        _ => key,
                    }
                } else {
                    key
                };
                options.values.insert(key.to_owned(), value);
            }
        }
    }
    options.rest = args[index..].to_vec();
    Ok(options)
}

fn parse_integer(value: &str) -> Option<i64> {
    let (negative, value) = value
        .strip_prefix('-')
        .map_or((false, value), |value| (true, value));
    let value = value.strip_prefix('+').unwrap_or(value);
    let (radix, digits) = if let Some(v) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (16, v)
    } else if let Some(v) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        (2, v)
    } else if let Some(v) = value
        .strip_prefix("0o")
        .or_else(|| value.strip_prefix("0O"))
    {
        (8, v)
    } else if value.starts_with('0') && value.len() > 1 {
        (8, &value[1..])
    } else {
        (10, value)
    };
    if digits.is_empty() || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let value = u64::from_str_radix(&digits.replace('_', ""), radix).ok()?;
    if negative {
        if value == 1 << 63 {
            Some(i64::MIN)
        } else {
            Some(-i64::try_from(value).ok()?)
        }
    } else {
        i64::try_from(value).ok()
    }
}

fn put_varint(output: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        output.push(value as u8 | 128);
        value >>= 7;
    }
    output.push(value as u8);
}
pub(super) fn string(field: u64, value: &str) -> Vec<u8> {
    if value.is_empty() {
        return vec![];
    }
    let mut data = Vec::new();
    put_varint(&mut data, field << 3 | 2);
    put_varint(&mut data, value.len() as u64);
    data.extend_from_slice(value.as_bytes());
    data
}
fn boolean(field: u64, value: bool) -> Vec<u8> {
    if value {
        let mut data = Vec::new();
        put_varint(&mut data, field << 3);
        data.push(1);
        data
    } else {
        vec![]
    }
}

async fn execute(args: &[String], stream_output: bool) -> Result<String, Failure> {
    let Some(name) = args.first() else {
        return Err(Failure {
            code: 2,
            message: group_help(),
        });
    };
    if name == "help" {
        return help(&args[1..]);
    }
    if metadata(name).is_none() {
        return Err(Failure {
            code: 2,
            message: format!("xray api {name}: unknown command\nRun 'xray help api' for usage.\n"),
        });
    }
    let options = flags(name, &args[1..])?;
    let handler_service = "xray.app.proxyman.command.HandlerService";
    let stats_service = "xray.app.stats.command.StatsService";
    let (service, method, response, error_prefix, request) = match name.as_str() {
        "lsi" => (
            handler_service,
            "ListInbounds",
            "xray.app.proxyman.command.ListInboundsResponse",
            "failed to list inbounds",
            handler::ListInboundsRequest {
                is_only_tags: options.get("isOnlyTags") == "true",
            }
            .encode_to_vec(),
        ),
        "lso" => (
            handler_service,
            "ListOutbounds",
            "xray.app.proxyman.command.ListOutboundsResponse",
            "failed to list outbounds",
            vec![],
        ),
        "inbounduser" | "inboundusercount" => (
            handler_service,
            if name == "inbounduser" {
                "GetInboundUsers"
            } else {
                "GetInboundUsersCount"
            },
            if name == "inbounduser" {
                "xray.app.proxyman.command.GetInboundUserResponse"
            } else {
                "xray.app.proxyman.command.GetInboundUsersCountResponse"
            },
            if name == "inbounduser" {
                "failed to get inbound user"
            } else {
                "failed to get inbound user count"
            },
            handler::GetInboundUserRequest {
                tag: options.get("tag").into(),
                email: options.get("email").into(),
            }
            .encode_to_vec(),
        ),
        "stats" | "statsonline" => (
            stats_service,
            if name == "stats" {
                "GetStats"
            } else {
                "GetStatsOnline"
            },
            "xray.app.stats.command.GetStatsResponse",
            "failed to get stats",
            [
                string(
                    1,
                    &if name == "stats" {
                        options.get("name").into()
                    } else {
                        format!("user>>>{}>>>online", options.get("email"))
                    },
                ),
                boolean(2, options.boolean("reset")),
            ]
            .concat(),
        ),
        "statsquery" => (
            stats_service,
            "QueryStats",
            "xray.app.stats.command.QueryStatsResponse",
            "failed to query stats",
            [
                string(1, options.get("pattern")),
                boolean(2, options.boolean("reset")),
            ]
            .concat(),
        ),
        "statssys" => (
            stats_service,
            "GetSysStats",
            "xray.app.stats.command.SysStatsResponse",
            "failed to get sys stats",
            vec![],
        ),
        "statsgetallonlineusers" => (
            stats_service,
            "GetAllOnlineUsers",
            "xray.app.stats.command.GetAllOnlineUsersResponse",
            "failed to get stats",
            vec![],
        ),
        "statsonlineiplist" => {
            if options.boolean("all") && !options.get("email").is_empty() {
                return Err(Failure::fatal("-all and -email are mutually exclusive"));
            }
            if !options.boolean("all") && options.get("email").is_empty() {
                return Err(Failure::fatal("either -all or -email must be specified"));
            }
            if options.boolean("all") {
                (
                    stats_service,
                    "GetUsersStats",
                    "xray.app.stats.command.GetUsersStatsResponse",
                    "failed to get stats",
                    [
                        boolean(1, options.boolean("include-traffic")),
                        boolean(2, options.boolean("reset")),
                    ]
                    .concat(),
                )
            } else {
                (
                    stats_service,
                    "GetStatsOnlineIpList",
                    "xray.app.stats.command.GetStatsOnlineIpListResponse",
                    "failed to get stats",
                    string(1, &format!("user>>>{}>>>online", options.get("email"))),
                )
            }
        }
        "restartlogger" => (
            "xray.app.log.command.LoggerService",
            "RestartLogger",
            "xray.app.log.command.RestartLoggerResponse",
            "failed to restart logger",
            vec![],
        ),
        "lsrules" => (
            "xray.app.router.command.RoutingService",
            "ListRule",
            "xray.app.router.command.ListRuleResponse",
            "failed to list rules",
            vec![],
        ),
        "adrules" => return super::rules_add::execute(&options, stream_output).await,
        "sib" => return super::source_ip_block::execute(&options, stream_output).await,
        "rmu" => return remove_users(&options, stream_output).await,
        "adu" => return add_users(&options, stream_output).await,
        "adi" | "ado" => return add_handlers(name, &options, stream_output).await,
        "bi" => return super::balancer_info::execute(&options, stream_output).await,
        "bo" => return super::balancer_override::execute(&options).await,
        "rmi" | "rmo" | "rmrules" => {
            return super::remove::execute(name, &options, stream_output).await;
        }
        _ => {
            return Err(Failure::fatal(format!(
                "API command {name} is not implemented"
            )));
        }
    };
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    let data = client
        .unary(service, method, request)
        .await
        .map_err(|error| Failure::fatal(format!("{error_prefix}: {error}")))?;
    json::format(response, &data)
        .map_err(|error| Failure::fatal(format!("error encode json: {error}")))
}

async fn remove_users(options: &Options, stream: bool) -> Result<String, Failure> {
    if options.get("tag").is_empty() {
        return Err(Failure::fatal("inbound tag not specified"));
    }
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    let mut output = super::shared::Output::new(stream);
    let mut success = 0;
    for email in &options.rest {
        output.write(&format!("remove user: {email}\n"))?;
        let operation = handler::RemoveUserOperation {
            email: email.clone(),
        };
        let request = handler::AlterInboundRequest {
            tag: options.get("tag").into(),
            operation: Some(crate::common::serial::TypedMessage::new(
                "xray.app.proxyman.command.RemoveUserOperation",
                operation.encode_to_vec(),
            )),
        };
        match client
            .unary(
                "xray.app.proxyman.command.HandlerService",
                "AlterInbound",
                request.encode_to_vec(),
            )
            .await
        {
            Ok(_) => success += 1,
            Err(error) => output.write(&format!("{error}\n"))?,
        }
    }
    output.write(&format!("Removed {success} user(s) in total.\n"))?;
    Ok(output.finish())
}

/// Add users extracted from JSON inbound definitions, matching Xray's `adu`
/// command. Only protocols with an existing xray-rs UserManager and canonical
/// protobuf account builder are accepted; unsupported protocols are reported
/// per inbound and do not manufacture a lossy TypedMessage.
async fn add_users(options: &Options, stream: bool) -> Result<String, Failure> {
    let args = if options.rest.is_empty() {
        vec!["stdin:".to_owned()]
    } else {
        options.rest.clone()
    };
    let mut output = super::shared::Output::new(stream);
    let mut success = 0usize;
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    for arg in args {
        let bytes = load_arg(&arg)
            .await
            .map_err(|error| Failure::fatal(format!("failed to load {arg}: {error}")))?;
        let bytes = crate::infra::conf::json::reader::filter_comments(&bytes);
        let config: crate::infra::conf::Config = serde_json::from_slice(&bytes)
            .map_err(|error| Failure::fatal(format!("failed to decode {arg}: {error}")))?;
        for inbound in config.inbounds {
            let tag = inbound.tag.unwrap_or_default();
            if tag.is_empty() {
                continue;
            }
            output.write(&format!("processing inbound: {tag}\n"))?;
            let settings = inbound.settings.unwrap_or_else(|| serde_json::json!({}));
            let users = match inbound.protocol.to_ascii_lowercase().as_str() {
                "trojan" => {
                    let settings: crate::infra::conf::trojan::TrojanServerConfig =
                        serde_json::from_value(settings).map_err(|error| {
                            Failure::fatal(format!("failed to decode {tag}: {error}"))
                        })?;
                    match settings.build() {
                        Ok(settings) => settings.users,
                        Err(error) => {
                            output.write(&format!("failed to build config: {error}\n"))?;
                            continue;
                        }
                    }
                }
                "shadowsocks" => {
                    let settings: crate::infra::conf::shadowsocks::ShadowsocksServerConfig =
                        serde_json::from_value(settings).map_err(|error| {
                            Failure::fatal(format!("failed to decode {tag}: {error}"))
                        })?;
                    match settings.build() {
                        Ok(settings) => settings.users,
                        Err(error) => {
                            output.write(&format!("failed to build config: {error}\n"))?;
                            continue;
                        }
                    }
                }
                "vless" => match super::config_build::vless_users(&settings) {
                    Ok(users) => users,
                    Err(error) => {
                        output.write(&format!("failed to build config: {error}\n"))?;
                        continue;
                    }
                },
                _ => {
                    output.write("unsupported inbound type\n")?;
                    continue;
                }
            };
            for user in users {
                if user.email.is_empty() {
                    continue;
                }
                output.write(&format!("add user: {}\n", user.email))?;
                let operation = handler::AddUserOperation { user: Some(user) };
                let request = handler::AlterInboundRequest {
                    tag: tag.clone(),
                    operation: Some(crate::common::serial::TypedMessage::new(
                        "xray.app.proxyman.command.AddUserOperation",
                        operation.encode_to_vec(),
                    )),
                };
                match client
                    .unary(
                        "xray.app.proxyman.command.HandlerService",
                        "AlterInbound",
                        request.encode_to_vec(),
                    )
                    .await
                {
                    Ok(_) => {
                        output.write("result: ok\n")?;
                        success += 1;
                    }
                    Err(error) => output.write(&format!("{error}\n"))?,
                }
            }
        }
    }
    output.write(&format!("Added {success} user(s) in total.\n"))?;
    Ok(output.finish())
}

async fn add_handlers(name: &str, options: &Options, stream: bool) -> Result<String, Failure> {
    let (inbound, method, response, prefix) = if name == "adi" {
        (
            true,
            "AddInbound",
            "xray.app.proxyman.command.AddInboundResponse",
            "failed to add inbound",
        )
    } else {
        (
            false,
            "AddOutbound",
            "xray.app.proxyman.command.AddOutboundResponse",
            "failed to add outbound",
        )
    };
    let args = if options.rest.is_empty() {
        vec!["stdin:".to_owned()]
    } else {
        options.rest.clone()
    };
    let mut output = super::shared::Output::new(stream);
    if options.rest.is_empty() {
        output.write(if inbound {
            "reading from stdin:\n"
        } else {
            "Reading from STDIN\n"
        })?;
    }
    let mut detours = Vec::<Value>::new();
    for arg in args {
        let bytes = load_arg(&arg)
            .await
            .map_err(|e| Failure::fatal(format!("failed to load {arg}: {e}")))?;
        let bytes = crate::infra::conf::json::reader::filter_comments(&bytes);
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Failure::fatal(format!("failed to decode {arg}: {e}")))?;
        let key = if inbound { "inbounds" } else { "outbounds" };
        let values = value.get(key).and_then(Value::as_array).ok_or_else(|| {
            Failure::fatal(format!(
                "no valid {} found",
                if inbound { "inbound" } else { "outbound" }
            ))
        })?;
        detours.extend(values.iter().cloned());
    }
    if detours.is_empty() {
        return Err(Failure::fatal(format!(
            "no valid {} found",
            if inbound { "inbound" } else { "outbound" }
        )));
    }
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    for value in detours {
        let tag = value.get("tag").and_then(Value::as_str).unwrap_or("");
        output.write(&format!("adding: {tag}\n"))?;
        let (rpc_method, request) = if inbound {
            let config = super::config_build::inbound(value)
                .map_err(|e| Failure::fatal(format!("failed to build conf: {e}")))?;
            (
                method,
                handler::AddInboundRequest {
                    inbound: Some(config),
                }
                .encode_to_vec(),
            )
        } else {
            let config = super::config_build::outbound(value)
                .map_err(|e| Failure::fatal(format!("failed to build conf: {e}")))?;
            (
                method,
                handler::AddOutboundRequest {
                    outbound: Some(config),
                }
                .encode_to_vec(),
            )
        };
        let data = client
            .unary(
                "xray.app.proxyman.command.HandlerService",
                rpc_method,
                request,
            )
            .await
            .map_err(|e| Failure::fatal(format!("{prefix}: {e}")))?;
        output.write(
            &json::format(response, &data)
                .map_err(|e| Failure::fatal(format!("error encode json: {e}")))?,
        )?;
    }
    Ok(output.finish())
}

pub(super) fn command(source: &str) -> crate::main::commands::base::Command {
    let metadata = &schema()["commands"][source];
    let name = metadata["name"].as_str().unwrap().to_owned();
    crate::main::commands::base::Command::new(
        &name,
        metadata["usage"].as_str().unwrap(),
        metadata["short"].as_str().unwrap(),
    )
    .with_long(metadata["long"].as_str().unwrap())
    .with_run(move |args| {
        let args = std::iter::once(name.clone())
            .chain(args.iter().map(|v| v.to_string()))
            .collect::<Vec<_>>();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(execute(&args, false))
        })
        .join()
        .map_err(|_| crate::common::errors::Error::Message("API command panicked".into()))?
        .map_err(|error| crate::common::errors::Error::Message(error.message))
    })
}

pub async fn dispatch_stdio(args: &[OsString]) -> Option<i32> {
    let is_help =
        args.first().is_some_and(|v| v == "help") && args.get(1).is_some_and(|v| v == "api");
    if !is_help && !args.first().is_some_and(|v| v == "api") {
        return None;
    }
    let args = args
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let result = if is_help {
        help(&args[2..])
    } else {
        execute(&args[1..], true).await
    };
    Some(match result {
        Ok(text) => match std::io::stdout().lock().write_all(text.as_bytes()) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("writing output: {error}");
                1
            }
        },
        Err(error) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "{}",
                error.message.trim_end_matches('\n')
            );
            error.code
        }
    })
}
