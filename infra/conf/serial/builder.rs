use super::loader::decode_config_by_format;
use crate::common::errors::{Error, Result};
use crate::infra::conf::Config;
use serde_json::Value;

pub fn build_json_config(raw_json: &str) -> Result<Value> {
    serde_json::from_str(raw_json).map_err(|e| Error::Config(e.to_string()))
}

/// Port of `(*conf.Config).Override` in Go `infra/conf/xray.go`:
/// scalar sections replace, `env` merges by key, inbounds/outbounds
/// replace by tag or append (outbounds prepend unless the overriding
/// file name contains "tail").
pub fn override_config(target: &mut Config, other: Config, filename: &str) {
    if other.log.is_some() {
        target.log = other.log;
    }
    if other.routing.is_some() {
        target.routing = other.routing;
    }
    if other.dns.is_some() {
        target.dns = other.dns;
    }
    if other.transport.is_some() {
        target.transport = other.transport;
    }
    if let Some(env) = other.env {
        target.env.get_or_insert_with(Default::default).extend(env);
    }
    if other.policy.is_some() {
        target.policy = other.policy;
    }
    if other.api.is_some() {
        target.api = other.api;
    }
    if other.metrics.is_some() {
        target.metrics = other.metrics;
    }
    if other.stats.is_some() {
        target.stats = other.stats;
    }
    if other.reverse.is_some() {
        target.reverse = other.reverse;
    }
    if other.fake_dns.is_some() {
        target.fake_dns = other.fake_dns;
    }
    if other.observatory.is_some() {
        target.observatory = other.observatory;
    }
    if other.burst_observatory.is_some() {
        target.burst_observatory = other.burst_observatory;
    }
    if other.version.is_some() {
        target.version = other.version;
    }
    if other.geodata.is_some() {
        target.geodata = other.geodata;
    }
    for inbound in other.inbounds {
        if let Some(idx) = target
            .inbounds
            .iter()
            .position(|existing| existing.tag == inbound.tag)
        {
            log_merge(filename, "updated inbound", inbound.tag.as_deref());
            target.inbounds[idx] = inbound;
        } else {
            log_merge(filename, "appended inbound", inbound.tag.as_deref());
            target.inbounds.push(inbound);
        }
    }
    let tail = filename.to_lowercase().contains("tail");
    let mut prepends = Vec::new();
    for outbound in other.outbounds {
        if let Some(idx) = target
            .outbounds
            .iter()
            .position(|existing| existing.tag == outbound.tag)
        {
            log_merge(filename, "updated outbound", outbound.tag.as_deref());
            target.outbounds[idx] = outbound;
        } else if tail {
            log_merge(filename, "appended outbound", outbound.tag.as_deref());
            target.outbounds.push(outbound);
        } else {
            log_merge(filename, "prepend outbound", outbound.tag.as_deref());
            prepends.push(outbound);
        }
    }
    if !prepends.is_empty() {
        prepends.extend(std::mem::take(&mut target.outbounds));
        target.outbounds = prepends;
    }
}

pub fn merge_configs(configs: &[Config]) -> Config {
    let mut merged = Config::default();
    for (i, config) in configs.iter().enumerate() {
        if i == 0 {
            merged = config.clone();
        } else {
            override_config(&mut merged, config.clone(), "");
        }
    }
    merged
}

pub fn build_config_from_slices(raw_jsons: &[&str]) -> Result<Config> {
    let mut configs = Vec::new();
    for raw in raw_jsons {
        let conf: Config = serde_json::from_str(raw)
            .map_err(|e| Error::Config(format!("Failed to parse config: {}", e)))?;
        configs.push(conf);
    }
    Ok(merge_configs(&configs))
}

/// One config source for `merge_config_files`, mirroring Go
/// `core.ConfigSource` plus the already-loaded bytes (the loader lives
/// in `main/confloader`, which depends on this crate layer).
pub struct ConfigFileSource {
    pub name: String,
    pub format: String,
    pub data: Vec<u8>,
}

/// Port of `mergeConfigs` in Go `infra/conf/serial/builder.go`.
pub fn merge_config_files(files: &[ConfigFileSource]) -> Result<Config> {
    merge_config_files_logged(files, false)
}

pub fn merge_config_files_logged(files: &[ConfigFileSource], log_reading: bool) -> Result<Config> {
    let mut merged = Config::default();
    for (i, file) in files.iter().enumerate() {
        if log_reading {
            println!(
                "{} [Info] infra/conf/serial: Reading config: &{{Name:{} Format:{}}}",
                log_timestamp(),
                file.name,
                file.format
            );
        }
        let config = decode_config_by_format(&file.format, &file.data).map_err(|err| {
            Error::Message(format!(
                "infra/conf/serial: failed to decode config: &{{Name:{} Format:{}}} > {}",
                file.name, file.format, err
            ))
        })?;
        if i == 0 {
            merged = config;
        } else {
            override_config(&mut merged, config, &file.name);
        }
    }
    Ok(merged)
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

/// Port of `MergeConfigFromFiles`: merge, then marshal the conf.Config
/// to indented JSON ignoring null values (`reflect.MarshalToJson`).
pub fn merge_config_from_files(files: &[ConfigFileSource]) -> Result<String> {
    let config = merge_config_files_logged(files, false)?;
    let mut value = serde_json::to_value(&config)
        .map_err(|_| Error::Message("infra/conf/serial: marshal to json failed.".into()))?;
    // Go LogConfig marshals `logLevel`/`dnsLog`; the Rust conf struct
    // keeps the input spelling `loglevel`.
    if let Some(log) = value.get_mut("log").and_then(Value::as_object_mut) {
        if let Some(level) = log.remove("loglevel") {
            log.insert("logLevel".into(), level);
        }
        log.entry("dnsLog".to_string())
            .or_insert(Value::Bool(false));
    }
    let value = strip_nulls(value);
    let bytes = crate::common::reflect::marshal::json_marshal_without_escape(&value)
        .map_err(|_| Error::Message("infra/conf/serial: marshal to json failed.".into()))?;
    String::from_utf8(bytes)
        .map_err(|_| Error::Message("infra/conf/serial: marshal to json failed.".into()))
}

pub fn log_timestamp() -> String {
    crate::common::log::log_timestamp()
}

/// Go infra/conf Override merge lines: `[fn] updated inbound with tag: x`.
fn log_merge(filename: &str, action: &str, tag: Option<&str>) {
    crate::common::errors::do_log_package(
        crate::common::log::Severity::Info,
        "infra/conf",
        None,
        &format_args!(
            "[{filename}] {action} with tag: {}",
            tag.unwrap_or_default()
        ),
    );
}
