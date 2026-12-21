use super::format::{
    CONFIG_FORMAT_JSON, CONFIG_FORMAT_PROTOBUF, CONFIG_FORMAT_TOML, CONFIG_FORMAT_YAML,
};
use crate::common::errors::{Error, Result};
use crate::infra::conf::Config;
use prost::Message;
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

pub type ConfigLoader = fn(&[u8]) -> Result<Config>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSource {
    pub name: String,
    pub format: String,
}

impl ConfigSource {
    pub fn new(name: impl Into<String>, format: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            format: format.into(),
        }
    }
}

pub struct ConfigFormat {
    pub name: String,
    pub extensions: Vec<String>,
    pub loader: ConfigLoader,
}

impl ConfigFormat {
    pub fn new(name: impl Into<String>, extensions: Vec<String>, loader: ConfigLoader) -> Self {
        Self {
            name: name.into(),
            extensions,
            loader,
        }
    }
}

static LOADERS_BY_NAME: LazyLock<RwLock<HashMap<String, ConfigLoader>>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    map.insert(
        CONFIG_FORMAT_JSON.to_string(),
        crate::infra::conf::serial::loader::decode_json_config as ConfigLoader,
    );
    map.insert(
        CONFIG_FORMAT_YAML.to_string(),
        crate::infra::conf::serial::loader::decode_yaml_config as ConfigLoader,
    );
    map.insert(
        CONFIG_FORMAT_TOML.to_string(),
        crate::infra::conf::serial::loader::decode_toml_config as ConfigLoader,
    );
    map.insert(
        CONFIG_FORMAT_PROTOBUF.to_string(),
        protobuf_loader as ConfigLoader,
    );
    RwLock::new(map)
});

static LOADERS_BY_EXT: LazyLock<RwLock<HashMap<String, String>>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    map.insert("json".to_string(), CONFIG_FORMAT_JSON.to_string());
    map.insert("jsonc".to_string(), CONFIG_FORMAT_JSON.to_string());
    map.insert("yaml".to_string(), CONFIG_FORMAT_YAML.to_string());
    map.insert("yml".to_string(), CONFIG_FORMAT_YAML.to_string());
    map.insert("toml".to_string(), CONFIG_FORMAT_TOML.to_string());
    map.insert("pb".to_string(), CONFIG_FORMAT_PROTOBUF.to_string());
    map.insert("protobuf".to_string(), CONFIG_FORMAT_PROTOBUF.to_string());
    RwLock::new(map)
});

fn decode_app<M: prost::Message + Default>(app: &crate::common::serial::TypedMessage) -> Result<M> {
    M::decode(app.value.as_slice())
        .map_err(|e| Error::Config(format!("invalid protobuf app {}: {e}", app.r#type)))
}

/// Decode app/log Config (hand-written type, no prost derive):
/// error_log_type=1, error_log_level=2, error_log_path=3,
/// access_log_type=4, access_log_path=5, enable_dns_log=6,
/// mask_address=7. LogType: None=0 Console=1 File=2 Event=3;
/// Severity: Unknown=0 Error=1 Warning=2 Info=3 Debug=4.
fn decode_log_app(value: &[u8]) -> Result<crate::infra::conf::LogConfig> {
    fn varint(data: &[u8], pos: &mut usize) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0;
        loop {
            let byte = *data
                .get(*pos)
                .ok_or_else(|| Error::Config("truncated protobuf log config".into()))?;
            *pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(Error::Config("invalid protobuf log config".into()));
            }
        }
    }
    let (mut error_type, mut level, mut error_path) = (0u64, 0u64, String::new());
    let (mut access_type, mut access_path, mut dns_log, mut mask) =
        (0u64, String::new(), false, String::new());
    let mut pos = 0;
    while pos < value.len() {
        let key = varint(value, &mut pos)?;
        let (field, wire) = (key >> 3, key & 7);
        match wire {
            0 => {
                let v = varint(value, &mut pos)?;
                match field {
                    1 => error_type = v,
                    2 => level = v,
                    4 => access_type = v,
                    6 => dns_log = v != 0,
                    _ => {}
                }
            }
            2 => {
                let len = varint(value, &mut pos)? as usize;
                let bytes = value
                    .get(pos..pos + len)
                    .ok_or_else(|| Error::Config("truncated protobuf log config".into()))?;
                let text = String::from_utf8_lossy(bytes).into_owned();
                pos += len;
                match field {
                    3 => error_path = text,
                    5 => access_path = text,
                    7 => mask = text,
                    _ => {}
                }
            }
            1 => pos += 8,
            5 => pos += 4,
            _ => return Err(Error::Config("invalid protobuf log config".into())),
        }
    }
    // JSON log semantics: absent access/error with a log section
    // means console; "none" disables; a path means file.
    let path = |kind: u64, path: String| match kind {
        0 => Some("none".to_string()),
        2 => Some(path),
        _ => None,
    };
    Ok(crate::infra::conf::LogConfig {
        loglevel: Some(
            match level {
                1 => "error",
                2 => "warning",
                3 => "info",
                4 => "debug",
                _ => "none",
            }
            .to_string(),
        ),
        access: path(access_type, access_path),
        error: path(error_type, error_path),
        dns_log,
        mask_address: (!mask.is_empty()).then_some(mask),
    })
}

fn protobuf_loader(data: &[u8]) -> Result<Config> {
    let proto = decode_protobuf_config(data)?;
    let mut config = Config {
        proto_inbounds: proto.inbound,
        proto_outbounds: proto.outbound,
        ..Default::default()
    };
    for app in &proto.app {
        match app.r#type.as_str() {
            "xray.app.log.Config" => config.log = Some(decode_log_app(&app.value)?),
            // Empty feature configs: presence is the whole meaning.
            "xray.app.dispatcher.Config"
            | "xray.app.proxyman.InboundConfig"
            | "xray.app.proxyman.OutboundConfig" => {}
            "xray.app.router.Config" => {
                config.proto_router = Some(decode_app(app)?);
            }
            "xray.app.dns.Config" => {
                config.proto_dns = Some(decode_app(app)?);
            }
            "xray.app.policy.Config" => {
                config.proto_policy = Some(decode_app(app)?);
            }
            "xray.app.stats.Config" => {
                config.stats = Some(crate::app::stats::Config::default());
            }
            "xray.core.app.observatory.Config" | "xray.app.observatory.Config" => {
                let cfg: crate::app::observatory::config_pb::Config = decode_app(app)?;
                config.observatory = Some(crate::infra::conf::observatory::ObservatoryConfig {
                    subject_selectors: cfg.subject_selector,
                    probe_url: (!cfg.probe_url.is_empty()).then_some(cfg.probe_url),
                    probe_interval: (cfg.probe_interval != 0)
                        .then(|| format!("{}ns", cfg.probe_interval)),
                    enable_concurrency: Some(cfg.enable_concurrency),
                });
            }
            "xray.core.app.observatory.burst.Config" | "xray.app.observatory.burst.Config" => {
                let cfg: crate::app::observatory::burst::config_pb::Config = decode_app(app)?;
                config.burst_observatory =
                    Some(crate::infra::conf::observatory::BurstObservatoryConfig {
                        subject_selectors: cfg.subject_selector,
                        ping_config: cfg.ping_config.map(|ping| {
                            crate::infra::conf::observatory::HealthCheckSettings {
                                destination: (!ping.destination.is_empty())
                                    .then_some(ping.destination),
                                connectivity: (!ping.connectivity.is_empty())
                                    .then_some(ping.connectivity),
                                interval: (ping.interval != 0)
                                    .then(|| serde_json::json!(format!("{}ns", ping.interval))),
                                sampling: (ping.sampling_count != 0)
                                    .then_some(ping.sampling_count as i64),
                                timeout: (ping.timeout != 0)
                                    .then(|| serde_json::json!(format!("{}ns", ping.timeout))),
                                http_method: (!ping.http_method.is_empty())
                                    .then_some(ping.http_method),
                            }
                        }),
                    });
            }
            "xray.app.metrics.Config" => {
                config.proto_metrics = Some(decode_app(app)?);
            }
            "xray.app.geodata.Config" => {
                config.proto_geodata = Some(decode_app(app)?);
            }
            "xray.app.version.Config" => {
                let cfg: crate::app::version::config_pb::Config = decode_app(app)?;
                config.version = Some(serde_json::json!({
                    "coreVersion": cfg.core_version,
                    "minVersion": cfg.min_version,
                    "maxVersion": cfg.max_version,
                }));
            }
            "xray.app.commander.Config" => {
                let cfg: crate::app::commander::config_pb::Config = decode_app(app)?;
                let services = cfg
                    .service
                    .iter()
                    .filter_map(|service| {
                        Some(
                            match service.r#type.as_str() {
                                "xray.app.proxyman.command.Config" => "HandlerService",
                                "xray.app.router.command.Config" => "RoutingService",
                                "xray.app.stats.command.Config" => "StatsService",
                                "xray.core.app.observatory.command.Config"
                                | "xray.app.observatory.command.Config" => "ObservatoryService",
                                "xray.app.log.command.Config" => "LoggerService",
                                "xray.app.commander.ReflectionConfig" => "ReflectionService",
                                _ => return None,
                            }
                            .to_string(),
                        )
                    })
                    .collect();
                config.api = Some(crate::infra::conf::api::ApiConfig {
                    tag: cfg.tag,
                    listen: cfg.listen,
                    services,
                });
            }
            "xray.app.dns.fakedns.FakeDnsPoolMulti" | "xray.app.fakedns.FakeDnsPoolMulti" => {
                let cfg: crate::app::dns::fakedns::fakedns_pb::FakeDnsPoolMulti = decode_app(app)?;
                config.fake_dns = Some(serde_json::Value::Array(
                    cfg.pools
                        .into_iter()
                        .map(|pool| {
                            serde_json::json!({"ipPool": pool.ip_pool, "poolSize": pool.lru_size})
                        })
                        .collect(),
                ));
            }
            other => {
                return Err(Error::Unsupported(format!("protobuf config app {other}")));
            }
        }
    }
    Ok(config)
}

pub fn register_config_loader(format: ConfigFormat) -> Result<()> {
    let name = format.name.to_lowercase();
    let mut names = LOADERS_BY_NAME
        .write()
        .map_err(|_| Error::Config("Loader lock poisoned".into()))?;
    if names.contains_key(&name) {
        return Err(Error::Config(format!(
            "{} already registered.",
            format.name
        )));
    }
    names.insert(name.clone(), format.loader);
    let mut exts = LOADERS_BY_EXT
        .write()
        .map_err(|_| Error::Config("Loader lock poisoned".into()))?;
    for ext in format.extensions {
        let lext = ext.to_lowercase();
        if let Some(existing) = exts.get(&lext) {
            return Err(Error::Config(format!(
                "{} already registered to {}",
                ext, existing
            )));
        }
        exts.insert(lext, name.clone());
    }
    Ok(())
}

pub fn get_extension(filename: &str) -> String {
    if let Some(idx) = filename.rfind('.') {
        filename[idx + 1..].to_string()
    } else {
        String::new()
    }
}

pub fn get_format_by_extension(ext: &str) -> String {
    match ext.to_lowercase().as_str() {
        "pb" | "protobuf" => "protobuf".to_string(),
        "yaml" | "yml" => "yaml".to_string(),
        "toml" => "toml".to_string(),
        "json" | "jsonc" => "json".to_string(),
        _ => String::new(),
    }
}

pub fn get_format(filename: &str) -> String {
    get_format_by_extension(&get_extension(filename))
}

pub fn load_config(format_name: &str, data: &[u8]) -> Result<Config> {
    let fmt = if format_name == "auto" {
        CONFIG_FORMAT_JSON
    } else {
        format_name
    };
    let guard = LOADERS_BY_NAME
        .read()
        .map_err(|_| Error::Config("Config loader lock poisoned".into()))?;
    let loader = guard
        .get(&fmt.to_lowercase())
        .ok_or_else(|| Error::Config(format!("Unsupported config format: {}", format_name)))?;
    loader(data)
}

/// Decode the wire-compatible Xray core protobuf envelope.
///
/// Conversion into the JSON-oriented `infra::conf::Config` is intentionally
/// separate: protobuf settings contain typed messages and must be dispatched
/// by their registered feature before they can become runtime configuration.
pub fn decode_protobuf_config(data: &[u8]) -> Result<super::config_pb::Config> {
    super::config_pb::Config::decode(data)
        .map_err(|error| Error::Config(format!("Failed to parse protobuf config: {error}")))
}

pub type ConfigFileLoader = fn(&str) -> Result<Vec<u8>>;

fn load_sources(
    files: &[ConfigSource],
    loader: ConfigFileLoader,
) -> Result<Vec<crate::infra::conf::serial::builder::ConfigFileSource>> {
    load_sources_logged(files, loader, true)
}

fn load_sources_logged(
    files: &[ConfigSource],
    loader: ConfigFileLoader,
    log_reading: bool,
) -> Result<Vec<crate::infra::conf::serial::builder::ConfigFileSource>> {
    files
        .iter()
        .map(|file| {
            if log_reading {
                println!(
                    "{} [Info] infra/conf/serial: Reading config: &{{Name:{} Format:{}}}",
                    crate::infra::conf::serial::builder::log_timestamp(),
                    file.name,
                    file.format
                );
            }
            let data = loader(&file.name).map_err(|err| {
                Error::Message(format!(
                    "infra/conf/serial: failed to read config: &{{Name:{} Format:{}}} > {}",
                    file.name, file.format, err
                ))
            })?;
            Ok(crate::infra::conf::serial::builder::ConfigFileSource {
                name: file.name.clone(),
                format: file.format.clone(),
                data,
            })
        })
        .collect()
}

/// Port of Go `core.GetMergedConfig`: only json/yaml/toml sources take
/// part (stdin counts as json), everything else is skipped.
pub fn get_merged_config_files(args: &[String], loader: ConfigFileLoader) -> Result<String> {
    let files: Vec<ConfigSource> = args
        .iter()
        .filter_map(|file| {
            let format = if file == "stdin:" {
                "json".to_string()
            } else {
                get_format(file)
            };
            matches!(format.as_str(), "json" | "yaml" | "toml")
                .then(|| ConfigSource::new(file.clone(), format))
        })
        .collect();
    let sources = load_sources_logged(&files, loader, false)?;
    crate::infra::conf::serial::builder::merge_config_from_files(&sources)
}

pub fn get_merged_config(files: &[ConfigSource]) -> Result<String> {
    let sources = load_sources_logged(files, |name| std::fs::read(name).map_err(Error::Io), false)?;
    crate::infra::conf::serial::builder::merge_config_from_files(&sources)
}

/// Port of Go `core.LoadConfig` for a file list: format resolution,
/// the single-protobuf rule, then merge + decode via infra/conf/serial.
pub fn load_config_files(
    format_name: &str,
    args: &[String],
    loader: ConfigFileLoader,
) -> Result<Config> {
    let mut files = Vec::with_capacity(args.len());
    let mut has_protobuf = false;
    for file in args {
        let format = if format_name == "auto" {
            if file != "stdin:" {
                get_format(file)
            } else {
                "json".to_string()
            }
        } else {
            format_name.to_string()
        };
        if format.is_empty() {
            return Err(Error::Message(format!(
                "core: Failed to get format of {file}"
            )));
        }
        if format == "protobuf" {
            has_protobuf = true;
        }
        files.push(ConfigSource::new(file.clone(), format));
    }
    if has_protobuf {
        if args.len() == 1 {
            let data = loader(&args[0])?;
            return protobuf_loader(&data);
        }
        return Err(Error::Message(
            "core: Only one protobuf config file is allowed".into(),
        ));
    }
    let sources = load_sources(&files, loader)?;
    crate::infra::conf::serial::builder::merge_config_files(&sources)
}

pub use crate::infra::conf::Config as CoreConfig;
