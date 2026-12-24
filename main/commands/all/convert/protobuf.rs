use super::json::{Failure, fatal, parse_flags};
use crate::common::errors::{Error, Result};
use crate::common::serial::TypedMessage;
use crate::core::wire;
use crate::infra::conf::conf::{Config, InboundConfig, OutboundConfig, StreamSettingsConfig};
use crate::main::commands::base::command::Command;
use prost::Message;
use serde_json::{Map, Value};
use std::ffi::OsString;
use std::io::Write;

pub const PROTOBUF_FORMAT: &str = "pb";

pub const PB_USAGE: &str = "usage: xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...\nRun 'xray help convert pb' for details.\n";

pub const PB_HELP: &str = "usage: xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...\n\nConvert multiple configs to ProtoBuf. JSON, YAML and TOML can be used.\n\nArguments:\n\n\t-o file, -outpbfile file\n\t\tWrite the ProtoBuf output (eg. mix.pb) to specified file location.\n\n\t-d, -debug\n\t\tShow mix.pb as JSON format.\n\t\tFOR DEBUGGING ONLY!\n\t\tDO NOT PASS THIS OUTPUT TO XRAY-CORE!\n\n\t-t, -type\n\t\tInject type information into debug output.\n\nExamples:\n\n    xray convert pb -outpbfile output.pb config.json c1.json c2.json c3.json\n    xray convert pb -debug mix.pb\n";

pub fn convert_configs_to_pb_json(raw_jsons: &[&str]) -> Result<String> {
    let merged = crate::infra::conf::serial::builder::build_config_from_slices(raw_jsons)?;
    serde_json::to_string_pretty(&merged)
        .map_err(|e| Error::Config(format!("Serialization error: {}", e)))
}

fn unsupported(what: &str) -> Error {
    Error::Unsupported(format!("convert pb: {what}"))
}

fn settings_value(settings: &Option<Value>) -> Value {
    settings
        .clone()
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| Value::Object(Map::new()))
}

fn parse_settings<T: serde::de::DeserializeOwned>(
    settings: &Option<Value>,
    what: &str,
) -> Result<T> {
    serde_json::from_value(settings_value(settings))
        .map_err(|e| Error::Config(format!("convert pb: invalid {what} settings: {e}")))
}

fn addr_is_domain(value: &str) -> bool {
    value
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_err()
}

fn ip_or_domain(value: &str) -> wire::common::net::IpOrDomain {
    let host = value.trim().trim_start_matches('[').trim_end_matches(']');
    let address = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            wire::common::net::ip_or_domain::Address::Ip(ip.octets().to_vec())
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            wire::common::net::ip_or_domain::Address::Ip(ip.octets().to_vec())
        }
        Err(_) => wire::common::net::ip_or_domain::Address::Domain(host.to_owned()),
    };
    wire::common::net::IpOrDomain {
        address: Some(address),
    }
}

fn domain_strategy_number(value: Option<&str>) -> Result<i32> {
    // Go transport/internet DomainStrategy.
    Ok(match value.unwrap_or("").to_ascii_lowercase().as_str() {
        "" | "asis" | "as_is" => 0,
        "useip" | "use_ip" => 1,
        "useipv4" | "use_ipv4" | "useip4" => 2,
        "useipv6" | "use_ipv6" | "useip6" => 3,
        "useipv46" | "use_ip46" => 4,
        "useipv64" | "use_ip64" => 5,
        "forceip" | "force_ip" => 6,
        "forceipv4" | "force_ipv4" => 7,
        "forceipv6" | "force_ipv6" => 8,
        "forceipv46" | "force_ip46" => 9,
        "forceipv64" | "force_ip64" => 10,
        other => return Err(unsupported(&format!("domainStrategy {other}"))),
    })
}

// ---- stream settings (JSON -> wire StreamConfig) ----

#[derive(Clone, PartialEq, prost::Message)]
struct WsConfigPb {
    #[prost(string, tag = "1")]
    host: String,
    #[prost(string, tag = "2")]
    path: String,
    #[prost(map = "string, string", tag = "3")]
    header: std::collections::HashMap<String, String>,
    #[prost(bool, tag = "4")]
    accept_proxy_protocol: bool,
    #[prost(uint32, tag = "5")]
    ed: u32,
    #[prost(uint32, tag = "6")]
    heartbeat_period: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpUpgradeConfigPb {
    #[prost(string, tag = "1")]
    host: String,
    #[prost(string, tag = "2")]
    path: String,
    #[prost(map = "string, string", tag = "3")]
    header: std::collections::HashMap<String, String>,
    #[prost(bool, tag = "4")]
    accept_proxy_protocol: bool,
    #[prost(uint32, tag = "5")]
    ed: u32,
    // Fork extension (Xray-core-fork httpupgrade/config.proto):
    // raw_request = 7, raw_request_split_delay_ms = 8 (optional,
    // removed in xray-rs JSON), raw_request_response_timeout_ms = 9.
    #[prost(string, tag = "7")]
    raw_request: String,
    #[prost(uint32, tag = "9")]
    raw_request_response_timeout_ms: u32,
}

/// Go `transport/internet/tcp/config.proto` Config.
#[derive(Clone, PartialEq, prost::Message)]
struct TcpConfigPb {
    #[prost(message, optional, tag = "2")]
    header_settings: Option<TypedMessage>,
    #[prost(bool, tag = "3")]
    accept_proxy_protocol: bool,
}

/// Go `transport/internet/headers/http/config.proto` messages.
#[derive(Clone, PartialEq, prost::Message)]
struct HttpHeaderPb {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, repeated, tag = "2")]
    value: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpVersionPb {
    #[prost(string, tag = "1")]
    value: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpRequestConfigPb {
    #[prost(message, optional, tag = "1")]
    version: Option<HttpVersionPb>,
    #[prost(message, optional, tag = "2")]
    method: Option<HttpVersionPb>,
    #[prost(string, repeated, tag = "3")]
    uri: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    header: Vec<HttpHeaderPb>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpStatusPb {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(string, tag = "2")]
    reason: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpResponseConfigPb {
    #[prost(message, optional, tag = "1")]
    version: Option<HttpVersionPb>,
    #[prost(message, optional, tag = "2")]
    status: Option<HttpStatusPb>,
    #[prost(message, repeated, tag = "3")]
    header: Vec<HttpHeaderPb>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HttpHeaderConfigPb {
    #[prost(message, optional, tag = "1")]
    request: Option<HttpRequestConfigPb>,
    #[prost(message, optional, tag = "2")]
    response: Option<HttpResponseConfigPb>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GrpcConfigPb {
    #[prost(string, tag = "1")]
    authority: String,
    #[prost(string, tag = "2")]
    service_name: String,
    #[prost(bool, tag = "3")]
    multi_mode: bool,
    #[prost(int32, tag = "4")]
    idle_timeout: i32,
    #[prost(int32, tag = "5")]
    health_check_timeout: i32,
    #[prost(bool, tag = "6")]
    permit_without_stream: bool,
    #[prost(int32, tag = "7")]
    initial_windows_size: i32,
    #[prost(string, tag = "8")]
    user_agent: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct KcpConfigPb {
    #[prost(uint32, tag = "1")]
    mtu: u32,
    #[prost(uint32, tag = "2")]
    tti: u32,
    #[prost(uint32, tag = "3")]
    uplink_capacity: u32,
    #[prost(uint32, tag = "4")]
    downlink_capacity: u32,
    #[prost(uint32, tag = "5")]
    cwnd_multiplier: u32,
    #[prost(uint32, tag = "6")]
    max_sending_window: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RangeConfigPb {
    #[prost(int32, tag = "1")]
    from: i32,
    #[prost(int32, tag = "2")]
    to: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct XmuxConfigPb {
    #[prost(message, optional, tag = "1")]
    max_concurrency: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "2")]
    max_connections: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "3")]
    c_max_reuse_times: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "4")]
    h_max_request_times: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "5")]
    h_max_reusable_secs: Option<RangeConfigPb>,
    #[prost(int64, tag = "6")]
    h_keep_alive_period: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SplitHttpConfigPb {
    #[prost(string, tag = "1")]
    host: String,
    #[prost(string, tag = "2")]
    path: String,
    #[prost(string, tag = "3")]
    mode: String,
    #[prost(map = "string, string", tag = "4")]
    headers: std::collections::HashMap<String, String>,
    #[prost(message, optional, tag = "5")]
    x_padding_bytes: Option<RangeConfigPb>,
    #[prost(bool, tag = "6")]
    no_grpc_header: bool,
    #[prost(bool, tag = "7")]
    no_sse_header: bool,
    #[prost(message, optional, tag = "8")]
    sc_max_each_post_bytes: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "9")]
    sc_min_posts_interval_ms: Option<RangeConfigPb>,
    #[prost(int64, tag = "10")]
    sc_max_buffered_posts: i64,
    #[prost(message, optional, tag = "11")]
    sc_stream_up_server_secs: Option<RangeConfigPb>,
    #[prost(message, optional, tag = "12")]
    xmux: Option<XmuxConfigPb>,
    #[prost(message, optional, tag = "13")]
    download_settings: Option<Box<wire::transport::internet::StreamConfig>>,
    #[prost(bool, tag = "14")]
    x_padding_obfs_mode: bool,
    #[prost(string, tag = "15")]
    x_padding_key: String,
    #[prost(string, tag = "16")]
    x_padding_header: String,
    #[prost(string, tag = "17")]
    x_padding_placement: String,
    #[prost(string, tag = "18")]
    x_padding_method: String,
    #[prost(string, tag = "19")]
    uplink_http_method: String,
    #[prost(string, tag = "20")]
    session_placement: String,
    #[prost(string, tag = "21")]
    session_key: String,
    #[prost(string, tag = "22")]
    seq_placement: String,
    #[prost(string, tag = "23")]
    seq_key: String,
    #[prost(string, tag = "24")]
    uplink_data_placement: String,
    #[prost(string, tag = "25")]
    uplink_data_key: String,
    #[prost(message, optional, tag = "26")]
    uplink_chunk_size: Option<RangeConfigPb>,
    // Go splithttp/config.proto tags 27-30 (the builder decodes the
    // same layout; earlier convert tags 27/28 were wrong).
    #[prost(int32, tag = "27")]
    server_max_header_bytes: i32,
    #[prost(string, tag = "28")]
    session_id_table: String,
    #[prost(message, optional, tag = "29")]
    session_id_length: Option<RangeConfigPb>,
    #[prost(bytes = "vec", tag = "30")]
    h2_params: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct LimitFallbackPb {
    #[prost(uint64, tag = "1")]
    after_bytes: u64,
    #[prost(uint64, tag = "2")]
    bytes_per_sec: u64,
    #[prost(uint64, tag = "3")]
    burst_bytes_per_sec: u64,
}

/// Go `transport/internet/reality/config.proto` Config (same layout
/// the proxyman builder decodes).
#[derive(Clone, PartialEq, prost::Message)]
struct RealityConfigPb {
    #[prost(bool, tag = "1")]
    show: bool,
    #[prost(string, tag = "2")]
    dest: String,
    #[prost(string, tag = "3")]
    r#type: String,
    #[prost(uint64, tag = "4")]
    xver: u64,
    #[prost(string, repeated, tag = "5")]
    server_names: Vec<String>,
    #[prost(bytes = "vec", tag = "6")]
    private_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    min_client_ver: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    max_client_ver: Vec<u8>,
    #[prost(uint64, tag = "9")]
    max_time_diff: u64,
    #[prost(bytes = "vec", repeated, tag = "10")]
    short_ids: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "11")]
    mldsa65_seed: Vec<u8>,
    #[prost(message, optional, tag = "12")]
    limit_fallback_upload: Option<LimitFallbackPb>,
    #[prost(message, optional, tag = "13")]
    limit_fallback_download: Option<LimitFallbackPb>,
    #[prost(string, tag = "21")]
    fingerprint: String,
    #[prost(string, tag = "22")]
    server_name: String,
    #[prost(bytes = "vec", tag = "23")]
    public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "24")]
    short_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "25")]
    mldsa65_verify: Vec<u8>,
    #[prost(string, tag = "26")]
    spider_x: String,
    #[prost(int64, repeated, tag = "27")]
    spider_y: Vec<i64>,
    #[prost(string, tag = "31")]
    master_key_log: String,
}

fn range_pb(
    range: &Option<crate::transport::internet::splithttp::config::RangeConfig>,
) -> Option<RangeConfigPb> {
    range.as_ref().map(|r| RangeConfigPb {
        from: r.from,
        to: r.to,
    })
}

fn base64_url_decode(value: &str) -> Result<Vec<u8>> {
    use crate::common::base64::Engine;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed.trim_end_matches('='))
        .or_else(|_| crate::common::base64::engine::general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| Error::Config(format!("convert pb: invalid base64 key: {e}")))
}

fn reality_pb(
    settings: &crate::transport::internet::reality::RealityConfig,
) -> Result<RealityConfigPb> {
    let mut server_names = settings.server_names.clone();
    if server_names.is_empty()
        && let Some(name) = &settings.server_name
        && !name.is_empty()
    {
        server_names.push(name.clone());
    }
    let mut short_ids: Vec<Vec<u8>> = Vec::new();
    for id in &settings.short_ids {
        short_ids.push(
            crate::common::hex::decode(id)
                .map_err(|e| Error::Config(format!("convert pb: invalid REALITY shortId: {e}")))?,
        );
    }
    let short_id = match &settings.short_id {
        Some(id) if !id.is_empty() => crate::common::hex::decode(id)
            .map_err(|e| Error::Config(format!("convert pb: invalid REALITY shortId: {e}")))?,
        _ => Vec::new(),
    };
    let version_bytes = |value: &Option<String>| -> Vec<u8> {
        value
            .as_deref()
            .map(|v| {
                v.split('.')
                    .filter_map(|part| part.parse::<u8>().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let limit = |value: &Option<crate::transport::internet::reality::LimitFallbackConfig>| {
        value.as_ref().map(|limit| LimitFallbackPb {
            after_bytes: limit.after_bytes,
            bytes_per_sec: limit.bytes_per_sec,
            burst_bytes_per_sec: limit.burst_bytes_per_sec,
        })
    };
    // Go REALITYConfig.Build: dest/target present builds the
    // server side (dest/type/xver resolved, no spider), absent
    // builds the client side (spiderX parsed into spider_y).
    let resolved = crate::transport::internet::reality::resolve_reality_dest(settings)?;
    let (dest, dest_type, xver, spider_x, spider_y) = match &resolved {
        Some(resolved) => (
            resolved.dest.clone(),
            resolved.kind.clone(),
            resolved.xver,
            String::new(),
            Vec::new(),
        ),
        None => {
            let (spider_x, spider_y) =
                crate::transport::internet::reality::parse_spider_x(settings.spider_x.as_deref())?;
            (String::new(), String::new(), 0, spider_x, spider_y.to_vec())
        }
    };
    Ok(RealityConfigPb {
        show: settings.show,
        dest,
        r#type: dest_type,
        xver,
        server_names,
        private_key: base64_url_decode(settings.private_key.as_deref().unwrap_or(""))?,
        min_client_ver: version_bytes(&settings.min_client_ver),
        max_client_ver: version_bytes(&settings.max_client_ver),
        max_time_diff: settings.max_time_diff.unwrap_or(0),
        short_ids,
        mldsa65_seed: base64_url_decode(settings.mldsa65_seed.as_deref().unwrap_or(""))?,
        limit_fallback_upload: limit(&settings.limit_fallback_upload),
        limit_fallback_download: limit(&settings.limit_fallback_download),
        fingerprint: settings.fingerprint.clone().unwrap_or_default(),
        server_name: settings.server_name.clone().unwrap_or_default(),
        public_key: base64_url_decode(settings.public_key.as_deref().unwrap_or(""))?,
        short_id,
        mldsa65_verify: base64_url_decode(settings.mldsa65_verify.as_deref().unwrap_or(""))?,
        spider_x,
        spider_y,
        master_key_log: settings.master_key_log.clone().unwrap_or_default(),
    })
}

/// Encode one built finalmask layer as the TypedMessage the
/// proxyman builder's `build_finalmask_manager_prost` decodes
/// (Go `Mask.Build` proto type names).
fn finalmask_layer_pb(built: crate::infra::conf::transport_finalmask::BuiltMask) -> TypedMessage {
    use crate::infra::conf::conf::MkcpLegacyConfig;
    use crate::infra::conf::transport_finalmask::BuiltMask;
    use crate::transport::internet::finalmask as fm;
    match built {
        BuiltMask::Filter(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.filter.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::ProxyProtocol(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.proxyprotocol.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::Fragment(mut config) => {
            // Tags 3-6 (length/delay min/max) were removed upstream;
            // the runtime mirrors of lengths/delays[0] must not go
            // on the wire. The full arrays (tags 9-12) stay intact.
            config.length_min = 0;
            config.length_max = 0;
            config.delay_min = 0;
            config.delay_max = 0;
            TypedMessage::new(
                "xray.transport.internet.finalmask.fragment.Config",
                config.encode_to_vec(),
            )
        }
        BuiltMask::Noise(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.noise.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::MkcpLegacy(MkcpLegacyConfig::Original) => TypedMessage::new(
            "xray.transport.internet.finalmask.mkcp.original.Config",
            Vec::new(),
        ),
        BuiltMask::MkcpLegacy(MkcpLegacyConfig::Aes128Gcm { password }) => TypedMessage::new(
            "xray.transport.internet.finalmask.mkcp.aes128gcm.Config",
            fm::mkcp::aes128gcm::config_pb::Config { key: password }.encode_to_vec(),
        ),
        BuiltMask::MkcpLegacy(MkcpLegacyConfig::Header(config)) => TypedMessage::new(
            "xray.transport.internet.finalmask.mkcp.header.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::Salamander(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.salamander.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::Gecko(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.salamander.GeckoConfig",
            config.encode_to_vec(),
        ),
        BuiltMask::UdpHop(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.udphop.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::HeaderCustomTcp(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.header.custom.TCPConfig",
            config.encode_to_vec(),
        ),
        BuiltMask::HeaderCustomUdp(config) => {
            if config.standalone {
                TypedMessage::new(
                    "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig",
                    config.standalone_config().encode_to_vec(),
                )
            } else {
                TypedMessage::new(
                    "xray.transport.internet.finalmask.header.custom.UDPConfig",
                    config.udp_config().encode_to_vec(),
                )
            }
        }
        BuiltMask::Realm(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.realm.Config",
            config.encode_to_vec(),
        ),
        BuiltMask::Xdns(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.xdns.Config",
            config.encode_to_vec(),
        ),
        #[cfg(not(feature = "client-only"))]
        BuiltMask::Sudoku(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.sudoku.Config",
            config.encode_to_vec(),
        ),
        #[cfg(not(feature = "client-only"))]
        BuiltMask::Xicmp(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.xicmp.Config",
            config.encode_to_vec(),
        ),
        #[cfg(not(feature = "client-only"))]
        BuiltMask::Turn(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.turn.Config",
            config.encode_to_vec(),
        ),
        #[cfg(not(feature = "client-only"))]
        BuiltMask::Xmc(config) => TypedMessage::new(
            "xray.transport.internet.finalmask.xmc.Config",
            fm::xmc::config_pb::ConfigPb::from(&config).encode_to_vec(),
        ),
    }
}

/// Go `StreamConfig.Build` finalmask section: tcp/udp layers via
/// `build_mask` (same validation as the JSON runtime) plus
/// quicParams via `QuicParamsConfig.build()` into the wire
/// QuicParams (field-for-field; brutalUp/Down already bps).
fn finalmask_pb(
    settings: &StreamSettingsConfig,
    stream: &mut wire::transport::internet::StreamConfig,
) -> Result<()> {
    use crate::infra::conf::transport_finalmask::build_mask;
    let Some(finalmask) = &settings.finalmask else {
        return Ok(());
    };
    for layer in finalmask.tcp.as_deref().unwrap_or_default() {
        let built = build_mask(&layer.mask_type, layer.settings.as_ref(), true)?;
        stream.tcpmasks.push(finalmask_layer_pb(built));
    }
    for layer in finalmask.udp.as_deref().unwrap_or_default() {
        let built = build_mask(&layer.mask_type, layer.settings.as_ref(), false)?;
        stream.udpmasks.push(finalmask_layer_pb(built));
    }
    if let Some(quic) = &finalmask.quic_params {
        let built = quic.build()?;
        stream.quic_params = Some(wire::transport::internet::QuicParams {
            congestion: built.congestion,
            bbr_profile: built.bbr_profile,
            brutal_up: built.brutal_up,
            brutal_down: built.brutal_down,
            brutal_disable_loss_compensation: built.brutal_disable_loss_compensation,
            init_stream_receive_window: built.init_stream_receive_window,
            max_stream_receive_window: built.max_stream_receive_window,
            init_conn_receive_window: built.init_conn_receive_window,
            max_conn_receive_window: built.max_conn_receive_window,
            max_idle_timeout: built.max_idle_timeout,
            keep_alive_period: built.keep_alive_period,
            disable_path_mtu_discovery: built.disable_path_mtu_discovery,
            disable_chrome_parrot: built.disable_chrome_parrot,
            disable_gso: built.disable_gso,
            max_incoming_streams: built.max_incoming_streams,
            disable_stateless_reset: built.disable_stateless_reset,
        });
    }
    Ok(())
}

fn http_headers_pb(
    headers: Option<&serde_json::Map<String, Value>>,
    defaults: Vec<(&str, Vec<String>)>,
) -> Result<Vec<HttpHeaderPb>> {
    // Go AuthenticatorRequest/Response.Build: user headers replace
    // the defaults wholesale, sorted by name; a null value errors.
    let Some(headers) = headers.filter(|h| !h.is_empty()) else {
        return Ok(defaults
            .into_iter()
            .map(|(name, value)| HttpHeaderPb {
                name: name.to_owned(),
                value,
            })
            .collect());
    };
    let mut names: Vec<&String> = headers.keys().collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let value = &headers[name];
        let values = match value {
            Value::String(text) => vec![text.clone()],
            Value::Array(items) => items
                .iter()
                .map(|item| {
                    item.as_str().map(str::to_owned).ok_or_else(|| {
                        Error::Config(format!("convert pb: invalid TCP header value: {name}"))
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            _ => {
                return Err(Error::Config(format!(
                    "convert pb: empty HTTP header value: {name}"
                )));
            }
        };
        out.push(HttpHeaderPb {
            name: name.clone(),
            value: values,
        });
    }
    Ok(out)
}

/// Go tcpHeaderLoader: "none" -> noop.ConnectionConfig, "http" ->
/// headers/http.Config with Authenticator defaults.
fn tcp_header_pb(header: &Value) -> Result<TypedMessage> {
    let typ = header
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match typ.as_str() {
        "none" => Ok(TypedMessage::new(
            "xray.transport.internet.headers.noop.ConnectionConfig",
            Vec::new(),
        )),
        "http" => {
            let request = header.get("request");
            let response = header.get("response");
            let str_field = |value: Option<&Value>, key: &str| {
                value
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let version = |value: Option<&Value>| {
                let version = str_field(value, "version");
                (!version.is_empty()).then_some(HttpVersionPb { value: version })
            };
            let method = str_field(request, "method");
            let uri = match request.and_then(|v| v.get("path")) {
                Some(Value::String(path)) => vec![path.clone()],
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect(),
                _ => vec!["/".to_owned()],
            };
            let status_code = str_field(response, "status");
            let status_reason = str_field(response, "reason");
            let status =
                (!status_code.is_empty() || !status_reason.is_empty()).then(|| HttpStatusPb {
                    code: if status_code.is_empty() {
                        "200".into()
                    } else {
                        status_code
                    },
                    reason: if status_reason.is_empty() {
                        "OK".into()
                    } else {
                        status_reason
                    },
                });
            let config = HttpHeaderConfigPb {
                request: Some(HttpRequestConfigPb {
                    version: version(request),
                    method: (!method.is_empty()).then_some(HttpVersionPb { value: method }),
                    uri,
                    header: http_headers_pb(
                        request
                            .and_then(|v| v.get("headers"))
                            .and_then(Value::as_object),
                        vec![
                            ("Host", vec!["www.baidu.com".into(), "www.bing.com".into()]),
                            (
                                "User-Agent",
                                vec![crate::common::utils::browser::chrome_ua()],
                            ),
                            (
                                "Sec-CH-UA",
                                vec![crate::common::utils::browser::chrome_uach()],
                            ),
                            ("Sec-CH-UA-Mobile", vec!["?0".into()]),
                            ("Sec-CH-UA-Platform", vec!["Windows".into()]),
                            (
                                "Sec-Fetch-Mode",
                                vec!["no-cors".into(), "cors".into(), "same-origin".into()],
                            ),
                            ("Sec-Fetch-Dest", vec!["empty".into()]),
                            ("Sec-Fetch-Site", vec!["none".into()]),
                            ("Sec-Fetch-User", vec!["?1".into()]),
                            ("Accept-Encoding", vec!["gzip, deflate".into()]),
                            ("Connection", vec!["keep-alive".into()]),
                            ("Pragma", vec!["no-cache".into()]),
                        ],
                    )?,
                }),
                response: Some(HttpResponseConfigPb {
                    version: version(response),
                    status,
                    header: http_headers_pb(
                        response
                            .and_then(|v| v.get("headers"))
                            .and_then(Value::as_object),
                        vec![
                            (
                                "Content-Type",
                                vec!["application/octet-stream".into(), "video/mpeg".into()],
                            ),
                            ("Transfer-Encoding", vec!["chunked".into()]),
                            ("Connection", vec!["keep-alive".into()]),
                            ("Pragma", vec!["no-cache".into()]),
                            ("Cache-Control", vec!["private".into(), "no-cache".into()]),
                        ],
                    )?,
                }),
            };
            Ok(TypedMessage::new(
                "xray.transport.internet.headers.http.Config",
                config.encode_to_vec(),
            ))
        }
        other => Err(Error::Config(format!(
            "convert pb: invalid TCP header config > unknown config id: {other}"
        ))),
    }
}

/// Fork httpupgrade rawRequest JSON (string or {template,
/// responseTimeoutMs}) -> (template, timeout ms). Mirrors the
/// JSON runtime defaults (10000 ms) and rejects the removed
/// splitDelayMs like `build_httpupgrade_raw_request`.
fn raw_request_pb(
    ws: &crate::infra::conf::conf::WsSettingsConfig,
) -> Result<Option<(String, u32)>> {
    use crate::infra::conf::conf::RawRequestConfig;
    if ws.removed_split_delay_ms.is_some() {
        return Err(Error::Config(
            "convert pb: splitDelayMs is unsupported; use [split_delay=N] inline".into(),
        ));
    }
    let Some(raw) = &ws.raw_request else {
        return Ok(None);
    };
    let (template, object_timeout) = match raw {
        RawRequestConfig::Text(template) => (template.clone(), None),
        RawRequestConfig::Options(options) => {
            (options.template.clone(), options.response_timeout_ms)
        }
    };
    let timeout = object_timeout
        .or(ws.raw_request_response_timeout_ms)
        .unwrap_or(10_000);
    // Same validation as the JSON runtime build.
    crate::transport::internet::httpupgrade::raw_request::RawRequest {
        template: template.clone(),
        response_timeout_ms: timeout,
    }
    .validate()?;
    Ok(Some((template, timeout)))
}

fn sockopt_pb(value: &Value) -> Result<wire::transport::internet::SocketConfig> {
    crate::infra::conf::transport_sockopt::socket_config_pb(value, "convert pb: ")
}

fn stream_config_pb(
    settings: Option<&StreamSettingsConfig>,
    inbound: bool,
    protocol: &str,
) -> Result<Option<wire::transport::internet::StreamConfig>> {
    let Some(settings) = settings else {
        return Ok(None);
    };
    let network = settings.effective_network().to_ascii_lowercase();
    // SSH extension, same rule as the JSON runtime: the tcp
    // http header only rides raw/tcp. Off raw/tcp the tcp
    // settings would be dropped by this conversion, so reject
    // instead of silently losing the header. Other protocols
    // keep Go's ignore behavior; header type "none" is a noop.
    if protocol.eq_ignore_ascii_case("ssh")
        && !matches!(network.as_str(), "" | "tcp" | "raw")
        && settings
            .raw_settings
            .as_ref()
            .or(settings.tcp_settings.as_ref())
            .and_then(|tcp| tcp.header.as_ref())
            .and_then(|header| header.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|typ| typ.eq_ignore_ascii_case("http"))
    {
        return Err(Error::Unsupported(format!(
            "convert pb: tcp http header on SSH {} is only supported on raw/tcp, \
             not with network={network} (httpcustom/slowdns cannot carry it)",
            if inbound { "inbound" } else { "outbound" }
        )));
    }
    // Same pairing rules as the JSON runtime validate_stream.
    if settings.slowdns_settings.is_some() && network != "slowdns" {
        return Err(Error::Config(
            "convert pb: slowdnsSettings requires network=slowdns".into(),
        ));
    }
    if settings.httpcustom_settings.is_some() && network != "httpcustom" {
        return Err(Error::Config(
            "convert pb: httpcustomSettings requires network=httpcustom".into(),
        ));
    }
    let mut stream = wire::transport::internet::StreamConfig::default();
    if let Some(address) = &settings.address {
        stream.address = Some(ip_or_domain(address));
    }
    if let Some(port) = settings.port {
        stream.port = u32::from(port);
    }
    let transport =
        |name: &str, type_name: &str, bytes: Vec<u8>| wire::transport::internet::TransportConfig {
            protocol_name: name.to_owned(),
            settings: Some(TypedMessage::new(type_name, bytes)),
        };
    match network.as_str() {
        "" | "tcp" | "raw" => {
            stream.protocol_name = "tcp".into();
            // Go: rawSettings overrides tcpSettings; either one
            // present appends a tcp TransportConfig (even empty).
            if let Some(tcp) = settings
                .raw_settings
                .as_ref()
                .or(settings.tcp_settings.as_ref())
            {
                stream.transport_settings.push(transport(
                    "tcp",
                    "xray.transport.internet.tcp.Config",
                    TcpConfigPb {
                        header_settings: tcp
                            .header
                            .as_ref()
                            .filter(|header| !header.is_null())
                            .map(tcp_header_pb)
                            .transpose()?,
                        accept_proxy_protocol: tcp.accept_proxy_protocol,
                    }
                    .encode_to_vec(),
                ));
            }
        }
        "ws" | "websocket" => {
            stream.protocol_name = "websocket".into();
            let ws = settings
                .ws_settings
                .clone()
                .unwrap_or_else(|| serde_json::from_value(Value::Object(Map::new())).unwrap());
            if ws.raw_request.is_some() || ws.raw_request_response_timeout_ms.is_some() {
                // xray-rs-only extension: neither Go nor the fork
                // websocket.Config proto has a rawRequest field
                // (the fork only extended httpupgrade.Config), so
                // there is nothing faithful to encode into.
                return Err(unsupported(
                    "ws rawRequest settings (no websocket.Config proto field in Go/fork)",
                ));
            }
            if ws.removed_split_delay_ms.is_some() {
                return Err(Error::Config(
                    "convert pb: splitDelayMs is unsupported; use [split_delay=N] inline".into(),
                ));
            }
            let mut header = ws.headers.clone().unwrap_or_default();
            let host = ws.host.clone().unwrap_or_default();
            if !host.is_empty() {
                header.entry("Host".into()).or_insert_with(|| host.clone());
            }
            let (path, ed) = split_early_data(ws.path.as_deref().unwrap_or("/"));
            stream.transport_settings.push(transport(
                "websocket",
                "xray.transport.internet.websocket.Config",
                WsConfigPb {
                    host,
                    path,
                    header,
                    accept_proxy_protocol: ws.accept_proxy_protocol,
                    ed,
                    heartbeat_period: ws.heartbeat_period.unwrap_or(0),
                }
                .encode_to_vec(),
            ));
        }
        "httpupgrade" => {
            stream.protocol_name = "httpupgrade".into();
            let ws = settings
                .httpupgrade_settings
                .clone()
                .unwrap_or_else(|| serde_json::from_value(Value::Object(Map::new())).unwrap());
            let (path, ed) = split_early_data(ws.path.as_deref().unwrap_or("/"));
            let (raw_request, raw_timeout) = match raw_request_pb(&ws)? {
                Some((template, timeout)) => (template, timeout),
                None => (String::new(), 0),
            };
            stream.transport_settings.push(transport(
                "httpupgrade",
                "xray.transport.internet.httpupgrade.Config",
                HttpUpgradeConfigPb {
                    host: ws.host.clone().unwrap_or_default(),
                    path,
                    header: ws.headers.clone().unwrap_or_default(),
                    accept_proxy_protocol: ws.accept_proxy_protocol,
                    ed,
                    raw_request,
                    raw_request_response_timeout_ms: raw_timeout,
                }
                .encode_to_vec(),
            ));
        }
        "grpc" => {
            stream.protocol_name = "grpc".into();
            let value = settings.grpc_settings.clone().unwrap_or(Value::Null);
            let get_str = |key: &str| {
                value
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let get_i32 = |key: &str| value.get(key).and_then(Value::as_i64).unwrap_or(0) as i32;
            let get_bool = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
            stream.transport_settings.push(transport(
                "grpc",
                "xray.transport.internet.grpc.Config",
                GrpcConfigPb {
                    authority: get_str("authority"),
                    service_name: get_str("serviceName"),
                    multi_mode: get_bool("multiMode"),
                    idle_timeout: get_i32("idle_timeout"),
                    health_check_timeout: get_i32("health_check_timeout"),
                    permit_without_stream: get_bool("permit_without_stream"),
                    initial_windows_size: get_i32("initial_windows_size"),
                    user_agent: get_str("user_agent"),
                }
                .encode_to_vec(),
            ));
        }
        "kcp" | "mkcp" => {
            stream.protocol_name = "mkcp".into();
            let kcp = settings.kcp_settings.clone().unwrap_or_default();
            // Go kcp.Config proto has no header/seed fields and
            // KCPConfig.Build drops both (deprecated; the modern
            // spelling is finalmask udp mkcp-legacy). Encode
            // exactly the Go proto, so matrix seed configs convert
            // the same way Go convert pb converts them.
            let built = kcp.build()?;
            stream.transport_settings.push(transport(
                "mkcp",
                "xray.transport.internet.kcp.Config",
                KcpConfigPb {
                    mtu: built.mtu,
                    tti: built.tti,
                    uplink_capacity: built.uplink_capacity,
                    downlink_capacity: built.downlink_capacity,
                    cwnd_multiplier: built.cwnd_multiplier,
                    max_sending_window: built.max_sending_window,
                }
                .encode_to_vec(),
            ));
        }
        "xhttp" | "splithttp" => {
            stream.protocol_name = "splithttp".into();
            let mut xhttp = settings.xhttp_settings.clone().unwrap_or_default();
            // Go SplitHTTPConfig.Build: `extra` replaces the whole
            // config except host/path/mode.
            if let Some(extra) = xhttp.extra.take() {
                let mut merged: crate::transport::internet::SplitHttpConfig = if extra.is_null() {
                    Default::default()
                } else {
                    serde_json::from_value(extra).map_err(|e| {
                        Error::Config(format!("convert pb: invalid xhttp extra: {e}"))
                    })?
                };
                merged.host = xhttp.host.clone();
                merged.path = xhttp.path.clone();
                merged.mode = xhttp.mode.clone();
                xhttp = merged;
            }
            // Go downloadSettings is a full nested StreamConfig.
            let download_settings = match &xhttp.download_settings {
                None => None,
                Some(value) if value.is_null() => None,
                Some(value) => {
                    let nested: StreamSettingsConfig = serde_json::from_value(value.clone())
                        .map_err(|e| {
                            Error::Config(format!(
                                "convert pb: invalid xhttp downloadSettings: {e}"
                            ))
                        })?;
                    stream_config_pb(Some(&nested), false, "")?.map(Box::new)
                }
            };
            stream.transport_settings.push(transport(
                "splithttp",
                "xray.transport.internet.splithttp.Config",
                SplitHttpConfigPb {
                    host: xhttp.host.clone(),
                    path: xhttp.path.clone(),
                    mode: xhttp.mode.clone(),
                    headers: xhttp.headers.clone(),
                    x_padding_bytes: range_pb(&xhttp.x_padding_bytes),
                    no_grpc_header: xhttp.no_grpc_header,
                    no_sse_header: xhttp.no_sse_header,
                    sc_max_each_post_bytes: range_pb(&xhttp.sc_max_each_post_bytes),
                    sc_min_posts_interval_ms: range_pb(&xhttp.sc_min_posts_interval_ms),
                    sc_max_buffered_posts: xhttp.sc_max_buffered_posts,
                    sc_stream_up_server_secs: range_pb(&xhttp.sc_stream_up_server_secs),
                    xmux: xhttp.xmux.as_ref().map(|xmux| XmuxConfigPb {
                        max_concurrency: range_pb(&xmux.max_concurrency),
                        max_connections: range_pb(&xmux.max_connections),
                        c_max_reuse_times: range_pb(&xmux.c_max_reuse_times),
                        h_max_request_times: range_pb(&xmux.h_max_request_times),
                        h_max_reusable_secs: range_pb(&xmux.h_max_reusable_secs),
                        h_keep_alive_period: xmux.h_keep_alive_period,
                    }),
                    download_settings,
                    x_padding_obfs_mode: xhttp.x_padding_obfs_mode,
                    x_padding_key: xhttp.x_padding_key.clone(),
                    x_padding_header: xhttp.x_padding_header.clone(),
                    x_padding_placement: xhttp.x_padding_placement.clone(),
                    x_padding_method: xhttp.x_padding_method.clone(),
                    uplink_http_method: xhttp.uplink_http_method.clone(),
                    session_placement: xhttp.session_placement.clone(),
                    session_key: xhttp.session_key.clone(),
                    seq_placement: xhttp.seq_placement.clone(),
                    seq_key: xhttp.seq_key.clone(),
                    uplink_data_placement: xhttp.uplink_data_placement.clone(),
                    uplink_data_key: xhttp.uplink_data_key.clone(),
                    uplink_chunk_size: range_pb(&xhttp.uplink_chunk_size),
                    server_max_header_bytes: xhttp.server_max_header_bytes,
                    session_id_table: xhttp.session_id_table.clone(),
                    session_id_length: range_pb(&xhttp.session_id_length),
                    h2_params: xhttp
                        .h2_params
                        .as_ref()
                        .map(serde_json::to_vec)
                        .transpose()
                        .map_err(|e| {
                            Error::Config(format!("convert pb: invalid xhttp h2Params: {e}"))
                        })?
                        .unwrap_or_default(),
                }
                .encode_to_vec(),
            ));
        }
        "hysteria" => {
            stream.protocol_name = "hysteria".into();
            let hysteria = settings.hysteria_settings.clone().unwrap_or_default();
            let built = hysteria.build()?;
            stream.transport_settings.push(transport(
                "hysteria",
                "xray.transport.internet.hysteria.Config",
                crate::transport::internet::hysteria::config_pb::Config {
                    auth: built.auth,
                    udp_idle_timeout: built.udp_idle_timeout,
                    masq_type: built.masq_type,
                    masq_file: built.masq_file,
                    masq_url: built.masq_url,
                    masq_url_rewrite_host: built.masq_url_rewrite_host,
                    masq_url_x_forwarded: built.masq_url_x_forwarded,
                    masq_url_insecure: built.masq_url_insecure,
                    masq_string: built.masq_string,
                    masq_string_headers: built.masq_string_headers,
                    masq_string_status_code: built.masq_string_status_code,
                }
                .encode_to_vec(),
            ));
        }
        "masque" => {
            stream.protocol_name = "masque".into();
            let masque = settings.masque_settings.clone().unwrap_or_default();
            stream.transport_settings.push(transport(
                "masque",
                "xray.transport.internet.masque.Config",
                masque.build()?.encode_to_vec(),
            ));
        }
        "slowdns" => {
            // Extension transport: protocol_name slowdns with the
            // slowdns Config TypedMessage the proxyman builder's
            // slowdns_stream decodes (server fields inbound,
            // client fields outbound, validated by build_protobuf).
            if !matches!(settings.security.as_deref().unwrap_or("none"), "" | "none") {
                return Err(Error::Config(
                    "convert pb: SlowDNS includes Noise security and requires security=none".into(),
                ));
            }
            let slowdns = settings
                .slowdns_settings
                .as_ref()
                .ok_or_else(|| Error::Config("convert pb: slowdnsSettings is required".into()))?;
            stream.protocol_name = "slowdns".into();
            stream.transport_settings.push(transport(
                "slowdns",
                crate::transport::internet::slowdns::config_pb::Config::TYPE_NAME,
                slowdns.build_protobuf(inbound)?.encode_to_vec(),
            ));
        }
        "httpcustom" => {
            // Extension transport (no Go proto): protocol_name
            // httpcustom with the httpcustom Config TypedMessage
            // the proxyman builder decodes for SSH outbounds.
            // Inbound httpcustomSettings is optional (custom
            // response only); outbound requires rawRequest,
            // enforced by from_settings validation.
            let default_custom;
            let custom = match settings.httpcustom_settings.as_ref() {
                Some(custom) => custom,
                None if inbound => {
                    default_custom = crate::transport::internet::httpcustom::Settings {
                        path: "/".into(),
                        host: None,
                        raw_request: None,
                        read_response: true,
                        response: None,
                    };
                    &default_custom
                }
                None => {
                    return Err(Error::Config(
                        "convert pb: httpcustomSettings.rawRequest is required".into(),
                    ));
                }
            };
            stream.protocol_name = "httpcustom".into();
            stream.transport_settings.push(transport(
                "httpcustom",
                crate::transport::internet::httpcustom::config_pb::TYPE_NAME,
                crate::transport::internet::httpcustom::config_pb::Config::from_settings(custom)?
                    .encode_to_vec(),
            ));
        }
        other => return Err(unsupported(&format!("stream network {other}"))),
    }
    match settings
        .security
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "none" => {}
        "tls" => {
            let tls = settings.tls_settings.clone().unwrap_or_default();
            stream.security_type = "xray.transport.internet.tls.Config".into();
            stream.security_settings.push(TypedMessage::new(
                "xray.transport.internet.tls.Config",
                tls.build()?.encode_to_vec(),
            ));
        }
        "reality" => {
            let reality = settings.reality_settings.clone().unwrap_or_default();
            stream.security_type = "xray.transport.internet.reality.Config".into();
            stream.security_settings.push(TypedMessage::new(
                "xray.transport.internet.reality.Config",
                reality_pb(&reality)?.encode_to_vec(),
            ));
        }
        other => return Err(unsupported(&format!("stream security {other}"))),
    }
    if let Some(sockopt) = &settings.sockopt {
        stream.socket_settings = Some(sockopt_pb(sockopt)?);
    }
    finalmask_pb(settings, &mut stream)?;
    Ok(Some(stream))
}

fn split_early_data(path: &str) -> (String, u32) {
    if let Some((base, query)) = path.split_once("?ed=") {
        let ed: String = query.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(ed) = ed.parse::<u32>() {
            return (base.to_owned(), ed);
        }
    }
    (path.to_owned(), 0)
}

fn sniffing_pb(value: &Option<Value>) -> Result<Option<wire::app::proxyman::SniffingConfig>> {
    // Go SniffingConfig.Build: destOverride normalized, excluded
    // lists parsed as geodata rules (bare domain = keyword).
    let Some(value) = value.as_ref().filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let str_list = |key: &str| -> Vec<String> {
        match value.get(key) {
            Some(Value::String(one)) => vec![one.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut destination_override = Vec::new();
    for protocol in str_list("destOverride") {
        destination_override.push(
            match protocol.to_lowercase().as_str() {
                "http" => "http",
                "tls" | "https" | "ssl" => "tls",
                "quic" => "quic",
                "fakedns" | "fakedns+others" => "fakedns",
                _ => {
                    return Err(crate::common::errors::Error::Message(format!(
                        "infra/conf: unknown protocol: {protocol}"
                    )));
                }
            }
            .to_owned(),
        );
    }
    Ok(Some(wire::app::proxyman::SniffingConfig {
        enabled: value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        destination_override,
        domains_excluded: crate::common::geodata::rule_parser::parse_domain_rules(
            &str_list("domainsExcluded"),
            None,
        )?,
        ips_excluded: crate::common::geodata::rule_parser::parse_ip_rules(
            &str_list("ipsExcluded"),
            None,
        )?,
        metadata_only: value
            .get("metadataOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        route_only: value
            .get("routeOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }))
}
// ---- proxy settings (JSON -> TypedMessage) ----

fn server_endpoint(
    address: &str,
    port: u16,
    user: Option<crate::common::protocol::user_pb::User>,
) -> wire::common::protocol::ServerEndpoint {
    wire::common::protocol::ServerEndpoint {
        address: Some(ip_or_domain(address)),
        port: u32::from(port),
        user,
    }
}

/// Go `VLessOutboundConfig.Build` leaves `account.Encryption` as the
/// dot-joined base64-raw-url keys only, with xorMode/seconds/padding
/// in their own proto fields; the builder (like Go outbound `New`)
/// splits and decodes that string. Copying the JSON
/// `mlkem768x25519plus.<mode>.<rtt>[.<padding>].<keys>` form verbatim
/// would feed the prefix segments to the ML-KEM key decoder.
fn vless_encryption_pb(value: &str) -> Result<Option<(String, u32, u32, String)>> {
    use crate::common::base64::Engine;
    match crate::infra::conf::vless::parse_encryption(value)? {
        Some(parsed) => Ok(Some((
            parsed
                .keys
                .iter()
                .map(|key| {
                    crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
                })
                .collect::<Vec<_>>()
                .join("."),
            parsed.xor_mode,
            parsed.seconds,
            parsed.padding,
        ))),
        None => Ok(None),
    }
}

/// Inbound twin of [`vless_encryption_pb`]: Go
/// `VLessInboundConfig.Build` leaves `config.Decryption` as the
/// dot-joined keys, with xorMode/secondsFrom/secondsTo/padding apart.
fn vless_decryption_pb(value: &str) -> Result<Option<(String, u32, i64, i64, String)>> {
    use crate::common::base64::Engine;
    match crate::infra::conf::vless::parse_decryption(value)? {
        Some(parsed) => Ok(Some((
            parsed
                .keys
                .iter()
                .map(|key| {
                    crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
                })
                .collect::<Vec<_>>()
                .join("."),
            parsed.xor_mode,
            parsed.seconds_from,
            parsed.seconds_to,
            parsed.padding,
        ))),
        None => Ok(None),
    }
}

fn vless_user(
    client: &crate::infra::conf::vless::VlessClient,
    global_flow: &str,
) -> Result<crate::common::protocol::user_pb::User> {
    let flow = client
        .flow
        .as_deref()
        .filter(|flow| !flow.is_empty())
        .unwrap_or(global_flow);
    let reverse = client
        .reverse
        .as_ref()
        .map(|reverse| reverse.build())
        .transpose()?;
    // "" stays "" (the builder treats it like "none"); a real
    // mlkem768x25519plus string is parsed into the Go Build shape.
    let raw_encryption = client.encryption.clone().unwrap_or_default();
    let (encryption, xor_mode, seconds, padding) = if raw_encryption.is_empty() {
        (
            raw_encryption,
            client.xor_mode,
            client.seconds,
            client.padding.clone(),
        )
    } else {
        match vless_encryption_pb(&raw_encryption)? {
            Some(parsed) => parsed,
            None => (
                raw_encryption,
                client.xor_mode,
                client.seconds,
                client.padding.clone(),
            ),
        }
    };
    let account = crate::proxy::vless::account::AccountProto {
        id: client.id.clone(),
        flow: flow.to_owned(),
        encryption,
        xor_mode,
        seconds,
        padding,
        reverse,
        testpre: client.testpre,
        testseed: client.testseed.clone(),
    };
    Ok(crate::common::protocol::user_pb::User {
        level: client.level.unwrap_or(0),
        email: client.email.clone().unwrap_or_default(),
        account: Some(TypedMessage::new(
            "xray.proxy.vless.Account",
            account.encode_to_vec(),
        )),
    })
}

fn vmess_user(
    client: &crate::infra::conf::vmess::VmessClient,
) -> crate::common::protocol::user_pb::User {
    let security = match client
        .security
        .as_deref()
        .unwrap_or("auto")
        .to_ascii_lowercase()
        .as_str()
    {
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        // Go infra/conf VMessAccount.Build: everything else
        // (auto/none/zero/unknown) is AUTO.
        _ => 2,
    };
    let account = crate::proxy::vmess::account_pb::Account {
        id: client.id.clone(),
        security_settings: Some(crate::proxy::vmess::account_pb::SecurityConfig {
            r#type: security,
        }),
        tests_enabled: String::new(),
    };
    crate::common::protocol::user_pb::User {
        level: client.level.unwrap_or(0),
        email: client.email.clone().unwrap_or_default(),
        account: Some(TypedMessage::new(
            "xray.proxy.vmess.Account",
            account.encode_to_vec(),
        )),
    }
}

fn inbound_proxy_settings(inbound: &InboundConfig) -> Result<TypedMessage> {
    use crate::infra::conf;
    let protocol = inbound.protocol.to_ascii_lowercase();
    let typed = |type_name: &str, bytes: Vec<u8>| TypedMessage::new(type_name, bytes);
    Ok(match protocol.as_str() {
        "socks" => {
            let settings: conf::socks::SocksServerConfig =
                parse_settings(&inbound.settings, "socks")?;
            let auth_type = match settings.auth.as_deref().unwrap_or("noauth") {
                "password" => 1,
                _ => 0,
            };
            typed(
                "xray.proxy.socks.ServerConfig",
                wire::proxy::socks::ServerConfig {
                    auth_type,
                    accounts: settings.build_accounts(),
                    address: settings.ip.as_deref().map(ip_or_domain),
                    udp_enabled: settings.udp,
                    user_level: settings.user_level.unwrap_or(0),
                }
                .encode_to_vec(),
            )
        }
        "http" => {
            let settings: conf::http::HttpServerConfig = parse_settings(&inbound.settings, "http")?;
            typed(
                "xray.proxy.http.ServerConfig",
                wire::proxy::http::ServerConfig {
                    accounts: settings.build_accounts(),
                    allow_transparent: settings.allow_transparent,
                    user_level: settings.user_level.unwrap_or(0),
                }
                .encode_to_vec(),
            )
        }
        "dokodemo-door" | "dokodemo" | "tunnel" => {
            let settings: conf::dokodemo::DokodemoDoorConfig =
                parse_settings(&inbound.settings, "dokodemo-door")?;
            typed(
                "xray.proxy.dokodemo.Config",
                settings.build()?.encode_to_vec(),
            )
        }
        "trojan" => {
            let settings: conf::trojan::TrojanServerConfig =
                parse_settings(&inbound.settings, "trojan")?;
            typed(
                crate::proxy::trojan::config::INBOUND,
                settings.build()?.encode_to_vec(),
            )
        }
        "shadowsocks" => {
            let settings: conf::shadowsocks::ShadowsocksServerConfig =
                parse_settings(&inbound.settings, "shadowsocks")?;
            typed(
                "xray.proxy.shadowsocks.ServerConfig",
                settings.build()?.encode_to_vec(),
            )
        }
        "vless" => {
            let settings: conf::vless::VlessServerConfig =
                parse_settings(&inbound.settings, "vless")?;
            let users = settings.build_users()?;
            let fallbacks = settings
                .build_fallbacks()?
                .into_iter()
                .map(
                    |fallback| crate::proxy::vless::inbound::config_pb::Fallback {
                        name: fallback.name,
                        alpn: fallback.alpn,
                        path: fallback.path,
                        r#type: fallback.r#type,
                        dest: fallback.dest,
                        xver: fallback.xver,
                    },
                )
                .collect();
            let raw_decryption = settings.decryption.clone().unwrap_or_default();
            let (decryption, xor_mode, seconds_from, seconds_to, padding) =
                if raw_decryption.is_empty() {
                    (raw_decryption, 0, 0, 0, String::new())
                } else {
                    match vless_decryption_pb(&raw_decryption)? {
                        Some(parsed) => parsed,
                        None => (raw_decryption, 0, 0, 0, String::new()),
                    }
                };
            typed(
                "xray.proxy.vless.inbound.Config",
                crate::proxy::vless::inbound::config_pb::Config {
                    users,
                    fallbacks,
                    decryption,
                    xor_mode,
                    seconds_from,
                    seconds_to,
                    padding,
                }
                .encode_to_vec(),
            )
        }
        "vmess" => {
            let settings: conf::vmess::VmessServerConfig =
                parse_settings(&inbound.settings, "vmess")?;
            typed(
                "xray.proxy.vmess.inbound.Config",
                crate::proxy::vmess::inbound::config_pb::Config {
                    user: settings.clients.iter().map(vmess_user).collect(),
                    default: settings.default.as_ref().map(|default| {
                        crate::proxy::vmess::inbound::config_pb::DefaultConfig {
                            level: default.level.unwrap_or(0),
                        }
                    }),
                }
                .encode_to_vec(),
            )
        }
        "hysteria" => {
            let settings: conf::hysteria::HysteriaServerConfig =
                parse_settings(&inbound.settings, "hysteria")?;
            typed(
                "xray.proxy.hysteria.ServerConfig",
                crate::proxy::hysteria::config_pb::ServerConfig {
                    users: settings.build()?.users,
                }
                .encode_to_vec(),
            )
        }
        "masque" => {
            let settings: conf::masque::MasqueServerConfig =
                parse_settings(&inbound.settings, "masque")?;
            typed(
                "xray.proxy.masque.ServerConfig",
                settings.build()?.encode_to_vec(),
            )
        }
        "tun" => {
            let settings: conf::tun::TunConfig = parse_settings(&inbound.settings, "tun")?;
            typed("xray.proxy.tun.Config", settings.build()?.encode_to_vec())
        }
        "ssh" => {
            // Extension proto the builder already consumes; host
            // keys are generated by the inbound, never in JSON.
            let settings: crate::proxy::ssh::InboundSettings =
                parse_settings(&inbound.settings, "ssh")?;
            typed(
                crate::proxy::ssh::config::INBOUND_TYPE_URL,
                crate::proxy::ssh::config_pb::InboundConfig {
                    users: settings.clients,
                    max_channels: Some(u32::try_from(settings.max_channels).map_err(|_| {
                        Error::Config("convert pb: SSH maxChannels is outside uint32".into())
                    })?),
                    authentication_timeout: Some(settings.authentication_timeout),
                    idle_timeout: Some(settings.idle_timeout),
                    banner: settings.banner,
                    ssh_id: settings.ssh_id,
                }
                .encode_to_vec(),
            )
        }
        "mixed" => {
            // Extension proto mirroring socks ServerConfig; the
            // JSON runtime settings shape is socks Settings
            // (accounts object or array, users alias).
            let settings: crate::proxy::socks::Settings =
                parse_settings(&inbound.settings, "mixed")?;
            typed(
                crate::proxy::mixed::config_pb::TYPE_NAME,
                crate::proxy::mixed::config_pb::ServerConfig {
                    auth_type: if settings.auth.as_deref() == Some("password") {
                        1
                    } else {
                        0
                    },
                    accounts: settings.accounts,
                    address: settings.ip.as_deref().map(ip_or_domain),
                    udp_enabled: settings.udp,
                    user_level: settings.user_level,
                }
                .encode_to_vec(),
            )
        }
        "dns-router" => {
            let settings: crate::proxy::dns_router::Settings =
                parse_settings(&inbound.settings, "dns-router")?;
            typed(
                crate::proxy::dns_router::config_pb::TYPE_NAME,
                crate::proxy::dns_router::config_pb::ServerConfig::from_settings(&settings)?
                    .encode_to_vec(),
            )
        }
        "udpgw" => {
            let settings: crate::proxy::udpgw::server::Settings =
                parse_settings(&inbound.settings, "udpgw")?;
            typed(
                crate::proxy::udpgw::config_pb::TYPE_NAME,
                crate::proxy::udpgw::config_pb::ServerConfig::from_settings(&settings)?
                    .encode_to_vec(),
            )
        }
        other => return Err(unsupported(&format!("inbound protocol {other}"))),
    })
}

fn outbound_proxy_settings(outbound: &OutboundConfig) -> Result<(TypedMessage, bool)> {
    // Returns (proxy settings, stream settings must be dropped).
    use crate::infra::conf;
    let protocol = outbound.protocol.to_ascii_lowercase();
    let typed = |type_name: &str, bytes: Vec<u8>| TypedMessage::new(type_name, bytes);
    Ok(match protocol.as_str() {
        "freedom" => {
            let settings: conf::freedom::FreedomConfig =
                parse_settings(&outbound.settings, "freedom")?;
            // Go FreedomConfig.Build fragment/noises (singular
            // noise is the removed-feature error there).
            let fragment = settings.build_fragment()?;
            let noises = settings.build_noises()?;
            let destination_override = settings.redirect.as_ref().map(|redirect| {
                let (address, port) = match redirect.rsplit_once(':') {
                    Some((address, port)) => (address.to_owned(), port.parse::<u32>().unwrap_or(0)),
                    None => (redirect.clone(), 0),
                };
                wire::proxy::freedom::DestinationOverride {
                    server: Some(wire::common::protocol::ServerEndpoint {
                        address: Some(ip_or_domain(&address)),
                        port,
                        user: None,
                    }),
                }
            });
            (
                typed(
                    "xray.proxy.freedom.Config",
                    wire::proxy::freedom::Config {
                        domain_strategy: domain_strategy_number(
                            settings
                                .target_strategy
                                .as_deref()
                                .or(settings.domain_strategy.as_deref()),
                        )?,
                        destination_override,
                        user_level: settings.user_level.unwrap_or(0),
                        fragment,
                        noises,
                        firewall: settings.build_firewall(None)?,
                    }
                    .encode_to_vec(),
                ),
                false,
            )
        }
        "blackhole" | "block" => {
            // Go infra/conf/blackhole.go: freedom.Config with a
            // blocking firewall rule; sender streamSettings nilled.
            let settings: conf::blackhole::BlackholeConfig =
                parse_settings(&outbound.settings, "blackhole")?;
            let reply = match settings.response_type().unwrap_or("none") {
                "none" => None,
                "http" => Some(wire::proxy::freedom::Reply {
                    r#type: "http".into(),
                    custom_response_data: Vec::new(),
                }),
                other => {
                    let data = settings
                        .response
                        .as_ref()
                        .and_then(|response| response.get("customResponseData"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if other == "custom" || !data.is_empty() {
                        use crate::common::base64::Engine;
                        Some(wire::proxy::freedom::Reply {
                            r#type: "custom".into(),
                            custom_response_data:
                                crate::common::base64::engine::general_purpose::STANDARD
                                    .decode(data)
                                    .map_err(|e| {
                                        Error::Config(format!(
                                            "convert pb: invalid blackhole customResponseData: {e}"
                                        ))
                                    })?,
                        })
                    } else {
                        return Err(unsupported(&format!("blackhole response {other}")));
                    }
                }
            };
            (
                typed(
                    "xray.proxy.freedom.Config",
                    wire::proxy::freedom::Config {
                        domain_strategy: 0,
                        destination_override: None,
                        user_level: 0,
                        fragment: None,
                        noises: Vec::new(),
                        firewall: vec![wire::proxy::freedom::FirewallConfig {
                            action: 1,
                            networks: Vec::new(),
                            port_list: None,
                            ip: Vec::new(),
                            delay: None,
                            log_level: None,
                            reply,
                        }],
                    }
                    .encode_to_vec(),
                ),
                true,
            )
        }
        "socks" => {
            let settings: conf::socks::SocksClientConfig =
                parse_settings(&outbound.settings, "socks")?;
            (
                typed(
                    "xray.proxy.socks.ClientConfig",
                    settings.build()?.encode_to_vec(),
                ),
                false,
            )
        }
        "http" => {
            let settings: conf::http::HttpClientConfig =
                parse_settings(&outbound.settings, "http")?;
            (
                typed(
                    "xray.proxy.http.ClientConfig",
                    settings.build()?.encode_to_vec(),
                ),
                false,
            )
        }
        "shadowsocks" => {
            let settings: conf::shadowsocks::ShadowsocksOutboundConfig =
                parse_settings(&outbound.settings, "shadowsocks")?;
            (
                typed(
                    "xray.proxy.shadowsocks.ClientConfig",
                    settings.build()?.encode_to_vec(),
                ),
                false,
            )
        }
        "trojan" => {
            let settings: conf::trojan::TrojanOutboundConfig =
                parse_settings(&outbound.settings, "trojan")?;
            (
                typed(
                    crate::proxy::trojan::config::OUTBOUND,
                    settings.build()?.encode_to_vec(),
                ),
                false,
            )
        }
        "vless" => {
            let settings: conf::vless::VlessOutboundConfig =
                parse_settings(&outbound.settings, "vless")?;
            let (address, port, client) = if let Some(target) = settings.vnext.first() {
                let client = target
                    .users
                    .first()
                    .ok_or_else(|| Error::Config("convert pb: vless user is missing".into()))?;
                (
                    target.address.clone().unwrap_or_default(),
                    target.port.unwrap_or(0),
                    client.clone(),
                )
            } else {
                (
                    settings.address.clone().unwrap_or_default(),
                    settings.port.unwrap_or(0),
                    conf::vless::VlessClient {
                        id: settings.id.clone().unwrap_or_default(),
                        flow: settings.flow.clone(),
                        encryption: settings.encryption.clone(),
                        testpre: settings.testpre,
                        ..Default::default()
                    },
                )
            };
            let multiplex = settings.multiplex.as_ref().map(|mux| {
                crate::proxy::vless::account::MultiplexProto {
                    concurrency: mux.concurrency,
                    xudp_concurrency: mux.xudp_concurrency,
                    xudp_proxy_udp443: mux.xudp_proxy_udp443.clone(),
                    max_reuse_times: mux.max_reuse_times,
                    xudp_max_reuse_times: mux.xudp_max_reuse_times,
                }
            });
            (
                typed(
                    "xray.proxy.vless.outbound.Config",
                    crate::proxy::vless::outbound::config_pb::Config {
                        vnext: Some(server_endpoint(
                            &address,
                            port,
                            Some(vless_user(&client, "")?),
                        )),
                        multiplex,
                    }
                    .encode_to_vec(),
                ),
                false,
            )
        }
        "vmess" => {
            let settings: conf::vmess::VmessOutboundConfig =
                parse_settings(&outbound.settings, "vmess")?;
            let target = settings
                .vnext
                .first()
                .ok_or_else(|| Error::Config("convert pb: vmess vnext is missing".into()))?;
            let client = target
                .users
                .first()
                .ok_or_else(|| Error::Config("convert pb: vmess user is missing".into()))?;
            (
                typed(
                    "xray.proxy.vmess.outbound.Config",
                    crate::proxy::vmess::outbound::config_pb::Config {
                        receiver: Some(server_endpoint(
                            target.address.as_deref().unwrap_or_default(),
                            target.port.unwrap_or(0),
                            Some(vmess_user(client)),
                        )),
                        multiplex: None,
                    }
                    .encode_to_vec(),
                ),
                false,
            )
        }
        "hysteria" => {
            let settings: conf::hysteria::HysteriaClientConfig =
                parse_settings(&outbound.settings, "hysteria")?;
            let built = settings.build()?;
            let server = built.server.map(|destination| {
                server_endpoint(&destination.address.to_string(), destination.port, None)
            });
            (
                typed(
                    "xray.proxy.hysteria.ClientConfig",
                    crate::proxy::hysteria::config_pb::ClientConfig { server }.encode_to_vec(),
                ),
                false,
            )
        }
        "masque" => {
            let settings: conf::masque::MasqueClientConfig =
                parse_settings(&outbound.settings, "masque")?;
            (
                typed(
                    "xray.proxy.masque.ClientConfig",
                    settings.build()?.encode_to_vec(),
                ),
                false,
            )
        }
        "dns" => {
            let settings: conf::dns_proxy::DnsProxyConfig =
                parse_settings(&outbound.settings, "dns")?;
            (
                typed("xray.proxy.dns.Config", settings.build()?.encode_to_vec()),
                false,
            )
        }
        "ssh" => {
            let settings: crate::proxy::ssh::Settings = parse_settings(&outbound.settings, "ssh")?;
            (
                typed(
                    crate::proxy::ssh::config::OUTBOUND_TYPE_URL,
                    crate::proxy::ssh::config_pb::OutboundConfig {
                        address: settings.address,
                        port: Some(u32::from(settings.port)),
                        username: settings.username,
                        password: settings.password,
                        host_key: settings.host_key,
                        connect_timeout: Some(settings.connect_timeout),
                        keep_alive: Some(settings.keep_alive),
                        compression: Some(settings.compression),
                        udp_gateway_host: Some(settings.udp_gateway_host),
                        udp_gateway_ports: settings
                            .udp_gateway_ports
                            .into_iter()
                            .map(u32::from)
                            .collect(),
                        udp_enabled: Some(settings.udp_enabled),
                        dns_over_tcp: Some(settings.dns_over_tcp),
                    }
                    .encode_to_vec(),
                ),
                false,
            )
        }
        "loopback" => {
            let settings: conf::loopback::LoopbackConfig =
                parse_settings(&outbound.settings, "loopback")?;
            (
                typed(
                    crate::proxy::loopback::config_pb::TYPE_NAME,
                    crate::proxy::loopback::config_pb::Config {
                        inbound_tag: settings.inbound_tag.clone(),
                        sniffing: sniffing_pb(&settings.sniffing)?,
                    }
                    .encode_to_vec(),
                ),
                false,
            )
        }
        other => return Err(unsupported(&format!("outbound protocol {other}"))),
    })
}

fn inbound_handler_pb(
    inbound: &InboundConfig,
) -> Result<crate::core::config_pb::InboundHandlerConfig> {
    let follow_redirect = inbound
        .settings
        .as_ref()
        .and_then(|settings| settings.get("followRedirect"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let receiver = wire::app::proxyman::ReceiverConfig {
        port_list: inbound.port.clone(),
        listen: inbound.listen.as_deref().map(ip_or_domain),
        stream_settings: stream_config_pb(
            inbound.stream_settings.as_ref(),
            true,
            &inbound.protocol,
        )?,
        receive_original_destination: follow_redirect,
        sniffing_settings: sniffing_pb(&inbound.sniffing)?,
    };
    Ok(crate::core::config_pb::InboundHandlerConfig {
        tag: inbound.tag.clone().unwrap_or_default(),
        receiver_settings: Some(TypedMessage::new(
            "xray.app.proxyman.ReceiverConfig",
            receiver.encode_to_vec(),
        )),
        proxy_settings: Some(inbound_proxy_settings(inbound)?),
    })
}

fn outbound_handler_pb(
    outbound: &OutboundConfig,
) -> Result<crate::core::config_pb::OutboundHandlerConfig> {
    if outbound.mux.as_ref().is_some_and(|mux| !mux.is_null()) {
        // Go infra/conf OutboundDetourConfig.Build: the legacy
        // "mux" section is ignored with this warning; modern
        // multiplex lives in settings.multiplex.
        crate::common::errors::log_warning(
            "The legacy \"mux\" setting is ignored. To enable Multiplex for VLESS or VMess outbounds, use \"settings.multiplex\". If Multiplex is disabled, Xray will use ordinary outbound connections.",
        );
    }
    let (proxy_settings, drop_stream) = outbound_proxy_settings(outbound)?;
    let stream_settings = if drop_stream {
        None
    } else {
        stream_config_pb(outbound.stream_settings.as_ref(), false, &outbound.protocol)?
    };
    // Go migrates freedom targetStrategy into sockopt.domainStrategy.
    let mut stream_settings = stream_settings;
    if outbound.protocol.eq_ignore_ascii_case("freedom") {
        let settings: crate::infra::conf::freedom::FreedomConfig =
            parse_settings(&outbound.settings, "freedom")?;
        let strategy = domain_strategy_number(
            settings
                .target_strategy
                .as_deref()
                .or(settings.domain_strategy.as_deref()),
        )?;
        if strategy != 0 {
            let stream = stream_settings.get_or_insert_with(Default::default);
            let socket = stream.socket_settings.get_or_insert_with(Default::default);
            if socket.domain_strategy == 0 {
                socket.domain_strategy = strategy;
            }
        }
    }
    // Go OutboundDetourConfig.Build: sendThrough addr[/prefix] ->
    // SenderConfig.via + via_cidr; domain other than origin/srcip
    // (without CIDR) is "unable to send through".
    let (via, via_cidr) = match outbound.send_through.as_deref() {
        None => (None, String::new()),
        Some(value) => {
            let (addr, prefix) = match value.split_once('/') {
                Some((addr, prefix)) => (addr, prefix.to_owned()),
                None => {
                    if addr_is_domain(value) && value != "origin" && value != "srcip" {
                        return Err(crate::common::errors::Error::Message(format!(
                            "infra/conf: unable to send through: {value}"
                        )));
                    }
                    (value, String::new())
                }
            };
            (Some(ip_or_domain(addr)), prefix)
        }
    };
    let sender = wire::app::proxyman::SenderConfig {
        via,
        stream_settings,
        via_cidr,
        target_strategy: 0,
    };
    Ok(crate::core::config_pb::OutboundHandlerConfig {
        tag: outbound.tag.clone().unwrap_or_default(),
        sender_settings: Some(TypedMessage::new(
            "xray.app.proxyman.SenderConfig",
            sender.encode_to_vec(),
        )),
        proxy_settings: Some(proxy_settings),
        expire: 0,
        comment: String::new(),
    })
}

// ---- app entries ----

fn log_app(config: &Config) -> (Value, Vec<u8>) {
    // Go DefaultLogConfig: errorLogType Console, errorLogLevel Warning.
    let mut level = "Warning";
    let mut level_number = 2u64;
    let mut error_path = String::new();
    let mut access_path = String::new();
    if let Some(log) = &config.log {
        if let Some(loglevel) = &log.loglevel {
            let normalized = loglevel.to_lowercase();
            let (name, number) = match normalized.as_str() {
                "debug" => ("Debug", 4),
                "info" => ("Info", 3),
                "warning" => ("Warning", 2),
                "error" => ("Error", 1),
                "none" => ("Unknown", 0),
                _ => ("Warning", 2),
            };
            level = name;
            level_number = number;
        }
        error_path = log.error.clone().unwrap_or_default();
        access_path = log.access.clone().unwrap_or_default();
    }
    let mut map = Map::new();
    if !access_path.is_empty() {
        map.insert("accessLogPath".into(), Value::String(access_path.clone()));
        map.insert("accessLogType".into(), Value::String("File".into()));
    }
    map.insert("errorLogLevel".into(), Value::String(level.into()));
    if !error_path.is_empty() {
        map.insert("errorLogPath".into(), Value::String(error_path.clone()));
        map.insert("errorLogType".into(), Value::String("File".into()));
    } else {
        map.insert("errorLogType".into(), Value::String("Console".into()));
    }
    let mut encoded = Vec::new();
    let push_varint = |encoded: &mut Vec<u8>, mut value: u64| {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                encoded.push(byte);
                break;
            }
            encoded.push(byte | 0x80);
        }
    };
    // field 1 errorLogType (Console=1, File=2), field 2 errorLogLevel,
    // field 3 errorLogPath, field 4 accessLogType, field 5 accessLogPath.
    encoded.push(0x08);
    push_varint(&mut encoded, if error_path.is_empty() { 1 } else { 2 });
    encoded.push(0x10);
    push_varint(&mut encoded, level_number);
    if !error_path.is_empty() {
        encoded.push(0x1a);
        push_varint(&mut encoded, error_path.len() as u64);
        encoded.extend_from_slice(error_path.as_bytes());
    }
    if !access_path.is_empty() {
        encoded.push(0x20);
        push_varint(&mut encoded, 2);
        encoded.push(0x2a);
        push_varint(&mut encoded, access_path.len() as u64);
        encoded.extend_from_slice(access_path.as_bytes());
    }
    (Value::Object(map), encoded)
}

fn parse_duration_ns(value: &str) -> Result<i64> {
    // Go time.ParseDuration subset used by observatory configs.
    let value = value.trim();
    if value.is_empty() {
        return Ok(0);
    }
    let mut total: i128 = 0;
    let mut rest = value;
    while !rest.is_empty() {
        let split = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
            .ok_or_else(|| Error::Config(format!("convert pb: invalid duration {value}")))?;
        let (number, tail) = rest.split_at(split);
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_len);
        let amount: f64 = number
            .parse()
            .map_err(|_| Error::Config(format!("convert pb: invalid duration {value}")))?;
        let multiplier: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            other => {
                return Err(Error::Config(format!(
                    "convert pb: invalid duration unit {other}"
                )));
            }
        };
        total += (amount * multiplier as f64) as i128;
        rest = next;
    }
    i64::try_from(total)
        .map_err(|_| Error::Config(format!("convert pb: duration out of range {value}")))
}

fn duration_value_ns(value: &Option<Value>) -> Result<i64> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(text)) => parse_duration_ns(text),
        Some(Value::Number(number)) => Ok(number.as_i64().unwrap_or(0)),
        _ => Err(Error::Config("convert pb: invalid duration value".into())),
    }
}

/// App list in Go `conf.Config.Build` order, with real settings bytes.
fn app_entries(config: &Config) -> Result<Vec<(&'static str, Vec<u8>)>> {
    let mut apps: Vec<(&'static str, Vec<u8>)> = Vec::new();
    if let Some(fake_dns) = &config.fake_dns {
        let pools: Vec<crate::infra::conf::fakedns::FakeDnsConfig> =
            serde_json::from_value(fake_dns.clone()).unwrap_or_default();
        let multi = crate::app::dns::fakedns::fakedns_pb::FakeDnsPoolMulti {
            pools: pools
                .iter()
                .map(|pool| crate::app::dns::fakedns::fakedns_pb::FakeDnsPool {
                    ip_pool: pool.ip_pool.clone(),
                    lru_size: pool.pool_size as i64,
                })
                .collect(),
        };
        apps.push((
            "xray.app.dns.fakedns.FakeDnsPoolMulti",
            multi.encode_to_vec(),
        ));
    }
    let (_, log_bytes) = log_app(config);
    apps.push(("xray.app.log.Config", log_bytes));
    apps.push(("xray.app.dispatcher.Config", Vec::new()));
    apps.push(("xray.app.proxyman.OutboundConfig", Vec::new()));
    if let Some(api) = &config.api {
        let service = api
            .services
            .iter()
            .filter_map(|name| {
                let type_name = match name.as_str() {
                    "ReflectionService" => "xray.app.commander.ReflectionConfig",
                    "HandlerService" => "xray.app.proxyman.command.Config",
                    "LoggerService" => "xray.app.log.command.Config",
                    "StatsService" => "xray.app.stats.command.Config",
                    "ObservatoryService" => "xray.core.app.observatory.command.Config",
                    "RoutingService" => "xray.app.router.command.Config",
                    _ => return None,
                };
                Some(TypedMessage::new(type_name, Vec::new()))
            })
            .collect();
        let commander = crate::app::commander::config_pb::Config {
            tag: api.tag.clone(),
            listen: api.listen.clone(),
            service,
        };
        apps.push(("xray.app.commander.Config", commander.encode_to_vec()));
    }
    if let Some(metrics) = &config.metrics {
        apps.push(("xray.app.metrics.Config", metrics.build()?.encode_to_vec()));
    }
    if config.stats.is_some() {
        apps.push(("xray.app.stats.Config", Vec::new()));
    }
    if let Some(routing) = &config.routing {
        apps.push((
            "xray.app.router.Config",
            routing.clone().build()?.encode_to_vec(),
        ));
    }
    if let Some(dns) = &config.dns {
        apps.push((
            "xray.app.dns.Config",
            crate::infra::conf::dns::build(dns)?.encode_to_vec(),
        ));
    }
    if let Some(policy) = &config.policy {
        apps.push(("xray.app.policy.Config", policy.build()?.encode_to_vec()));
    }
    if let Some(observatory) = &config.observatory {
        let proto = crate::app::observatory::config_pb::Config {
            subject_selector: observatory.subject_selectors.clone(),
            probe_url: observatory.probe_url.clone().unwrap_or_default(),
            probe_interval: observatory
                .probe_interval
                .as_deref()
                .map(parse_duration_ns)
                .transpose()?
                .unwrap_or(0),
            enable_concurrency: observatory.enable_concurrency.unwrap_or(false),
        };
        apps.push(("xray.core.app.observatory.Config", proto.encode_to_vec()));
    }
    if let Some(burst) = &config.burst_observatory {
        let ping = burst.ping_config.as_ref().map(|ping| {
            Ok::<_, Error>(
                crate::app::observatory::burst::config_pb::HealthPingConfig {
                    destination: ping.destination.clone().unwrap_or_default(),
                    connectivity: ping.connectivity.clone().unwrap_or_default(),
                    interval: duration_value_ns(&ping.interval)?,
                    sampling_count: ping.sampling.unwrap_or(0) as i32,
                    timeout: duration_value_ns(&ping.timeout)?,
                    http_method: ping.http_method.clone().unwrap_or_default(),
                },
            )
        });
        let proto = crate::app::observatory::burst::config_pb::Config {
            subject_selector: burst.subject_selectors.clone(),
            ping_config: ping.transpose()?,
        };
        apps.push((
            "xray.core.app.observatory.burst.Config",
            proto.encode_to_vec(),
        ));
    }
    if let Some(version) = &config.version {
        let parsed: crate::infra::conf::version::VersionConfig =
            serde_json::from_value(version.clone()).unwrap_or_default();
        let proto = crate::app::version::config_pb::Config {
            core_version: crate::app::version::VERSION.to_string(),
            min_version: parsed.min,
            max_version: parsed.max,
        };
        apps.push(("xray.app.version.Config", proto.encode_to_vec()));
    }
    if let Some(geodata) = &config.geodata {
        apps.push(("xray.app.geodata.Config", geodata.build()?.encode_to_vec()));
    }
    apps.push(("xray.app.proxyman.InboundConfig", Vec::new()));
    Ok(apps)
}

fn proto_config(config: &Config) -> Result<crate::core::config_pb::Config> {
    if config
        .reverse
        .as_ref()
        .is_some_and(|value| !value.is_null())
    {
        // Same removed-feature error as the JSON build (Go
        // Config.Build), not a generic unsupported.
        return Err(Error::Message(
            "common/errors: The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation."
                .into(),
        ));
    }
    Ok(crate::core::config_pb::Config {
        inbound: config
            .inbounds
            .iter()
            .map(inbound_handler_pb)
            .collect::<Result<_>>()?,
        outbound: config
            .outbounds
            .iter()
            .map(outbound_handler_pb)
            .collect::<Result<_>>()?,
        app: app_entries(config)?
            .into_iter()
            .map(|(type_name, value)| TypedMessage::new(type_name, value))
            .collect(),
        extension: Vec::new(),
    })
}

fn typed_json(message: &TypedMessage, inject_type: bool) -> Value {
    let mut value = super::json::typed_message_to_json(message.type_name(), &message.value)
        .unwrap_or_else(|| Value::Object(Map::new()));
    if inject_type && let Value::Object(map) = &mut value {
        map.insert(
            "_TypedMessage_".into(),
            Value::String(message.type_name().to_owned()),
        );
    }
    value
}

fn debug_json(config: &Config, inject_type: bool) -> Result<Value> {
    let proto = proto_config(config)?;
    let mut root = Map::new();
    let apps: Vec<Value> = proto
        .app
        .iter()
        .map(|app| typed_json(app, inject_type))
        .collect();
    root.insert("app".into(), Value::Array(apps));
    if !proto.inbound.is_empty() {
        root.insert(
            "inbound".into(),
            Value::Array(
                proto
                    .inbound
                    .iter()
                    .map(|inbound| {
                        let mut map = Map::new();
                        if let Some(proxy) = &inbound.proxy_settings {
                            map.insert("proxySettings".into(), typed_json(proxy, inject_type));
                        }
                        if let Some(receiver) = &inbound.receiver_settings {
                            map.insert(
                                "receiverSettings".into(),
                                typed_json(receiver, inject_type),
                            );
                        }
                        if !inbound.tag.is_empty() {
                            map.insert("tag".into(), Value::String(inbound.tag.clone()));
                        }
                        Value::Object(map)
                    })
                    .collect(),
            ),
        );
    }
    if !proto.outbound.is_empty() {
        root.insert(
            "outbound".into(),
            Value::Array(
                proto
                    .outbound
                    .iter()
                    .map(|outbound| {
                        let mut map = Map::new();
                        if let Some(proxy) = &outbound.proxy_settings {
                            map.insert("proxySettings".into(), typed_json(proxy, inject_type));
                        }
                        if let Some(sender) = &outbound.sender_settings {
                            map.insert("senderSettings".into(), typed_json(sender, inject_type));
                        }
                        if !outbound.tag.is_empty() {
                            map.insert("tag".into(), Value::String(outbound.tag.clone()));
                        }
                        Value::Object(map)
                    })
                    .collect(),
            ),
        );
    }
    Ok(Value::Object(root))
}

pub(crate) fn encode_proto_config(config: &Config) -> Result<Vec<u8>> {
    Ok(proto_config(config)?.encode_to_vec())
}

pub fn execute_convert_pb(
    args: &[OsString],
    output: &mut dyn Write,
) -> std::result::Result<(), Failure> {
    crate::main::commands::base::set_command_name("convert pb");
    crate::main::confloader::external::init_external_loader();
    let (flags, positional) = parse_flags(
        args,
        &["d", "debug", "t", "type"],
        &["o", "outpbfile"],
        PB_USAGE,
    )?;
    let mut opt_file = String::new();
    let mut opt_dump = false;
    let mut opt_type = false;
    for (name, value) in &flags {
        match name.as_str() {
            "o" | "outpbfile" => opt_file = value.clone().unwrap_or_default(),
            "d" | "debug" => opt_dump = value.as_deref() == Some("true"),
            "t" | "type" => opt_type = value.as_deref() == Some("true"),
            _ => {}
        }
    }
    if !opt_file.is_empty() {
        match crate::core::get_format(&opt_file).as_str() {
            "protobuf" | "" => {
                writeln!(output, "Output ProtoBuf file is  {opt_file}")
                    .map_err(|err| fatal(format!("writing output: {err}")))?;
            }
            _ => {
                return Err(fatal(
                    "-outpbfile followed by a possible original config.".into(),
                ));
            }
        }
    } else if !opt_dump {
        return Err(fatal("-outpbfile not specified".into()));
    }
    if positional.is_empty() {
        return Err(fatal(format!(
            "invalid config list length: {}",
            positional.len()
        )));
    }
    let config = crate::core::load_config_files(
        "auto",
        &positional,
        crate::main::confloader::external::config_loader,
    )
    .map_err(|err| fatal(format!("failed to load config: {err}")))?;
    // Go LoadConfig builds the config; surface build errors the same way.
    config
        .clone()
        .build()
        .map_err(|err| fatal(format!("failed to load config: {err}")))?;
    if opt_dump {
        let debug = debug_json(&config, opt_type)
            .map_err(|err| fatal(format!("failed to convert config: {err}")))?;
        let bytes = crate::common::reflect::marshal::json_marshal_without_escape(&debug)
            .map_err(|_| fatal("failed to marshal proto config to json.".into()))?;
        output
            .write_all(&bytes)
            .and_then(|()| output.write_all(b"\n"))
            .map_err(|err| fatal(format!("writing output: {err}")))?;
        return Ok(());
    }
    if !opt_file.is_empty() {
        let bytes = encode_proto_config(&config)
            .map_err(|err| fatal(format!("failed to convert config: {err}")))?;
        std::fs::write(&opt_file, &bytes)
            .map_err(|err| fatal(format!("failed to create proto file: {err}")))?;
    }
    Ok(())
}

pub fn cmd_convert_pb() -> Command {
    Command::new(
        "pb",
        "xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...",
        "Convert multiple json configs to protobuf",
    )
    .with_long(PB_HELP)
    .with_run(|args| {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut output = Vec::new();
        execute_convert_pb(&args, &mut output)
            .map_err(|failure| Error::Message(failure.message))?;
        Ok(String::from_utf8_lossy(&output).into_owned())
    })
}
