use crate::app::{dispatcher::DefaultDispatcher, proxyman::inbound::StreamInboundHandler};
use crate::common::{
    errors::{Error, Result},
    net::{Address, BoxStream, Destination},
    protocol::SessionContext,
    serial::TypedMessage,
};
use crate::core::{
    config_pb::{InboundHandlerConfig, OutboundHandlerConfig},
    wire,
};
use crate::features::outbound::DispatchConnection;
use crate::features::{
    inbound::{InboundHandler, InboundResult},
    outbound::OutboundHandler,
};
use crate::transport::internet::tls::{
    CONFIG_TYPE as TLS_TYPE, TlsServer,
    config_pb::{Config as ApiTlsConfig, certificate::Usage},
};
use async_trait::async_trait;
use prost::Message;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

/// Go inbound/outbound `New`: split the dot-joined key config and
/// base64-raw-url decode each key, ignoring decode errors.
fn decode_dot_keys(value: &str) -> Vec<Vec<u8>> {
    use crate::common::base64::Engine;
    value
        .split('.')
        .map(|segment| {
            crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(segment)
                .unwrap_or_default()
        })
        .collect()
}

fn unsupported(name: &str) -> Error {
    Error::Unsupported(format!(
        "protobuf runtime setting {name} is not implemented"
    ))
}
fn decode<M: Message + Default>(settings: &TypedMessage, expected: &str) -> Result<M> {
    if settings.type_name() != expected {
        return Err(Error::Config(format!(
            "expected {expected}, got {}",
            settings.type_name()
        )));
    }
    M::decode(settings.value.as_slice())
        .map_err(|error| Error::Config(format!("invalid {expected}: {error}")))
}
fn required<'a>(value: &'a Option<TypedMessage>, name: &str) -> Result<&'a TypedMessage> {
    value
        .as_ref()
        .ok_or_else(|| Error::Config(format!("missing {name}")))
}

fn address(config: &wire::common::net::IpOrDomain) -> Result<Address> {
    use wire::common::net::ip_or_domain::Address as WireAddress;
    match config.address.as_ref() {
        Some(WireAddress::Ip(bytes)) if bytes.len() == 4 => Ok(Address::ip(IpAddr::from(
            <[u8; 4]>::try_from(bytes.as_slice()).unwrap(),
        ))),
        Some(WireAddress::Ip(bytes)) if bytes.len() == 16 => Ok(Address::ip(IpAddr::from(
            <[u8; 16]>::try_from(bytes.as_slice()).unwrap(),
        ))),
        Some(WireAddress::Domain(domain)) if !domain.is_empty() => {
            Ok(Address::Domain(domain.clone()))
        }
        _ => Err(Error::Config("invalid IPOrDomain address".into())),
    }
}
/// Take tcpmasks/udpmasks out of a protobuf StreamConfig and build
/// the finalmask manager (Go ToMemoryStreamConfig).
fn take_finalmask(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Result<Option<Arc<crate::transport::internet::finalmask::FinalMask>>> {
    let Some(stream) = stream.as_mut() else {
        return Ok(None);
    };
    if stream.tcpmasks.is_empty() && stream.udpmasks.is_empty() {
        return Ok(None);
    }
    let tcpmasks = std::mem::take(&mut stream.tcpmasks);
    let udpmasks = std::mem::take(&mut stream.udpmasks);
    crate::infra::conf::transport_finalmask::build_finalmask_manager_prost(&tcpmasks, &udpmasks)
}

/// Take quic_params out of a protobuf StreamConfig (Go
/// ToMemoryStreamConfig QuicParams).
fn take_quic_params(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Option<crate::transport::internet::config_pb::QuicParams> {
    let params = stream.as_mut()?.quic_params.take()?;
    Some(crate::transport::internet::config_pb::QuicParams {
        congestion: params.congestion,
        bbr_profile: params.bbr_profile,
        brutal_up: params.brutal_up,
        brutal_down: params.brutal_down,
        brutal_disable_loss_compensation: params.brutal_disable_loss_compensation,
        init_stream_receive_window: params.init_stream_receive_window,
        max_stream_receive_window: params.max_stream_receive_window,
        init_conn_receive_window: params.init_conn_receive_window,
        max_conn_receive_window: params.max_conn_receive_window,
        max_idle_timeout: params.max_idle_timeout,
        keep_alive_period: params.keep_alive_period,
        disable_path_mtu_discovery: params.disable_path_mtu_discovery,
        disable_chrome_parrot: params.disable_chrome_parrot,
        disable_gso: params.disable_gso,
        max_incoming_streams: params.max_incoming_streams,
        disable_stateless_reset: params.disable_stateless_reset,
    })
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
struct WebSocketConfigPb {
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
    // Fork extension (Xray-core-fork httpupgrade/config.proto).
    #[prost(string, tag = "7")]
    raw_request: String,
    #[prost(uint32, tag = "9")]
    raw_request_response_timeout_ms: u32,
}

/// Go `transport/internet/tcp/config.proto` Config.
#[derive(Clone, PartialEq, prost::Message)]
struct TcpConfigPb {
    #[prost(message, optional, tag = "2")]
    header_settings: Option<crate::common::serial::TypedMessage>,
    #[prost(bool, tag = "3")]
    accept_proxy_protocol: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RangeConfigPb {
    #[prost(int32, tag = "1")]
    from: i32,
    #[prost(int32, tag = "2")]
    to: i32,
}

impl RangeConfigPb {
    fn runtime(&self) -> crate::transport::internet::splithttp::config::RangeConfig {
        crate::transport::internet::splithttp::config::RangeConfig::new(self.from, self.to)
    }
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

impl XmuxConfigPb {
    fn runtime(&self) -> crate::transport::internet::splithttp::config::XmuxConfig {
        crate::transport::internet::splithttp::config::XmuxConfig {
            max_concurrency: self.max_concurrency.as_ref().map(|r| r.runtime()),
            max_connections: self.max_connections.as_ref().map(|r| r.runtime()),
            c_max_reuse_times: self.c_max_reuse_times.as_ref().map(|r| r.runtime()),
            h_max_request_times: self.h_max_request_times.as_ref().map(|r| r.runtime()),
            h_max_reusable_secs: self.h_max_reusable_secs.as_ref().map(|r| r.runtime()),
            h_keep_alive_period: self.h_keep_alive_period,
        }
    }
}

/// Go `transport/internet/splithttp/config.proto` Config, all fields.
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
    session_id_placement: String,
    #[prost(string, tag = "21")]
    session_id_key: String,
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
    #[prost(int32, tag = "27")]
    server_max_header_bytes: i32,
    #[prost(string, tag = "28")]
    session_id_table: String,
    #[prost(message, optional, tag = "29")]
    session_id_length: Option<RangeConfigPb>,
    #[prost(bytes = "vec", tag = "30")]
    h2_params: Vec<u8>,
}

impl SplitHttpConfigPb {
    fn runtime(&self) -> Result<crate::transport::internet::SplitHttpConfig> {
        let mut config = crate::transport::internet::SplitHttpConfig::default();
        if !self.host.is_empty() {
            config.host = self.host.clone();
        }
        if !self.path.is_empty() {
            config.path = self.path.clone();
        }
        if !self.mode.is_empty() {
            config.mode = self.mode.clone();
        }
        if !self.headers.is_empty() {
            config.headers = self.headers.clone();
        }
        config.x_padding_bytes = self.x_padding_bytes.as_ref().map(|r| r.runtime());
        config.no_grpc_header = self.no_grpc_header;
        config.no_sse_header = self.no_sse_header;
        config.sc_max_each_post_bytes = self.sc_max_each_post_bytes.as_ref().map(|r| r.runtime());
        config.sc_min_posts_interval_ms =
            self.sc_min_posts_interval_ms.as_ref().map(|r| r.runtime());
        config.sc_max_buffered_posts = self.sc_max_buffered_posts;
        config.sc_stream_up_server_secs =
            self.sc_stream_up_server_secs.as_ref().map(|r| r.runtime());
        config.xmux = self.xmux.as_ref().map(|x| x.runtime());
        if let Some(download) = &self.download_settings {
            config.download_settings = Some(download_stream_json(download)?);
        }
        config.x_padding_obfs_mode = self.x_padding_obfs_mode;
        config.x_padding_key = self.x_padding_key.clone();
        config.x_padding_header = self.x_padding_header.clone();
        config.x_padding_placement = self.x_padding_placement.clone();
        config.x_padding_method = self.x_padding_method.clone();
        config.uplink_http_method = self.uplink_http_method.clone();
        config.session_placement = self.session_id_placement.clone();
        config.session_key = self.session_id_key.clone();
        config.seq_placement = self.seq_placement.clone();
        config.seq_key = self.seq_key.clone();
        config.uplink_data_placement = self.uplink_data_placement.clone();
        config.uplink_data_key = self.uplink_data_key.clone();
        config.uplink_chunk_size = self.uplink_chunk_size.as_ref().map(|r| r.runtime());
        config.server_max_header_bytes = self.server_max_header_bytes;
        config.session_id_table = self.session_id_table.clone();
        config.session_id_length = self.session_id_length.as_ref().map(|r| r.runtime());
        if !self.h2_params.is_empty() {
            config.h2_params = Some(
                serde_json::from_slice(&self.h2_params)
                    .map_err(|e| Error::Config(format!("invalid h2Params: {e}")))?,
            );
        }
        config.normalized()
    }
}

/// Prost downloadSettings (a nested StreamConfig) as the JSON
/// streamSettings shape the splithttp download runtime consumes.
fn download_stream_json(
    stream: &wire::transport::internet::StreamConfig,
) -> Result<serde_json::Value> {
    let network = stream.protocol_name.to_ascii_lowercase();
    if !matches!(network.as_str(), "splithttp" | "xhttp") {
        return Err(unsupported("downloadSettings transport"));
    }
    if !stream.tcpmasks.is_empty()
        || !stream.udpmasks.is_empty()
        || stream.quic_params.is_some()
        || stream.socket_settings.is_some()
    {
        return Err(unsupported("downloadSettings finalmask/quicParams/sockopt"));
    }
    let mut value = serde_json::json!({
        "network": "xhttp",
        "port": stream.port,
    });
    if let Some(addr) = &stream.address {
        value["address"] = serde_json::Value::String(address(addr)?.to_string());
    }
    if let Some(typed) = stream
        .transport_settings
        .iter()
        .find(|s| s.protocol_name.eq_ignore_ascii_case(&network))
        .and_then(|s| s.settings.as_ref())
    {
        let cfg: SplitHttpConfigPb = decode(typed, "xray.transport.internet.splithttp.Config")?;
        value["xhttpSettings"] = serde_json::to_value(cfg.runtime()?)
            .map_err(|e| Error::Config(format!("downloadSettings xhttpSettings: {e}")))?;
    }
    if !stream.security_type.is_empty() {
        if stream.security_type != TLS_TYPE {
            return Err(unsupported("downloadSettings security"));
        }
        value["security"] = serde_json::Value::String("tls".into());
        if let Some(setting) = stream.security_settings.first() {
            let tls = ApiTlsConfig::decode(setting.value.as_slice())
                .map_err(|e| Error::Config(format!("invalid download TLS settings: {e}")))?;
            // OneRing's internal fingerprint folds back into
            // the serverName marker for the JSON runtime.
            let (server_name, fingerprint) = match tls
                .fingerprint
                .to_ascii_lowercase()
                .strip_prefix("onering:")
            {
                Some(bug) if !tls.server_name.is_empty() => {
                    (format!("onering:{}:{bug}", tls.server_name), String::new())
                }
                _ => (tls.server_name, tls.fingerprint),
            };
            value["tlsSettings"] = serde_json::json!({
                "serverName": server_name,
                "alpn": tls.next_protocol,
                "fingerprint": fingerprint,
            });
        }
    }
    Ok(value)
}

/// Go `transport/internet/reality/config.proto` Config.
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

#[derive(Clone, PartialEq, prost::Message)]
struct LimitFallbackPb {
    #[prost(uint64, tag = "1")]
    after_bytes: u64,
    #[prost(uint64, tag = "2")]
    bytes_per_sec: u64,
    #[prost(uint64, tag = "3")]
    burst_bytes_per_sec: u64,
}

const REALITY_TYPE: &str = "xray.transport.internet.reality.Config";

enum ApiSecurity {
    None,
    Tls(ApiTlsConfig),
    Reality(Box<RealityConfigPb>),
}

/// Transport extracted from a protobuf StreamConfig (Go
/// ToMemoryStreamConfig ProtocolSettings); security/masks stay in the
/// stream for the TLS/finalmask handling around it.
enum ApiTransport {
    Grpc(crate::transport::internet::grpc::GrpcConfig),
    Kcp(crate::transport::internet::kcp::KcpConfig),
    XHttp(crate::transport::internet::SplitHttpConfig),
    WebSocket {
        path: String,
        host: Option<String>,
        headers: std::collections::HashMap<String, String>,
        heartbeat: u32,
        ed: u32,
        accept_proxy_protocol: bool,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: std::collections::HashMap<String, String>,
        accept_proxy_protocol: bool,
        raw_request: Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>,
    },
    Hysteria(crate::transport::internet::hysteria::Config),
    Masque(crate::transport::internet::masque::Config),
}

fn take_transport(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Result<Option<ApiTransport>> {
    let Some(settings) = stream.as_mut() else {
        return Ok(None);
    };
    let network = settings.protocol_name.to_ascii_lowercase();
    if !matches!(
        network.as_str(),
        "grpc"
            | "kcp"
            | "mkcp"
            | "xhttp"
            | "splithttp"
            | "websocket"
            | "ws"
            | "httpupgrade"
            | "hysteria"
            | "masque"
    ) {
        return Ok(None);
    }
    // Go TransportConfig protocol names: mkcp/websocket/splithttp.
    let settings_name = match network.as_str() {
        "kcp" => "mkcp",
        "ws" => "websocket",
        "xhttp" => "splithttp",
        other => other,
    };
    let typed = settings
        .transport_settings
        .iter()
        .find(|s| {
            s.protocol_name.eq_ignore_ascii_case(settings_name)
                || s.protocol_name.eq_ignore_ascii_case(&network)
        })
        .and_then(|s| s.settings.as_ref());
    let transport = match network.as_str() {
        "grpc" => {
            let cfg: GrpcConfigPb = match typed {
                Some(t) => decode(t, "xray.transport.internet.grpc.Config")?,
                None => Default::default(),
            };
            ApiTransport::Grpc(crate::transport::internet::grpc::GrpcConfig {
                authority: cfg.authority,
                service_name: cfg.service_name,
                multi_mode: cfg.multi_mode,
                idle_timeout: cfg.idle_timeout.max(0) as u32,
                health_check_timeout: cfg.health_check_timeout.max(0) as u32,
                permit_without_stream: cfg.permit_without_stream,
                initial_windows_size: cfg.initial_windows_size.max(0),
                user_agent: cfg.user_agent,
            })
        }
        "kcp" | "mkcp" => {
            let cfg: KcpConfigPb = match typed {
                Some(t) => decode(t, "xray.transport.internet.kcp.Config")?,
                None => Default::default(),
            };
            let mut config = crate::transport::internet::kcp::KcpConfig::default();
            if cfg.mtu != 0 {
                config.mtu = cfg.mtu;
            }
            if cfg.tti != 0 {
                config.tti = cfg.tti;
            }
            if cfg.uplink_capacity != 0 {
                config.uplink_capacity = cfg.uplink_capacity;
            }
            if cfg.downlink_capacity != 0 {
                config.downlink_capacity = cfg.downlink_capacity;
            }
            if cfg.max_sending_window != 0 {
                config.write_buffer_size = cfg.max_sending_window;
            }
            ApiTransport::Kcp(config)
        }
        "websocket" | "ws" => {
            let cfg: WebSocketConfigPb = match typed {
                Some(t) => decode(t, "xray.transport.internet.websocket.Config")?,
                None => Default::default(),
            };
            let host = if cfg.host.trim().is_empty() {
                cfg.header
                    .iter()
                    .find(|(k, v)| k.eq_ignore_ascii_case("host") && !v.trim().is_empty())
                    .map(|(_, v)| v.trim().to_string())
            } else {
                Some(cfg.host.trim().to_string())
            };
            ApiTransport::WebSocket {
                path: if cfg.path.trim().is_empty() {
                    "/".into()
                } else {
                    cfg.path
                },
                host,
                headers: cfg.header,
                heartbeat: cfg.heartbeat_period,
                ed: cfg.ed,
                accept_proxy_protocol: cfg.accept_proxy_protocol,
            }
        }
        "httpupgrade" => {
            let cfg: HttpUpgradeConfigPb = match typed {
                Some(t) => decode(t, "xray.transport.internet.httpupgrade.Config")?,
                None => Default::default(),
            };
            if cfg.ed != 0 {
                return Err(unsupported("httpupgrade early data"));
            }
            let host = if cfg.host.trim().is_empty() {
                cfg.header
                    .iter()
                    .find(|(k, v)| k.eq_ignore_ascii_case("host") && !v.trim().is_empty())
                    .map(|(_, v)| v.trim().to_string())
            } else {
                Some(cfg.host.trim().to_string())
            };
            let raw_request = if cfg.raw_request.is_empty() {
                None
            } else {
                let raw = crate::transport::internet::httpupgrade::raw_request::RawRequest {
                    template: cfg.raw_request,
                    response_timeout_ms: if cfg.raw_request_response_timeout_ms == 0 {
                        10_000
                    } else {
                        cfg.raw_request_response_timeout_ms
                    },
                };
                raw.validate()?;
                Some(raw)
            };
            ApiTransport::HttpUpgrade {
                path: if cfg.path.trim().is_empty() {
                    "/".into()
                } else {
                    cfg.path
                },
                host,
                headers: cfg.header,
                accept_proxy_protocol: cfg.accept_proxy_protocol,
                raw_request,
            }
        }
        "hysteria" => {
            let cfg: crate::transport::internet::hysteria::config_pb::Config = match typed {
                Some(t) => decode(t, "xray.transport.internet.hysteria.Config")?,
                None => Default::default(),
            };
            ApiTransport::Hysteria(cfg.into())
        }
        "masque" => {
            let cfg: crate::transport::internet::masque::Config = match typed {
                Some(t) => decode(t, "xray.transport.internet.masque.Config")?,
                None => Default::default(),
            };
            ApiTransport::Masque(cfg)
        }
        _ => {
            let cfg: SplitHttpConfigPb = match typed {
                Some(t) => decode(t, "xray.transport.internet.splithttp.Config")?,
                None => Default::default(),
            };
            ApiTransport::XHttp(cfg.runtime()?)
        }
    };
    settings.protocol_name.clear();
    settings.transport_settings.clear();
    Ok(Some(transport))
}

/// Take the tcp TransportConfig out of a raw/tcp StreamConfig
/// (Go tcp.Config: header_settings + accept_proxy_protocol).
/// Returns None for other transports, whose tcp entry (if any)
/// Go's ToMemoryStreamConfig also ignores.
fn take_tcp_settings(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Result<Option<TcpConfigPb>> {
    let Some(settings) = stream.as_mut() else {
        return Ok(None);
    };
    if !matches!(
        settings.protocol_name.to_ascii_lowercase().as_str(),
        "" | "tcp" | "raw"
    ) {
        return Ok(None);
    }
    let Some(index) = settings
        .transport_settings
        .iter()
        .position(|s| s.protocol_name.eq_ignore_ascii_case("tcp"))
    else {
        return Ok(None);
    };
    let entry = settings.transport_settings.remove(index);
    match entry.settings.as_ref() {
        Some(typed) => Ok(Some(decode(typed, "xray.transport.internet.tcp.Config")?)),
        None => Ok(Some(TcpConfigPb::default())),
    }
}

/// Go tcp.Config: decode the header authenticator config and
/// acceptProxyProtocol. Outbound acceptProxyProtocol is
/// hub-only in Go (the dialer ignores it).
fn decode_tcp_settings(
    tcp: Option<&TcpConfigPb>,
) -> Result<(
    Option<crate::transport::internet::headers::http::Config>,
    bool,
)> {
    let Some(tcp) = tcp else {
        return Ok((None, false));
    };
    let header = match &tcp.header_settings {
        None => None,
        Some(header) => match header.type_name() {
            "xray.transport.internet.headers.noop.ConnectionConfig" => None,
            "xray.transport.internet.headers.http.Config" => {
                Some(decode(header, header.type_name())?)
            }
            other => {
                return Err(Error::Config(format!(
                    "invalid TCP header config > unknown config id: {other}"
                )));
            }
        },
    };
    Ok((header, tcp.accept_proxy_protocol))
}

/// A tcp TransportConfig carrying an http header while the
/// stream protocol is not raw/tcp (httpcustom, slowdns, ws,
/// ...). `take_tcp_settings` only consumes it on raw/tcp and
/// the other transport consumers clear `transport_settings`,
/// so without this probe the header would drop silently.
/// Go ignores such an entry for its own protocols; the SSH
/// extension rejects it (header only on raw/tcp). A noop
/// header entry is not stray.
fn stray_tcp_http_header(stream: Option<&wire::transport::internet::StreamConfig>) -> bool {
    let Some(settings) = stream else {
        return false;
    };
    if matches!(
        settings.protocol_name.to_ascii_lowercase().as_str(),
        "" | "tcp" | "raw"
    ) {
        return false;
    }
    settings.transport_settings.iter().any(|entry| {
        entry.protocol_name.eq_ignore_ascii_case("tcp")
            && entry
                .settings
                .as_ref()
                .and_then(|typed| {
                    decode::<TcpConfigPb>(typed, "xray.transport.internet.tcp.Config").ok()
                })
                .and_then(|tcp| tcp.header_settings)
                .is_some_and(|header| {
                    header.type_name() == "xray.transport.internet.headers.http.Config"
                })
    })
}

fn raw_stream(stream: Option<&wire::transport::internet::StreamConfig>) -> Result<()> {
    if let Some(stream) = stream {
        let mut remainder = stream.clone();
        let network = std::mem::take(&mut remainder.protocol_name);
        if !matches!(network.as_str(), "" | "tcp" | "raw") {
            return Err(unsupported("transport protocol"));
        }
        if remainder != wire::transport::internet::StreamConfig::default() {
            return Err(unsupported("stream settings beyond raw TCP"));
        }
    }
    Ok(())
}

fn endpoint_tls(
    stream: Option<&wire::transport::internet::StreamConfig>,
    endpoint: Option<&wire::common::protocol::ServerEndpoint>,
) -> Result<Option<(crate::transport::internet::TlsClient, String)>> {
    let host = endpoint
        .and_then(|server| server.address.as_ref())
        .map(address)
        .transpose()?
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    outbound_api_tls(stream, host.trim_matches(['[', ']']))
}

fn api_security(stream: Option<&wire::transport::internet::StreamConfig>) -> Result<ApiSecurity> {
    let Some(stream) = stream else {
        return Ok(ApiSecurity::None);
    };
    let mut remainder = stream.clone();
    let network = std::mem::take(&mut remainder.protocol_name);
    if !matches!(network.as_str(), "" | "tcp" | "raw") {
        return Err(unsupported("transport protocol"));
    }
    let security_type = std::mem::take(&mut remainder.security_type);
    let security_settings = std::mem::take(&mut remainder.security_settings);
    if remainder != wire::transport::internet::StreamConfig::default() {
        return Err(unsupported("stream fields beyond TLS"));
    }
    if security_type.is_empty() && security_settings.is_empty() {
        return Ok(ApiSecurity::None);
    }
    if security_settings.len() != 1 {
        return Err(unsupported("stream security"));
    }
    let setting = &security_settings[0];
    if security_type == REALITY_TYPE {
        if setting.type_name() != REALITY_TYPE {
            return Err(Error::Config(format!(
                "REALITY security type mismatch: {}",
                setting.type_name()
            )));
        }
        let reality = RealityConfigPb::decode(setting.value.as_slice())
            .map_err(|error| Error::Config(format!("invalid REALITY settings: {error}")))?;
        return Ok(ApiSecurity::Reality(Box::new(reality)));
    }
    if security_type != TLS_TYPE {
        return Err(unsupported("stream security"));
    }
    if setting.type_name() != TLS_TYPE {
        return Err(Error::Config(format!(
            "TLS security type mismatch: {}",
            setting.type_name()
        )));
    }
    let tls = ApiTlsConfig::decode(setting.value.as_slice())
        .map_err(|error| Error::Config(format!("invalid TLS settings: {error}")))?;
    if !tls.cipher_suites.is_empty() || tls.reject_unknown_sni || !tls.master_key_log.is_empty() {
        return Err(unsupported("advanced TLS settings"));
    }
    Ok(ApiSecurity::Tls(tls))
}

fn tls_alpn(protocols: Vec<String>) -> Vec<Vec<u8>> {
    if protocols.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        protocols.into_iter().map(String::into_bytes).collect()
    }
}

#[cfg(test)]
fn inbound_api_security(
    stream: Option<&wire::transport::internet::StreamConfig>,
) -> Result<(
    Option<Arc<TlsServer>>,
    Option<Arc<crate::transport::internet::reality::RealityServer>>,
)> {
    inbound_api_security_alpn(stream, None)
}

fn inbound_api_security_alpn(
    stream: Option<&wire::transport::internet::StreamConfig>,
    alpn_override: Option<Vec<Vec<u8>>>,
) -> Result<(
    Option<Arc<TlsServer>>,
    Option<Arc<crate::transport::internet::reality::RealityServer>>,
)> {
    let tls = match api_security(stream)? {
        ApiSecurity::None => return Ok((None, None)),
        ApiSecurity::Reality(reality) => {
            if reality.private_key.len() != 32 {
                return Err(Error::Config(
                    "REALITY inbound requires a 32-byte private key".into(),
                ));
            }
            if !reality.mldsa65_seed.is_empty() && reality.mldsa65_seed.len() != 32 {
                return Err(Error::Config(
                    "invalid \"mldsa65Seed\": must be 32 bytes".into(),
                ));
            }
            if !reality.mldsa65_seed.is_empty() && reality.mldsa65_seed == reality.private_key {
                return Err(Error::Config(
                    "\"mldsa65Seed\" and \"privateKey\" can not be the same value".into(),
                ));
            }
            let limit = |limit: &Option<LimitFallbackPb>| {
                limit.as_ref().map(|limit| {
                    crate::transport::internet::reality::LimitFallbackConfig {
                        after_bytes: limit.after_bytes,
                        bytes_per_sec: limit.bytes_per_sec,
                        burst_bytes_per_sec: limit.burst_bytes_per_sec,
                    }
                })
            };
            let config = crate::transport::internet::reality::RealityConfig {
                show: reality.show,
                dest: (!reality.dest.is_empty()).then(|| reality.dest.clone()),
                dest_type: (!reality.r#type.is_empty()).then(|| reality.r#type.clone()),
                xver: reality.xver,
                server_names: reality.server_names.clone(),
                private_key: Some(crate::common::hex::encode(&reality.private_key)),
                max_time_diff: (reality.max_time_diff != 0).then_some(reality.max_time_diff),
                short_ids: reality
                    .short_ids
                    .iter()
                    .map(crate::common::hex::encode)
                    .collect(),
                mldsa65_seed: (!reality.mldsa65_seed.is_empty()).then(|| {
                    use crate::common::base64::Engine;
                    crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(&reality.mldsa65_seed)
                }),
                limit_fallback_upload: limit(&reality.limit_fallback_upload),
                limit_fallback_download: limit(&reality.limit_fallback_download),
                master_key_log: (!reality.master_key_log.is_empty())
                    .then(|| reality.master_key_log.clone()),
                ..Default::default()
            };
            let server = crate::transport::internet::reality::RealityServer::new(&config)?;
            return Ok((None, Some(Arc::new(server))));
        }
        ApiSecurity::Tls(tls) => tls,
    };
    if !tls.pinned_peer_cert_sha256.is_empty() || !tls.verify_peer_cert_by_name.is_empty() {
        return Err(unsupported("inbound TLS client verification"));
    }
    let [cert] = tls.certificate.as_slice() else {
        return Err(unsupported("inbound TLS requires one certificate"));
    };
    if cert.usage != Usage::Encipherment as i32 || cert.build_chain || cert.ocsp_stapling != 0 {
        return Err(unsupported("inbound TLS certificate options"));
    }
    let mut server = TlsServer::from_pem_with_versions(
        &cert.certificate,
        &cert.key,
        alpn_override.unwrap_or_else(|| tls_alpn(tls.next_protocol)),
        crate::transport::internet::tls::versions(&tls.min_version, &tls.max_version)?,
    )?;
    server.set_session_resumption(tls.enable_session_resumption);
    server.set_curve_preferences(&tls.curve_preferences);
    server.set_ech_keys(&tls.ech_server_keys);
    Ok((Some(Arc::new(server)), None))
}

#[cfg(test)]
fn inbound_api_tls(
    stream: Option<&wire::transport::internet::StreamConfig>,
) -> Result<Option<Arc<TlsServer>>> {
    Ok(inbound_api_security(stream)?.0)
}

fn outbound_api_tls(
    stream: Option<&wire::transport::internet::StreamConfig>,
    server_address: &str,
) -> Result<Option<(crate::transport::internet::TlsClient, String)>> {
    let tls = match api_security(stream)? {
        ApiSecurity::None => return Ok(None),
        ApiSecurity::Reality(reality) => {
            if reality.public_key.len() != 32 {
                return Err(Error::Config(
                    "REALITY outbound requires a 32-byte public key".into(),
                ));
            }
            let server_name = if reality.server_name.trim().is_empty() {
                reality
                    .server_names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| server_address.to_owned())
            } else {
                reality.server_name.clone()
            };
            let client = crate::transport::internet::reality::RealityClient::new(
                &server_name,
                &crate::common::hex::encode(&reality.public_key),
                &crate::common::hex::encode(&reality.short_id),
            )?
            .with_mldsa65_verify_bytes(&reality.mldsa65_verify)?
            .with_spider_y(&reality.spider_x, &reality.spider_y)
            .with_show(reality.show)
            .with_master_key_log(
                (!reality.master_key_log.is_empty()).then_some(reality.master_key_log.as_str()),
            );
            let tls = crate::transport::internet::TlsClient::reality(
                Arc::new(client),
                Vec::new(),
                &reality.fingerprint,
            )?;
            return Ok(Some((tls, server_name)));
        }
        ApiSecurity::Tls(tls) => tls,
    };
    let mut roots = Vec::new();
    for certificate in tls.certificate {
        if certificate.usage != Usage::AuthorityVerify as i32
            || !certificate.key.is_empty()
            || !certificate.key_path.is_empty()
            || certificate.ocsp_stapling != 0
            || certificate.build_chain
        {
            return Err(unsupported("outbound TLS client certificates"));
        }
        // The paths are metadata on the CLI host. Go builds its root pool
        // from the embedded bytes even for a file-backed certificate.
        if certificate.certificate.is_empty() {
            return Err(Error::Config("empty outbound TLS trust certificate".into()));
        }
        roots.push(certificate.certificate);
    }
    let mut alpn = tls_alpn(tls.next_protocol);
    let mut server_name = if tls.server_name.trim().is_empty() {
        server_address.to_owned()
    } else {
        tls.server_name
    };
    // OneRing via API: either the raw `onering:REAL:BUG`
    // serverName marker or the internal `onering:BUG`
    // fingerprint a converted JSON config carries. Verification
    // is disabled and ALPN forced; pins/names conflict.
    let mut fingerprint = tls.fingerprint;
    let one_ring_marker = crate::transport::internet::tls::parse_one_ring_server_name(&server_name)
        .map_err(Error::Config)?;
    if let Some((real, bug)) = one_ring_marker {
        server_name = real;
        fingerprint = format!("onering:{bug}");
        alpn = vec![b"http/1.1".to_vec()];
    }
    let one_ring = fingerprint.to_ascii_lowercase().starts_with("onering:");
    if one_ring
        && (!tls.pinned_peer_cert_sha256.is_empty() || !tls.verify_peer_cert_by_name.is_empty())
    {
        return Err(Error::Config(
            "OneRing disables certificate verification and cannot be combined with certificate pins or name constraints".into(),
        ));
    }
    let pins = tls
        .pinned_peer_cert_sha256
        .into_iter()
        .map(|pin| {
            pin.try_into()
                .map_err(|_| Error::Config("pinnedPeerCertSha256 requires 32 bytes per pin".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut client = crate::transport::internet::TlsClient::with_versions(
        crate::transport::internet::tls::PeerPolicy::new(
            one_ring,
            pins,
            tls.verify_peer_cert_by_name,
        )?,
        alpn,
        &fingerprint,
        &roots,
        crate::transport::internet::tls::TrustRoots::configured(
            tls.disable_system_root,
            tls.use_system_ca,
        ),
        crate::transport::internet::tls::client_versions(
            &fingerprint,
            &tls.min_version,
            &tls.max_version,
        )?,
    )?
    .with_session_resumption(tls.enable_session_resumption)
    .with_curve_preferences(&tls.curve_preferences);
    if one_ring && !tls.ech_config_list.is_empty() {
        return Err(Error::Config(
            "OneRing's custom ClientHello cannot be combined with ECH".into(),
        ));
    }
    if !tls.ech_config_list.is_empty() {
        client = client.with_ech(
            crate::transport::internet::tls::ech::EchSettings {
                config_list: tls.ech_config_list.clone(),
                sockopt: tls.ech_socket_settings.as_ref().map(|socket| {
                    crate::infra::conf::transport_sockopt::socket_options_from_pb(socket)
                }),
            },
            &tls.ech_server_keys,
            &tls.min_version,
            &tls.max_version,
        );
    }
    Ok(Some((client, server_name)))
}

fn slowdns_stream(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Result<Option<crate::transport::internet::slowdns::config_pb::Config>> {
    let Some(settings) = stream.as_mut().filter(|s| s.protocol_name == "slowdns") else {
        return Ok(None);
    };
    // Xray selects the first matching TransportConfig. Preserve all original
    // payload bytes in Stored{Inbound,Outbound}; consume only a working copy.
    let config = settings
        .transport_settings
        .iter()
        .find(|s| s.protocol_name == "slowdns")
        .and_then(|s| s.settings.as_ref())
        .map(|s| {
            decode(
                s,
                crate::transport::internet::slowdns::config_pb::Config::TYPE_NAME,
            )
        })
        .transpose()?
        .unwrap_or_default();
    let mut remaining = settings.clone();
    remaining.protocol_name.clear();
    remaining.transport_settings.clear();
    if remaining != wire::transport::internet::StreamConfig::default() {
        return Err(unsupported("SlowDNS stream security/socket/address/masks"));
    }
    *stream = None;
    Ok(Some(config))
}

/// Extension transport: HTTP Custom (inbound: every stream
/// protocol; outbound: SSH only, like the JSON runtime).
/// Consumes protocol_name/transport_settings and leaves
/// security (TLS wraps below the payload) in the stream.
fn httpcustom_stream(
    stream: &mut Option<wire::transport::internet::StreamConfig>,
) -> Result<Option<crate::transport::internet::httpcustom::Settings>> {
    let Some(settings) = stream.as_mut().filter(|s| s.protocol_name == "httpcustom") else {
        return Ok(None);
    };
    let config = settings
        .transport_settings
        .iter()
        .find(|s| s.protocol_name == "httpcustom")
        .and_then(|s| s.settings.as_ref())
        .map(|s| {
            decode::<crate::transport::internet::httpcustom::config_pb::Config>(
                s,
                crate::transport::internet::httpcustom::config_pb::TYPE_NAME,
            )
        })
        .transpose()?
        .ok_or_else(|| Error::Config("missing httpcustom transport settings".into()))?;
    settings.protocol_name.clear();
    settings.transport_settings.clear();
    Ok(Some(config.into_settings()?))
}

fn sniffing_request(
    sniffing: Option<wire::app::proxyman::SniffingConfig>,
) -> Result<Option<crate::common::session::SniffingRequest>> {
    // Go BuildSniffingRequest at inbound start: excluded rules
    // compile through the geodata registries (geosite/geoip too).
    sniffing
        .map(|sniff| {
            crate::app::proxyman::config::build_sniffing_request(
                sniff.enabled,
                sniff.destination_override,
                &sniff.domains_excluded,
                &sniff.ips_excluded,
                sniff.metadata_only,
                sniff.route_only,
            )
        })
        .transpose()
}
pub fn inbound(config: InboundHandlerConfig) -> Result<(Vec<SocketAddr>, Arc<dyn InboundHandler>)> {
    // Client-only build (increment 222): inbound whitelist is
    // tun, tproxy (dokodemo-door + sockopt.tproxy), socks, http.
    #[cfg(feature = "client-only")]
    if let Some(proxy) = &config.proxy_settings
        && !matches!(
            proxy.type_name(),
            "xray.proxy.tun.Config"
                | "xray.proxy.dokodemo.Config"
                | "xray.proxy.socks.ServerConfig"
                | "xray.proxy.http.ServerConfig"
        )
    {
        return Err(Error::Unsupported(format!(
            "inbound protocol '{}' is not available in the client-only build (allowed: tun, tproxy, socks, http)",
            proxy.type_name()
        )));
    }
    let receiver: wire::app::proxyman::ReceiverConfig = decode(
        required(&config.receiver_settings, "receiver settings")?,
        "xray.app.proxyman.ReceiverConfig",
    )?;
    // Go TUN inbound owns a network interface, not a listening
    // socket: infra/conf skips port/listen for it and the receiver
    // carries neither. Stream settings are likewise unused (the
    // JSON build ignores them); sniffing still applies. The
    // handler starts its device from the listener group, which
    // owns the dispatcher, so the address list is empty.
    if config
        .proxy_settings
        .as_ref()
        .is_some_and(|proxy| proxy.type_name() == "xray.proxy.tun.Config")
    {
        let proxy = required(&config.proxy_settings, "proxy settings")?;
        let settings: crate::proxy::tun::config_pb::Config = decode(proxy, proxy.type_name())?;
        let handler = crate::proxy::tun::TunInboundHandler::new(
            &config.tag,
            crate::proxy::tun::TunConfig::from_proto(
                &config.tag,
                settings,
                sniffing_request(receiver.sniffing_settings)?,
            ),
        );
        return Ok((
            Vec::new(),
            Arc::new(StoredInbound {
                inner: Arc::new(handler),
                receiver: config.receiver_settings,
                proxy: config.proxy_settings,
            }),
        ));
    }
    let mut stream = receiver.stream_settings.clone();
    // Probe before the transport consumers clear the entry:
    // SSH + tcp http header off raw/tcp must fail clearly.
    let stray_header = stray_tcp_http_header(stream.as_ref());
    let stray_network = stream
        .as_ref()
        .map(|s| s.protocol_name.to_ascii_lowercase())
        .unwrap_or_default();
    if stray_header
        && config
            .proxy_settings
            .as_ref()
            .is_some_and(|proxy| proxy.type_name() == crate::proxy::ssh::config::INBOUND_TYPE_URL)
    {
        return Err(Error::Unsupported(format!(
            "tcp http header on SSH inbound is only supported on raw/tcp, \
             not with protocol={stray_network} (httpcustom/slowdns cannot carry it)"
        )));
    }
    let mut socket_options = if let Some(options) = stream
        .as_mut()
        .and_then(|stream| stream.socket_settings.take())
    {
        let mut remainder = options.clone();
        remainder.receive_original_dest_address = false;
        remainder.mark = 0;
        remainder.tcp_keep_alive_idle = 0;
        remainder.tcp_keep_alive_interval = 0;
        remainder.tcp_congestion.clear();
        remainder.trusted_x_forwarded_for.clear();
        remainder.accept_proxy_protocol = false;
        if remainder != wire::transport::internet::SocketConfig::default() {
            return Err(unsupported(
                "inbound socket fields beyond mark/keepalive/congestion/trustedXForwardedFor/acceptProxyProtocol",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        if options.mark != 0
            || options.tcp_keep_alive_idle != 0
            || options.tcp_keep_alive_interval != 0
            || !options.tcp_congestion.is_empty()
            || options.receive_original_dest_address
        {
            return Err(unsupported("inbound socket options on this platform"));
        }
        Some(crate::transport::internet::SocketOptions {
            receive_original_dest_address: options.receive_original_dest_address,
            mark: options.mark as u32,
            tcp_keep_alive_idle: options.tcp_keep_alive_idle,
            tcp_keep_alive_interval: options.tcp_keep_alive_interval,
            tcp_congestion: Some(options.tcp_congestion),
            trusted_x_forwarded_for: options.trusted_x_forwarded_for,
            accept_proxy_protocol: options.accept_proxy_protocol,
            ..Default::default()
        })
    } else {
        None
    };
    if receiver.receive_original_destination {
        socket_options
            .get_or_insert_with(Default::default)
            .receive_original_dest_address = true;
    }
    let slowdns = slowdns_stream(&mut stream)?;
    if slowdns.is_some() && socket_options.is_some() {
        return Err(unsupported("SlowDNS inbound socket settings"));
    }
    // HTTP Custom inbound prelude layer, every stream
    // protocol; consumed here and applied as a generic
    // worker wrapper below.
    let httpcustom = httpcustom_stream(&mut stream)?;
    let finalmask = take_finalmask(&mut stream)?;
    if finalmask.is_some() && slowdns.is_some() {
        return Err(unsupported("SlowDNS finalmask"));
    }
    let transport = take_transport(&mut stream)?;
    if transport.is_some() && slowdns.is_some() {
        return Err(unsupported("SlowDNS transport"));
    }
    let tcp_settings = take_tcp_settings(&mut stream)?;
    let (tcp_header, tcp_accept_proxy) = decode_tcp_settings(tcp_settings.as_ref())?;
    let quic_params = take_quic_params(&mut stream);
    // Go splithttp hub: H3 iff TLS next-proto is exactly ["h3"].
    let xhttp_h3 = matches!(transport, Some(ApiTransport::XHttp(_)))
        && matches!(api_security(stream.as_ref())?, ApiSecurity::Tls(tls) if tls.next_protocol == ["h3".to_string()]);
    let tls_next_protocol = match api_security(stream.as_ref())? {
        ApiSecurity::Tls(tls) => tls.next_protocol,
        _ => Vec::new(),
    };
    let alpn_override = match &transport {
        Some(ApiTransport::Hysteria(_)) => Some(vec![b"h3".to_vec()]),
        Some(ApiTransport::Masque(_)) => Some(
            tls_next_protocol
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect(),
        ),
        _ => None,
    };
    let (tls_server, reality_server) = inbound_api_security_alpn(stream.as_ref(), alpn_override)?;
    if reality_server.is_some()
        && !matches!(
            transport,
            None | Some(ApiTransport::Grpc(_)) | Some(ApiTransport::XHttp(_))
        )
    {
        // Go infra/conf: REALITY only supports RAW, XHTTP and gRPC.
        return Err(Error::Config(
            "REALITY only supports RAW, XHTTP and gRPC for now.".into(),
        ));
    }
    let ip = match receiver.listen.as_ref().map(address).transpose()? {
        None => IpAddr::from([0, 0, 0, 0]),
        Some(Address::Domain(domain)) if domain == "localhost" => IpAddr::from([127, 0, 0, 1]),
        Some(value) => value
            .as_ip()
            .ok_or_else(|| unsupported("domain/Unix inbound listener"))?,
    };
    let ports = receiver
        .port_list
        .as_ref()
        .ok_or_else(|| Error::Config("missing inbound port list".into()))?;
    let addresses = crate::app::proxyman::inbound::listener::listen_addresses(ip, ports)?;
    let proxy = required(&config.proxy_settings, "proxy settings")?;
    let sniffing_req = sniffing_request(receiver.sniffing_settings)?;
    // Hysteria/MASQUE own their hub listener and TLS (Go hub);
    // no stream wrap, sniffing goes into the server constructor.
    #[cfg(not(feature = "client-only"))]
    if matches!(
        proxy.type_name(),
        "xray.proxy.hysteria.ServerConfig" | "xray.proxy.masque.ServerConfig"
    ) {
        if slowdns.is_some() || socket_options.is_some() {
            return Err(unsupported("hub inbound socket/slowdns settings"));
        }
        let handler: Arc<dyn InboundHandler> = match (proxy.type_name(), transport) {
            ("xray.proxy.hysteria.ServerConfig", Some(ApiTransport::Hysteria(cfg))) => {
                let settings: crate::proxy::hysteria::config_pb::ServerConfig =
                    decode(proxy, proxy.type_name())?;
                let server = crate::proxy::hysteria::HysteriaServer::new(
                    &config.tag,
                    settings.users,
                    crate::transport::internet::hysteria::ListenSettings {
                        config: cfg,
                        tls: tls_server,
                        validator: None,
                        quic_params,
                        finalmask,
                    },
                    sniffing_req,
                )?;
                server.register_arc();
                server
            }
            ("xray.proxy.masque.ServerConfig", Some(ApiTransport::Masque(cfg))) => {
                let settings: crate::proxy::masque::config_pb::ServerConfig =
                    decode(proxy, proxy.type_name())?;
                let server = crate::proxy::masque::server::Server::new(
                    &config.tag,
                    settings,
                    crate::transport::internet::masque::ListenSettings {
                        config: cfg,
                        tls: tls_server,
                        alpn: tls_next_protocol,
                        quic_params,
                        finalmask,
                    },
                    sniffing_req,
                )?;
                server.register_arc();
                server
            }
            _ => return Err(Error::Config("not hysteria/masque transport".into())),
        };
        return Ok((
            addresses,
            Arc::new(StoredInbound {
                inner: handler,
                receiver: config.receiver_settings,
                proxy: config.proxy_settings,
            }),
        ));
    }
    if stray_header && proxy.type_name() == crate::proxy::ssh::config::INBOUND_TYPE_URL {
        return Err(Error::Unsupported(format!(
            "tcp http header on SSH inbound is only supported on raw/tcp, \
             not with protocol={stray_network} (httpcustom/slowdns cannot carry it)"
        )));
    }
    let mut handler: Arc<dyn InboundHandler> = match proxy.type_name() {
        "xray.proxy.dokodemo.Config" => Arc::new(crate::proxy::dokodemo::Server::from_protobuf(
            &config.tag,
            decode(proxy, proxy.type_name())?,
        )?),
        #[cfg(not(feature = "client-only"))]
        crate::proxy::trojan::config::INBOUND => {
            Arc::new(crate::proxy::trojan::Server::from_protobuf(
                &config.tag,
                decode(proxy, proxy.type_name())?,
            )?)
        }
        #[cfg(not(feature = "client-only"))]
        "xray.proxy.shadowsocks.ServerConfig" => {
            let settings: crate::proxy::shadowsocks::config_pb::ServerConfig =
                decode(proxy, proxy.type_name())?;
            crate::proxy::shadowsocks::Server::validate_listener_networks(&settings)?;
            Arc::new(crate::proxy::shadowsocks::Server::from_protobuf(
                &config.tag,
                settings,
            )?)
        }
        "xray.proxy.http.ServerConfig" => {
            let settings: wire::proxy::http::ServerConfig = decode(proxy, proxy.type_name())?;
            Arc::new(crate::proxy::http::Server::with_settings(
                &config.tag,
                crate::proxy::http::config::ServerConfig {
                    accounts: settings.accounts,
                    allow_transparent: settings.allow_transparent,
                    user_level: settings.user_level,
                    ..Default::default()
                },
            ))
        }
        "xray.proxy.socks.ServerConfig" => {
            let settings: wire::proxy::socks::ServerConfig = decode(proxy, proxy.type_name())?;
            if !(0..=1).contains(&settings.auth_type) {
                return Err(Error::Config("unknown SOCKS auth type".into()));
            }
            let ip = settings
                .address
                .as_ref()
                .map(address)
                .transpose()?
                .map(|value| value.to_string());
            Arc::new(crate::proxy::socks::Server::with_settings(
                &config.tag,
                crate::proxy::socks::Settings {
                    auth: Some(
                        if settings.auth_type == 0 {
                            "noauth"
                        } else {
                            "password"
                        }
                        .into(),
                    ),
                    accounts: settings.accounts,
                    udp: settings.udp_enabled,
                    ip,
                    user_level: settings.user_level,
                },
            )?)
        }
        #[cfg(not(feature = "client-only"))]
        "xray.proxy.vless.inbound.Config" => {
            let settings: crate::proxy::vless::inbound::config_pb::Config =
                decode(proxy, proxy.type_name())?;
            let mut server =
                crate::proxy::vless::InboundServer::with_users(&config.tag, settings.users)?;
            if !matches!(settings.decryption.as_str(), "" | "none") {
                // Go inbound New: decryption is the dot-joined keys
                // left by infra/conf parsing, with xorMode/seconds/
                // padding as separate fields.
                let instance = crate::proxy::vless::encryption::ServerInstance::init(
                    decode_dot_keys(&settings.decryption),
                    settings.xor_mode,
                    settings.seconds_from,
                    settings.seconds_to,
                    &settings.padding,
                )
                .map_err(|e| Error::Config(format!("failed to use decryption: {e}")))?;
                server = server.with_decryption(std::sync::Arc::new(instance));
            }
            if !settings.fallbacks.is_empty() {
                server = server.with_fallbacks(
                    settings
                        .fallbacks
                        .into_iter()
                        .map(|fb| crate::proxy::vless::inbound::Fallback {
                            name: fb.name,
                            alpn: fb.alpn,
                            path: fb.path,
                            r#type: fb.r#type,
                            dest: fb.dest,
                            xver: fb.xver,
                        })
                        .collect(),
                );
            }
            Arc::new(server)
        }
        #[cfg(not(feature = "client-only"))]
        "xray.proxy.vmess.inbound.Config" => {
            let settings: crate::proxy::vmess::inbound::config_pb::Config =
                decode(proxy, proxy.type_name())?;
            let default_level = settings.default.map(|d| d.level).unwrap_or_default();
            let mut users = Vec::with_capacity(settings.user.len());
            for user in settings.user {
                let account = user
                    .account
                    .as_ref()
                    .ok_or_else(|| Error::Config("VMess user missing account".into()))?;
                let account: crate::proxy::vmess::account_pb::Account =
                    decode(account, "xray.proxy.vmess.Account")?;
                let id = crate::common::uuid::parse_id(&account.id)
                    .map_err(|e| Error::Config(format!("VMess user id: {e}")))?;
                let level = if user.level != 0 {
                    user.level
                } else {
                    default_level
                };
                users.push(crate::common::protocol::User::with_email(
                    id, user.email, level,
                ));
            }
            Arc::new(crate::proxy::vmess::InboundServer::with_users(
                &config.tag,
                users,
            ))
        }
        #[cfg(not(feature = "client-only"))]
        crate::proxy::ssh::config::INBOUND_TYPE_URL => {
            Arc::new(crate::proxy::ssh::InboundServer::from_protobuf(
                &config.tag,
                crate::proxy::ssh::config::decode_inbound_typed_message(proxy)?,
            )?)
        }
        #[cfg(not(feature = "client-only"))]
        crate::proxy::mixed::config_pb::TYPE_NAME => {
            // Extension proto mirroring socks ServerConfig; the
            // mixed server is the SOCKS server (HTTP dispatch on
            // the same listener), exactly like the JSON runtime.
            let settings: crate::proxy::mixed::config_pb::ServerConfig =
                decode(proxy, proxy.type_name())?;
            if !(0..=1).contains(&settings.auth_type) {
                return Err(Error::Config("unknown mixed auth type".into()));
            }
            let ip = settings
                .address
                .as_ref()
                .map(address)
                .transpose()?
                .map(|value| value.to_string());
            Arc::new(crate::proxy::mixed::Server::with_settings(
                &config.tag,
                crate::proxy::socks::Settings {
                    auth: Some(
                        if settings.auth_type == 0 {
                            "noauth"
                        } else {
                            "password"
                        }
                        .into(),
                    ),
                    accounts: settings.accounts,
                    udp: settings.udp_enabled,
                    ip,
                    user_level: settings.user_level,
                },
            )?)
        }
        #[cfg(not(feature = "client-only"))]
        crate::proxy::dns_router::config_pb::TYPE_NAME => {
            if transport.is_some() || slowdns.is_some() {
                return Err(unsupported("dns-router is UDP only"));
            }
            if sniffing_req.is_some() || tls_server.is_some() || reality_server.is_some() {
                return Err(unsupported(
                    "dns-router does not accept stream security or sniffing",
                ));
            }
            let settings: crate::proxy::dns_router::config_pb::ServerConfig =
                decode(proxy, proxy.type_name())?;
            Arc::new(crate::proxy::dns_router::Server::new(
                &config.tag,
                settings.into_settings()?,
            )?)
        }
        #[cfg(not(feature = "client-only"))]
        crate::proxy::udpgw::config_pb::TYPE_NAME => {
            // Same restrictions as the JSON runtime
            // (infra/conf/udpgw): loopback bind from the
            // receiver, raw TCP only, no security/sniffing.
            if !ip.is_loopback() {
                return Err(Error::Config("UDPGW listener must bind a loopback IP; use authenticated SSH channels for remote access".into()));
            }
            if transport.is_some() || slowdns.is_some() {
                return Err(unsupported("UDPGW listener currently accepts raw TCP only"));
            }
            if sniffing_req.is_some() || tls_server.is_some() || reality_server.is_some() {
                return Err(unsupported(
                    "UDPGW loopback listener does not accept stream security or sniffing; protect remote access with SSH",
                ));
            }
            let settings: crate::proxy::udpgw::config_pb::ServerConfig =
                decode(proxy, proxy.type_name())?;
            Arc::new(crate::proxy::udpgw::server::Server::new(
                &config.tag,
                settings.into_settings()?,
            )?)
        }
        other => return Err(unsupported(other)),
    };
    if let Some(transport) = transport {
        // One wrapper owns mask -> TLS -> transport order (Go hub).
        if !handler.supports_stream() {
            return Err(unsupported("transport on a datagram-only inbound"));
        }
        let is_ws = matches!(transport, ApiTransport::WebSocket { .. });
        let mut wrapped = StreamInboundHandler::new(handler, tls_server, is_ws, None, None);
        if let Some(reality) = reality_server {
            wrapped = wrapped.with_reality(reality);
        }
        wrapped = match transport {
            ApiTransport::Grpc(cfg) => wrapped.with_grpc(cfg),
            ApiTransport::Kcp(cfg) => wrapped.with_kcp(cfg),
            ApiTransport::WebSocket {
                heartbeat,
                accept_proxy_protocol,
                ..
            } => wrapped
                .with_ws_heartbeat(heartbeat)
                .with_accept_proxy_protocol(accept_proxy_protocol),
            ApiTransport::HttpUpgrade {
                path,
                host,
                accept_proxy_protocol,
                ..
            } => wrapped
                .with_httpupgrade(Some(path), host)
                .with_accept_proxy_protocol(accept_proxy_protocol),
            ApiTransport::Hysteria(_) | ApiTransport::Masque(_) => {
                return Err(unsupported("hub transport on a stream inbound"));
            }
            ApiTransport::XHttp(cfg) => {
                let wrapped = wrapped.with_splithttp(Arc::new(
                    crate::transport::internet::splithttp::SplitHttpServer::new(cfg),
                ));
                if xhttp_h3 {
                    wrapped.with_xhttp_h3(quic_params.clone())
                } else {
                    wrapped
                }
            }
        };
        if let Some(manager) = finalmask {
            wrapped = wrapped.with_finalmask(manager);
        }
        if let Some(sniff) = sniffing_req {
            wrapped = wrapped.with_sniffing(sniff);
        }
        if let Some(options) = socket_options {
            wrapped = wrapped.with_socket_options(options);
        }
        handler = Arc::new(wrapped);
    } else {
        if let Some(settings) = &httpcustom {
            if !handler.supports_stream() {
                return Err(unsupported("httpcustom on a datagram-only inbound"));
            }
            settings.validate_inbound()?;
            let mut hub_handler = StreamInboundHandler::new(handler, None, false, None, None);
            if let Some(options) = &socket_options {
                // Before the hub, so it captures trustedXForwardedFor.
                hub_handler = hub_handler.with_socket_options(options.clone());
            }
            handler = Arc::new(hub_handler.with_httpcustom_hub(
                settings.response.clone().unwrap_or_default().into_bytes(),
                proxy.type_name() != crate::proxy::ssh::config::INBOUND_TYPE_URL,
            ));
        }
        if let Some(header) = tcp_header {
            if !handler.supports_stream() {
                return Err(unsupported("tcp http header on a datagram-only inbound"));
            }
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None).with_tcp_header(header),
            );
        }
        if tcp_accept_proxy {
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None)
                    .with_accept_proxy_protocol(true),
            );
        }
        if let Some(reality) = reality_server {
            if !handler.supports_stream() {
                return Err(unsupported("REALITY on a datagram-only inbound"));
            }
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None).with_reality(reality),
            );
        }
        if let Some(tls) = tls_server {
            if !handler.supports_stream() {
                return Err(unsupported("TLS on a datagram-only inbound"));
            }
            handler = Arc::new(StreamInboundHandler::new(
                handler,
                Some(tls),
                false,
                None,
                None,
            ));
        }
        if let Some(sniff) = sniffing_req {
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None).with_sniffing(sniff),
            );
        }
        if let Some(options) = socket_options {
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None)
                    .with_socket_options(options),
            );
        }
        if let Some(settings) = slowdns {
            if !handler.supports_stream() {
                return Err(unsupported("SlowDNS on a datagram-only inbound"));
            }
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None)
                    .with_slowdns(settings.build_server()?),
            );
        }
        if let Some(manager) = finalmask {
            handler = Arc::new(
                StreamInboundHandler::new(handler, None, false, None, None).with_finalmask(manager),
            );
        }
    }
    Ok((
        addresses,
        Arc::new(StoredInbound {
            inner: handler,
            receiver: config.receiver_settings,
            proxy: config.proxy_settings,
        }),
    ))
}

#[cfg(test)]
pub fn outbound(config: OutboundHandlerConfig) -> Result<Arc<dyn OutboundHandler>> {
    outbound_with_policy(config, |_| Default::default())
}

pub(crate) fn outbound_with_policy(
    config: OutboundHandlerConfig,
    timeouts: impl FnOnce(u32) -> crate::features::policy::Timeout,
) -> Result<Arc<dyn OutboundHandler>> {
    let mut dialer_proxy = String::new();
    let mut slowdns = None;
    let mut httpcustom = None;
    let mut finalmask = None;
    let mut transport = None;
    let mut quic_params = None;
    let mut outbound_stream = None;
    let mut tcp_header = None;
    let mut stray_header = false;
    let mut stray_network = String::new();
    let mut socket_domain_strategy = 0i32;
    let mut send_through = None;
    if let Some(sender) = &config.sender_settings {
        let sender: wire::app::proxyman::SenderConfig =
            decode(sender, "xray.app.proxyman.SenderConfig")?;
        let mut stream = sender.stream_settings.clone();
        // Probe before the transport consumers clear the entry:
        // SSH + tcp http header off raw/tcp must fail clearly.
        stray_header = stray_tcp_http_header(stream.as_ref());
        stray_network = stream
            .as_ref()
            .map(|s| s.protocol_name.to_ascii_lowercase())
            .unwrap_or_default();
        // Reject before slowdns/httpcustom consumption can fail
        // (or clear the header entry) with a less clear error.
        if stray_header
            && config.proxy_settings.as_ref().is_some_and(|proxy| {
                proxy.type_name() == crate::proxy::ssh::config::OUTBOUND_TYPE_URL
            })
        {
            return Err(Error::Unsupported(format!(
                "tcp http header on SSH outbound is only supported on raw/tcp, \
                 not with protocol={stray_network} (httpcustom/slowdns cannot carry it)"
            )));
        }
        if let Some(socket) = stream.as_mut().and_then(|s| s.socket_settings.as_mut()) {
            dialer_proxy = std::mem::take(&mut socket.dialer_proxy);
            socket_domain_strategy = socket.domain_strategy;
            socket.domain_strategy = 0;
            if *socket != wire::transport::internet::SocketConfig::default() {
                return Err(unsupported("socket settings beyond dialerProxy"));
            }
            stream.as_mut().unwrap().socket_settings = None;
        }
        slowdns = slowdns_stream(&mut stream)?;
        httpcustom = httpcustom_stream(&mut stream)?;
        finalmask = take_finalmask(&mut stream)?;
        transport = take_transport(&mut stream)?;
        let tcp_settings = take_tcp_settings(&mut stream)?;
        tcp_header = decode_tcp_settings(tcp_settings.as_ref())?.0;
        quic_params = take_quic_params(&mut stream);
        if transport.is_some() && slowdns.is_some() {
            return Err(unsupported("SlowDNS transport"));
        }
        if finalmask.is_some() && slowdns.is_some() {
            return Err(unsupported("SlowDNS finalmask"));
        }
        if slowdns.is_some() && !dialer_proxy.is_empty() {
            return Err(unsupported("SlowDNS dialerProxy"));
        }
        // Go SenderConfig.Via/ViaCidr (JSON sendThrough): wrap the
        // handler below so dials bind the gateway source.
        send_through = match (&sender.via, sender.via_cidr.is_empty()) {
            (None, true) => None,
            (Some(via), true) => Some(match &via.address {
                Some(wire::common::net::ip_or_domain::Address::Ip(bytes)) => {
                    let ip = match bytes.len() {
                        4 => std::net::IpAddr::from(
                            <[u8; 4]>::try_from(bytes.as_slice())
                                .map_err(|_| unsupported("sender via address"))?,
                        ),
                        16 => std::net::IpAddr::from(
                            <[u8; 16]>::try_from(bytes.as_slice())
                                .map_err(|_| unsupported("sender via address"))?,
                        ),
                        _ => return Err(unsupported("sender via address")),
                    };
                    crate::features::outbound::SendThrough::Ip(ip)
                }
                Some(wire::common::net::ip_or_domain::Address::Domain(domain))
                    if domain == "origin" =>
                {
                    crate::features::outbound::SendThrough::Origin
                }
                Some(wire::common::net::ip_or_domain::Address::Domain(domain))
                    if domain == "srcip" =>
                {
                    crate::features::outbound::SendThrough::SrcIp
                }
                _ => return Err(unsupported("sender via address")),
            }),
            (Some(via), false) => Some(match &via.address {
                Some(wire::common::net::ip_or_domain::Address::Ip(bytes)) => {
                    let ip = match bytes.len() {
                        4 => std::net::IpAddr::from(
                            <[u8; 4]>::try_from(bytes.as_slice())
                                .map_err(|_| unsupported("sender via address"))?,
                        ),
                        16 => std::net::IpAddr::from(
                            <[u8; 16]>::try_from(bytes.as_slice())
                                .map_err(|_| unsupported("sender via address"))?,
                        ),
                        _ => return Err(unsupported("sender via address")),
                    };
                    crate::features::outbound::SendThrough::ViaCidr(ip, sender.via_cidr.clone())
                }
                _ => return Err(unsupported("sender via address")),
            }),
            (None, false) => return Err(unsupported("sender viaCidr without via")),
        };
        // Go migrates outbound targetStrategy into
        // sockopt.domainStrategy for freedom; other handlers keep
        // it on the sender, which only freedom consumes here.
        if socket_domain_strategy == 0 {
            socket_domain_strategy = sender.target_strategy;
        }
        outbound_stream = stream;
    }
    let proxy = required(&config.proxy_settings, "proxy settings")?;
    if socket_domain_strategy != 0 && proxy.type_name() != "xray.proxy.freedom.Config" {
        return Err(unsupported("sockopt domainStrategy on this outbound"));
    }
    if !matches!(
        proxy.type_name(),
        "xray.proxy.http.ClientConfig"
            | "xray.proxy.freedom.Config"
            | "xray.proxy.socks.ClientConfig"
            | "xray.proxy.shadowsocks.ClientConfig"
            | crate::proxy::trojan::config::OUTBOUND
            | crate::proxy::ssh::config::OUTBOUND_TYPE_URL
            | "xray.proxy.hysteria.ClientConfig"
            | "xray.proxy.masque.ClientConfig"
            | "xray.proxy.vless.outbound.Config"
            | "xray.proxy.vmess.outbound.Config"
    ) {
        raw_stream(outbound_stream.as_ref())?;
    }
    if matches!(
        api_security(outbound_stream.as_ref())?,
        ApiSecurity::Reality(_)
    ) && !matches!(
        transport,
        None | Some(ApiTransport::Grpc(_)) | Some(ApiTransport::XHttp(_))
    ) {
        // Go infra/conf: REALITY only supports RAW, XHTTP and gRPC.
        return Err(Error::Config(
            "REALITY only supports RAW, XHTTP and gRPC for now.".into(),
        ));
    }
    if slowdns.is_some()
        && !matches!(
            proxy.type_name(),
            "xray.proxy.shadowsocks.ClientConfig"
                | crate::proxy::trojan::config::OUTBOUND
                | "xray.proxy.http.ClientConfig"
                | "xray.proxy.socks.ClientConfig"
                | crate::proxy::ssh::config::OUTBOUND_TYPE_URL
                | "xray.proxy.vless.outbound.Config"
                | "xray.proxy.vmess.outbound.Config"
        )
    {
        return Err(unsupported("SlowDNS API on this outbound protocol"));
    }
    if httpcustom.is_some()
        && !matches!(
            proxy.type_name(),
            "xray.proxy.shadowsocks.ClientConfig"
                | crate::proxy::trojan::config::OUTBOUND
                | "xray.proxy.http.ClientConfig"
                | "xray.proxy.socks.ClientConfig"
                | crate::proxy::ssh::config::OUTBOUND_TYPE_URL
                | "xray.proxy.vless.outbound.Config"
                | "xray.proxy.vmess.outbound.Config"
        )
    {
        return Err(unsupported("httpcustom on this outbound protocol"));
    }
    let mut hub_transport = None;
    let mut vless_transport = None;
    if proxy.type_name() == "xray.proxy.vless.outbound.Config" {
        vless_transport = transport.take();
    }
    let upgrade = match transport {
        None => tcp_header
            .clone()
            .map(crate::transport::internet::carrier::ClientUpgrade::TcpHeader),
        Some(ApiTransport::Hysteria(_)) | Some(ApiTransport::Masque(_)) => {
            hub_transport = transport;
            None
        }
        other => other.map(|transport| {
            use crate::transport::internet::carrier::ClientUpgrade;
            match transport {
                ApiTransport::Grpc(cfg) => ClientUpgrade::Grpc(cfg),
                ApiTransport::Kcp(cfg) => ClientUpgrade::Kcp(cfg),
                ApiTransport::XHttp(cfg) => ClientUpgrade::XHttp(cfg),
                ApiTransport::WebSocket {
                    path,
                    host,
                    headers,
                    heartbeat,
                    ed,
                    accept_proxy_protocol,
                } => {
                    let _ = accept_proxy_protocol;
                    let path = if ed > 0 && !path.contains("?ed=") {
                        format!("{path}?ed={ed}")
                    } else {
                        path
                    };
                    ClientUpgrade::websocket(&path, host, headers, heartbeat, None)
                }
                ApiTransport::HttpUpgrade {
                    path,
                    host,
                    headers,
                    accept_proxy_protocol,
                    raw_request,
                } => {
                    let _ = accept_proxy_protocol;
                    ClientUpgrade::http_upgrade(path, host, headers, raw_request)
                }
                ApiTransport::Hysteria(_) | ApiTransport::Masque(_) => {
                    unreachable!("hub transport handled above")
                }
            }
        }),
    };
    let carrier = slowdns
        .map(|settings| {
            settings
                .build_client()
                .map(crate::transport::internet::slowdns::client::Client::new)
        })
        .transpose()?;
    if !dialer_proxy.is_empty()
        && !matches!(
            proxy.type_name(),
            "xray.proxy.freedom.Config"
                | "xray.proxy.shadowsocks.ClientConfig"
                | crate::proxy::trojan::config::OUTBOUND
                | "xray.proxy.http.ClientConfig"
                | "xray.proxy.socks.ClientConfig"
                | "xray.proxy.vless.outbound.Config"
                | "xray.proxy.vmess.outbound.Config"
        )
    {
        return Err(unsupported("dialerProxy on this outbound protocol"));
    }
    let has_dialer_proxy = !dialer_proxy.is_empty();
    let handler: Arc<dyn OutboundHandler> = match proxy.type_name() {
        crate::proxy::trojan::config::OUTBOUND => {
            let settings: crate::proxy::trojan::config_pb::ClientConfig =
                decode(proxy, proxy.type_name())?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), settings.server.as_ref())?;
            let mut client = crate::proxy::trojan::Client::from_protobuf(&config.tag, settings)?
                .with_dialer_proxy(dialer_proxy.clone());
            if let Some((tls, sni)) = client_tls {
                client = client.with_tls(Some(tls), Some(sni));
            }
            if let Some(upgrade) = upgrade.clone() {
                client = client.with_upgrade(upgrade);
            }
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client)
        }
        #[cfg(feature = "client-only")]
        "xray.proxy.shadowsocks.ClientConfig" => {
            return Err(Error::Unsupported(
                "outbound protocol 'shadowsocks' is not available in the client-only build".into(),
            ));
        }
        #[cfg(not(feature = "client-only"))]
        "xray.proxy.shadowsocks.ClientConfig" => {
            let settings: crate::proxy::shadowsocks::config_pb::ClientConfig =
                decode(proxy, proxy.type_name())?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), settings.server.as_ref())?;
            let mut client =
                crate::proxy::shadowsocks::Client::from_protobuf(&config.tag, settings)?
                    .with_dialer_proxy(dialer_proxy.clone());
            let (tls, sni) = match client_tls {
                Some((tls, sni)) => (Some(tls), Some(sni)),
                None => (None, None),
            };
            client = client.with_transport(tls, sni, upgrade.clone());
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client)
        }
        "xray.proxy.http.ClientConfig" => {
            let settings: wire::proxy::http::ClientConfig = decode(proxy, proxy.type_name())?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), settings.server.as_ref())?;
            let mut client =
                crate::proxy::http::client::HttpClient::from_protobuf(&config.tag, settings)?;
            if let Some((tls, sni)) = client_tls {
                client = client.with_tls(Some(tls), Some(sni));
            }
            // Go proxy/http dials through internet.Dial, so the
            // streamSettings transport (ws/httpupgrade/grpc/kcp/
            // xhttp) applies below CONNECT like trojan/socks.
            if let Some(upgrade) = upgrade.clone() {
                client = client.with_upgrade(upgrade);
            }
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client.with_dialer_proxy(dialer_proxy))
        }
        "xray.proxy.socks.ClientConfig" => {
            let settings: wire::proxy::socks::ClientConfig = decode(proxy, proxy.type_name())?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), settings.server.as_ref())?;
            let mut client = crate::proxy::socks::Client::from_protobuf(&config.tag, settings)?
                .with_timeouts(timeouts)
                .with_dialer_proxy(dialer_proxy.clone());
            let (tls, sni) = match client_tls {
                Some((tls, sni)) => (Some(tls), Some(sni)),
                None => (None, None),
            };
            client = client.with_transport(tls, sni, upgrade.clone());
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client)
        }
        "xray.proxy.freedom.Config" => {
            if upgrade.is_some() {
                return Err(unsupported("transport on freedom outbound"));
            }
            let settings: wire::proxy::freedom::Config = decode(proxy, proxy.type_name())?;
            // Go freedom handler: fragment wraps TCP writes,
            // noises precede the first UDP datagram.
            let fragment = settings.fragment.map(|fragment| {
                crate::transport::internet::finalmask::fragment::Config {
                    packets_from: fragment.packets_from as i64,
                    packets_to: fragment.packets_to as i64,
                    length_min: fragment.length_min as i64,
                    length_max: fragment.length_max as i64,
                    delay_min: fragment.interval_min as i64,
                    delay_max: fragment.interval_max as i64,
                    max_split_min: fragment.max_split_min as i64,
                    max_split_max: fragment.max_split_max as i64,
                    ..Default::default()
                }
            });
            let mut noises = Vec::with_capacity(settings.noises.len());
            for noise in &settings.noises {
                if !matches!(noise.apply_to.as_str(), "ip" | "ipv4" | "ipv6") {
                    return Err(Error::Config(
                        "Invalid applyTo, only ip/ipv4/ipv6 are supported".into(),
                    ));
                }
                noises.push(crate::proxy::freedom::NoiseConfig::from(noise));
            }
            let effective_strategy = if socket_domain_strategy != 0 {
                socket_domain_strategy
            } else {
                settings.domain_strategy
            };
            let strategy = match effective_strategy {
                0 => crate::proxy::freedom::DomainStrategy::AsIs,
                1 | 6 => crate::proxy::freedom::DomainStrategy::UseIP,
                2 | 7 => crate::proxy::freedom::DomainStrategy::UseIPv4,
                3 | 8 => crate::proxy::freedom::DomainStrategy::UseIPv6,
                _ => return Err(unsupported("freedom domain strategy")),
            };
            let destination_override = settings
                .destination_override
                .map(|value| -> Result<Destination> {
                    let endpoint = value.server.ok_or_else(|| {
                        Error::Config("missing freedom destination server".into())
                    })?;
                    let host = endpoint.address.as_ref().ok_or_else(|| {
                        Error::Config("missing freedom destination address".into())
                    })?;
                    let port = u16::try_from(endpoint.port).map_err(|_| {
                        Error::Config("freedom destination port outside u16".into())
                    })?;
                    if port == 0 {
                        return Err(Error::Config(
                            "freedom destination port must be nonzero".into(),
                        ));
                    }
                    Ok(Destination::tcp(address(host)?, port))
                })
                .transpose()?;
            let mut handler = crate::proxy::freedom::Handler::with_config(
                &config.tag,
                crate::proxy::freedom::FreedomConfig {
                    domain_strategy: strategy,
                    destination_override,
                    user_level: settings.user_level,
                    ..Default::default()
                },
            )
            .with_dialer_proxy(dialer_proxy)
            .with_tls(outbound_api_tls(outbound_stream.as_ref(), "")?)
            .with_firewall(&settings.firewall)?;
            if let Some(fragment) = fragment {
                handler = handler.with_fragment(fragment);
            }
            if !noises.is_empty() {
                handler = handler.with_noises(noises);
            }
            if let Some(manager) = finalmask.clone() {
                handler = handler.with_finalmask(manager);
            }
            if let Some(header) = tcp_header.clone() {
                handler = handler.with_tcp_header(header);
            }
            Arc::new(handler)
        }
        crate::proxy::ssh::config::OUTBOUND_TYPE_URL => {
            let settings = crate::proxy::ssh::config::decode_outbound_typed_message(proxy)?;
            let tls = outbound_api_tls(
                outbound_stream.as_ref(),
                settings.address.trim_matches(['[', ']']),
            )?;
            if finalmask.is_some() {
                return Err(unsupported("finalmask on SSH outbound"));
            }
            if stray_header {
                return Err(Error::Unsupported(format!(
                    "tcp http header on SSH outbound is only supported on raw/tcp, \
                     not with protocol={stray_network} (httpcustom/slowdns cannot carry it)"
                )));
            }
            // Raw/tcp header arrives as TcpHeader slot;
            // websocket/httpupgrade/grpc ride the upgrade
            // slot; kcp/xhttp stay rejected for SSH.
            if upgrade.is_some() && (carrier.is_some() || httpcustom.is_some()) {
                return Err(unsupported(
                    "SSH outbound transport upgrade with httpcustom/slowdns",
                ));
            }
            let mut client = crate::proxy::ssh::Client::from_protobuf(&config.tag, settings, tls)?;
            match upgrade {
                None => {}
                Some(crate::transport::internet::carrier::ClientUpgrade::TcpHeader(header)) => {
                    client = client.with_tcp_header(header);
                }
                Some(
                    upgrade @ (crate::transport::internet::carrier::ClientUpgrade::WebSocket {
                        ..
                    }
                    | crate::transport::internet::carrier::ClientUpgrade::HttpUpgrade {
                        ..
                    }
                    | crate::transport::internet::carrier::ClientUpgrade::Grpc(_)),
                ) => {
                    client = client.with_upgrade(upgrade);
                }
                Some(_) => return Err(unsupported("transport on SSH outbound")),
            }
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom {
                client = client.with_httpcustom(custom)?;
            }
            Arc::new(client)
        }
        "xray.proxy.hysteria.ClientConfig" => {
            let Some(ApiTransport::Hysteria(cfg)) = hub_transport else {
                return Err(Error::Config("not hysteria transport".into()));
            };
            if carrier.is_some() || !dialer_proxy.is_empty() {
                return Err(unsupported("hysteria carrier/dialerProxy"));
            }
            let settings: crate::proxy::hysteria::config_pb::ClientConfig =
                decode(proxy, proxy.type_name())?;
            let server = settings
                .server
                .ok_or_else(|| Error::Message("no target server found".into()))?;
            let host = server
                .address
                .as_ref()
                .map(address)
                .transpose()?
                .map(|addr| addr.to_string())
                .unwrap_or_default();
            let port = u16::try_from(server.port)
                .map_err(|_| Error::Config("hysteria server port outside u16".into()))?;
            let destination = Destination::udp(
                address(
                    server
                        .address
                        .as_ref()
                        .ok_or_else(|| Error::Config("missing hysteria server address".into()))?,
                )?,
                port,
            );
            let (tls, sni) = endpoint_tls(outbound_stream.as_ref(), Some(&server))?
                .map(|(tls, sni)| (Some(tls), sni))
                .unwrap_or((None, host.trim_matches(['[', ']']).to_string()));
            Arc::new(crate::proxy::hysteria::HysteriaClient::new(
                &config.tag,
                destination,
                crate::transport::internet::hysteria::DialSettings {
                    config: cfg,
                    tls: tls.map(Arc::new),
                    server_name: sni,
                    quic_params,
                    finalmask: finalmask.clone(),
                },
            ))
        }
        "xray.proxy.masque.ClientConfig" => {
            let Some(ApiTransport::Masque(cfg)) = hub_transport else {
                return Err(Error::Config("not masque transport".into()));
            };
            if carrier.is_some() || !dialer_proxy.is_empty() {
                return Err(unsupported("masque carrier/dialerProxy"));
            }
            let settings: crate::proxy::masque::config_pb::ClientConfig =
                decode(proxy, proxy.type_name())?;
            let host = settings
                .server
                .as_ref()
                .and_then(|server| server.address.as_ref())
                .map(address)
                .transpose()?
                .map(|addr| addr.to_string())
                .unwrap_or_default();
            let alpn = match api_security(outbound_stream.as_ref())? {
                ApiSecurity::Tls(tls) => tls.next_protocol,
                _ => Vec::new(),
            };
            let (tls, sni) = endpoint_tls(outbound_stream.as_ref(), settings.server.as_ref())?
                .map(|(tls, sni)| (Some(tls), sni))
                .unwrap_or((None, host.trim_matches(['[', ']']).to_string()));
            Arc::new(crate::proxy::masque::client::Client::new(
                &config.tag,
                settings,
                crate::transport::internet::masque::DialSettings {
                    config: cfg,
                    tls: tls.map(Arc::new),
                    server_name: sni,
                    alpn,
                    quic_params,
                    finalmask: finalmask.clone(),
                },
            )?)
        }
        "xray.proxy.vless.outbound.Config" => {
            let settings: crate::proxy::vless::outbound::config_pb::Config =
                decode(proxy, proxy.type_name())?;
            let server = settings
                .vnext
                .ok_or_else(|| Error::Message("no target server found".into()))?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), Some(&server))?;
            let user = server
                .user
                .ok_or_else(|| Error::Config("VLESS user is empty".into()))?;
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Error::Config("VLESS user missing account".into()))?;
            let account: crate::proxy::vless::account::AccountProto =
                decode(account, "xray.proxy.vless.Account")?;
            if !matches!(account.flow.as_str(), "" | "xtls-rprx-vision") {
                return Err(Error::Config(format!(
                    "unsupported VLESS flow: {}",
                    account.flow
                )));
            }
            let user_id = crate::common::uuid::parse_id(&account.id)
                .map_err(|e| Error::Config(format!("Invalid id: {e}")))?;
            let host = server
                .address
                .as_ref()
                .map(address)
                .transpose()?
                .ok_or_else(|| Error::Config("missing VLESS server address".into()))?;
            let port = u16::try_from(server.port)
                .map_err(|_| Error::Config("VLESS server port outside u16".into()))?;
            let dest = Destination::tcp(host, port);
            let (tls, sni) = match client_tls {
                Some((tls, sni)) => (Some(tls), Some(sni)),
                None => (None, None),
            };
            // WebSocket path/host ride the constructor like the JSON path.
            let (mut ws_path, mut ws_host) = (None, None);
            let mut rest_transport = None;
            match vless_transport.take() {
                Some(ApiTransport::WebSocket {
                    path,
                    host,
                    headers,
                    heartbeat,
                    ed,
                    ..
                }) => {
                    let path = if ed > 0 && !path.contains("?ed=") {
                        format!("{path}?ed={ed}")
                    } else {
                        path
                    };
                    ws_path = Some(path);
                    ws_host = host;
                    rest_transport = Some((headers, heartbeat));
                }
                other => {
                    if let Some(transport) = other {
                        // Reuse the generic upgrade slot via a marker below.
                        vless_transport = Some(transport);
                    }
                }
            }
            let mut client = crate::proxy::vless::OutboundClient::new(
                &config.tag,
                dest,
                user_id,
                tls,
                sni,
                ws_path,
                ws_host,
            )
            .with_level(user.level)
            .with_dialer_proxy(dialer_proxy.clone());
            if let Some((headers, heartbeat)) = rest_transport {
                client = client.with_ws_headers(headers).with_ws_heartbeat(heartbeat);
            }
            match vless_transport {
                Some(ApiTransport::Grpc(cfg)) => client = client.with_grpc(cfg),
                Some(ApiTransport::Kcp(cfg)) => client = client.with_kcp(cfg),
                Some(ApiTransport::XHttp(cfg)) => client = client.with_splithttp(cfg),
                Some(ApiTransport::HttpUpgrade {
                    path,
                    host,
                    headers,
                    raw_request,
                    ..
                }) => {
                    client = client.with_httpupgrade(path, host, headers);
                    if let Some(raw_request) = raw_request {
                        client = client.with_httpupgrade_raw_request(raw_request);
                    }
                }
                Some(ApiTransport::Hysteria(_)) | Some(ApiTransport::Masque(_)) => {
                    return Err(unsupported("hub transport on VLESS outbound"));
                }
                _ => {}
            }
            if !account.flow.is_empty() {
                client = client.with_flow(account.flow.clone());
            }
            if !matches!(account.encryption.as_str(), "" | "none") {
                // Go outbound New: encryption is the dot-joined keys
                // left by infra/conf parsing.
                let instance = crate::proxy::vless::encryption::ClientInstance::init(
                    decode_dot_keys(&account.encryption),
                    account.xor_mode,
                    account.seconds,
                    &account.padding,
                )
                .map_err(|e| Error::Config(format!("failed to use encryption: {e}")))?;
                client = client.with_encryption(std::sync::Arc::new(instance));
            }
            if let Some(multiplex) = settings.multiplex {
                let cfg = crate::infra::conf::vless::VlessMultiplexConfig {
                    concurrency: multiplex.concurrency,
                    xudp_concurrency: multiplex.xudp_concurrency,
                    xudp_proxy_udp443: multiplex.xudp_proxy_udp443.clone(),
                    max_reuse_times: multiplex.max_reuse_times,
                    xudp_max_reuse_times: multiplex.xudp_max_reuse_times,
                    ..Default::default()
                };
                let (inner, xudp_inner, reuse, xudp_reuse, policy) = cfg.normalize()?;
                if inner > 0 {
                    client = client.with_multiplex(inner).with_multiplex_reuse(reuse);
                }
                if xudp_inner > 0 {
                    client = client
                        .with_multiplex_xudp(xudp_inner, policy)
                        .with_multiplex_xudp_reuse(xudp_reuse);
                }
            }
            if let Some(reverse) = &account.reverse {
                if reverse.tag.is_empty() {
                    return Err(Error::Config(
                        "VLESS reverse: \"tag\" can't be empty".into(),
                    ));
                }
                let sniffing = match reverse.sniffing.as_ref().filter(|s| s.enabled) {
                    Some(sniffing) => Some(crate::app::proxyman::config::build_sniffing_request(
                        true,
                        sniffing.destination_override.clone(),
                        &sniffing.domains_excluded,
                        &sniffing.ips_excluded,
                        sniffing.metadata_only,
                        sniffing.route_only,
                    )?),
                    None => None,
                };
                client = client.with_reverse(crate::proxy::vless::outbound::ReverseConfig {
                    tag: reverse.tag.clone(),
                    sniffing,
                });
            }
            // Go ignores testpre on a reverse outbound.
            if account.testpre > 0 && account.reverse.is_none() {
                if !dialer_proxy.is_empty() {
                    return Err(Error::Unsupported("VLESS testpre with dialerProxy".into()));
                }
                client = client.with_testpre_idle(account.testpre, 45);
            }
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            if let Some(header) = tcp_header.clone() {
                client = client.with_tcp_header(header);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client)
        }
        "xray.proxy.vmess.outbound.Config" => {
            let settings: crate::proxy::vmess::outbound::config_pb::Config =
                decode(proxy, proxy.type_name())?;
            if let Some(multiplex) = &settings.multiplex
                && (multiplex.concurrency != 0 || multiplex.xudp_concurrency != 0)
            {
                return Err(unsupported("VMess multiplex"));
            }
            let server = settings
                .receiver
                .ok_or_else(|| Error::Message("no target server found".into()))?;
            let client_tls = endpoint_tls(outbound_stream.as_ref(), Some(&server))?;
            let user = server
                .user
                .ok_or_else(|| Error::Config("VMess user is empty".into()))?;
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Error::Config("VMess user missing account".into()))?;
            let account: crate::proxy::vmess::account_pb::Account =
                decode(account, "xray.proxy.vmess.Account")?;
            let security = match account
                .security_settings
                .as_ref()
                .map(|s| s.r#type)
                .unwrap_or(0)
            {
                // Go SecurityType: UNKNOWN/AUTO/AES128_GCM -> AES-128-GCM,
                // CHACHA20_POLY1305 -> ChaCha20-Poly1305.
                0 | 2 | 3 => 3u8,
                4 => 4u8,
                other => {
                    return Err(Error::Config(format!(
                        "unknown VMess security type: {other}"
                    )));
                }
            };
            let user_id = crate::common::uuid::parse_id(&account.id)
                .map_err(|e| Error::Config(format!("Invalid id: {e}")))?;
            let host = server
                .address
                .as_ref()
                .map(address)
                .transpose()?
                .ok_or_else(|| Error::Config("missing VMess server address".into()))?;
            let port = u16::try_from(server.port)
                .map_err(|_| Error::Config("VMess server port outside u16".into()))?;
            let dest = Destination::tcp(host, port);
            let (tls, sni) = match client_tls {
                Some((tls, sni)) => (Some(tls), Some(sni)),
                None => (None, None),
            };
            let mut client =
                crate::proxy::vmess::OutboundClient::new(&config.tag, dest, user_id, tls, sni)
                    .with_level(user.level)
                    .with_security(security)
                    .with_dialer_proxy(dialer_proxy.clone());
            if let Some(upgrade) = upgrade.clone() {
                client = client.with_upgrade(upgrade);
            }
            if let Some(carrier) = carrier {
                client = client.with_carrier(carrier);
            }
            if let Some(custom) = httpcustom.clone() {
                client = client.with_httpcustom(custom)?;
            }
            if let Some(manager) = finalmask.clone() {
                client = client.with_finalmask(manager);
            }
            client = client.with_quic_params(quic_params.clone());
            Arc::new(client)
        }
        crate::proxy::loopback::config_pb::TYPE_NAME => {
            let settings: crate::proxy::loopback::config_pb::Config =
                decode(proxy, proxy.type_name())?;
            // Go loopback init: BuildSniffingRequest only when
            // enabled.
            let sniffing = sniffing_request(settings.sniffing.filter(|sniffing| sniffing.enabled))?;
            Arc::new(crate::proxy::loopback::LoopbackOutbound::new(
                &config.tag,
                settings.inbound_tag,
                sniffing,
            ))
        }
        other => return Err(unsupported(other)),
    };
    let handler = crate::features::outbound::SendThroughHandler::wrap(
        handler,
        send_through,
        has_dialer_proxy,
    );
    Ok(Arc::new(StoredOutbound {
        inner: handler,
        sender: config.sender_settings,
        proxy: config.proxy_settings,
    }))
}

struct StoredInbound {
    inner: Arc<dyn InboundHandler>,
    receiver: Option<TypedMessage>,
    proxy: Option<TypedMessage>,
}
#[async_trait]
impl InboundHandler for StoredInbound {
    fn socket_options(&self) -> Option<crate::transport::internet::SocketOptions> {
        self.inner.socket_options()
    }
    fn supports_datagram(&self) -> bool {
        self.inner.supports_datagram()
    }
    fn finalmask(&self) -> Option<Arc<crate::transport::internet::finalmask::FinalMask>> {
        self.inner.finalmask()
    }
    async fn serve_connection_with_destination(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        local: SocketAddr,
        original: Option<crate::common::net::Destination>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_connection_with_destination(stream, remote, local, original, dispatcher)
            .await
    }
    async fn serve_unix_connection(
        &self,
        stream: BoxStream,
        path: &str,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_unix_connection(stream, path, dispatcher)
            .await
    }
    fn needs_destination_metadata(&self) -> bool {
        self.inner.needs_destination_metadata()
    }
    fn supports_stream(&self) -> bool {
        self.inner.supports_stream()
    }
    fn supports_unix(&self) -> bool {
        self.inner.supports_unix()
    }
    async fn handle_datagram_with_destination(
        &self,
        packet: Vec<u8>,
        remote: SocketAddr,
        original: Option<crate::common::net::Destination>,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram_with_destination(packet, remote, original, socket, dispatcher)
            .await
    }
    async fn handle_datagram(
        &self,
        packet: Vec<u8>,
        remote: SocketAddr,
        socket: Arc<dyn crate::common::net::DatagramSocket>,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .handle_datagram(packet, remote, socket, dispatcher)
            .await
    }
    fn slowdns_settings(&self) -> Option<crate::transport::internet::slowdns::server::Settings> {
        self.inner.slowdns_settings()
    }
    fn masque_server(&self) -> Option<Arc<crate::proxy::masque::server::Server>> {
        self.inner.masque_server()
    }
    fn hysteria_server(&self) -> Option<Arc<crate::proxy::hysteria::server::HysteriaServer>> {
        self.inner.hysteria_server()
    }
    async fn start_udp_stream_listener(
        &self,
        address: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<Option<(SocketAddr, tokio_util::sync::CancellationToken)>> {
        self.inner
            .start_udp_stream_listener(address, dispatcher)
            .await
    }
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        self.inner.user_manager()
    }
    fn receiver_settings(&self) -> Option<Vec<u8>> {
        self.receiver.as_ref().map(Message::encode_to_vec)
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.proxy.as_ref().map(Message::encode_to_vec)
    }
    async fn start(&self) -> Result<()> {
        self.inner.start().await
    }
    async fn start_with_dispatcher(&self, dispatcher: Arc<DefaultDispatcher>) -> Result<bool> {
        self.inner.start_with_dispatcher(dispatcher).await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
    fn shutdown(&self) {
        self.inner.shutdown();
    }
    async fn handle_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
    ) -> Result<InboundResult> {
        self.inner.handle_connection(stream, remote).await
    }
    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote: SocketAddr,
        dispatcher: Arc<DefaultDispatcher>,
    ) -> Result<()> {
        self.inner
            .serve_connection(stream, remote, dispatcher)
            .await
    }
}
struct StoredOutbound {
    inner: Arc<dyn OutboundHandler>,
    sender: Option<TypedMessage>,
    proxy: Option<TypedMessage>,
}
#[async_trait]
impl OutboundHandler for StoredOutbound {
    fn policy_level(&self) -> Option<u32> {
        self.inner.policy_level()
    }
    fn attach_outbound_manager(
        &self,
        manager: std::sync::Weak<dyn crate::features::outbound::OutboundManager>,
    ) {
        self.inner.attach_outbound_manager(manager);
    }
    fn attach_dispatcher(
        &self,
        dispatcher: std::sync::Weak<crate::app::dispatcher::DefaultDispatcher>,
    ) {
        self.inner.attach_dispatcher(dispatcher);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self.inner.as_any()
    }
    fn tag(&self) -> &str {
        self.inner.tag()
    }
    fn sender_settings(&self) -> Option<Vec<u8>> {
        self.sender.as_ref().map(Message::encode_to_vec)
    }
    fn proxy_settings(&self) -> Option<Vec<u8>> {
        self.proxy.as_ref().map(Message::encode_to_vec)
    }
    async fn start(&self) -> Result<()> {
        self.inner.start().await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
    fn shutdown(&self) {
        self.inner.shutdown();
    }
    async fn connect(&self, session: &SessionContext) -> Result<BoxStream> {
        self.inner.connect(session).await
    }
    async fn connect_for_dispatch(
        &self,
        session: &SessionContext,
        inbound: &mut BoxStream,
        initial: &mut Vec<u8>,
    ) -> Result<DispatchConnection> {
        self.inner
            .connect_for_dispatch(session, inbound, initial)
            .await
    }
    async fn connect_packet(
        &self,
        session: &SessionContext,
    ) -> Result<crate::common::net::BoxPacketConn> {
        self.inner.connect_packet(session).await
    }
}

#[cfg(test)]
mod http_api_tls_tests {
    use super::*;

    #[test]
    fn api_tls_rejects_malformed_pin_lengths_and_keeps_inbound_guard() {
        for len in [0, 31, 32, 33] {
            let config = ApiTlsConfig {
                pinned_peer_cert_sha256: vec![vec![1; 32], vec![2; len]],
                ..Default::default()
            };
            let stream = wire::transport::internet::StreamConfig {
                protocol_name: "tcp".into(),
                security_type: TLS_TYPE.into(),
                security_settings: vec![TypedMessage::new(TLS_TYPE, config.encode_to_vec())],
                ..Default::default()
            };
            assert_eq!(
                outbound_api_tls(Some(&stream), "localhost").is_ok(),
                len == 32
            );
            assert!(inbound_api_tls(Some(&stream)).is_err());
        }
    }

    #[test]
    fn api_http_tls_uses_go_alpn_defaults_and_server_name() {
        let config = ApiTlsConfig {
            server_name: "proxy.example".into(),
            ..Default::default()
        };
        let mut stream = wire::transport::internet::StreamConfig {
            protocol_name: "tcp".into(),
            security_type: "xray.transport.internet.tls.Config".into(),
            ..Default::default()
        };
        stream.security_settings.push(TypedMessage::new(
            "xray.transport.internet.tls.Config",
            config.encode_to_vec(),
        ));
        let (tls, server_name) = outbound_api_tls(Some(&stream), "127.0.0.1")
            .unwrap()
            .unwrap();
        assert_eq!(server_name, "proxy.example");
        assert_eq!(
            tls.alpn_protocols(),
            &[b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn api_http_tls_rejects_unimplemented_transport_fields() {
        let mut stream = wire::transport::internet::StreamConfig {
            protocol_name: "websocket".into(),
            ..Default::default()
        };
        assert!(outbound_api_tls(Some(&stream), "proxy.example").is_err());
        stream.protocol_name = "tcp".into();
        stream.tcpmasks.push(TypedMessage::new("mask", Vec::new()));
        assert!(outbound_api_tls(Some(&stream), "proxy.example").is_err());
    }

    fn stream_config(
        protocol: &str,
        transport: Option<(&str, &str, Vec<u8>)>,
        security: Option<(&str, Vec<u8>)>,
    ) -> wire::transport::internet::StreamConfig {
        wire::transport::internet::StreamConfig {
            protocol_name: protocol.into(),
            transport_settings: transport
                .map(
                    |(name, type_name, value)| wire::transport::internet::TransportConfig {
                        protocol_name: name.into(),
                        settings: Some(TypedMessage::new(type_name, value)),
                    },
                )
                .into_iter()
                .collect(),
            security_type: security
                .as_ref()
                .map(|(type_name, _)| type_name.to_string())
                .unwrap_or_default(),
            security_settings: security
                .map(|(type_name, value)| TypedMessage::new(type_name, value))
                .into_iter()
                .collect(),
            ..Default::default()
        }
    }

    fn trojan_inbound(stream: wire::transport::internet::StreamConfig) -> InboundHandlerConfig {
        let receiver = wire::app::proxyman::ReceiverConfig {
            port_list: Some(wire::common::net::PortList {
                range: vec![wire::common::net::PortRange {
                    from: 10086,
                    to: 10086,
                }],
            }),
            listen: Some(wire::common::net::IpOrDomain {
                address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                    127, 0, 0, 1,
                ])),
            }),
            stream_settings: Some(stream),
            ..Default::default()
        };
        InboundHandlerConfig {
            tag: "in".into(),
            receiver_settings: Some(TypedMessage::new(
                "xray.app.proxyman.ReceiverConfig",
                receiver.encode_to_vec(),
            )),
            proxy_settings: Some(TypedMessage::new(
                crate::proxy::trojan::config::INBOUND,
                crate::proxy::trojan::config_pb::ServerConfig::default().encode_to_vec(),
            )),
        }
    }

    fn trojan_outbound(stream: wire::transport::internet::StreamConfig) -> OutboundHandlerConfig {
        let sender = wire::app::proxyman::SenderConfig {
            stream_settings: Some(stream),
            ..Default::default()
        };
        OutboundHandlerConfig {
            tag: "out".into(),
            sender_settings: Some(TypedMessage::new(
                "xray.app.proxyman.SenderConfig",
                sender.encode_to_vec(),
            )),
            proxy_settings: Some(TypedMessage::new(
                crate::proxy::trojan::config::OUTBOUND,
                crate::proxy::trojan::config_pb::ClientConfig {
                    server: Some(wire::common::protocol::ServerEndpoint {
                        address: Some(wire::common::net::IpOrDomain {
                            address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                                127, 0, 0, 1,
                            ])),
                        }),
                        port: 10086,
                        user: Some(crate::common::protocol::user_pb::User {
                            level: 0,
                            email: "u@example.com".into(),
                            account: Some(
                                crate::proxy::trojan::config_pb::Account {
                                    password: "secret".into(),
                                }
                                .typed(),
                            ),
                        }),
                    }),
                }
                .encode_to_vec(),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn builder_ws_and_httpupgrade_transports() {
        let ws = WebSocketConfigPb {
            host: "example.com".into(),
            path: "/ws".into(),
            heartbeat_period: 15,
            ed: 2048,
            ..Default::default()
        };
        let stream = || {
            stream_config(
                "websocket",
                Some((
                    "websocket",
                    "xray.transport.internet.websocket.Config",
                    ws.encode_to_vec(),
                )),
                None,
            )
        };
        assert!(inbound(trojan_inbound(stream())).is_ok());
        assert!(outbound(trojan_outbound(stream())).is_ok());
        let hu = HttpUpgradeConfigPb {
            host: "example.com".into(),
            path: "/hu".into(),
            ..Default::default()
        };
        let stream = || {
            stream_config(
                "httpupgrade",
                Some((
                    "httpupgrade",
                    "xray.transport.internet.httpupgrade.Config",
                    hu.encode_to_vec(),
                )),
                None,
            )
        };
        assert!(inbound(trojan_inbound(stream())).is_ok());
        assert!(outbound(trojan_outbound(stream())).is_ok());
    }

    #[test]
    fn builder_http_outbound_consumes_ws_and_httpupgrade_transports() {
        // Regression: HTTP outbound rejected every transport while
        // the JSON runtime accepted ws (and silently ignored it).
        let http_outbound = |stream: wire::transport::internet::StreamConfig| {
            let sender = wire::app::proxyman::SenderConfig {
                stream_settings: Some(stream),
                ..Default::default()
            };
            OutboundHandlerConfig {
                tag: "proxy".into(),
                sender_settings: Some(TypedMessage::new(
                    "xray.app.proxyman.SenderConfig",
                    sender.encode_to_vec(),
                )),
                proxy_settings: Some(TypedMessage::new(
                    "xray.proxy.http.ClientConfig",
                    wire::proxy::http::ClientConfig {
                        server: Some(wire::common::protocol::ServerEndpoint {
                            address: Some(wire::common::net::IpOrDomain {
                                address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                                    203, 0, 113, 10,
                                ])),
                            }),
                            port: 8080,
                            user: None,
                        }),
                        header: Vec::new(),
                    }
                    .encode_to_vec(),
                )),
                ..Default::default()
            }
        };
        let ws = WebSocketConfigPb {
            host: "example.com".into(),
            path: "/ws".into(),
            ..Default::default()
        };
        let handler = outbound(http_outbound(stream_config(
            "websocket",
            Some((
                "websocket",
                "xray.transport.internet.websocket.Config",
                ws.encode_to_vec(),
            )),
            None,
        )))
        .unwrap();
        assert_eq!(handler.tag(), "proxy");
        let hu = HttpUpgradeConfigPb {
            host: "example.com".into(),
            path: "/hu".into(),
            ..Default::default()
        };
        assert!(
            outbound(http_outbound(stream_config(
                "httpupgrade",
                Some((
                    "httpupgrade",
                    "xray.transport.internet.httpupgrade.Config",
                    hu.encode_to_vec(),
                )),
                None,
            )))
            .is_ok()
        );
    }

    #[test]
    fn builder_tun_inbound_needs_no_port_list() {
        // Go TUN inbound owns an interface, not a socket: the
        // receiver carries no port list and no listen address.
        let receiver = wire::app::proxyman::ReceiverConfig::default();
        let config = InboundHandlerConfig {
            tag: "tun-in".into(),
            receiver_settings: Some(TypedMessage::new(
                "xray.app.proxyman.ReceiverConfig",
                receiver.encode_to_vec(),
            )),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.tun.Config",
                crate::proxy::tun::config_pb::Config {
                    name: "xray-tun".into(),
                    mtu: 1500,
                    gateway: vec!["10.14.0.1/30".into()],
                    dns: vec!["1.1.1.1".into()],
                    auto_system_routing_table: vec!["0.0.0.0/0".into()],
                    ..Default::default()
                }
                .encode_to_vec(),
            )),
        };
        let (addresses, handler) = inbound(config).unwrap();
        assert!(addresses.is_empty());
        assert_eq!(handler.tag(), "tun-in");
        assert!(!handler.supports_stream());
        // A non-TUN inbound without a port list still errors.
        let mut trojan = trojan_inbound(stream_config("tcp", None, None));
        let receiver = wire::app::proxyman::ReceiverConfig::default();
        trojan.receiver_settings = Some(TypedMessage::new(
            "xray.app.proxyman.ReceiverConfig",
            receiver.encode_to_vec(),
        ));
        let error = match inbound(trojan) {
            Ok(_) => panic!("trojan without port list must fail"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("missing inbound port list"),
            "{error}"
        );
    }

    #[test]
    fn builder_reality_security_and_transport_restriction() {
        let server = RealityConfigPb {
            dest: "www.example.com:443".into(),
            server_names: vec!["www.example.com".into()],
            private_key: vec![7; 32],
            short_ids: vec![vec![1, 2, 3, 4, 5, 6, 7, 8]],
            mldsa65_seed: (0u8..32).collect(),
            limit_fallback_upload: Some(LimitFallbackPb {
                after_bytes: 1024,
                bytes_per_sec: 4096,
                burst_bytes_per_sec: 8192,
            }),
            limit_fallback_download: Some(LimitFallbackPb {
                after_bytes: 2048,
                bytes_per_sec: 8192,
                burst_bytes_per_sec: 16384,
            }),
            master_key_log: "none".into(),
            ..Default::default()
        };
        let stream = stream_config("tcp", None, Some((REALITY_TYPE, server.encode_to_vec())));
        assert!(inbound(trojan_inbound(stream)).is_ok());
        // mldsa65Seed equal to privateKey is rejected like Go.
        let bad_server = RealityConfigPb {
            mldsa65_seed: vec![7; 32],
            ..server.clone()
        };
        let stream = stream_config(
            "tcp",
            None,
            Some((REALITY_TYPE, bad_server.encode_to_vec())),
        );
        assert!(inbound(trojan_inbound(stream)).is_err());
        let client = RealityConfigPb {
            fingerprint: "chrome".into(),
            server_name: "www.example.com".into(),
            public_key: vec![9; 32],
            short_id: vec![1, 2, 3, 4, 5, 6, 7, 8],
            mldsa65_verify: vec![3; 1952],
            master_key_log: "none".into(),
            ..Default::default()
        };
        let stream = stream_config("tcp", None, Some((REALITY_TYPE, client.encode_to_vec())));
        assert!(outbound(trojan_outbound(stream)).is_ok());
        // Go: REALITY only supports RAW, XHTTP and gRPC.
        let ws = WebSocketConfigPb::default();
        let stream = stream_config(
            "websocket",
            Some((
                "websocket",
                "xray.transport.internet.websocket.Config",
                ws.encode_to_vec(),
            )),
            Some((REALITY_TYPE, client.encode_to_vec())),
        );
        assert!(outbound(trojan_outbound(stream)).is_err());
    }

    #[test]
    fn builder_splithttp_full_fields() {
        let cfg = SplitHttpConfigPb {
            host: "example.com".into(),
            path: "/x".into(),
            mode: "stream-up".into(),
            x_padding_bytes: Some(RangeConfigPb {
                from: 100,
                to: 1000,
            }),
            no_grpc_header: true,
            sc_max_buffered_posts: 30,
            xmux: Some(XmuxConfigPb {
                max_concurrency: Some(RangeConfigPb { from: 16, to: 32 }),
                h_keep_alive_period: 45,
                ..Default::default()
            }),
            download_settings: Some(Box::new(wire::transport::internet::StreamConfig {
                address: Some(wire::common::net::IpOrDomain {
                    address: Some(wire::common::net::ip_or_domain::Address::Domain(
                        "dl.example.com".into(),
                    )),
                }),
                port: 8443,
                protocol_name: "splithttp".into(),
                ..Default::default()
            })),
            session_id_table: "abc".into(),
            session_id_length: Some(RangeConfigPb { from: 16, to: 32 }),
            h2_params: br#"{"maxConcurrentStreams":128}"#.to_vec(),
            ..Default::default()
        };
        let runtime = cfg.runtime().unwrap();
        assert_eq!(runtime.x_padding_bytes.unwrap().to, 1000);
        assert!(runtime.no_grpc_header);
        assert_eq!(runtime.sc_max_buffered_posts, 30);
        assert_eq!(runtime.xmux.unwrap().h_keep_alive_period, 45);
        assert_eq!(runtime.session_id_table, "abc");
        let download = runtime.download_settings.unwrap();
        assert_eq!(download["address"], "dl.example.com");
        assert_eq!(download["port"], 8443);
        assert!(runtime.h2_params.is_some());
    }

    #[test]
    fn builder_hysteria_masque_hub_configs() {
        // Outbound construction (no dial).
        for (protocol, transport_type, proxy_type, proxy_value) in [
            (
                "hysteria",
                "xray.transport.internet.hysteria.Config",
                "xray.proxy.hysteria.ClientConfig",
                crate::proxy::hysteria::config_pb::ClientConfig {
                    server: Some(wire::common::protocol::ServerEndpoint {
                        address: Some(wire::common::net::IpOrDomain {
                            address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                                127, 0, 0, 1,
                            ])),
                        }),
                        port: 10086,
                        user: None,
                    }),
                }
                .encode_to_vec(),
            ),
            (
                "masque",
                "xray.transport.internet.masque.Config",
                "xray.proxy.masque.ClientConfig",
                crate::proxy::masque::config_pb::ClientConfig {
                    server: Some(wire::common::protocol::ServerEndpoint {
                        address: Some(wire::common::net::IpOrDomain {
                            address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                                127, 0, 0, 1,
                            ])),
                        }),
                        port: 10086,
                        user: None,
                    }),
                    remote_dns: vec![],
                }
                .encode_to_vec(),
            ),
        ] {
            let stream =
                stream_config(protocol, Some((protocol, transport_type, Vec::new())), None);
            let sender = wire::app::proxyman::SenderConfig {
                stream_settings: Some(stream),
                ..Default::default()
            };
            let config = OutboundHandlerConfig {
                tag: "hub-out".into(),
                sender_settings: Some(TypedMessage::new(
                    "xray.app.proxyman.SenderConfig",
                    sender.encode_to_vec(),
                )),
                proxy_settings: Some(TypedMessage::new(proxy_type, proxy_value)),
                ..Default::default()
            };
            outbound(config).unwrap_or_else(|e| panic!("{protocol} outbound: {e}"));
        }
        // Inbound hub construction; TLS is enforced at listen.
        let stream = stream_config(
            "hysteria",
            Some((
                "hysteria",
                "xray.transport.internet.hysteria.Config",
                Vec::new(),
            )),
            None,
        );
        let receiver = wire::app::proxyman::ReceiverConfig {
            port_list: Some(wire::common::net::PortList {
                range: vec![wire::common::net::PortRange {
                    from: 10086,
                    to: 10086,
                }],
            }),
            stream_settings: Some(stream),
            ..Default::default()
        };
        let config = InboundHandlerConfig {
            tag: "hub-in".into(),
            receiver_settings: Some(TypedMessage::new(
                "xray.app.proxyman.ReceiverConfig",
                receiver.encode_to_vec(),
            )),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.hysteria.ServerConfig",
                crate::proxy::hysteria::config_pb::ServerConfig::default().encode_to_vec(),
            )),
        };
        let (_, handler) = inbound(config).unwrap();
        assert!(handler.hysteria_server().is_some());
    }
    #[test]
    fn builder_vless_vmess_prost_configs() {
        let uuid = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64";
        let endpoint = |account: TypedMessage| wire::common::protocol::ServerEndpoint {
            address: Some(wire::common::net::IpOrDomain {
                address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                    127, 0, 0, 1,
                ])),
            }),
            port: 10086,
            user: Some(crate::common::protocol::user_pb::User {
                level: 1,
                email: "u@example.com".into(),
                account: Some(account),
            }),
        };
        let vless_account = TypedMessage::new(
            "xray.proxy.vless.Account",
            crate::proxy::vless::account::AccountProto {
                id: uuid.into(),
                flow: "xtls-rprx-vision".into(),
                encryption: "none".into(),
                reverse: Some(crate::proxy::vless::account::ReverseProto {
                    tag: "rev".into(),
                    sniffing: None,
                }),
                ..Default::default()
            }
            .encode_to_vec(),
        );
        let vmess_account = TypedMessage::new(
            "xray.proxy.vmess.Account",
            crate::proxy::vmess::account_pb::Account {
                id: uuid.into(),
                security_settings: Some(crate::proxy::vmess::account_pb::SecurityConfig {
                    r#type: 4,
                }),
                tests_enabled: String::new(),
            }
            .encode_to_vec(),
        );
        let receiver = |stream| {
            TypedMessage::new(
                "xray.app.proxyman.ReceiverConfig",
                wire::app::proxyman::ReceiverConfig {
                    port_list: Some(wire::common::net::PortList {
                        range: vec![wire::common::net::PortRange {
                            from: 10086,
                            to: 10086,
                        }],
                    }),
                    stream_settings: Some(stream),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        };
        let sender = |stream| {
            TypedMessage::new(
                "xray.app.proxyman.SenderConfig",
                wire::app::proxyman::SenderConfig {
                    stream_settings: Some(stream),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        };
        let raw = || stream_config("tcp", None, None);
        // VLESS inbound (vision user + fallback) and outbound (multiplex).
        let (_, handler) = inbound(InboundHandlerConfig {
            tag: "vless-in".into(),
            receiver_settings: Some(receiver(raw())),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.vless.inbound.Config",
                crate::proxy::vless::inbound::config_pb::Config {
                    users: vec![crate::common::protocol::user_pb::User {
                        level: 0,
                        email: "u@example.com".into(),
                        account: Some(vless_account.clone()),
                    }],
                    fallbacks: vec![crate::proxy::vless::inbound::config_pb::Fallback {
                        dest: "127.0.0.1:80".into(),
                        ..Default::default()
                    }],
                    decryption: "none".into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            )),
        })
        .unwrap();
        assert_eq!(handler.tag(), "vless-in");
        outbound(OutboundHandlerConfig {
            tag: "vless-out".into(),
            sender_settings: Some(sender(raw())),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.vless.outbound.Config",
                crate::proxy::vless::outbound::config_pb::Config {
                    vnext: Some(endpoint(vless_account)),
                    multiplex: Some(crate::proxy::vless::account::MultiplexProto {
                        concurrency: 8,
                        xudp_concurrency: 16,
                        xudp_proxy_udp443: "allow".into(),
                        max_reuse_times: 0,
                        xudp_max_reuse_times: 0,
                    }),
                }
                .encode_to_vec(),
            )),
            ..Default::default()
        })
        .unwrap();
        // VMess inbound (default level) and outbound (chacha security).
        inbound(InboundHandlerConfig {
            tag: "vmess-in".into(),
            receiver_settings: Some(receiver(raw())),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.vmess.inbound.Config",
                crate::proxy::vmess::inbound::config_pb::Config {
                    user: vec![crate::common::protocol::user_pb::User {
                        level: 0,
                        email: "u@example.com".into(),
                        account: Some(vmess_account.clone()),
                    }],
                    default: Some(crate::proxy::vmess::inbound::config_pb::DefaultConfig {
                        level: 2,
                    }),
                }
                .encode_to_vec(),
            )),
        })
        .unwrap();
        outbound(OutboundHandlerConfig {
            tag: "vmess-out".into(),
            sender_settings: Some(sender(raw())),
            proxy_settings: Some(TypedMessage::new(
                "xray.proxy.vmess.outbound.Config",
                crate::proxy::vmess::outbound::config_pb::Config {
                    receiver: Some(endpoint(vmess_account)),
                    multiplex: None,
                }
                .encode_to_vec(),
            )),
            ..Default::default()
        })
        .unwrap();
        // A full mlkem768x25519plus string is not the prost form
        // (keys only, as infra/conf produces); Go fails Init too.
        let bad = TypedMessage::new(
            "xray.proxy.vless.Account",
            crate::proxy::vless::account::AccountProto {
                id: uuid.into(),
                encryption: "mlkem768x25519plus.native.0rtt".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        );
        assert!(
            outbound(OutboundHandlerConfig {
                tag: "vless-bad".into(),
                sender_settings: Some(sender(raw())),
                proxy_settings: Some(TypedMessage::new(
                    "xray.proxy.vless.outbound.Config",
                    crate::proxy::vless::outbound::config_pb::Config {
                        vnext: Some(endpoint(bad)),
                        multiplex: None,
                    }
                    .encode_to_vec(),
                )),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn builder_ssh_tcp_http_header_raw_only() {
        // Increment 252 programmatic path: raw/tcp + header
        // builds on both sides; a tcp header entry riding
        // httpcustom/slowdns is rejected, not dropped by the
        // transport consumers that clear transport_settings.
        let header_entry = || wire::transport::internet::TransportConfig {
            protocol_name: "tcp".into(),
            settings: Some(TypedMessage::new(
                "xray.transport.internet.tcp.Config",
                TcpConfigPb {
                    header_settings: Some(TypedMessage::new(
                        "xray.transport.internet.headers.http.Config",
                        crate::transport::internet::headers::http::Config::default()
                            .encode_to_vec(),
                    )),
                    accept_proxy_protocol: false,
                }
                .encode_to_vec(),
            )),
        };
        let httpcustom_entry = || wire::transport::internet::TransportConfig {
            protocol_name: "httpcustom".into(),
            settings: Some(TypedMessage::new(
                crate::transport::internet::httpcustom::config_pb::TYPE_NAME,
                crate::transport::internet::httpcustom::config_pb::Config {
                    path: "/tunnel".into(),
                    host: Some("ssh.example".into()),
                    raw_request_template: "GET / HTTP/1.1[crlf*2][real_raw]".into(),
                    response_timeout_ms: 2000,
                    read_response: Some(true),
                    response: None,
                }
                .encode_to_vec(),
            )),
        };
        let ssh_outbound = |stream: wire::transport::internet::StreamConfig| {
            let sender = wire::app::proxyman::SenderConfig {
                stream_settings: Some(stream),
                ..Default::default()
            };
            OutboundHandlerConfig {
                tag: "ssh-out".into(),
                sender_settings: Some(TypedMessage::new(
                    "xray.app.proxyman.SenderConfig",
                    sender.encode_to_vec(),
                )),
                proxy_settings: Some(TypedMessage::new(
                    crate::proxy::ssh::config::OUTBOUND_TYPE_URL,
                    crate::proxy::ssh::config_pb::OutboundConfig {
                        address: "127.0.0.1".into(),
                        port: Some(2222),
                        username: "tester@example.com".into(),
                        password: "test-password".into(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )),
                ..Default::default()
            }
        };
        let ssh_inbound = |stream: wire::transport::internet::StreamConfig| {
            let receiver = wire::app::proxyman::ReceiverConfig {
                port_list: Some(wire::common::net::PortList {
                    range: vec![wire::common::net::PortRange {
                        from: 12222,
                        to: 12222,
                    }],
                }),
                listen: Some(wire::common::net::IpOrDomain {
                    address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                        127, 0, 0, 1,
                    ])),
                }),
                stream_settings: Some(stream),
                ..Default::default()
            };
            InboundHandlerConfig {
                tag: "ssh-in".into(),
                receiver_settings: Some(TypedMessage::new(
                    "xray.app.proxyman.ReceiverConfig",
                    receiver.encode_to_vec(),
                )),
                proxy_settings: Some(TypedMessage::new(
                    crate::proxy::ssh::config::INBOUND_TYPE_URL,
                    crate::proxy::ssh::config_pb::InboundConfig {
                        users: vec![
                            crate::proxy::ssh::config_pb::Account {
                                password: "test-password".into(),
                            }
                            .to_user("tester@example.com".into(), 0),
                        ],
                        ..Default::default()
                    }
                    .encode_to_vec(),
                )),
            }
        };
        let raw = || wire::transport::internet::StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![header_entry()],
            ..Default::default()
        };
        assert!(outbound(ssh_outbound(raw())).is_ok());
        assert!(inbound(ssh_inbound(raw())).is_ok());

        for protocol in ["httpcustom", "slowdns", "websocket"] {
            let stream = || wire::transport::internet::StreamConfig {
                protocol_name: protocol.into(),
                transport_settings: vec![httpcustom_entry(), header_entry()],
                ..Default::default()
            };
            let error = outbound(ssh_outbound(stream()))
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(error.contains("tcp http header"), "{protocol}: {error}");
            assert!(error.contains("raw/tcp"), "{protocol}: {error}");
            let error = inbound(ssh_inbound(stream()))
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(error.contains("tcp http header"), "{protocol}: {error}");
            assert!(error.contains("raw/tcp"), "{protocol}: {error}");
        }
    }
}
