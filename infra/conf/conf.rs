pub const CONF_DIR: &str = "conf";

use crate::app::router::Router;
use crate::common::errors::{Error, Result};
use crate::common::net::Destination;
use crate::features::inbound::InboundHandler;
use crate::features::outbound::OutboundHandler;
use crate::proxy as p;
use crate::transport::internet::TlsClient;
use crate::transport::internet::reality::RealityConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub api: Option<super::api::ApiConfig>,
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default)]
    pub dns: Option<serde_json::Value>,
    #[serde(default)]
    pub policy: Option<super::policy::PolicyConfig>,
    #[serde(default)]
    pub stats: Option<crate::app::stats::Config>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: Option<RoutingConfig>,
    #[serde(default)]
    pub env: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    pub geodata: Option<super::geodata::GeodataConfig>,
    #[serde(default)]
    pub observatory: Option<super::observatory::ObservatoryConfig>,
    #[serde(default, rename = "burstObservatory")]
    pub burst_observatory: Option<super::observatory::BurstObservatoryConfig>,
    #[serde(default)]
    pub reverse: Option<serde_json::Value>,
    #[serde(default)]
    pub metrics: Option<super::metrics::MetricsConfig>,
    /// Deprecated global transport config, kept only so Build can
    /// reject it exactly as Go does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<std::collections::HashMap<String, serde_json::Value>>,
    #[serde(default, rename = "fakeDns", skip_serializing_if = "Option::is_none")]
    pub fake_dns: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<serde_json::Value>,
    /// Protobuf config handlers (core.Config inbound/outbound),
    /// built through the proxyman builder in `build`.
    #[serde(skip)]
    pub proto_inbounds: Vec<crate::core::config_pb::InboundHandlerConfig>,
    #[serde(skip)]
    pub proto_outbounds: Vec<crate::core::config_pb::OutboundHandlerConfig>,
    /// Protobuf app configs that have no JSON-field equivalent and
    /// are consumed directly by `build`.
    #[serde(skip)]
    pub proto_router: Option<crate::app::router::config_pb::Config>,
    #[serde(skip)]
    pub proto_dns: Option<crate::app::dns::config_pb::Config>,
    #[serde(skip)]
    pub proto_policy: Option<crate::app::policy::config_pb::Config>,
    #[serde(skip)]
    pub proto_metrics: Option<crate::app::metrics::Config>,
    #[serde(skip)]
    pub proto_geodata: Option<crate::app::geodata::config_pb::Config>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default, alias = "logLevel")]
    pub loglevel: Option<String>,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, rename = "dnsLog")]
    pub dns_log: bool,
    #[serde(default, rename = "maskAddress")]
    pub mask_address: Option<String>,
}

mod inbound_ports {
    use crate::core::wire::common::net::PortList;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PortList>, D::Error> {
        super::super::router::port_list(Option::deserialize(d)?).map_err(serde::de::Error::custom)
    }

    pub fn serialize<S: Serializer>(ports: &Option<PortList>, s: S) -> Result<S::Ok, S::Error> {
        let Some(ports) = ports else {
            return s.serialize_none();
        };
        if let [r] = ports.range.as_slice()
            && r.from == r.to
            && r.from != 0
        {
            return s.serialize_u32(r.from);
        }
        let list = ports
            .range
            .iter()
            .map(|r| {
                if r.from == r.to {
                    r.from.to_string()
                } else {
                    format!("{}-{}", r.from, r.to)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        s.serialize_str(&list)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    pub tag: Option<String>,
    #[serde(default, with = "inbound_ports")]
    pub port: Option<crate::core::wire::common::net::PortList>,
    #[serde(default)]
    pub listen: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
    #[serde(default, rename = "streamSettings")]
    pub stream_settings: Option<StreamSettingsConfig>,
    #[serde(default)]
    pub sniffing: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
    #[serde(default, rename = "streamSettings")]
    pub stream_settings: Option<StreamSettingsConfig>,
    #[serde(default)]
    pub mux: Option<serde_json::Value>,
    /// Go OutboundDetourConfig.sendThrough: source address, "origin",
    /// "srcip", or "addr/prefix" for a random subnet address.
    #[serde(default, rename = "sendThrough")]
    pub send_through: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamSettingsConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub sockopt: Option<serde_json::Value>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, rename = "tlsSettings")]
    pub tls_settings: Option<TlsSettingsConfig>,
    #[serde(default, rename = "realitySettings")]
    pub reality_settings: Option<RealityConfig>,
    #[serde(default, rename = "wsSettings")]
    pub ws_settings: Option<WsSettingsConfig>,
    #[serde(default, rename = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<WsSettingsConfig>,
    #[serde(default, rename = "httpcustomSettings")]
    pub httpcustom_settings: Option<crate::transport::internet::httpcustom::Settings>,
    #[serde(default, rename = "slowdnsSettings")]
    pub slowdns_settings: Option<crate::transport::internet::slowdns::config::JsonSettings>,
    #[serde(default, rename = "grpcSettings")]
    pub grpc_settings: Option<serde_json::Value>,
    #[serde(default, rename = "xhttpSettings", alias = "splithttpSettings")]
    pub xhttp_settings: Option<crate::transport::internet::SplitHttpConfig>,
    #[serde(default, rename = "masqueSettings")]
    pub masque_settings: Option<crate::transport::internet::masque::MasqueSettings>,
    #[serde(default, rename = "tcpSettings")]
    pub tcp_settings: Option<super::transport_method::TcpConfig>,
    #[serde(default, rename = "rawSettings")]
    pub raw_settings: Option<super::transport_method::TcpConfig>,
    #[serde(default, rename = "kcpSettings")]
    pub kcp_settings: Option<super::transport_method::KcpConfig>,
    #[serde(default, rename = "hysteriaSettings")]
    pub hysteria_settings: Option<super::transport_method::HysteriaConfig>,
    #[cfg(not(feature = "client-only"))]
    #[serde(default, rename = "xdriveSettings")]
    pub xdrive_settings: Option<super::transport_xdrive::XDriveConfig>,
    #[cfg(feature = "client-only")]
    #[serde(default, rename = "xdriveSettings")]
    pub xdrive_settings: Option<serde_json::Value>,
    #[serde(default)]
    pub finalmask: Option<FinalmaskConfigJson>,
}

impl StreamSettingsConfig {
    pub fn effective_network(&self) -> &str {
        // Xray-core gives `method` precedence when both fields are present.
        self.method
            .as_deref()
            .or(self.network.as_deref())
            .unwrap_or("tcp")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalmaskConfigJson {
    #[serde(default)]
    pub tcp: Option<Vec<FinalmaskLayerJson>>,
    #[serde(default)]
    pub udp: Option<Vec<FinalmaskLayerJson>>,
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<super::transport_finalmask::QuicParamsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalmaskLayerJson {
    #[serde(rename = "type")]
    pub mask_type: String,
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FinalmaskSettingsJson {
    #[serde(default)]
    pub packets: Option<String>,
    #[serde(default)]
    pub length: Option<serde_json::Value>,
    #[serde(default)]
    pub delay: Option<serde_json::Value>,
    #[serde(default)]
    pub interval: Option<serde_json::Value>,
    #[serde(default)]
    pub lengths: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub delays: Option<Vec<serde_json::Value>>,
    #[serde(default, rename = "maxSplit", alias = "max_split")]
    pub max_split: Option<serde_json::Value>,
    // mkcp-legacy settings (Go MkcpLegacy{header, value}).
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

/// Result of building a Go `mkcp-legacy` finalmask layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MkcpLegacyConfig {
    Original,
    Aes128Gcm { password: String },
    Header(crate::transport::internet::finalmask::mkcp::header::Config),
}

/// Mirrors Go infra/conf MkcpLegacy.Build.
pub fn build_mkcp_legacy(s: &FinalmaskSettingsJson) -> Result<MkcpLegacyConfig> {
    use crate::transport::internet::finalmask::mkcp::header::Config as HeaderConfig;
    let header = s.header.as_deref().unwrap_or("");
    let value = s.value.as_deref().unwrap_or("");
    if header.is_empty() {
        if value.is_empty() {
            return Ok(MkcpLegacyConfig::Original);
        }
        return Ok(MkcpLegacyConfig::Aes128Gcm {
            password: value.to_string(),
        });
    }
    let config = match header.to_ascii_lowercase().as_str() {
        "dns" => HeaderConfig {
            id: 0,
            domain: if value.is_empty() {
                "www.baidu.com".to_string()
            } else {
                value.to_string()
            },
        },
        "dtls" => HeaderConfig {
            id: 1,
            domain: String::new(),
        },
        "srtp" => HeaderConfig {
            id: 2,
            domain: String::new(),
        },
        "utp" => HeaderConfig {
            id: 3,
            domain: String::new(),
        },
        "wechat" => HeaderConfig {
            id: 4,
            domain: String::new(),
        },
        "wireguard" => HeaderConfig {
            id: 5,
            domain: String::new(),
        },
        _ => {
            return Err(Error::Message(format!(
                "infra/conf: invalid header {header}"
            )));
        }
    };
    Ok(MkcpLegacyConfig::Header(config))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsSettingsConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default, rename = "heartbeatPeriod")]
    pub heartbeat_period: Option<u32>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: bool,
    #[serde(default, rename = "rawRequest")]
    pub raw_request: Option<RawRequestConfig>,
    #[serde(default, rename = "rawRequestSplitDelayMs", alias = "splitDelayMs")]
    pub removed_split_delay_ms: Option<serde_json::Value>,
    #[serde(default, rename = "rawRequestResponseTimeoutMs")]
    pub raw_request_response_timeout_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RawRequestConfig {
    Text(String),
    Options(RawRequestOptions),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RawRequestOptions {
    pub template: String,
    #[serde(default)]
    pub response_timeout_ms: Option<u32>,
}

pub use super::transport_security::{TlsCertificateConfig, TlsSettingsConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub rules: Option<Vec<RuleConfig>>,
    #[serde(default)]
    pub balancers: Option<Vec<BalancerRuleConfig>>,
    #[serde(default)]
    pub script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalancerStrategyConfig {
    #[serde(default, rename = "type")]
    pub strategy_type: Option<String>,
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalancerRuleConfig {
    pub tag: String,
    #[serde(default)]
    #[serde(deserialize_with = "super::router::string_list")]
    pub selector: Vec<String>,
    #[serde(default)]
    pub strategy: Option<BalancerStrategyConfig>,
    #[serde(default, rename = "fallbackTag")]
    pub fallback_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    #[serde(default, rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default, rename = "ruleTag")]
    pub rule_tag: Option<String>,
    #[serde(default, rename = "outboundTag")]
    pub outbound_tag: String,
    #[serde(default, rename = "balancerTag")]
    pub balancer_tag: Option<String>,
    #[serde(
        default,
        rename = "inboundTag",
        deserialize_with = "super::router::optional_string_list"
    )]
    pub inbound_tag: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub domain: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub ip: Option<Vec<String>>,
    #[serde(
        default,
        rename = "sourceIP",
        deserialize_with = "super::router::optional_string_list"
    )]
    pub source_ip: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub source: Option<Vec<String>>,
    #[serde(
        default,
        rename = "localIP",
        deserialize_with = "super::router::optional_string_list"
    )]
    pub local_ip: Option<Vec<String>>,
    #[serde(default)]
    pub port: Option<serde_json::Value>,
    #[serde(default, rename = "sourcePort")]
    pub source_port: Option<serde_json::Value>,
    #[serde(default, rename = "localPort")]
    pub local_port: Option<serde_json::Value>,
    #[serde(default, rename = "vlessRoute")]
    pub vless_route: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub network: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub protocol: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub user: Option<Vec<String>>,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub process: Option<Vec<String>>,
    #[serde(
        default,
        rename = "localOS",
        deserialize_with = "super::router::optional_string_list"
    )]
    pub local_os: Option<Vec<String>>,
    #[serde(default, rename = "attrs")]
    pub attributes: HashMap<String, String>,
    #[serde(default)]
    pub webhook: Option<super::router::WebhookRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub level: Option<u32>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub testpre: Option<u32>,
    #[serde(default, rename = "testpreIdle")]
    pub testpre_idle: Option<u32>,
    #[serde(default)]
    pub reverse: Option<super::vless::VlessReverseConfig>,
    #[serde(default)]
    pub encryption: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTargetConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiServerSettings {
    #[serde(default)]
    pub vnext: Vec<ServerTargetConfig>,
    #[serde(default)]
    pub servers: Vec<ServerTargetConfig>,
    #[serde(default)]
    pub clients: Vec<UserConfig>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub level: Option<u32>,
    #[serde(default)]
    pub testpre: Option<u32>,
    #[serde(default, rename = "testpreIdle")]
    pub testpre_idle: Option<u32>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub decryption: Option<String>,
    #[serde(default)]
    pub fallbacks: Option<Vec<crate::proxy::vless::inbound::Fallback>>,
    #[serde(default)]
    pub multiplex: Option<super::vless::VlessMultiplexConfig>,
    #[serde(default)]
    pub reverse: Option<super::vless::VlessReverseConfig>,
    #[serde(default)]
    pub encryption: Option<String>,
}

impl MultiServerSettings {
    fn normalize_flat_outbound(&mut self) {
        let Some(addr) = self.address.as_ref().filter(|a| !a.is_empty()) else {
            return;
        };
        let base = |users| ServerTargetConfig {
            address: Some(addr.clone()),
            port: self.port,
            users,
            password: self.password.clone(),
            method: self.method.clone(),
        };
        if self.vnext.is_empty()
            && let Some(ref id) = self.id
            && !id.is_empty()
        {
            self.vnext.push(base(vec![UserConfig {
                reverse: self.reverse.clone(),
                email: self.email.clone(),
                id: id.clone(),
                password: self.password.clone(),
                level: self.level,
                flow: self.flow.clone(),
                testpre: self.testpre,
                testpre_idle: self.testpre_idle,
                encryption: self.encryption.clone(),
            }]));
        }
        if self.servers.is_empty() {
            self.servers.push(base(Vec::new()));
        }
    }
}

fn parse_i64_range_val(val: &serde_json::Value, def_min: i64, def_max: i64) -> (i64, i64) {
    match val {
        serde_json::Value::Number(n) => {
            let v = n.as_i64().unwrap_or(def_min);
            (v, v)
        }
        serde_json::Value::String(s) => {
            if let Some((a, b)) = s.split_once('-') {
                (
                    a.trim().parse().unwrap_or(def_min),
                    b.trim().parse().unwrap_or(def_max),
                )
            } else if let Ok(v) = s.trim().parse() {
                (v, v)
            } else {
                (def_min, def_max)
            }
        }
        serde_json::Value::Object(obj) => {
            let from = obj.get("from").and_then(|v| v.as_i64()).unwrap_or(def_min);
            let to = obj.get("to").and_then(|v| v.as_i64()).unwrap_or(from);
            (from, to)
        }
        _ => (def_min, def_max),
    }
}

fn build_fragment_from_settings(
    s: &FinalmaskSettingsJson,
) -> crate::transport::internet::finalmask::fragment::Config {
    let mut cfg = crate::transport::internet::finalmask::fragment::Config::default();
    match s.packets.as_deref().map(str::trim).unwrap_or("") {
        "" => {
            cfg.packets_from = 0;
            cfg.packets_to = 0;
        }
        p if p.eq_ignore_ascii_case("tlshello") => {
            cfg.packets_from = 0;
            cfg.packets_to = 1;
        }
        p => {
            if let Some((from_str, to_str)) = p.split_once('-') {
                cfg.packets_from = from_str.trim().parse().unwrap_or(1);
                cfg.packets_to = to_str.trim().parse().unwrap_or(cfg.packets_from);
            } else if let Ok(v) = p.parse() {
                cfg.packets_from = v;
                cfg.packets_to = v;
            }
        }
    }
    if let Some(ref list) = s.lengths
        && !list.is_empty()
    {
        for item in list {
            let (lo, hi) = parse_i64_range_val(item, 50, 100);
            cfg.lengths_min.push(lo);
            cfg.lengths_max.push(hi);
        }
        cfg.length_min = cfg.lengths_min[0];
        cfg.length_max = cfg.lengths_max[0];
    } else if let Some(ref l) = s.length {
        let (lo, hi) = parse_i64_range_val(l, 50, 100);
        cfg.length_min = lo;
        cfg.length_max = hi;
        cfg.lengths_min.push(lo);
        cfg.lengths_max.push(hi);
    }
    if let Some(ref list) = s.delays
        && !list.is_empty()
    {
        for item in list {
            let (lo, hi) = parse_i64_range_val(item, 0, 0);
            cfg.delays_min.push(lo);
            cfg.delays_max.push(hi);
        }
        cfg.delay_min = cfg.delays_min[0];
        cfg.delay_max = cfg.delays_max[0];
    } else if let Some(d) = s.delay.as_ref().or(s.interval.as_ref()) {
        let (lo, hi) = parse_i64_range_val(d, 0, 0);
        cfg.delay_min = lo;
        cfg.delay_max = hi;
        cfg.delays_min.push(lo);
        cfg.delays_max.push(hi);
    }
    if let Some(ref ms) = s.max_split {
        let (lo, hi) = parse_i64_range_val(ms, 0, 0);
        cfg.max_split_min = lo;
        cfg.max_split_max = hi;
    }
    cfg
}

/// Build the streamSettings finalmask manager (Go
/// `MemoryStreamConfig.FinalMask`) for one inbound/outbound.
fn finalmask_manager(
    ss: Option<&StreamSettingsConfig>,
) -> Result<Option<Arc<crate::transport::internet::finalmask::FinalMask>>> {
    let Some(finalmask) = ss.and_then(|s| s.finalmask.as_ref()) else {
        return Ok(None);
    };
    super::transport_finalmask::build_finalmask_manager(
        finalmask.tcp.as_deref(),
        finalmask.udp.as_deref(),
    )
}

fn parse_multi_settings(
    raw: Option<serde_json::Value>,
    proto: &str,
) -> Result<MultiServerSettings> {
    let mut s: MultiServerSettings = serde_json::from_value(raw.unwrap_or_default())
        .map_err(|e| Error::Config(format!("Invalid {} outbound settings: {}", proto, e)))?;
    s.normalize_flat_outbound();
    Ok(s)
}

fn sub_tag_for(tag: &str, len: usize, idx: usize) -> String {
    if len == 1 {
        tag.to_string()
    } else {
        format!("{}#{}", tag, idx)
    }
}

fn tls_trust_roots(cfg: &TlsSettingsConfig) -> Result<Vec<Vec<u8>>> {
    cfg.certificates
        .iter()
        .flatten()
        .filter(|cert| {
            cert.usage
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case("verify"))
        })
        .map(TlsCertificateConfig::certificate_bytes)
        .collect::<Result<Vec<_>>>()
}

fn hysteria_transport_config(
    built: super::transport_method::HysteriaConfigBuilt,
) -> crate::transport::internet::hysteria::Config {
    crate::transport::internet::hysteria::Config {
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
}

/// Go `streamSettings.finalmask.quicParams` -> runtime
/// QuicParams (congestion, windows, idle, ...). Absent means
/// Go's nil case (BBR standard defaults in the transport).
pub(crate) fn quic_params(
    stream: Option<&StreamSettingsConfig>,
) -> Result<Option<crate::transport::internet::config_pb::QuicParams>> {
    match stream
        .and_then(|s| s.finalmask.as_ref())
        .and_then(|f| f.quic_params.as_ref())
    {
        Some(params) => {
            let b = params.build()?;
            Ok(Some(crate::transport::internet::config_pb::QuicParams {
                congestion: b.congestion,
                bbr_profile: b.bbr_profile,
                brutal_up: b.brutal_up,
                brutal_down: b.brutal_down,
                brutal_disable_loss_compensation: b.brutal_disable_loss_compensation,
                init_stream_receive_window: b.init_stream_receive_window,
                max_stream_receive_window: b.max_stream_receive_window,
                init_conn_receive_window: b.init_conn_receive_window,
                max_conn_receive_window: b.max_conn_receive_window,
                max_idle_timeout: b.max_idle_timeout,
                keep_alive_period: b.keep_alive_period,
                disable_path_mtu_discovery: b.disable_path_mtu_discovery,
                disable_chrome_parrot: b.disable_chrome_parrot,
                disable_gso: b.disable_gso,
                max_incoming_streams: b.max_incoming_streams,
                disable_stateless_reset: b.disable_stateless_reset,
            }))
        }
        None => Ok(None),
    }
}

/// Go ALPN resolution: ws/httpupgrade dialers pass
/// WithNextProto("http/1.1") and WebsocketHandshakeContext keeps
/// only an explicit ["h2", "http/1.1"] camouflage list; other
/// transports use the configured list or the GetTLSConfig default
/// ["h2", "http/1.1"] (empty here, filled by TlsClient).
fn resolve_alpn(network: &str, alpn: Option<Vec<String>>) -> Vec<Vec<u8>> {
    let network = network.to_ascii_lowercase();
    if matches!(network.as_str(), "ws" | "websocket" | "httpupgrade") {
        return match alpn {
            Some(values) if values.len() == 2 && values[0] == "h2" && values[1] == "http/1.1" => {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
            _ => vec![b"http/1.1".to_vec()],
        };
    }
    alpn.unwrap_or_default()
        .into_iter()
        .map(String::into_bytes)
        .collect()
}

/// Go infra/conf TLS/REALITY Build fingerprint validation.
fn validate_fingerprint(fingerprint: &str, reality: bool) -> Result<()> {
    let name = fingerprint.to_ascii_lowercase();
    if reality && matches!(name.as_str(), "unsafe" | "hellogolang") {
        return Err(Error::Config(format!("invalid \"fingerprint\": {name}")));
    }
    if !name.is_empty() && !crate::transport::internet::tls::fingerprint::is_known(&name) {
        return Err(Error::Config(format!("unknown \"fingerprint\": {name}")));
    }
    Ok(())
}

/// OneRing carrier gate (mt-box baseline): the custom
/// ClientHello is a TCP TLS shape, so QUIC carriers and gRPC
/// (forced http/1.1 ALPN) reject it. `alpn` is the configured
/// list, before OneRing forces http/1.1.
fn check_one_ring_network(network: &str, alpn: Option<&[String]>) -> Result<()> {
    let network = network.to_ascii_lowercase();
    let alpn: &[String] = alpn.unwrap_or_default();
    let masque_h3 =
        network == "masque" && !(alpn.iter().any(|p| p == "h2") && !alpn.iter().any(|p| p == "h3"));
    let is_quic = network == "hysteria"
        || masque_h3
        || matches!(network.as_str(), "xhttp" | "splithttp") && alpn == ["h3"];
    if is_quic {
        return Err(Error::Config(
            "OneRing's custom ClientHello is supported for TCP TLS, not QUIC".into(),
        ));
    }
    if network == "grpc" {
        return Err(Error::Config(
            "OneRing forces ALPN http/1.1 and is incompatible with gRPC HTTP/2".into(),
        ));
    }
    Ok(())
}

pub(crate) fn build_optional_tls(
    ss: Option<&StreamSettingsConfig>,
    addr: &str,
) -> Result<(Option<TlsClient>, Option<String>)> {
    let Some(ss) = ss else {
        return Ok((None, None));
    };
    if ss.security.as_deref() == Some("reality") {
        let rc = ss.reality_settings.as_ref().ok_or_else(|| {
            Error::Config("security='reality' but missing realitySettings".into())
        })?;
        if let Some(name) = rc.server_name.as_deref()
            && crate::transport::internet::tls::parse_one_ring_server_name(name)
                .map_err(Error::Config)?
                .is_some()
        {
            return Err(Error::Config(
                "OneRing cannot be combined with REALITY".into(),
            ));
        }
        let sni = rc
            .server_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| rc.server_names.first().map(String::as_str))
            .unwrap_or(addr);
        let pub_key = rc.public_key.as_deref().ok_or_else(|| {
            Error::Config("security='reality' but missing publicKey/password".into())
        })?;
        let short_id = rc
            .short_id
            .as_deref()
            .or_else(|| rc.short_ids.first().map(String::as_str))
            .unwrap_or("");
        let reality =
            crate::transport::internet::reality::RealityClient::new(sni, pub_key, short_id)?
                .with_mldsa65_verify(rc.mldsa65_verify.as_deref())?
                .with_spider_x(rc.spider_x.as_deref())?
                .with_show(rc.show)
                .with_master_key_log(rc.master_key_log.as_deref());
        let alpn = match ss.effective_network().to_ascii_lowercase().as_str() {
            "grpc" => vec![b"h2".to_vec()],
            _ => Vec::new(),
        };
        validate_fingerprint(rc.fingerprint.as_deref().unwrap_or(""), true)?;
        let client = TlsClient::reality(
            std::sync::Arc::new(reality),
            alpn,
            rc.fingerprint.as_deref().unwrap_or(""),
        )?;
        return Ok((Some(client), Some(sni.to_string())));
    }
    if ss.security.as_deref() != Some("tls") {
        return Ok((None, None));
    }
    let mut cfg = ss.tls_settings.clone().unwrap_or_default();
    if cfg.one_ring()?.is_some() {
        // The configured fingerprint is ignored under OneRing
        // (baseline), so it is not validated either.
        check_one_ring_network(ss.effective_network(), cfg.alpn.as_deref())?;
        cfg.apply_one_ring()?;
    } else {
        validate_fingerprint(cfg.fingerprint.as_deref().unwrap_or(""), false)?;
    }
    let policy = cfg.peer_policy()?;
    let roots = tls_trust_roots(&cfg)?;
    let sni = cfg
        .server_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| addr.to_string());
    let alpn = resolve_alpn(ss.effective_network(), cfg.alpn.clone());
    let websocket_alpn = matches!(
        ss.effective_network().to_ascii_lowercase().as_str(),
        "ws" | "websocket" | "httpupgrade" | "tcp" | "raw"
    ) && alpn == [b"http/1.1".to_vec()];
    let mut client = TlsClient::with_versions(
        policy,
        alpn,
        cfg.fingerprint.as_deref().unwrap_or(""),
        &roots,
        crate::transport::internet::tls::TrustRoots::configured(
            cfg.disable_system_root,
            cfg.use_system_ca,
        ),
        crate::transport::internet::tls::client_versions(
            cfg.fingerprint.as_deref().unwrap_or_default(),
            &cfg.min_version,
            &cfg.max_version,
        )?,
    )?
    .with_session_resumption(cfg.enable_session_resumption)
    .with_curve_preferences(cfg.curve_preferences.as_deref().unwrap_or_default());
    if let Some(ech) = cfg.ech_settings() {
        client = client.with_ech(
            ech,
            &cfg.ech_server_keys_bytes(),
            &cfg.min_version,
            &cfg.max_version,
        );
    }
    if websocket_alpn {
        // Go websocket/httpupgrade dialers (and the TCP dialer
        // with NextProtos exactly [http/1.1]) rewrite the uTLS
        // profile ALPN through WebsocketHandshakeContext.
        client.set_websocket_alpn();
    }
    Ok((Some(client), Some(sni)))
}

fn build_tls_with_default_alpn(
    stream: Option<&StreamSettingsConfig>,
    addr: &str,
) -> Result<(Option<TlsClient>, Option<String>)> {
    let Some(stream) = stream else {
        return Ok((None, None));
    };
    if stream.security.as_deref() != Some("tls") {
        return build_optional_tls(Some(stream), addr);
    }
    let mut stream = stream.clone();
    let settings = stream.tls_settings.get_or_insert_with(Default::default);
    if settings.alpn.as_ref().is_none_or(Vec::is_empty) {
        // Xray's TLS client defaults to h2 and HTTP/1.1. HTTP outbound uses
        // the negotiated protocol to select its CONNECT framing.
        settings.alpn = Some(vec!["h2".into(), "http/1.1".into()]);
    }
    build_optional_tls(Some(&stream), addr)
}

/// Go infra/conf GRPCConfig.Build: JSON grpcSettings -> runtime config.
fn grpc_config(
    stream: &StreamSettingsConfig,
) -> Result<crate::transport::internet::grpc::GrpcConfig> {
    let raw = stream.grpc_settings.clone().unwrap_or_default();
    let get_str = |key: &str| {
        raw.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let get_i64 = |key: &str| raw.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
    Ok(crate::transport::internet::grpc::GrpcConfig {
        authority: get_str("authority"),
        service_name: get_str("serviceName"),
        multi_mode: raw
            .get("multiMode")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        idle_timeout: get_i64("idle_timeout").max(0) as u32,
        health_check_timeout: get_i64("health_check_timeout").max(0) as u32,
        permit_without_stream: raw
            .get("permit_without_stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        initial_windows_size: get_i64("initial_windows_size").max(0) as i32,
        user_agent: get_str("user_agent"),
    })
}

/// Go infra/conf KCPConfig.Build -> runtime KcpConfig.
fn kcp_config(stream: &StreamSettingsConfig) -> Result<crate::transport::internet::kcp::KcpConfig> {
    let built = stream.kcp_settings.clone().unwrap_or_default().build()?;
    Ok(crate::transport::internet::kcp::KcpConfig {
        mtu: built.mtu,
        tti: built.tti,
        uplink_capacity: built.uplink_capacity,
        downlink_capacity: built.downlink_capacity,
        congestion: false,
        read_buffer_size: 2 * 1024 * 1024,
        write_buffer_size: built.max_sending_window,
        seed: stream.kcp_settings.as_ref().and_then(|s| s.seed.clone()),
    })
}

/// Go StreamConfig.Build: rawSettings overrides tcpSettings.
fn tcp_built(
    stream: Option<&StreamSettingsConfig>,
) -> Result<Option<super::transport_method::TcpConfigBuilt>> {
    let Some(stream) = stream else {
        return Ok(None);
    };
    match stream
        .raw_settings
        .as_ref()
        .or(stream.tcp_settings.as_ref())
    {
        Some(settings) => Ok(Some(settings.build()?)),
        None => Ok(None),
    }
}

fn httpcustom_settings(
    stream: Option<&StreamSettingsConfig>,
) -> Option<crate::transport::internet::httpcustom::Settings> {
    stream.and_then(|s| s.httpcustom_settings.clone())
}

fn build_http_client_upgrade(
    stream: Option<&StreamSettingsConfig>,
) -> Result<Option<crate::transport::internet::carrier::ClientUpgrade>> {
    use crate::transport::internet::carrier::ClientUpgrade;

    let Some(stream) = stream else {
        return Ok(None);
    };
    let network = stream.effective_network().to_ascii_lowercase();
    if matches!(network.as_str(), "" | "tcp" | "raw") {
        // Go tcp dialer header authenticator inside TLS.
        return Ok(tcp_built(Some(stream))?
            .and_then(|built| built.header_config)
            .map(ClientUpgrade::TcpHeader));
    }
    if network == "grpc" {
        return Ok(Some(ClientUpgrade::Grpc(grpc_config(stream)?)));
    }
    if network == "kcp" {
        return Ok(Some(ClientUpgrade::Kcp(kcp_config(stream)?)));
    }
    if matches!(network.as_str(), "xhttp" | "splithttp") {
        return Ok(Some(ClientUpgrade::XHttp(
            stream
                .xhttp_settings
                .clone()
                .unwrap_or_default()
                .normalized()?,
        )));
    }
    let (settings, websocket) = match network.as_str() {
        "ws" | "websocket" => (stream.ws_settings.as_ref(), true),
        "httpupgrade" => (stream.httpupgrade_settings.as_ref(), false),
        _ => return Ok(None),
    };
    let path = settings
        .and_then(|settings| settings.path.as_deref())
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .unwrap_or("/")
        .to_owned();
    let headers = settings
        .and_then(|settings| settings.headers.clone())
        .unwrap_or_default();
    let host = settings
        .and_then(|settings| settings.host.as_deref())
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .iter()
                .find(|(name, value)| name.eq_ignore_ascii_case("host") && !value.trim().is_empty())
                .map(|(_, value)| value.trim().to_owned())
        });

    if websocket {
        let raw_request = build_httpupgrade_raw_request(settings)?;
        if raw_request.is_some() {
            crate::transport::internet::websocket::raw_request::validate_headers(&headers)?;
        }
        Ok(Some(ClientUpgrade::websocket(
            &path,
            host,
            headers,
            settings
                .and_then(|settings| settings.heartbeat_period)
                .unwrap_or(0),
            raw_request,
        )))
    } else {
        let raw_request = build_httpupgrade_raw_request(settings)?;
        validate_httpupgrade_headers(&headers)?;
        Ok(Some(ClientUpgrade::http_upgrade(
            path,
            host,
            headers,
            raw_request,
        )))
    }
}

fn validate_httpupgrade_headers(headers: &HashMap<String, String>) -> Result<()> {
    if headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("x-raw-request"))
    {
        return Err(Error::Config(
            "httpupgradeSettings.headers.X-Raw-Request is unsupported; use rawRequest".into(),
        ));
    }
    if headers.keys().any(|name| name.eq_ignore_ascii_case("host")) {
        return Err(Error::Config(
            "httpupgradeSettings.headers cannot contain Host; use the host field".into(),
        ));
    }
    Ok(())
}

fn build_httpupgrade_raw_request(
    settings: Option<&WsSettingsConfig>,
) -> Result<Option<crate::transport::internet::httpupgrade::raw_request::RawRequest>> {
    let Some(settings) = settings else {
        return Ok(None);
    };
    if settings.removed_split_delay_ms.is_some() {
        return Err(Error::Config(
            "splitDelayMs is unsupported; use [split_delay=N] inline".into(),
        ));
    }
    let Some(raw) = &settings.raw_request else {
        return Ok(None);
    };
    let (template, object_timeout) = match raw {
        RawRequestConfig::Text(template) => (template.clone(), None),
        RawRequestConfig::Options(options) => {
            (options.template.clone(), options.response_timeout_ms)
        }
    };
    let config = crate::transport::internet::httpupgrade::raw_request::RawRequest {
        template,
        response_timeout_ms: object_timeout
            .or(settings.raw_request_response_timeout_ms)
            .unwrap_or(10_000),
    };
    config.validate()?;
    Ok(Some(config))
}

fn parse_json_str_array(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Go infra/conf SniffingConfig.Build + proxyman.BuildSniffingRequest:
/// destOverride names normalize (https/ssl -> tls, fakedns+others ->
/// fakedns, unknown is an error) and the excluded lists parse as
/// geodata rules (bare domain = keyword/substr) compiled through the
/// registries. StringList accepts a string or an array in Go.
fn parse_sniffing(
    v: Option<&serde_json::Value>,
    require_enabled: bool,
) -> Result<Option<crate::common::session::SniffingRequest>> {
    let Some(v) = v else {
        return Ok(None);
    };
    let enabled = v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false);
    if require_enabled && !enabled {
        return Ok(None);
    }
    let str_list = |key: &str| -> Vec<String> {
        match v.get(key) {
            Some(serde_json::Value::String(one)) => vec![one.clone()],
            _ => parse_json_str_array(v, key),
        }
    };
    let mut protocols = Vec::new();
    for protocol in str_list("destOverride") {
        protocols.push(
            match protocol.to_lowercase().as_str() {
                "http" => "http",
                "tls" | "https" | "ssl" => "tls",
                "quic" => "quic",
                "fakedns" | "fakedns+others" => "fakedns",
                _ => {
                    return Err(Error::Message(format!(
                        "infra/conf: unknown protocol: {protocol}"
                    )));
                }
            }
            .to_owned(),
        );
    }
    let domains = crate::common::geodata::rule_parser::parse_domain_rules(
        &str_list("domainsExcluded"),
        None,
    )?;
    let ips = crate::common::geodata::rule_parser::parse_ip_rules(&str_list("ipsExcluded"), None)?;
    Ok(Some(crate::app::proxyman::config::build_sniffing_request(
        enabled,
        protocols,
        &domains,
        &ips,
        v.get("metadataOnly")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        v.get("routeOnly")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
    )?))
}
fn wrap_pooled_multi_outbound(
    tag: &str,
    handlers: Vec<Arc<dyn OutboundHandler>>,
    labels: Vec<String>,
) -> Result<Arc<dyn OutboundHandler>> {
    if handlers.len() == 1 {
        return Ok(handlers.into_iter().next().unwrap());
    }
    let lb = Arc::new(crate::app::bridge::UpstreamBalancer::from_labels_ketama(
        labels,
    )?);
    Ok(Arc::new(crate::app::bridge::PooledOutbound::new(
        tag,
        handlers,
        Some(lb),
        32,
        std::time::Duration::from_secs(60),
    )))
}

pub struct BuiltConfig {
    pub inbounds: Vec<(
        crate::app::proxyman::inbound::ListenEndpoint,
        Arc<dyn InboundHandler>,
    )>,
    pub tun_devices: Vec<Arc<p::tun::WindowsTunDevice>>,
    pub outbounds: HashMap<String, Arc<dyn OutboundHandler>>,
    pub router: Router,
    pub observatory: Option<Arc<crate::app::observatory::Observatory>>,
    pub burst_observatory: Option<Arc<crate::app::observatory::Observatory>>,
    pub geodata: Option<crate::app::geodata::Config>,
    pub metrics: Option<crate::app::metrics::Config>,
    pub default_outbound_tag: Option<String>,
    pub dns_client: Arc<crate::app::dns::DnsClient>,
    pub policy_manager: Arc<dyn crate::features::policy::PolicyManager>,
}

impl Config {
    fn validate_excluded_features(&self) -> Result<()> {
        fn is_excluded_proxy(protocol: &str) -> bool {
            let normalized = protocol.to_ascii_lowercase().replace(['-', '_'], "");
            matches!(
                normalized.as_str(),
                "wireguard" | "shadowsocks2022" | "ss2022"
            ) && cfg!(feature = "client-only")
        }

        fn validate_stream(
            stream: Option<&StreamSettingsConfig>,
            path: &str,
            protocol: &str,
            is_outbound: bool,
            slowdns_outbound: bool,
            slowdns_inbound: bool,
        ) -> Result<()> {
            let Some(stream) = stream else { return Ok(()) };
            // Go infra/conf transport deprecation warnings, once per
            // streamSettings build.
            match stream.effective_network().to_ascii_lowercase().as_str() {
                "grpc" => crate::common::errors::print_non_removal_deprecated_feature_warning(
                    "gRPC transport (with unnecessary costs, etc.)",
                    "XHTTP stream-up H2",
                ),
                "ws" | "websocket" => {
                    crate::common::errors::print_non_removal_deprecated_feature_warning(
                        "WebSocket transport (with ALPN http/1.1, etc.)",
                        "XHTTP H2 & H3",
                    )
                }
                "httpupgrade" => {
                    crate::common::errors::print_non_removal_deprecated_feature_warning(
                        "HTTPUpgrade transport (with ALPN http/1.1, etc.)",
                        "XHTTP H2 & H3",
                    )
                }
                _ => {}
            }
            let custom = stream
                .effective_network()
                .eq_ignore_ascii_case("httpcustom");
            let slowdns = stream.effective_network().eq_ignore_ascii_case("slowdns");
            let has_ws_raw_request = stream
                .ws_settings
                .as_ref()
                .and_then(|settings| settings.raw_request.as_ref())
                .is_some();
            let has_httpupgrade_raw_request = stream
                .httpupgrade_settings
                .as_ref()
                .and_then(|settings| settings.raw_request.as_ref())
                .is_some();
            if stream
                .httpupgrade_settings
                .as_ref()
                .is_some_and(|settings| settings.removed_split_delay_ms.is_some())
            {
                return Err(Error::Config(
                    "splitDelayMs is unsupported; use [split_delay=N] inline".into(),
                ));
            }
            if stream
                .ws_settings
                .as_ref()
                .is_some_and(|settings| settings.removed_split_delay_ms.is_some())
            {
                return Err(Error::Config(
                    "splitDelayMs is unsupported; use [split_delay=N] inline".into(),
                ));
            }
            if has_ws_raw_request {
                if !matches!(
                    stream.effective_network().to_ascii_lowercase().as_str(),
                    "ws" | "websocket"
                ) {
                    return Err(Error::Config(
                        "wsSettings.rawRequest requires network=ws".into(),
                    ));
                }
                if !is_outbound
                    || !matches!(
                        protocol.to_ascii_lowercase().as_str(),
                        "vmess" | "vless" | "trojan" | "shadowsocks" | "socks" | "socks5" | "http"
                    )
                {
                    return Err(Error::Unsupported("WebSocket rawRequest is only supported on VMess, VLESS, Trojan, Shadowsocks, SOCKS and HTTP outbounds".into()));
                }
                let settings = stream.ws_settings.as_ref();
                build_httpupgrade_raw_request(settings)?;
                crate::transport::internet::websocket::raw_request::validate_headers(
                    &settings.and_then(|s| s.headers.clone()).unwrap_or_default(),
                )?;
            }
            if has_httpupgrade_raw_request {
                if !stream
                    .effective_network()
                    .eq_ignore_ascii_case("httpupgrade")
                {
                    return Err(Error::Config(format!(
                        "{}.httpupgradeSettings.rawRequest requires network=httpupgrade",
                        path
                    )));
                }
                if !is_outbound
                    || !matches!(
                        protocol.to_ascii_lowercase().as_str(),
                        "vmess" | "vless" | "trojan" | "shadowsocks" | "socks" | "socks5" | "http"
                    )
                {
                    return Err(Error::Unsupported(format!(
                        "{}: HTTPUpgrade rawRequest is only supported on VMess, VLESS, Trojan, Shadowsocks, SOCKS and HTTP outbounds",
                        path
                    )));
                }
                let upgrade = stream.httpupgrade_settings.as_ref();
                validate_httpupgrade_headers(
                    &upgrade
                        .and_then(|settings| settings.headers.as_ref())
                        .cloned()
                        .unwrap_or_default(),
                )?;
                build_httpupgrade_raw_request(upgrade)?;
            }
            // SSH extension: the tcp http header is a raw/tcp
            // layer inside TLS. On httpcustom/slowdns (or any
            // other network) it would be silently dropped by
            // the carrier, so reject it clearly on both sides.
            // Header type "none" is a noop and stays allowed.
            if protocol.eq_ignore_ascii_case("ssh") {
                let network = stream.effective_network().to_ascii_lowercase();
                let has_http_header = stream
                    .raw_settings
                    .as_ref()
                    .or(stream.tcp_settings.as_ref())
                    .and_then(|tcp| tcp.header.as_ref())
                    .and_then(|header| header.get("type"))
                    .and_then(|typ| typ.as_str())
                    .is_some_and(|typ| typ.eq_ignore_ascii_case("http"));
                if has_http_header && !matches!(network.as_str(), "" | "tcp" | "raw") {
                    return Err(Error::Unsupported(format!(
                        "{}: tcp http header on SSH {} is only supported on raw/tcp, \
                         not with network={} (httpcustom/slowdns cannot carry it)",
                        path,
                        if is_outbound { "outbound" } else { "inbound" },
                        network
                    )));
                }
            }
            if slowdns {
                if !slowdns_outbound && !slowdns_inbound {
                    return Err(Error::Unsupported(format!(
                        "{}: SlowDNS is supported on SSH, SOCKS, HTTP, VMess, VLESS, Trojan and Shadowsocks inbounds/outbounds",
                        path
                    )));
                }
                if !matches!(stream.security.as_deref().unwrap_or("none"), "" | "none") {
                    return Err(Error::Config(format!(
                        "{}: SlowDNS includes Noise security and requires security=none",
                        path
                    )));
                }
                if stream.tls_settings.is_some()
                    || stream.reality_settings.is_some()
                    || stream.ws_settings.is_some()
                    || stream.httpupgrade_settings.is_some()
                    || stream.grpc_settings.is_some()
                    || stream.xhttp_settings.is_some()
                    || stream.finalmask.is_some()
                    || stream.httpcustom_settings.is_some()
                {
                    return Err(Error::Config(format!(
                        "{}: SlowDNS cannot be combined with another stream transport or security layer",
                        path
                    )));
                }
                let settings = stream.slowdns_settings.as_ref().ok_or_else(|| {
                    Error::Config(format!("{}.slowdnsSettings is required", path))
                })?;
                if slowdns_inbound {
                    settings.build_server()?;
                } else {
                    settings.build()?;
                }
            } else if stream.slowdns_settings.is_some() {
                return Err(Error::Config(format!(
                    "{}.slowdnsSettings requires network=slowdns",
                    path
                )));
            }
            if custom || stream.httpcustom_settings.is_some() {
                // Every stream protocol, inbound (generic
                // worker prelude hub) and outbound (dialer).
                if matches!(
                    protocol.to_ascii_lowercase().as_str(),
                    "hysteria" | "masque" | "wireguard" | "tun" | "tproxy"
                ) || (is_outbound
                    && !matches!(
                        protocol.to_ascii_lowercase().as_str(),
                        "vless"
                            | "vmess"
                            | "trojan"
                            | "shadowsocks"
                            | "socks"
                            | "socks5"
                            | "http"
                            | "ssh"
                    ))
                {
                    return Err(Error::Unsupported(format!(
                        "{}: HTTP Custom requires a stream protocol, not {}",
                        path, protocol
                    )));
                }
                if !custom {
                    return Err(Error::Config(format!(
                        "{}.httpcustomSettings requires network=httpcustom",
                        path
                    )));
                }
                if is_outbound {
                    stream
                        .httpcustom_settings
                        .as_ref()
                        .ok_or_else(|| {
                            Error::Config(format!(
                                "{} requires httpcustomSettings.rawRequest",
                                path
                            ))
                        })?
                        .validate()?;
                } else if let Some(settings) = &stream.httpcustom_settings {
                    // Inbound httpcustomSettings is optional and
                    // carries only the custom prelude response.
                    settings.validate_inbound()?;
                }
            }
            if stream.effective_network().eq_ignore_ascii_case("xdrive") {
                #[cfg(feature = "client-only")]
                return Err(Error::Unsupported(format!(
                    "{} selects the xdrive transport, which is not available in the client-only build",
                    path
                )));
                #[cfg(not(feature = "client-only"))]
                {
                    let settings = stream.xdrive_settings.as_ref().ok_or_else(|| {
                        Error::Config(format!("{}.xdriveSettings is required", path))
                    })?;
                    settings.build()?;
                }
            }
            // Go builds masqueSettings whenever present and only
            // allows the masque transport on the masque
            // inbound/outbound.
            if let Some(settings) = &stream.masque_settings {
                settings.build().map_err(|e| match e {
                    Error::Config(message) => {
                        Error::Config(format!("Failed to build MASQUE config. > {message}"))
                    }
                    other => other,
                })?;
            }
            if stream.effective_network().eq_ignore_ascii_case("masque")
                && !protocol.eq_ignore_ascii_case("masque")
            {
                return Err(Error::Config(format!(
                    "the masque transport can only be used by the masque {}",
                    if is_outbound { "outbound" } else { "inbound" }
                )));
            }
            // Go builds method settings at config time; invalid
            // values fail startup there.
            if let Some(settings) = &stream.tcp_settings {
                settings.build()?;
            }
            if let Some(settings) = &stream.raw_settings {
                settings.build()?;
            }
            if let Some(settings) = &stream.kcp_settings {
                settings.build()?;
            }
            if let Some(settings) = &stream.hysteria_settings {
                settings.build()?;
            }
            if let Some(finalmask) = &stream.finalmask {
                // Excluded masks fail as Unsupported even when an
                // earlier layer would fail Go-style validation.
                #[cfg(feature = "client-only")]
                for (network, layers) in [
                    ("tcp", finalmask.tcp.as_deref()),
                    ("udp", finalmask.udp.as_deref()),
                ] {
                    for layer in layers.unwrap_or_default() {
                        if matches!(
                            layer.mask_type.to_ascii_lowercase().as_str(),
                            "sudoku" | "xdns" | "xicmp" | "xmc" | "turn"
                        ) {
                            return Err(Error::Unsupported(format!(
                                "{}.finalmask.{}.{} is not available in the client-only build",
                                path, network, layer.mask_type
                            )));
                        }
                    }
                }
                for (network, layers, tcp) in [
                    ("tcp", finalmask.tcp.as_deref(), true),
                    ("udp", finalmask.udp.as_deref(), false),
                ] {
                    for layer in layers.unwrap_or_default() {
                        let _ = network;
                        // Go builds every finalmask layer at config
                        // time; unknown types and invalid settings
                        // fail startup there.
                        let built = super::transport_finalmask::build_mask(
                            &layer.mask_type,
                            layer.settings.as_ref(),
                            tcp,
                        )?;
                        if let super::transport_finalmask::BuiltMask::MkcpLegacy(
                            MkcpLegacyConfig::Header(config),
                        ) = built
                        {
                            config.wrap_packet_conn_client()?;
                        }
                    }
                }
                if let Some(quic_params) = &finalmask.quic_params {
                    if matches!(
                        stream.effective_network().to_ascii_lowercase().as_str(),
                        "xhttp" | "splithttp"
                    ) && quic_params.congestion.eq_ignore_ascii_case("brutal")
                    {
                        return Err(Error::Config(
                            "XHTTP: \"brutal\" is for Hysteria, use \"force-brutal\", \"bbr\" or \"reno\""
                                .into(),
                        ));
                    }
                    quic_params.build()?;
                }
            }
            Ok(())
        }

        for (index, inbound) in self.inbounds.iter().enumerate() {
            // Compile-time client-only gate: shadowsocks,
            // shadowsocks2022 and wireguard modules are not
            // compiled into that build at all.
            #[cfg(feature = "client-only")]
            if is_excluded_proxy(&inbound.protocol)
                || inbound.protocol.eq_ignore_ascii_case("shadowsocks")
            {
                return Err(Error::Unsupported(format!(
                    "inbounds[{}].protocol `{}` is not available in the client-only build",
                    index, inbound.protocol
                )));
            }
            if is_excluded_proxy(&inbound.protocol) {
                return Err(Error::Unsupported(format!(
                    "inbounds[{}].protocol `{}` is excluded from xray-rs",
                    index, inbound.protocol
                )));
            }
            #[cfg(not(feature = "client-only"))]
            if inbound.protocol.eq_ignore_ascii_case("shadowsocks") {
                let settings: super::shadowsocks::ShadowsocksServerConfig = serde_json::from_value(
                    inbound
                        .settings
                        .clone()
                        .unwrap_or_else(|| serde_json::json!({})),
                )
                .map_err(|e| Error::Config(format!("Invalid Shadowsocks inbound settings: {e}")))?;
                if settings.is_2022() {
                    settings.build_2022()?;
                } else {
                    settings.build()?;
                }
            }
            validate_stream(
                inbound.stream_settings.as_ref(),
                &format!("inbounds[{}].streamSettings", index),
                &inbound.protocol,
                false,
                false,
                matches!(
                    inbound.protocol.to_ascii_lowercase().as_str(),
                    "ssh"
                        | "socks"
                        | "socks5"
                        | "http"
                        | "vmess"
                        | "vless"
                        | "trojan"
                        | "shadowsocks"
                ),
            )?;
        }
        for (index, outbound) in self.outbounds.iter().enumerate() {
            #[cfg(feature = "client-only")]
            if is_excluded_proxy(&outbound.protocol)
                || outbound.protocol.eq_ignore_ascii_case("shadowsocks")
            {
                return Err(Error::Unsupported(format!(
                    "outbounds[{}].protocol `{}` is not available in the client-only build",
                    index, outbound.protocol
                )));
            }
            if is_excluded_proxy(&outbound.protocol) {
                return Err(Error::Unsupported(format!(
                    "outbounds[{}].protocol `{}` is excluded from xray-rs",
                    index, outbound.protocol
                )));
            }
            validate_stream(
                outbound.stream_settings.as_ref(),
                &format!("outbounds[{}].streamSettings", index),
                &outbound.protocol,
                true,
                matches!(
                    outbound.protocol.to_ascii_lowercase().as_str(),
                    "ssh"
                        | "socks"
                        | "socks5"
                        | "http"
                        | "vmess"
                        | "vless"
                        | "trojan"
                        | "shadowsocks"
                ),
                false,
            )?;
        }
        Ok(())
    }

    pub fn build(self) -> Result<BuiltConfig> {
        if self
            .transport
            .as_ref()
            .is_some_and(|value| !value.is_empty())
        {
            return Err(Error::Message(
                "common/errors: The feature Global transport config has been removed and migrated to streamSettings in inbounds and outbounds. Please update your config(s) according to release note and documentation."
                    .into(),
            ));
        }
        if self.reverse.as_ref().is_some_and(|value| !value.is_null()) {
            return Err(Error::Message(
                "common/errors: The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation."
                    .into(),
            ));
        }
        // Go Config.Build applies root `env` first.
        if let Some(env) = &self.env {
            crate::common::platform::apply_env_overrides(env);
            let _ = crate::common::platform::reload_env_settings();
        }
        let geodata = match (&self.proto_geodata, &self.geodata) {
            (Some(config), _) => Some(config.clone()),
            (None, Some(config)) => Some(config.build().map_err(|e| {
                Error::Message(format!(
                    "infra/conf: failed to build geodata configuration: {e}"
                ))
            })?),
            (None, None) => None,
        };
        self.validate_excluded_features()?;
        for stream in self
            .inbounds
            .iter()
            .filter_map(|i| i.stream_settings.as_ref())
            .chain(
                self.outbounds
                    .iter()
                    .filter_map(|o| o.stream_settings.as_ref()),
            )
        {
            if let Some(config) = &stream.xhttp_settings {
                config.normalized()?;
            }
        }
        let policy_manager: Arc<dyn crate::features::policy::PolicyManager> =
            match (&self.proto_policy, self.policy) {
                (Some(config), _) => Arc::new(crate::app::policy::Instance::new(config)?),
                (None, Some(config)) => {
                    Arc::new(crate::app::policy::Instance::new(&config.build()?)?)
                }
                (None, None) => Arc::new(crate::features::policy::DefaultManager::new()),
            };
        let mut inbounds = Vec::new();
        let mut tun_devices = Vec::new();
        let mut outbounds = HashMap::new();
        let mut default_outbound_tag = None;
        let dns_client = Arc::new(match self.proto_dns.clone() {
            Some(config) => crate::app::dns::DnsClient::from_protobuf(config)?,
            None => build_dns_client(self.dns.as_ref())?,
        });
        for (i, out_cfg) in self.outbounds.into_iter().enumerate() {
            // Go infra/conf OutboundDetourConfig.Build warnings.
            if out_cfg.mux.is_some() {
                crate::common::errors::log_warning(
                    "The legacy \"mux\" setting is ignored. To enable Multiplex for VLESS or VMess outbounds, use \"settings.multiplex\". If Multiplex is disabled, Xray will use ordinary outbound connections.",
                );
            }
            let tag = out_cfg.tag.unwrap_or_else(|| format!("outbound-{}", i));
            let dialer_proxy = if let Some(socket) = out_cfg
                .stream_settings
                .as_ref()
                .and_then(|s| s.sockopt.as_ref())
            {
                let object = socket
                    .as_object()
                    .ok_or_else(|| Error::Config("sockopt must be an object".into()))?;
                if object.keys().any(|key| key != "dialerProxy") {
                    return Err(Error::Unsupported(
                        "sockopt fields beyond dialerProxy".into(),
                    ));
                }
                let tag = match object.get("dialerProxy") {
                    None | Some(serde_json::Value::Null) => "",
                    Some(value) => value
                        .as_str()
                        .ok_or_else(|| Error::Config("dialerProxy must be a string".into()))?,
                };
                if !tag.is_empty()
                    && !matches!(
                        out_cfg.protocol.to_lowercase().as_str(),
                        "freedom"
                            | "direct"
                            | "shadowsocks"
                            | "socks"
                            | "socks5"
                            | "http"
                            | "vmess"
                            | "vless"
                            | "trojan"
                    )
                {
                    return Err(Error::Unsupported(
                        "dialerProxy on this outbound protocol".into(),
                    ));
                }
                tag.to_owned()
            } else {
                String::new()
            };
            if !dialer_proxy.is_empty()
                && !matches!(
                    out_cfg.protocol.to_lowercase().as_str(),
                    "freedom" | "direct"
                )
                && let Some(stream) = &out_cfg.stream_settings
            {
                let supports_http_upgrade = matches!(
                    out_cfg.protocol.to_ascii_lowercase().as_str(),
                    "vmess" | "vless" | "trojan" | "shadowsocks" | "socks" | "socks5" | "http"
                );
                let network = stream.effective_network().to_ascii_lowercase();
                let ws = supports_http_upgrade && matches!(network.as_str(), "ws" | "websocket");
                let upgrade = supports_http_upgrade && network == "httpupgrade";
                if (stream.ws_settings.is_some() && !ws)
                    || (stream.httpupgrade_settings.is_some() && !upgrade)
                    || stream.grpc_settings.is_some()
                    || stream.xhttp_settings.is_some()
                    || stream.slowdns_settings.is_some()
                    || stream.httpcustom_settings.is_some()
                    || stream.reality_settings.is_some()
                {
                    return Err(Error::Unsupported(
                        "dialerProxy with additional transport settings".into(),
                    ));
                }
                if !(matches!(network.as_str(), "" | "tcp" | "raw") || ws || upgrade)
                    || !match stream.security.as_deref().unwrap_or("none") {
                        "" | "none" => true,
                        "tls" => matches!(
                            out_cfg.protocol.to_lowercase().as_str(),
                            "vmess"
                                | "vless"
                                | "trojan"
                                | "shadowsocks"
                                | "socks"
                                | "socks5"
                                | "http"
                        ),
                        _ => false,
                    }
                {
                    return Err(Error::Unsupported(
                        "dialerProxy with unsupported transport/security".into(),
                    ));
                }
            }
            let carrier = build_stream_carrier(out_cfg.stream_settings.as_ref())?;
            if default_outbound_tag.is_none() {
                default_outbound_tag = Some(tag.clone());
            }
            let has_dialer_proxy = !dialer_proxy.is_empty();
            let handler: Arc<dyn OutboundHandler> = match out_cfg.protocol.to_lowercase().as_str() {
                "freedom" | "direct" => {
                    let mut h = p::freedom::Handler::new(&tag);
                    if let Some(stream) = out_cfg.stream_settings.as_ref()
                        && matches!(stream.effective_network(), "tcp" | "raw")
                    {
                        // WithDestination uses the actual target of each dial.
                        let (tls, name) = build_tls_with_default_alpn(Some(stream), "")?;
                        h = h.with_tls(tls.zip(name));
                    }
                    h = h.with_dialer_proxy(dialer_proxy);
                    if let Some(ref st) = out_cfg.settings {
                        if ["firewall", "finalRules", "userLevel", "user_level"]
                            .iter()
                            .any(|key| st.get(key).is_some())
                        {
                            let config: crate::infra::conf::freedom::FreedomConfig =
                                serde_json::from_value(st.clone())
                                    .map_err(|error| Error::Config(error.to_string()))?;
                            h.config.user_level = config.user_level.unwrap_or_default();
                            h = h.with_firewall(&config.build_firewall(None)?)?;
                        }
                        if let Some(ds) = st
                            .get("targetStrategy")
                            .or_else(|| st.get("domainStrategy"))
                            .and_then(|v| v.as_str())
                        {
                            h = h.with_strategy(p::freedom::DomainStrategy::parse(ds));
                        }
                        if let Some(red) = st
                            .get("redirect")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            && let Ok(dest) = Destination::from_str(red)
                        {
                            h = h.with_destination_override(dest);
                        }
                        if let Some(frag_val) = st.get("fragment")
                            && let Ok(fs) =
                                serde_json::from_value::<FinalmaskSettingsJson>(frag_val.clone())
                        {
                            h = h.with_fragment(build_fragment_from_settings(&fs));
                        }
                        if st.get("noise").is_some() || st.get("noises").is_some() {
                            let config: crate::infra::conf::freedom::FreedomConfig =
                                serde_json::from_value(st.clone())
                                    .map_err(|error| Error::Config(error.to_string()))?;
                            let noises = config
                                .build_noises()?
                                .iter()
                                .map(p::freedom::NoiseConfig::from)
                                .collect();
                            h = h.with_noises(noises);
                        }
                    }
                    if let Some(manager) = finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        h = h.with_finalmask(manager);
                    }
                    if out_cfg
                        .stream_settings
                        .as_ref()
                        .is_some_and(|stream| matches!(stream.effective_network(), "tcp" | "raw"))
                        && let Some(header) = tcp_built(out_cfg.stream_settings.as_ref())?
                            .and_then(|built| built.header_config)
                    {
                        h = h.with_tcp_header(header);
                    }
                    Arc::new(h)
                }
                "blackhole" | "block" => {
                    let resp_type = out_cfg
                        .settings
                        .as_ref()
                        .and_then(|s| s.get("response"))
                        .and_then(|r| r.get("type"))
                        .and_then(|t| t.as_str())
                        .map(|t| match t.to_lowercase().as_str() {
                            "http" | "http403" => p::blackhole::ResponseType::Http403,
                            "http500" => p::blackhole::ResponseType::Http500,
                            _ => p::blackhole::ResponseType::None,
                        })
                        .unwrap_or(p::blackhole::ResponseType::None);
                    Arc::new(p::blackhole::Handler::with_response(&tag, resp_type))
                }
                "vless" => build_vless_outbound(
                    &tag,
                    out_cfg.settings,
                    out_cfg.stream_settings,
                    carrier.clone(),
                    &dialer_proxy,
                )?,
                "ssh" => {
                    let settings = super::ssh::build_outbound_settings(out_cfg.settings)?;
                    if let Some(stream) = &out_cfg.stream_settings {
                        super::ssh::validate_outbound_stream(
                            stream.effective_network(),
                            stream.security.as_deref(),
                        )?;
                    }
                    // Tcp http header rides raw/tcp inside TLS,
                    // below russh (vless/freedom pattern).
                    // validate_stream already rejected
                    // header+httpcustom/slowdns/other networks;
                    // keep the guard here so this arm never
                    // drops a header silently.
                    let tcp_header = tcp_built(out_cfg.stream_settings.as_ref())?
                        .and_then(|built| built.header_config);
                    if tcp_header.is_some()
                        && !out_cfg.stream_settings.as_ref().is_some_and(|stream| {
                            matches!(
                                stream.effective_network().to_ascii_lowercase().as_str(),
                                "" | "tcp" | "raw"
                            )
                        })
                    {
                        return Err(Error::Unsupported(
                            "tcp http header on SSH outbound is only supported on raw/tcp, \
                             not with httpcustom/slowdns"
                                .into(),
                        ));
                    }
                    let (tls, sni) =
                        build_optional_tls(out_cfg.stream_settings.as_ref(), &settings.address)?;
                    let tls = tls.zip(sni);
                    let mut client = p::ssh::Client::new(&tag, settings, tls)?;
                    if let Some(header) = tcp_header {
                        client = client.with_tcp_header(header);
                    }
                    // WS/httpupgrade/gRPC upgrade after TLS, below
                    // russh; other networks return None here
                    // and validate_outbound_stream already
                    // rejected unsupported ones. Header+ws was
                    // rejected above, httpcustom/slowdns carry
                    // no upgrade slot.
                    if out_cfg.stream_settings.as_ref().is_some_and(|stream| {
                        matches!(
                            stream.effective_network().to_ascii_lowercase().as_str(),
                            "ws" | "websocket" | "httpupgrade" | "grpc"
                        )
                    }) && let Some(upgrade) =
                        build_http_client_upgrade(out_cfg.stream_settings.as_ref())?
                    {
                        client = client.with_upgrade(upgrade);
                    }
                    if let Some(carrier) = carrier.clone() {
                        client = client.with_carrier(carrier);
                    }
                    if let Some(custom) = out_cfg
                        .stream_settings
                        .as_ref()
                        .and_then(|stream| stream.httpcustom_settings.clone())
                    {
                        client = client.with_httpcustom(custom)?;
                    }
                    Arc::new(client)
                }
                "trojan" => {
                    let config: super::trojan::TrojanOutboundConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_default(),
                    )
                    .map_err(|e| Error::Config(format!("Invalid Trojan outbound settings: {e}")))?;
                    let client = p::trojan::OutboundClient::from_protobuf(&tag, config.build()?)?;
                    let (tls, sni) = build_optional_tls(
                        out_cfg.stream_settings.as_ref(),
                        &client.server_address().to_string(),
                    )?;
                    let mut client = client.with_tls(tls, sni);
                    if let Some(upgrade) =
                        build_http_client_upgrade(out_cfg.stream_settings.as_ref())?
                    {
                        client = client.with_upgrade(upgrade);
                    }
                    if let Some(carrier) = carrier.clone() {
                        client = client.with_carrier(carrier);
                    }
                    if let Some(custom) = httpcustom_settings(out_cfg.stream_settings.as_ref()) {
                        client = client.with_httpcustom(custom)?;
                    }
                    if let Some(manager) = finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        client = client.with_finalmask(manager);
                    }
                    client =
                        client.with_quic_params(quic_params(out_cfg.stream_settings.as_ref())?);
                    Arc::new(client.with_dialer_proxy(dialer_proxy.clone()))
                }
                #[cfg(feature = "client-only")]
                "shadowsocks" | "wireguard" => {
                    return Err(Error::Unsupported(format!(
                        "outbound protocol '{}' is not available in the client-only build",
                        out_cfg.protocol
                    )));
                }
                #[cfg(not(feature = "client-only"))]
                "shadowsocks" => {
                    let settings: super::shadowsocks::ShadowsocksClientConfig =
                        serde_json::from_value(
                            out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                        )
                        .map_err(|e| {
                            Error::Config(format!("Invalid Shadowsocks outbound settings: {e}"))
                        })?;
                    let client = if settings
                        .method
                        .as_deref()
                        .is_some_and(|m| p::shadowsocks_2022::Method::parse(m).is_some())
                    {
                        let address = settings.address.clone().ok_or_else(|| {
                            Error::Config("Shadowsocks server address is not set.".into())
                        })?;
                        let port = settings.port.unwrap_or_default();
                        if port == 0 {
                            return Err(Error::Config("Invalid Shadowsocks port.".into()));
                        }
                        let password = settings.password.clone().unwrap_or_default();
                        if password.is_empty() {
                            return Err(Error::Config(
                                "Shadowsocks password is not specified.".into(),
                            ));
                        }
                        p::shadowsocks::Client::try_new(
                            &tag,
                            crate::common::net::Destination::tcp(
                                crate::common::net::parse_address(&address),
                                port,
                            ),
                            settings.method.clone().unwrap_or_default(),
                            password,
                        )?
                    } else {
                        p::shadowsocks::Client::from_protobuf(&tag, settings.build()?)?
                    };
                    let (tls, sni) = build_optional_tls(
                        out_cfg.stream_settings.as_ref(),
                        &client.server_address().address.to_string(),
                    )?;
                    let client = client
                        .with_transport(
                            tls,
                            sni,
                            build_http_client_upgrade(out_cfg.stream_settings.as_ref())?,
                        )
                        .with_dialer_proxy(dialer_proxy.clone());
                    let client = if let Some(carrier) = carrier {
                        client.with_carrier(carrier)
                    } else {
                        client
                    };
                    let client = match httpcustom_settings(out_cfg.stream_settings.as_ref()) {
                        Some(custom) => client.with_httpcustom(custom)?,
                        None => client,
                    };
                    let client = match finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        Some(manager) => client.with_finalmask(manager),
                        None => client,
                    };
                    let client =
                        client.with_quic_params(quic_params(out_cfg.stream_settings.as_ref())?);
                    Arc::new(client)
                }
                "vmess" => {
                    let s = parse_multi_settings(out_cfg.settings, "VMess")?;
                    if s.vnext.is_empty() {
                        return Err(Error::Config("VMess vnext is empty".into()));
                    }
                    let (mut hs, mut lbs) = (
                        Vec::with_capacity(s.vnext.len()),
                        Vec::with_capacity(s.vnext.len()),
                    );
                    for (idx, srv) in s.vnext.iter().enumerate() {
                        let user = srv
                            .users
                            .first()
                            .ok_or_else(|| Error::Config("VMess users is empty".into()))?;
                        let uid = crate::common::uuid::parse_id(&user.id)
                            .map_err(|e| Error::Config(format!("Invalid id: {}", e)))?;
                        let addr = srv.address.as_deref().unwrap_or("127.0.0.1");
                        let port = srv.port.unwrap_or(443);
                        let dest = Destination::from_str(&format!("{}:{}", addr, port))?;
                        let sub = sub_tag_for(&tag, s.vnext.len(), idx);
                        lbs.push(format!("{}:{}", addr, port));
                        let (tls, sni) =
                            build_optional_tls(out_cfg.stream_settings.as_ref(), addr)?;
                        let mut client =
                            p::vmess::OutboundClient::new(&sub, dest, uid, tls, sni.clone())
                                .with_level(user.level.unwrap_or_default());
                        if let Some(upgrade) =
                            build_http_client_upgrade(out_cfg.stream_settings.as_ref())?
                        {
                            client = client.with_upgrade(upgrade);
                        }
                        if let Some(carrier) = carrier.clone() {
                            client = client.with_carrier(carrier);
                        }
                        if let Some(custom) = httpcustom_settings(out_cfg.stream_settings.as_ref())
                        {
                            client = client.with_httpcustom(custom)?;
                        }
                        if let Some(manager) = finalmask_manager(out_cfg.stream_settings.as_ref())?
                        {
                            client = client.with_finalmask(manager);
                        }
                        client =
                            client.with_quic_params(quic_params(out_cfg.stream_settings.as_ref())?);
                        hs.push(Arc::new(client.with_dialer_proxy(dialer_proxy.clone()))
                            as Arc<dyn OutboundHandler>);
                    }
                    wrap_pooled_multi_outbound(&tag, hs, lbs)?
                }
                "socks" | "socks5" => {
                    let settings: super::socks::SocksClientConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| {
                        Error::Config(format!("Invalid SOCKS outbound settings: {error}"))
                    })?;
                    let mut client = p::socks::Client::from_protobuf(&tag, settings.build()?)?
                        .with_timeouts(|level| policy_manager.for_level(level).timeouts);
                    let address = client.server_address().to_string();
                    let stream = out_cfg.stream_settings.as_ref();
                    let (tls, sni) =
                        if stream.is_some_and(|s| matches!(s.effective_network(), "tcp" | "raw")) {
                            build_tls_with_default_alpn(stream, address.trim_matches(['[', ']']))?
                        } else {
                            build_optional_tls(stream, address.trim_matches(['[', ']']))?
                        };
                    client = client
                        .with_transport(
                            tls,
                            sni,
                            build_http_client_upgrade(out_cfg.stream_settings.as_ref())?,
                        )
                        .with_dialer_proxy(dialer_proxy);
                    if let Some(carrier) = carrier {
                        client = client.with_carrier(carrier);
                    }
                    if let Some(custom) = httpcustom_settings(out_cfg.stream_settings.as_ref()) {
                        client = client.with_httpcustom(custom)?;
                    }
                    if let Some(manager) = finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        client = client.with_finalmask(manager);
                    }
                    client =
                        client.with_quic_params(quic_params(out_cfg.stream_settings.as_ref())?);
                    Arc::new(client)
                }
                "http" => {
                    let settings: super::http::HttpClientConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| {
                        Error::Config(format!("Invalid HTTP outbound settings: {error}"))
                    })?;
                    let address = settings
                        .address
                        .as_deref()
                        .or_else(|| {
                            settings
                                .servers
                                .first()
                                .and_then(|server| server.address.as_deref())
                        })
                        .unwrap_or("127.0.0.1");
                    // With a streamSettings transport the CONNECT
                    // runs inside it (Go internet.Dial), so TLS
                    // keeps the transport's ALPN shape like
                    // trojan/socks; raw TCP keeps the h2/http1.1
                    // default that selects CONNECT framing.
                    let upgrade = build_http_client_upgrade(out_cfg.stream_settings.as_ref())?;
                    let (tls, sni) = if upgrade.is_some() {
                        build_optional_tls(out_cfg.stream_settings.as_ref(), address)?
                    } else {
                        build_tls_with_default_alpn(out_cfg.stream_settings.as_ref(), address)?
                    };
                    let mut client =
                        p::http::client::HttpClient::from_protobuf(&tag, settings.build()?)?
                            .with_tls(tls, sni);
                    if let Some(upgrade) = upgrade {
                        client = client.with_upgrade(upgrade);
                    }
                    let client = match carrier {
                        Some(carrier) => client.with_carrier(carrier),
                        None => client,
                    };
                    let client = match httpcustom_settings(out_cfg.stream_settings.as_ref()) {
                        Some(custom) => client.with_httpcustom(custom)?,
                        None => client,
                    };
                    let client = match finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        Some(manager) => client.with_finalmask(manager),
                        None => client,
                    };
                    let client =
                        client.with_quic_params(quic_params(out_cfg.stream_settings.as_ref())?);
                    Arc::new(client.with_dialer_proxy(dialer_proxy)) as Arc<dyn OutboundHandler>
                }
                #[cfg(not(feature = "client-only"))]
                "wireguard" => {
                    if out_cfg.stream_settings.is_none() {
                        return Err(Error::Config("missing WireGuard transport settings".into()));
                    }
                    let settings: super::wireguard::WireGuardConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| {
                        Error::Config(format!("Invalid WireGuard outbound settings: {}", e))
                    })?;
                    let mut client = p::wireguard::Client::new(&tag, settings.build(true)?);
                    if let Some(manager) = finalmask_manager(out_cfg.stream_settings.as_ref())? {
                        client = client.with_finalmask(manager);
                    }
                    Arc::new(client)
                }
                "hysteria" => {
                    let config: super::hysteria::HysteriaClientConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| {
                        Error::Config(format!("Invalid Hysteria outbound settings: {e}"))
                    })?;
                    let address = config.address.clone().unwrap_or_default();
                    let client_config = config.build()?;
                    let server = client_config
                        .server
                        .ok_or_else(|| Error::Message("no target server found".into()))?;
                    let stream = out_cfg.stream_settings.as_ref();
                    let transport = stream
                        .filter(|s| s.effective_network().eq_ignore_ascii_case("hysteria"))
                        .and_then(|s| s.hysteria_settings.as_ref())
                        .ok_or_else(|| Error::Config("not hysteria transport".into()))?;
                    if stream.and_then(|s| s.security.as_deref()) != Some("tls") {
                        return Err(Error::Config(
                            "Hysteria requires \"security\": \"tls\"".into(),
                        ));
                    }
                    let (tls, sni) = build_optional_tls(stream, &address)?;
                    Arc::new(p::hysteria::HysteriaClient::new(
                        &tag,
                        server,
                        crate::transport::internet::hysteria::DialSettings {
                            config: hysteria_transport_config(transport.build()?),
                            tls: tls.map(Arc::new),
                            server_name: sni.unwrap_or(address),
                            quic_params: quic_params(stream)?,
                            finalmask: finalmask_manager(stream)?,
                        },
                    ))
                }
                "masque" => {
                    let config: super::masque::MasqueClientConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| Error::Config(format!("Invalid MASQUE outbound settings: {e}")))?;
                    let address = config.address.clone().unwrap_or_default();
                    let client_config = config.build()?;
                    let stream = out_cfg.stream_settings.as_ref();
                    let transport = stream
                        .filter(|s| s.effective_network().eq_ignore_ascii_case("masque"))
                        .and_then(|s| s.masque_settings.as_ref())
                        .ok_or_else(|| Error::Config("not masque transport".into()))?;
                    if stream.and_then(|s| s.security.as_deref()) != Some("tls") {
                        return Err(Error::Config(
                            "MASQUE requires \"security\": \"tls\"".into(),
                        ));
                    }
                    let (tls, sni) = build_optional_tls(stream, &address)?;
                    let alpn = stream
                        .and_then(|s| s.tls_settings.as_ref())
                        .and_then(|t| t.alpn.clone())
                        .unwrap_or_default();
                    Arc::new(p::masque::client::Client::new(
                        &tag,
                        client_config,
                        crate::transport::internet::masque::DialSettings {
                            config: transport.build()?,
                            tls: tls.map(Arc::new),
                            server_name: sni.unwrap_or(address),
                            alpn,
                            quic_params: quic_params(stream)?,
                            finalmask: finalmask_manager(stream)?,
                        },
                    )?)
                }
                "dns" => {
                    let settings: super::dns_proxy::DnsProxyConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| {
                        Error::Config(format!("Invalid DNS outbound settings: {error}"))
                    })?;
                    let config = settings.build()?;
                    let idle = policy_manager
                        .for_level(config.user_level)
                        .timeouts
                        .connection_idle;
                    Arc::new(
                        p::DnsOutbound::new(tag.clone(), dns_client.clone())
                            .with_config(config)?
                            .with_idle_timeout(idle),
                    )
                }
                "loopback" => {
                    let settings: super::loopback::LoopbackConfig = serde_json::from_value(
                        out_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| {
                        Error::Config(format!("Invalid loopback outbound settings: {error}"))
                    })?;
                    // Go loopback init: sniffing request built only
                    // when enabled; conf Build still validates it.
                    let sniffing = parse_sniffing(settings.sniffing.as_ref(), false)?
                        .filter(|request| request.enabled);
                    Arc::new(p::loopback::LoopbackOutbound::new(
                        &tag,
                        settings.inbound_tag,
                        sniffing,
                    ))
                }
                other => {
                    return Err(Error::Unsupported(format!(
                        "Outbound protocol '{}' is not supported",
                        other
                    )));
                }
            };
            // Go senderSettings.Via: wrap so every dial underneath
            // binds the sendThrough source (skipped with dialerProxy).
            let send_through = out_cfg
                .send_through
                .as_deref()
                .map(crate::features::outbound::SendThrough::parse)
                .transpose()?;
            let handler = crate::features::outbound::SendThroughHandler::wrap(
                handler,
                send_through,
                has_dialer_proxy,
            );
            outbounds.insert(tag, handler);
        }
        // Protobuf config outbounds go through the same proxyman
        // builder as AddOutbound; the DNS outbound needs the app
        // DNS client, which the builder does not carry.
        for proto_outbound in self.proto_outbounds {
            let tag = proto_outbound.tag.clone();
            if default_outbound_tag.is_none() {
                default_outbound_tag = Some(tag.clone());
            }
            let handler: Arc<dyn OutboundHandler> = if proto_outbound
                .proxy_settings
                .as_ref()
                .is_some_and(|proxy| proxy.type_name() == "xray.proxy.dns.Config")
            {
                use prost::Message as _;
                let proxy = proto_outbound.proxy_settings.as_ref().unwrap();
                let config = crate::proxy::dns::config_pb::Config::decode(proxy.value.as_slice())
                    .map_err(|e| {
                    Error::Config(format!("invalid xray.proxy.dns.Config: {e}"))
                })?;
                let idle = policy_manager
                    .for_level(config.user_level)
                    .timeouts
                    .connection_idle;
                Arc::new(
                    p::DnsOutbound::new(tag.clone(), dns_client.clone())
                        .with_config(config)?
                        .with_idle_timeout(idle),
                )
            } else {
                let policy = policy_manager.clone();
                crate::app::proxyman::command::builder::outbound_with_policy(
                    proto_outbound,
                    |level| policy.for_level(level).timeouts,
                )
                .map_err(|e| {
                    Error::Message(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > {e}"
                    ))
                })?
            };
            outbounds.insert(tag, handler);
        }
        for in_cfg in self.inbounds {
            // Go infra/conf: REALITY non-443 + target warnings.
            if let Some(stream) = &in_cfg.stream_settings
                && stream.security.as_deref() == Some("reality")
            {
                let single_443 = in_cfg.port.as_ref().is_some_and(|ports| {
                    ports.range.len() == 1 && ports.range[0].from == 443 && ports.range[0].to == 443
                });
                if !single_443 {
                    crate::common::errors::log_warning(
                        "REALITY: Listening on non-443 ports will increase the likelihood of your server's IP being blocked by the GFW",
                    );
                }
                if let Some(rc) = &stream.reality_settings {
                    for sn in &rc.server_names {
                        let sn = sn.to_lowercase();
                        if sn.ends_with(".ru")
                            || sn.ends_with(".ir")
                            || sn.ends_with(".cn")
                            || sn.contains("apple")
                            || sn.contains("icloud")
                            || sn.contains("microsoft")
                        {
                            crate::common::errors::log_warning_fmt(format_args!(
                                "REALITY: Choosing \"{sn}\" as the target will increase the likelihood of your server's IP being blocked by the GFW"
                            ));
                        }
                    }
                }
            }
            let tag = in_cfg.tag.unwrap_or_default();
            let proto = in_cfg.protocol.to_lowercase();
            // Client-only build (increment 222, user decision):
            // inbound whitelist is exactly tun, tproxy
            // (dokodemo-door + sockopt.tproxy), socks, http.
            #[cfg(feature = "client-only")]
            {
                if !matches!(
                    proto.as_str(),
                    "tun" | "socks" | "socks5" | "http" | "dokodemo-door" | "dokodemo"
                ) {
                    return Err(Error::Unsupported(format!(
                        "inbound protocol '{proto}' is not available in the client-only build (allowed: tun, tproxy, socks, http)"
                    )));
                }
                if let Some(stream) = &in_cfg.stream_settings {
                    let security = stream
                        .security
                        .as_deref()
                        .unwrap_or("none")
                        .to_ascii_lowercase();
                    if security != "none" && !security.is_empty() {
                        return Err(Error::Unsupported(format!(
                            "inbound security '{security}' is not available in the client-only build"
                        )));
                    }
                    let network = stream.effective_network().to_ascii_lowercase();
                    if !matches!(network.as_str(), "tcp" | "raw" | "udp" | "") {
                        return Err(Error::Unsupported(format!(
                            "inbound network '{network}' is not available in the client-only build"
                        )));
                    }
                }
            }
            if proto == "tun" {
                let mut settings = in_cfg.settings.unwrap_or_else(|| serde_json::json!({}));
                // Preserve the existing bool shorthand for the default route.
                if let Some(route_all) = settings
                    .get("autoSystemRoutingTable")
                    .and_then(|v| v.as_bool())
                {
                    settings["autoSystemRoutingTable"] = if route_all {
                        serde_json::json!(["0.0.0.0/0"])
                    } else {
                        serde_json::json!([])
                    };
                }
                let config: super::tun::TunConfig = serde_json::from_value(settings)
                    .map_err(|e| Error::Config(format!("Invalid TUN settings: {e}")))?;
                let settings = config.build()?;
                tun_devices.push(Arc::new(p::tun::TunRunner::new(
                    p::tun::TunConfig::from_proto(
                        tag,
                        settings,
                        parse_sniffing(in_cfg.sniffing.as_ref(), false)?,
                    ),
                )));
                continue;
            }
            use crate::app::proxyman::inbound::ListenEndpoint;
            let listen_ip = in_cfg.listen.as_deref().unwrap_or("");
            let endpoint = if listen_ip.starts_with('/') || listen_ip.starts_with('@') {
                ListenEndpoint::Unix(listen_ip.to_owned())
            } else {
                let ip = match listen_ip {
                    "" => std::net::IpAddr::from([0; 4]),
                    "localhost" => std::net::IpAddr::from([127, 0, 0, 1]),
                    value => value.parse().map_err(|_| {
                        Error::Config(format!("unable to listen on domain address: {value}"))
                    })?,
                };
                let ports = in_cfg.port.ok_or_else(|| {
                    Error::Config(if listen_ip.is_empty() {
                        "Listen on AnyIP but no Port(s) set in InboundDetour.".into()
                    } else {
                        "Listen on specific ip without port in InboundDetour.".into()
                    })
                })?;
                let addresses =
                    crate::app::proxyman::inbound::listener::listen_addresses(ip, &ports)?;
                match addresses.as_slice() {
                    [address] if address.port() != 0 => ListenEndpoint::Socket(*address),
                    _ => ListenEndpoint::Group(addresses),
                }
            };
            let bind_addr = match &endpoint {
                ListenEndpoint::Socket(address) => Some(*address),
                ListenEndpoint::Group(addresses) => addresses.first().copied(),
                ListenEndpoint::Unix(_) => None,
            };
            let handler: Arc<dyn InboundHandler> = match proto.as_str() {
                #[cfg(not(feature = "client-only"))]
                "ssh" => super::ssh::build_inbound(
                    &tag,
                    in_cfg.settings,
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .map(|stream| stream.effective_network()),
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .and_then(|stream| stream.httpcustom_settings.as_ref()),
                )?,
                #[cfg(not(feature = "client-only"))]
                "dns-router" => super::dns_router::build_inbound(
                    &tag,
                    in_cfg.settings,
                    bind_addr,
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .map(|stream| stream.effective_network()),
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .and_then(|stream| stream.security.as_deref()),
                    in_cfg.sniffing.is_some(),
                )?,
                #[cfg(not(feature = "client-only"))]
                "udpgw" => super::udpgw::build_inbound(
                    &tag,
                    in_cfg.settings,
                    bind_addr,
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .map(|stream| stream.effective_network()),
                    in_cfg
                        .stream_settings
                        .as_ref()
                        .and_then(|stream| stream.security.as_deref()),
                    in_cfg.sniffing.is_some(),
                )?,
                "socks" | "socks5" => {
                    let settings: p::socks::Settings = serde_json::from_value(
                        in_cfg
                            .settings
                            .filter(|value| !value.is_null())
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| Error::Config(format!("Invalid SOCKS settings: {}", error)))?;
                    Arc::new(p::socks::Server::with_settings(&tag, settings)?)
                }
                "http" => {
                    let settings: super::http::HttpServerConfig = serde_json::from_value(
                        in_cfg
                            .settings
                            .filter(|value| !value.is_null())
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| {
                        Error::Config(format!("Invalid HTTP inbound settings: {error}"))
                    })?;
                    Arc::new(p::http::Server::with_settings(
                        &tag,
                        p::http::config::ServerConfig {
                            accounts: settings.build_accounts(),
                            allow_transparent: settings.allow_transparent,
                            user_level: settings.user_level.unwrap_or_default(),
                            ..Default::default()
                        },
                    ))
                }
                #[cfg(not(feature = "client-only"))]
                "mixed" => {
                    let settings: p::socks::Settings = serde_json::from_value(
                        in_cfg
                            .settings
                            .filter(|value| !value.is_null())
                            .unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|error| Error::Config(format!("Invalid mixed settings: {}", error)))?;
                    Arc::new(p::mixed::Server::with_settings(&tag, settings)?)
                }
                #[cfg(not(feature = "client-only"))]
                "vless" => {
                    let raw = in_cfg.settings.unwrap_or_else(|| serde_json::json!({}));
                    let vless: super::vless::VlessServerConfig = serde_json::from_value(raw)
                        .map_err(|error| {
                            Error::Config(format!("Invalid VLESS inbound settings: {error}"))
                        })?;
                    let decryption =
                        super::vless::parse_decryption(vless.decryption.as_deref().unwrap_or(""))?;
                    let users = vless.build_users()?;
                    let mut srv = p::vless::InboundServer::with_users(&tag, users)?;
                    if let Some(decryption) = decryption {
                        // Go inbound New: failed to use decryption.
                        let instance = p::vless::encryption::ServerInstance::init(
                            decryption.keys,
                            decryption.xor_mode,
                            decryption.seconds_from,
                            decryption.seconds_to,
                            &decryption.padding,
                        )
                        .map_err(|e| Error::Config(format!("failed to use decryption: {e}")))?;
                        srv = srv.with_decryption(std::sync::Arc::new(instance));
                    }
                    let fb = vless.build_fallbacks()?;
                    if !fb.is_empty() {
                        srv = srv.with_fallbacks(fb);
                    }
                    Arc::new(srv)
                }
                #[cfg(not(feature = "client-only"))]
                "trojan" => {
                    let config: super::trojan::TrojanServerConfig = serde_json::from_value(
                        in_cfg.settings.unwrap_or_default(),
                    )
                    .map_err(|e| Error::Config(format!("Invalid Trojan inbound settings: {e}")))?;
                    Arc::new(p::trojan::InboundServer::from_protobuf(
                        &tag,
                        config.build()?,
                    )?)
                }
                #[cfg(not(feature = "client-only"))]
                "shadowsocks" => {
                    let settings: super::shadowsocks::ShadowsocksServerConfig =
                        serde_json::from_value(
                            in_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                        )
                        .map_err(|e| {
                            Error::Config(format!("Invalid Shadowsocks inbound settings: {e}"))
                        })?;
                    if settings.is_2022() {
                        let built = settings.build_2022()?;
                        Arc::new(
                            p::shadowsocks::Server::new(
                                &tag,
                                built.method.name(),
                                settings.password.clone(),
                            )
                            .with_ss2022(
                                built.method,
                                built.master_psk,
                                built.users,
                                built.relay,
                                built.udp,
                            ),
                        )
                    } else {
                        let config = settings.build()?;
                        p::shadowsocks::Server::validate_listener_networks(&config)?;
                        Arc::new(p::shadowsocks::Server::from_protobuf(&tag, config)?)
                    }
                }
                "dokodemo-door" | "dokodemo" => {
                    let settings: super::dokodemo::DokodemoDoorConfig = serde_json::from_value(
                        in_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| Error::Config(format!("invalid dokodemo config: {e}")))?;
                    Arc::new(p::dokodemo::Server::from_protobuf(&tag, settings.build()?)?)
                }
                #[cfg(not(feature = "client-only"))]
                "vmess" => {
                    let s = parse_multi_settings(in_cfg.settings, "VMess")?;
                    // Keep email/level: the HandlerService user
                    // manager removes by email and force-closes
                    // that user's live connections.
                    let users = s
                        .clients
                        .iter()
                        .map(|client| {
                            Ok(crate::common::protocol::User::with_email(
                                crate::common::uuid::parse_id(&client.id)
                                    .map_err(|e| Error::Config(format!("Invalid id: {e}")))?,
                                client.email.clone().unwrap_or_default(),
                                client.level.unwrap_or_default(),
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Arc::new(p::vmess::InboundServer::with_users(&tag, users))
                }
                #[cfg(not(feature = "client-only"))]
                "hysteria" => {
                    let config: super::hysteria::HysteriaServerConfig = serde_json::from_value(
                        in_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| {
                        Error::Config(format!("Invalid Hysteria inbound settings: {e}"))
                    })?;
                    let server_config = config.build()?;
                    let stream = in_cfg.stream_settings.as_ref();
                    let transport = stream
                        .filter(|s| s.effective_network().eq_ignore_ascii_case("hysteria"))
                        .and_then(|s| s.hysteria_settings.as_ref())
                        .ok_or_else(|| Error::Config("not hysteria transport".into()))?;
                    if stream.and_then(|s| s.security.as_deref()) != Some("tls") {
                        return Err(Error::Config(
                            "Hysteria requires \"security\": \"tls\"".into(),
                        ));
                    }
                    let stream = stream.unwrap();
                    let tls_cfg = stream.tls_settings.as_ref().ok_or_else(|| {
                        Error::Config(format!(
                            "Inbound '{}' has security='tls' but missing tlsSettings",
                            tag
                        ))
                    })?;
                    let cert_cfg = tls_cfg
                        .certificates
                        .as_ref()
                        .and_then(|c| c.first())
                        .ok_or_else(|| {
                            Error::Config(format!(
                                "Inbound '{}' has security='tls' but missing tlsSettings.certificates",
                                tag
                            ))
                        })?;
                    let cert = cert_cfg.build()?;
                    let mut tls_server =
                        crate::transport::internet::TlsServer::from_pem_with_versions(
                            &cert.certificate,
                            &cert.key,
                            vec![b"h3".to_vec()],
                            crate::transport::internet::tls::versions(
                                &tls_cfg.min_version,
                                &tls_cfg.max_version,
                            )?,
                        )?;
                    // Go GetTLSConfig applies echServerKeys to the
                    // QUIC hub TLS config as well.
                    tls_server.set_session_resumption(tls_cfg.enable_session_resumption);
                    tls_server.set_curve_preferences(
                        tls_cfg.curve_preferences.as_deref().unwrap_or_default(),
                    );
                    tls_server.set_ech_keys(&tls_cfg.ech_server_keys_bytes());
                    let server = p::hysteria::HysteriaServer::new(
                        &tag,
                        server_config.users,
                        crate::transport::internet::hysteria::ListenSettings {
                            config: hysteria_transport_config(transport.build()?),
                            tls: Some(Arc::new(tls_server)),
                            validator: None,
                            quic_params: quic_params(Some(stream))?,
                            finalmask: finalmask_manager(Some(stream))?,
                        },
                        parse_sniffing(in_cfg.sniffing.as_ref(), true)?,
                    )?;
                    server.register_arc();
                    server as Arc<dyn InboundHandler>
                }
                #[cfg(not(feature = "client-only"))]
                "wireguard" => {
                    let settings: super::wireguard::WireGuardConfig = serde_json::from_value(
                        in_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| {
                        Error::Config(format!("Invalid WireGuard inbound settings: {e}"))
                    })?;
                    let mut server =
                        p::wireguard::WireGuardServer::new(&tag, settings.build(false)?)
                            .with_sniffing(parse_sniffing(in_cfg.sniffing.as_ref(), true)?);
                    if let Some(manager) = finalmask_manager(in_cfg.stream_settings.as_ref())? {
                        server = server.with_finalmask(manager);
                    }
                    Arc::new(server) as Arc<dyn InboundHandler>
                }
                #[cfg(not(feature = "client-only"))]
                "masque" => {
                    let config: super::masque::MasqueServerConfig = serde_json::from_value(
                        in_cfg.settings.unwrap_or_else(|| serde_json::json!({})),
                    )
                    .map_err(|e| Error::Config(format!("Invalid MASQUE inbound settings: {e}")))?;
                    let server_config = config.build()?;
                    let stream = in_cfg.stream_settings.as_ref();
                    let transport = stream
                        .filter(|s| s.effective_network().eq_ignore_ascii_case("masque"))
                        .and_then(|s| s.masque_settings.as_ref())
                        .ok_or_else(|| Error::Config("not masque transport".into()))?;
                    if stream.and_then(|s| s.security.as_deref()) != Some("tls") {
                        return Err(Error::Config(
                            "MASQUE requires \"security\": \"tls\"".into(),
                        ));
                    }
                    let stream = stream.unwrap();
                    let tls_cfg = stream.tls_settings.as_ref().ok_or_else(|| {
                        Error::Config(format!(
                            "Inbound '{}' has security='tls' but missing tlsSettings",
                            tag
                        ))
                    })?;
                    let alpn: Vec<String> = tls_cfg.alpn.clone().unwrap_or_default();
                    let cert_cfg = tls_cfg
                        .certificates
                        .as_ref()
                        .and_then(|c| c.first())
                        .ok_or_else(|| {
                            Error::Config(format!(
                                "Inbound '{}' has security='tls' but missing tlsSettings.certificates",
                                tag
                            ))
                        })?;
                    let cert = cert_cfg.build()?;
                    let mut tls_server =
                        crate::transport::internet::TlsServer::from_pem_with_versions(
                            &cert.certificate,
                            &cert.key,
                            alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
                            crate::transport::internet::tls::versions(
                                &tls_cfg.min_version,
                                &tls_cfg.max_version,
                            )?,
                        )?;
                    tls_server.set_session_resumption(tls_cfg.enable_session_resumption);
                    tls_server.set_curve_preferences(
                        tls_cfg.curve_preferences.as_deref().unwrap_or_default(),
                    );
                    tls_server.set_ech_keys(&tls_cfg.ech_server_keys_bytes());
                    let server = p::masque::server::Server::new(
                        &tag,
                        server_config,
                        crate::transport::internet::masque::ListenSettings {
                            config: transport.build()?,
                            tls: Some(Arc::new(tls_server)),
                            alpn,
                            quic_params: quic_params(Some(stream))?,
                            finalmask: finalmask_manager(Some(stream))?,
                        },
                        parse_sniffing(in_cfg.sniffing.as_ref(), true)?,
                    )?;
                    server.register_arc();
                    server as Arc<dyn InboundHandler>
                }
                other => {
                    return Err(Error::Unsupported(format!(
                        "Inbound protocol '{}' is not supported",
                        other
                    )));
                }
            };
            let sniffing_req = parse_sniffing(in_cfg.sniffing.as_ref(), true)?;
            let handler: Arc<dyn InboundHandler> = if handler.masque_server().is_some()
                || handler.hysteria_server().is_some()
                || in_cfg.protocol.eq_ignore_ascii_case("wireguard")
            {
                // MASQUE/Hysteria/WireGuard own their UDP listener; no stream wrap.
                handler
            } else if let Some(ref stream_cfg) = in_cfg.stream_settings {
                let security = stream_cfg
                    .security
                    .as_deref()
                    .unwrap_or("none")
                    .to_ascii_lowercase();
                let network = stream_cfg.effective_network().to_ascii_lowercase();
                let socket_options = stream_cfg
                    .sockopt
                    .as_ref()
                    .map(super::transport_sockopt::build_inbound)
                    .transpose()?
                    .flatten();
                if socket_options.is_some() && network == "slowdns" {
                    return Err(Error::Unsupported("SlowDNS inbound sockopt".into()));
                }
                #[cfg(not(feature = "client-only"))]
                let tls_server = if security == "tls" {
                    let tls_cfg = stream_cfg.tls_settings.as_ref().ok_or_else(|| {
                        Error::Config(format!(
                            "Inbound '{}' has security='tls' but missing tlsSettings",
                            tag
                        ))
                    })?;
                    // Go GetTLSConfig: empty NextProtocol defaults to
                    // h2,http/1.1 on every hub (grpc hub overrides to
                    // h2 only via WithNextProto).
                    let alpn: Vec<Vec<u8>> = tls_cfg
                        .alpn
                        .as_ref()
                        .filter(|list| !list.is_empty())
                        .map(|list| list.iter().map(|s| s.as_bytes().to_vec()).collect())
                        .unwrap_or_else(|| {
                            if network == "grpc" {
                                vec![b"h2".to_vec()]
                            } else {
                                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                            }
                        });
                    let cert_cfg = tls_cfg.certificates.as_ref().and_then(|c| c.first())
                        .ok_or_else(|| {
                            Error::Config(format!(
                                "Inbound '{}' has security='tls' but missing tlsSettings.certificates",
                                tag
                            ))
                        })?;
                    let cert = cert_cfg.build()?;
                    let mut srv = crate::transport::internet::TlsServer::from_pem_with_versions(
                        &cert.certificate,
                        &cert.key,
                        alpn,
                        crate::transport::internet::tls::versions(
                            &tls_cfg.min_version,
                            &tls_cfg.max_version,
                        )?,
                    )?;
                    srv.set_session_resumption(tls_cfg.enable_session_resumption);
                    srv.set_curve_preferences(
                        tls_cfg.curve_preferences.as_deref().unwrap_or_default(),
                    );
                    srv.set_ech_keys(&tls_cfg.ech_server_keys_bytes());
                    Some(Arc::new(srv))
                } else {
                    None
                };
                #[cfg(feature = "client-only")]
                let tls_server: Option<Arc<crate::transport::internet::TlsServer>> = None;
                #[cfg(not(feature = "client-only"))]
                let reality_server = if security == "reality" {
                    let rc = stream_cfg.reality_settings.as_ref().ok_or_else(|| {
                        Error::Config(format!(
                            "Inbound '{}' has security='reality' but missing realitySettings",
                            tag
                        ))
                    })?;
                    Some(Arc::new(
                        crate::transport::internet::reality::RealityServer::new(rc)?,
                    ))
                } else {
                    None
                };
                #[cfg(feature = "client-only")]
                let reality_server: Option<
                    Arc<crate::transport::internet::reality::RealityServer>,
                > = None;
                let is_xhttp = network == "xhttp" || network == "splithttp";
                #[cfg(not(feature = "client-only"))]
                let splithttp_server = if is_xhttp {
                    let x_cfg = stream_cfg
                        .xhttp_settings
                        .clone()
                        .unwrap_or_default()
                        .normalized()?;
                    Some(Arc::new(
                        crate::transport::internet::splithttp::SplitHttpServer::new(x_cfg),
                    ))
                } else {
                    None
                };
                #[cfg(feature = "client-only")]
                let splithttp_server: Option<
                    Arc<crate::transport::internet::splithttp::SplitHttpServer>,
                > = None;
                let is_httpupgrade = !is_xhttp && network == "httpupgrade";
                let httpupgrade_pair = if is_httpupgrade {
                    let hu = stream_cfg.httpupgrade_settings.as_ref();
                    let path = hu.and_then(|h| h.path.clone());
                    let host = hu.and_then(|h| h.host.clone());
                    Some((path, host))
                } else {
                    None
                };
                let is_ws =
                    !is_xhttp && !is_httpupgrade && (network == "ws" || network == "websocket");
                let (ws_path, ws_host) = if is_ws {
                    let ws_cfg = stream_cfg.ws_settings.as_ref();
                    let path = ws_cfg.and_then(|w| w.path.clone());
                    let host = ws_cfg.and_then(|w| {
                        w.host.clone().or_else(|| {
                            w.headers.as_ref().and_then(|h| {
                                h.iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                                    .map(|(_, v)| v.clone())
                            })
                        })
                    });
                    (path, host)
                } else {
                    (None, None)
                };
                let finalmask = finalmask_manager(Some(stream_cfg))?;
                let tcp = tcp_built(Some(stream_cfg))?;
                let is_raw_tcp = matches!(network.as_str(), "" | "tcp" | "raw");
                let tcp_header = if is_raw_tcp {
                    tcp.as_ref().and_then(|built| built.header_config.clone())
                } else {
                    None
                };
                // Go hubs OR transport acceptProxyProtocol into
                // sockopt (tcp/ws/httpupgrade); grpc/xhttp take
                // sockopt only, applied by the listener.
                let accept_proxy = socket_options
                    .as_ref()
                    .is_some_and(|options| options.accept_proxy_protocol)
                    || (is_raw_tcp
                        && tcp
                            .as_ref()
                            .is_some_and(|built| built.accept_proxy_protocol))
                    || (network == "ws" || network == "websocket")
                        && stream_cfg
                            .ws_settings
                            .as_ref()
                            .is_some_and(|ws| ws.accept_proxy_protocol)
                    || network == "httpupgrade"
                        && stream_cfg
                            .httpupgrade_settings
                            .as_ref()
                            .is_some_and(|hu| hu.accept_proxy_protocol);
                let is_grpc = network == "grpc";
                let is_httpcustom = network == "httpcustom";
                let is_kcp = network == "kcp";
                // Go splithttp hub: H3 iff TLS ALPN is exactly ["h3"].
                let is_xhttp_h3 = is_xhttp
                    && stream_cfg
                        .tls_settings
                        .as_ref()
                        .and_then(|t| t.alpn.as_ref())
                        .is_some_and(|alpn| alpn.len() == 1 && alpn[0] == "h3");
                if network == "slowdns"
                    || finalmask.is_some()
                    || socket_options.is_some()
                    || tls_server.is_some()
                    || reality_server.is_some()
                    || is_ws
                    || httpupgrade_pair.is_some()
                    || splithttp_server.is_some()
                    || is_grpc
                    || is_httpcustom
                    || is_kcp
                    || tcp_header.is_some()
                    || accept_proxy
                    || sniffing_req.is_some()
                {
                    let mut wrapped = crate::app::proxyman::inbound::StreamInboundHandler::new(
                        handler, tls_server, is_ws, ws_path, ws_host,
                    );
                    if let Some(options) = socket_options {
                        wrapped = wrapped.with_socket_options(options);
                    }
                    if is_ws {
                        wrapped = wrapped.with_ws_heartbeat(
                            stream_cfg
                                .ws_settings
                                .as_ref()
                                .and_then(|w| w.heartbeat_period)
                                .unwrap_or(0),
                        );
                    }
                    if network == "slowdns" {
                        wrapped = wrapped.with_slowdns(
                            stream_cfg
                                .slowdns_settings
                                .as_ref()
                                .unwrap()
                                .build_server()?,
                        );
                    }
                    if let Some(r_srv) = reality_server {
                        wrapped = wrapped.with_reality(r_srv);
                    }
                    if let Some((hu_path, hu_host)) = httpupgrade_pair {
                        wrapped = wrapped.with_httpupgrade(hu_path, hu_host);
                    }
                    if let Some(xhttp_srv) = splithttp_server {
                        wrapped = wrapped.with_splithttp(xhttp_srv);
                    }
                    if is_xhttp_h3 {
                        wrapped = wrapped.with_xhttp_h3(quic_params(Some(stream_cfg))?);
                    }
                    if is_grpc {
                        wrapped = wrapped.with_grpc(grpc_config(stream_cfg)?);
                    }
                    if is_httpcustom {
                        let response = stream_cfg
                            .httpcustom_settings
                            .as_ref()
                            .map(|settings| {
                                settings.validate_inbound()?;
                                Ok::<_, Error>(
                                    settings.response.clone().unwrap_or_default().into_bytes(),
                                )
                            })
                            .transpose()?
                            .unwrap_or_default();
                        wrapped = wrapped.with_httpcustom_hub(response, proto != "ssh");
                    }
                    if is_kcp {
                        wrapped = wrapped.with_kcp(kcp_config(stream_cfg)?);
                    }
                    if let Some(sniff) = sniffing_req {
                        wrapped = wrapped.with_sniffing(sniff);
                    }
                    if let Some(manager) = finalmask {
                        wrapped = wrapped.with_finalmask(manager);
                    }
                    if let Some(header) = tcp_header {
                        wrapped = wrapped.with_tcp_header(header);
                    }
                    if accept_proxy {
                        wrapped = wrapped.with_accept_proxy_protocol(true);
                    }
                    Arc::new(wrapped)
                } else {
                    handler
                }
            } else if let Some(sniff) = sniffing_req {
                Arc::new(
                    crate::app::proxyman::inbound::StreamInboundHandler::new(
                        handler, None, false, None, None,
                    )
                    .with_sniffing(sniff),
                )
            } else {
                handler
            };
            #[cfg(not(feature = "client-only"))]
            let handler: Arc<dyn InboundHandler> = if in_cfg
                .stream_settings
                .as_ref()
                .is_some_and(|stream| stream.effective_network().eq_ignore_ascii_case("xdrive"))
            {
                let settings = in_cfg
                    .stream_settings
                    .as_ref()
                    .and_then(|stream| stream.xdrive_settings.as_ref())
                    .ok_or_else(|| {
                        Error::Config("streamSettings.xdriveSettings is required".into())
                    })?;
                Arc::new(crate::transport::internet::xdrive::XDriveInbound::new(
                    handler,
                    settings.build()?,
                ))
            } else {
                handler
            };
            if matches!(
                &endpoint,
                crate::app::proxyman::inbound::ListenEndpoint::Unix(_)
            ) && !handler.supports_unix()
            {
                return Err(Error::Unsupported(format!(
                    "inbound protocol {} does not support Unix-domain listeners",
                    handler.tag()
                )));
            }
            if matches!(
                &endpoint,
                crate::app::proxyman::inbound::ListenEndpoint::Unix(_)
            ) && handler.slowdns_settings().is_some()
            {
                return Err(Error::Unsupported(
                    "SlowDNS cannot use a Unix-domain inbound listener".into(),
                ));
            }
            inbounds.push((endpoint, handler));
        }
        // Protobuf config inbounds through the proxyman builder,
        // same as AddInbound.
        for proto_inbound in self.proto_inbounds {
            let tag = proto_inbound.tag.clone();
            let (addresses, handler) =
                crate::app::proxyman::command::builder::inbound(proto_inbound).map_err(|e| {
                    Error::Message(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > {e}"
                    ))
                })?;
            inbounds.push((
                crate::app::proxyman::inbound::ListenEndpoint::Group(addresses),
                handler,
            ));
        }
        // Go builds the metrics app from the top-level `metrics`
        // object; its tag becomes a real outbound at Start, so routing
        // and balancers must see it alongside configured outbounds.
        let metrics = match (&self.proto_metrics, &self.metrics) {
            (Some(config), _) => Some(config.clone()),
            (None, Some(config)) => Some(config.build().map_err(|e| {
                Error::Message(format!(
                    "infra/conf: failed to build metrics configuration: {e}"
                ))
            })?),
            (None, None) => None,
        };
        let mut outbound_tags: Vec<String> = outbounds.keys().cloned().collect();
        if let Some(metrics) = &metrics
            && !metrics.tag.is_empty()
            && !outbound_tags.contains(&metrics.tag)
        {
            outbound_tags.push(metrics.tag.clone());
        }
        let observatory = match &self.observatory {
            Some(config) => Some(config.build().map_err(|e| {
                Error::Message(format!(
                    "infra/conf: failed to build observatory configuration: {e}"
                ))
            })?),
            None => None,
        };
        let burst_observatory = match &self.burst_observatory {
            Some(config) => Some(config.build().map_err(|e| {
                Error::Message(format!(
                    "infra/conf: failed to build burst observatory configuration: {e}"
                ))
            })?),
            None => None,
        };
        // Both observers share Go's extension.Observatory feature type
        // and getFeature returns the first: the regular observatory wins
        // for balancer/API when both are configured, while the burst
        // scheduler still runs.
        let effective_observatory = observatory.clone().or_else(|| burst_observatory.clone());
        let router = match self.proto_router.clone() {
            Some(config) => build_router_proto(
                config,
                &outbound_tags,
                dns_client.clone(),
                effective_observatory,
            )?,
            None => build_router(
                self.routing,
                &outbound_tags,
                dns_client.clone(),
                effective_observatory,
            )?,
        };
        crate::transport::internet::tcp::dialer::init_system_dialer_dns(dns_client.clone());
        Ok(BuiltConfig {
            policy_manager,
            inbounds,
            tun_devices,
            outbounds,
            router,
            observatory,
            burst_observatory,
            geodata,
            metrics,
            default_outbound_tag,
            dns_client,
        })
    }
}

fn build_vless_outbound(
    tag: &str,
    settings_val: Option<serde_json::Value>,
    stream_settings: Option<StreamSettingsConfig>,
    carrier: Option<Arc<dyn crate::transport::internet::ByteStreamCarrier>>,
    dialer_proxy: &str,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings = parse_multi_settings(settings_val, "VLESS")?;
    if settings.vnext.is_empty() {
        return Err(Error::Config("VLESS vnext is empty".into()));
    }
    // Go: reverse only via the simplified (flat) outbound style, which
    // normalize_flat_outbound folded into the synthesized user.
    let flat_reverse = settings.reverse.clone();
    if flat_reverse.is_none()
        && settings
            .vnext
            .iter()
            .flat_map(|server| server.users.iter())
            .any(|user| user.reverse.is_some())
    {
        return Err(Error::Config(
            "VLESS users: please use simplified outbound's config style to use \"reverse\"".into(),
        ));
    }
    if flat_reverse.is_some() && settings.vnext.len() != 1 {
        return Err(Error::Config(
            "VLESS settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VLESS outbounds and routing balancer instead"
                .into(),
        ));
    }
    let reverse_config = match &flat_reverse {
        None => None,
        Some(reverse) => {
            let built = reverse.build()?;
            let sniffing = match built.sniffing.as_ref().filter(|s| s.enabled) {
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
            Some(p::vless::outbound::ReverseConfig {
                tag: built.tag,
                sniffing,
            })
        }
    };
    // Go multiplex.NormalizeConfig: negative concurrency or an unknown
    // xudpProxyUDP443 policy fails the build; both pools off means no mux.
    let (
        multiplex_concurrency,
        multiplex_xudp_concurrency,
        multiplex_max_reuse,
        multiplex_xudp_max_reuse,
        multiplex_xudp_udp443,
    ) = if let Some(multiplex) = &settings.multiplex {
        multiplex.normalize()?
    } else {
        (0, 0, 1024, 1024, String::new())
    };
    let (mut handlers, mut lbs) = (
        Vec::with_capacity(settings.vnext.len()),
        Vec::with_capacity(settings.vnext.len()),
    );
    for (v_idx, server) in settings.vnext.iter().enumerate() {
        let user = server
            .users
            .first()
            .ok_or_else(|| Error::Config("VLESS users is empty".into()))?;
        let user_uuid = crate::common::uuid::parse_id(&user.id)
            .map_err(|e| Error::Config(format!("Invalid id: {}", e)))?;
        let addr_str = server.address.as_deref().unwrap_or("127.0.0.1");
        let port_val = server.port.unwrap_or(443);
        let dest = Destination::from_str(&format!("{}:{}", addr_str, port_val))?;
        let sub_tag = sub_tag_for(tag, settings.vnext.len(), v_idx);
        lbs.push(format!("{}:{}", addr_str, port_val));
        let (mut tls_client, mut tls_sni) = (None, None);
        let (mut ws_path, mut ws_host, mut ws_headers, mut ws_heartbeat) =
            (None, None, HashMap::new(), 0u32);
        let mut ws_raw_request = None;
        let (mut xhttp_cfg, mut httpupgrade_cfg) = (None, None);
        let (mut grpc_cfg, mut kcp_cfg) = (None, None);
        let finalmask = finalmask_manager(stream_settings.as_ref())?;
        if let Some(ref ss) = stream_settings {
            let net = ss.effective_network().to_ascii_lowercase();
            let is_xhttp =
                matches!(net.as_str(), "xhttp" | "splithttp") || ss.xhttp_settings.is_some();
            if is_xhttp {
                xhttp_cfg = Some(ss.xhttp_settings.clone().unwrap_or_default().normalized()?);
            }
            if net == "grpc" {
                grpc_cfg = Some(grpc_config(ss)?);
            }
            if net == "kcp" {
                kcp_cfg = Some(kcp_config(ss)?);
            }
            let is_hu = !is_xhttp && (net == "httpupgrade" || ss.httpupgrade_settings.is_some());
            if is_hu {
                let hu = ss.httpupgrade_settings.as_ref();
                let path = hu
                    .and_then(|h| h.path.as_deref())
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .unwrap_or("/")
                    .to_string();
                let host = hu
                    .and_then(|h| h.host.clone())
                    .filter(|h| !h.trim().is_empty());
                let headers = hu.and_then(|h| h.headers.clone()).unwrap_or_default();
                validate_httpupgrade_headers(&headers)?;
                let raw_request = build_httpupgrade_raw_request(hu)?;
                httpupgrade_cfg = Some((path, host, headers, raw_request));
            }
            let is_ws = !is_xhttp
                && !is_hu
                && (matches!(net.as_str(), "ws" | "websocket") || ss.ws_settings.is_some());
            if is_ws {
                let w = ss.ws_settings.as_ref();
                ws_raw_request = build_httpupgrade_raw_request(w)?;
                ws_heartbeat = w.and_then(|x| x.heartbeat_period).unwrap_or(0);
                let p = w
                    .and_then(|x| x.path.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                ws_path = Some(p.to_string());
                if let Some(w) = w {
                    ws_host = w
                        .host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if let Some(headers) = &w.headers {
                        ws_headers = headers.clone();
                        if ws_host.is_none() {
                            ws_host = headers
                                .iter()
                                .find(|(k, v)| {
                                    k.eq_ignore_ascii_case("host") && !v.trim().is_empty()
                                })
                                .map(|(_, v)| v.trim().to_string());
                        }
                    }
                }
            }
            match ss.security.as_deref() {
                Some("tls") => {
                    let mut tls_cfg = ss.tls_settings.clone().unwrap_or_default();
                    if tls_cfg.one_ring()?.is_some() {
                        check_one_ring_network(&net, tls_cfg.alpn.as_deref())?;
                        tls_cfg.apply_one_ring()?;
                    } else {
                        validate_fingerprint(tls_cfg.fingerprint.as_deref().unwrap_or(""), false)?;
                    }
                    let policy = tls_cfg.peer_policy()?;
                    let roots = tls_trust_roots(&tls_cfg)?;
                    let sni = tls_cfg
                        .server_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| ws_host.clone().filter(|s| !s.trim().is_empty()))
                        .unwrap_or_else(|| addr_str.to_string());
                    let alpn = resolve_alpn(&net, tls_cfg.alpn.clone());
                    let alpn11 = alpn == [b"http/1.1".to_vec()];
                    let mut client = TlsClient::with_versions(
                        policy,
                        alpn,
                        tls_cfg.fingerprint.as_deref().unwrap_or(""),
                        &roots,
                        crate::transport::internet::tls::TrustRoots::configured(
                            tls_cfg.disable_system_root,
                            tls_cfg.use_system_ca,
                        ),
                        crate::transport::internet::tls::client_versions(
                            tls_cfg.fingerprint.as_deref().unwrap_or_default(),
                            &tls_cfg.min_version,
                            &tls_cfg.max_version,
                        )?,
                    )?
                    .with_session_resumption(tls_cfg.enable_session_resumption)
                    .with_curve_preferences(
                        tls_cfg.curve_preferences.as_deref().unwrap_or_default(),
                    );
                    if let Some(ech) = tls_cfg.ech_settings() {
                        client = client.with_ech(
                            ech,
                            &tls_cfg.ech_server_keys_bytes(),
                            &tls_cfg.min_version,
                            &tls_cfg.max_version,
                        );
                    }
                    if is_ws || alpn11 {
                        client.set_websocket_alpn();
                    }
                    tls_client = Some(client);
                    tls_sni = Some(sni.clone());
                    ws_host.get_or_insert(sni);
                }
                Some("reality") if ss.reality_settings.is_some() => {
                    let rc = ss.reality_settings.as_ref().unwrap();
                    let sni = rc
                        .server_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| rc.server_names.first().map(String::as_str))
                        .unwrap_or(addr_str);
                    let pub_key = rc.public_key.as_deref().ok_or_else(|| {
                        Error::Config(format!(
                            "Outbound '{}' has security='reality' but missing publicKey/password",
                            tag
                        ))
                    })?;
                    let short_id = rc
                        .short_id
                        .as_deref()
                        .or_else(|| rc.short_ids.first().map(String::as_str))
                        .unwrap_or("");
                    let reality = crate::transport::internet::reality::RealityClient::new(
                        sni, pub_key, short_id,
                    )?
                    .with_mldsa65_verify(rc.mldsa65_verify.as_deref())?
                    .with_spider_x(rc.spider_x.as_deref())?
                    .with_show(rc.show)
                    .with_master_key_log(rc.master_key_log.as_deref());
                    validate_fingerprint(rc.fingerprint.as_deref().unwrap_or(""), true)?;
                    tls_client = Some(TlsClient::reality(
                        std::sync::Arc::new(reality),
                        vec![],
                        rc.fingerprint.as_deref().unwrap_or(""),
                    )?);
                    tls_sni = Some(sni.to_string());
                }
                _ => {}
            }
            if is_ws && ws_host.is_none() {
                ws_host = tls_sni.clone().or_else(|| Some(addr_str.to_string()));
            }
        }
        let is_ws_tls = ws_path.is_some() && tls_client.is_some();
        let mut client = p::vless::OutboundClient::new(
            &sub_tag, dest, user_uuid, tls_client, tls_sni, ws_path, ws_host,
        )
        .with_level(user.level.unwrap_or_default())
        .with_ws_headers(ws_headers)
        .with_ws_heartbeat(ws_heartbeat)
        .with_ws_raw_request(ws_raw_request)
        .with_dialer_proxy(dialer_proxy);
        if multiplex_concurrency > 0 {
            client = client
                .with_multiplex(multiplex_concurrency)
                .with_multiplex_reuse(multiplex_max_reuse);
        }
        if multiplex_xudp_concurrency > 0 {
            client = client
                .with_multiplex_xudp(multiplex_xudp_concurrency, multiplex_xudp_udp443.clone())
                .with_multiplex_xudp_reuse(multiplex_xudp_max_reuse);
        }
        if let Some(carrier) = carrier.clone() {
            client = client.with_carrier(carrier);
        }
        if let Some(custom) = httpcustom_settings(stream_settings.as_ref()) {
            client = client.with_httpcustom(custom)?;
        }
        if let Some(ref flow) = user.flow
            && !flow.is_empty()
        {
            client = client.with_flow(flow.clone());
        }
        // Go VLessOutboundConfig.Build + outbound New.
        if let Some(encryption) =
            super::vless::parse_encryption(user.encryption.as_deref().unwrap_or(""))?
        {
            let instance = p::vless::encryption::ClientInstance::init(
                encryption.keys,
                encryption.xor_mode,
                encryption.seconds,
                &encryption.padding,
            )
            .map_err(|e| Error::Config(format!("failed to use encryption: {e}")))?;
            client = client.with_encryption(std::sync::Arc::new(instance));
        }
        if let Some(reverse) = &reverse_config {
            client = client.with_reverse(reverse.clone());
        }
        // Go ignores testpre on a reverse outbound.
        let testpre = if reverse_config.is_some() {
            0
        } else {
            user.testpre.unwrap_or_else(|| {
                if is_ws_tls && !client.has_ws_early_data() && dialer_proxy.is_empty() {
                    3
                } else {
                    0
                }
            })
        };
        if testpre > 0 && !dialer_proxy.is_empty() {
            return Err(Error::Unsupported("VLESS testpre with dialerProxy".into()));
        }
        if testpre > 0 {
            client = client.with_testpre_idle(testpre, user.testpre_idle.unwrap_or(45));
        }
        if let Some(manager) = finalmask {
            client = client.with_finalmask(manager);
        }
        client = client.with_quic_params(quic_params(stream_settings.as_ref())?);
        if stream_settings.as_ref().is_some_and(|stream| {
            matches!(
                stream.effective_network().to_ascii_lowercase().as_str(),
                "" | "tcp" | "raw"
            )
        }) && let Some(header) =
            tcp_built(stream_settings.as_ref())?.and_then(|built| built.header_config)
        {
            client = client.with_tcp_header(header);
        }
        if let Some(x_cfg) = xhttp_cfg {
            client = client.with_splithttp(x_cfg);
        }
        if let Some(g_cfg) = grpc_cfg {
            client = client.with_grpc(g_cfg);
        }
        if let Some(k_cfg) = kcp_cfg {
            client = client.with_kcp(k_cfg);
        }
        if let Some((hu_path, hu_host, hu_headers, raw_request)) = httpupgrade_cfg {
            client = client.with_httpupgrade(hu_path, hu_host, hu_headers);
            if let Some(raw_request) = raw_request {
                client = client.with_httpupgrade_raw_request(raw_request);
            }
        }
        handlers.push(Arc::new(client) as Arc<dyn OutboundHandler>);
    }
    wrap_pooled_multi_outbound(tag, handlers, lbs)
}

fn build_stream_carrier(
    stream: Option<&StreamSettingsConfig>,
) -> Result<Option<Arc<dyn crate::transport::internet::ByteStreamCarrier>>> {
    #[cfg(not(feature = "client-only"))]
    if let Some(stream) =
        stream.filter(|stream| stream.effective_network().eq_ignore_ascii_case("xdrive"))
    {
        let settings = stream
            .xdrive_settings
            .as_ref()
            .ok_or_else(|| Error::Config("streamSettings.xdriveSettings is required".into()))?;
        return Ok(Some(
            crate::transport::internet::xdrive::XDriveCarrier::new(settings.build()?)
                as Arc<dyn crate::transport::internet::ByteStreamCarrier>,
        ));
    }
    let Some(stream) =
        stream.filter(|stream| stream.effective_network().eq_ignore_ascii_case("slowdns"))
    else {
        return Ok(None);
    };
    let settings = stream
        .slowdns_settings
        .as_ref()
        .ok_or_else(|| Error::Config("streamSettings.slowdnsSettings is required".into()))?
        .build()?;
    let client = crate::transport::internet::slowdns::client::Client::new(settings);
    Ok(Some(client))
}

/// Router from a protobuf app config: rules/balancers are already
/// prost, so they go through the same reload path as JSON rules.
fn build_router_proto(
    config: crate::app::router::config_pb::Config,
    outbound_tags: &[String],
    dns_client: Arc<crate::app::dns::DnsClient>,
    observatory: Option<Arc<crate::app::observatory::Observatory>>,
) -> Result<Router> {
    use crate::app::router::router::DomainStrategy;
    let mut router = Router::new(Vec::new(), None);
    if let Some(observatory) = &observatory {
        router.set_observatory(observatory.clone());
    }
    router.set_domain_strategy(match config.domain_strategy {
        2 => DomainStrategy::IpIfNonMatch,
        3 => DomainStrategy::IpOnDemand,
        _ => DomainStrategy::AsIs,
    });
    let resolver_dns = dns_client.clone();
    router.set_ip_resolver(Arc::new(move |domain: &str| {
        resolver_dns.lookup_cached_or_hosts(domain)
    }));
    for balancer in &config.balancing_rule {
        if balancer.tag.is_empty() || balancer.outbound_selector.is_empty() {
            return Err(Error::Config("empty balancer tag or selector list".into()));
        }
        let strategy = crate::app::router::build_balancing_strategy(
            &balancer.strategy,
            balancer.strategy_settings.as_ref(),
            &balancer.fallback_tag,
            observatory.clone(),
        )?;
        let built = crate::app::router::balancing::Balancer::with_candidates(
            &balancer.tag,
            balancer.outbound_selector.clone(),
            outbound_tags.to_vec(),
            strategy,
            (!balancer.fallback_tag.is_empty()).then(|| balancer.fallback_tag.clone()),
        );
        router.add_balancer(balancer.tag.clone(), Arc::new(built));
    }
    let script = config.script.clone();
    router.reload_rules(
        crate::app::router::config_pb::Config {
            rule: config.rule,
            ..Default::default()
        },
        true,
    )?;
    if !script.is_empty() {
        router.set_script(&script, Some(dns_client))?;
    }
    Ok(router)
}

fn build_router(
    routing: Option<RoutingConfig>,
    outbound_tags: &[String],
    dns_client: Arc<crate::app::dns::DnsClient>,
    observatory: Option<Arc<crate::app::observatory::Observatory>>,
) -> Result<Router> {
    let script = routing
        .as_ref()
        .map(|config| config.script.clone())
        .unwrap_or_default();
    if !script.is_empty()
        && routing.as_ref().is_some_and(|config| {
            config.domain_strategy.is_some()
                || config.rules.as_ref().is_some_and(|rules| !rules.is_empty())
        })
    {
        return Err(Error::Message(
            "infra/conf: routing script cannot be used with domainStrategy or rules".into(),
        ));
    }
    let domain_strategy = routing
        .as_ref()
        .and_then(|r| r.domain_strategy.as_deref())
        .map(crate::app::router::router::DomainStrategy::parse)
        .unwrap_or_default();
    let balancers_cfg = routing
        .as_ref()
        .and_then(|r| r.balancers.clone())
        .unwrap_or_default();
    let rules = routing
        .and_then(|config| config.rules)
        .unwrap_or_default()
        .into_iter()
        .map(RuleConfig::build)
        .collect::<Result<Vec<_>>>()?;
    // A rule miss must reach the live outbound manager, as in Xray-core.
    let mut router = Router::new(Vec::new(), None);
    if let Some(observatory) = &observatory {
        router.set_observatory(observatory.clone());
    }
    router.set_domain_strategy(domain_strategy);
    let resolver_dns = dns_client.clone();
    router.set_ip_resolver(Arc::new(move |domain: &str| {
        resolver_dns.lookup_cached_or_hosts(domain)
    }));
    for b_cfg in balancers_cfg {
        if b_cfg.tag.is_empty() || b_cfg.selector.is_empty() {
            return Err(Error::Config("empty balancer tag or selector list".into()));
        }
        let strategy_type = b_cfg
            .strategy
            .as_ref()
            .and_then(|s| s.strategy_type.as_deref())
            .unwrap_or("random")
            .to_ascii_lowercase();
        let strategy_settings = super::router::build_strategy_settings(
            &strategy_type,
            b_cfg.strategy.as_ref().and_then(|s| s.settings.as_ref()),
        )?;
        let strategy = crate::app::router::build_balancing_strategy(
            &strategy_type,
            strategy_settings.as_ref(),
            b_cfg.fallback_tag.as_deref().unwrap_or_default(),
            observatory.clone(),
        )
        .map_err(|e| match e {
            Error::Message(message) if message.contains("unrecognized balancer type") => {
                Error::Config(format!("unknown balancing strategy: {strategy_type}"))
            }
            other => other,
        })?;
        let balancer = crate::app::router::balancing::Balancer::with_candidates(
            &b_cfg.tag,
            b_cfg.selector,
            outbound_tags.to_vec(),
            strategy,
            b_cfg.fallback_tag,
        );
        router.add_balancer(b_cfg.tag, Arc::new(balancer));
    }
    router.reload_rules(
        crate::app::router::config_pb::Config {
            rule: rules,
            ..Default::default()
        },
        true,
    )?;
    if !script.is_empty() {
        router.set_script(&script, Some(dns_client))?;
    }
    Ok(router)
}

fn build_dns_client(dns_val: Option<&serde_json::Value>) -> Result<crate::app::dns::DnsClient> {
    match dns_val.filter(|v| !v.is_null()) {
        Some(value) => crate::app::dns::DnsClient::from_protobuf(super::dns::build(value)?),
        None => Ok(crate::app::dns::DnsClient::new()),
    }
}
