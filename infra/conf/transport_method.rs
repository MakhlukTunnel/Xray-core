//! Mirrors Go infra/conf/transport_method.go build layer for transport
//! method settings. SplitHTTP (xhttpSettings) and MASQUE
//! (masqueSettings) builds already live with their transports
//! (`transport::internet::SplitHttpConfig`,
//! `transport::internet::masque::MasqueSettings`); XDrive is excluded
//! from xray-rs by project decision.

use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Go Bandwidth.Bps: decimal units, result in bytes per second.
pub fn bandwidth_bps(s: &str) -> Result<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(idx);
    let unit = unit.trim();
    let value: f64 = num
        .parse()
        .map_err(|_| Error::Message(format!("strconv.ParseFloat: parsing {num:?}")))?;
    let mul: u64 = match unit {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1_000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        _ => return Err(Error::Message(format!("unsupported unit: {unit}"))),
    };
    Ok((value * mul as f64) as u64 / 8)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TcpConfig {
    #[serde(default)]
    pub header: Option<serde_json::Value>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TcpConfigBuilt {
    /// Go tcp header type id ("none"/"http"/...) when configured.
    pub header_type: Option<String>,
    /// Built http authenticator config (Go `Authenticator.Build`
    /// defaults applied) when header type is "http".
    pub header_config: Option<crate::transport::internet::headers::http::Config>,
    pub accept_proxy_protocol: bool,
}

fn string_list(value: Option<&serde_json::Value>) -> Result<Vec<String>> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => Ok(vec![s.clone()]),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or_else(|| {
                    Error::Message("invalid TCP header config > string list expected".into())
                })
            })
            .collect(),
        Some(_) => Err(Error::Message(
            "invalid TCP header config > string list expected".into(),
        )),
    }
}

fn http_headers(
    value: Option<&serde_json::Value>,
    defaults: Vec<(&str, Vec<String>)>,
) -> Result<Vec<crate::transport::internet::headers::http::Header>> {
    use crate::transport::internet::headers::http::Header;
    let Some(object) = value.and_then(serde_json::Value::as_object) else {
        if value.is_some_and(|v| !v.is_null()) {
            return Err(Error::Message(
                "invalid TCP header config > headers must be an object".into(),
            ));
        }
        return Ok(defaults
            .into_iter()
            .map(|(name, value)| Header {
                name: name.to_owned(),
                value,
            })
            .collect());
    };
    if object.is_empty() {
        return Ok(defaults
            .into_iter()
            .map(|(name, value)| Header {
                name: name.to_owned(),
                value,
            })
            .collect());
    }
    // Go sortMapKeys: header order is sorted by name.
    let mut keys: Vec<&String> = object.keys().collect();
    keys.sort();
    let mut headers = Vec::with_capacity(keys.len());
    for key in keys {
        let value = &object[key];
        if value.is_null() {
            return Err(Error::Message(format!("empty HTTP header value: {key}")));
        }
        headers.push(Header {
            name: key.clone(),
            value: string_list(Some(value))?,
        });
    }
    Ok(headers)
}

/// Go infra/conf `Authenticator.Build`: request/response always
/// built with the camouflage defaults, overridden field by field.
fn build_http_header(
    header: &serde_json::Value,
) -> Result<crate::transport::internet::headers::http::Config> {
    use crate::transport::internet::headers::http::{
        Config, Method, RequestConfig, ResponseConfig, Status, Version,
    };
    let request = header.get("request");
    let response = header.get("response");
    let str_field = |value: Option<&serde_json::Value>, key: &str| {
        value
            .and_then(|v| v.get(key))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let version = |value: Option<&serde_json::Value>| {
        let version = str_field(value, "version");
        (!version.is_empty()).then_some(Version { value: version })
    };
    let method = str_field(request, "method");
    let path = string_list(request.and_then(|v| v.get("path")))?;
    let status_code = str_field(response, "status");
    let status_reason = str_field(response, "reason");
    Ok(Config {
        request: Some(RequestConfig {
            version: version(request),
            method: (!method.is_empty()).then_some(Method { value: method }),
            uri: if path.is_empty() {
                vec!["/".to_owned()]
            } else {
                path
            },
            header: http_headers(
                request.and_then(|v| v.get("headers")),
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
        response: Some(ResponseConfig {
            version: version(response),
            status: (!status_code.is_empty() || !status_reason.is_empty()).then(|| Status {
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
            }),
            header: http_headers(
                response.and_then(|v| v.get("headers")),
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
    })
}

impl TcpConfig {
    pub fn build(&self) -> Result<TcpConfigBuilt> {
        let (header_type, header_config) = match &self.header {
            None => (None, None),
            Some(header) => {
                let typ = header
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        Error::Message("invalid TCP header config > unknown config id: ".into())
                    })?;
                match typ.to_ascii_lowercase().as_str() {
                    "none" => (Some("none".to_owned()), None),
                    "http" => (Some("http".to_owned()), Some(build_http_header(header)?)),
                    other => {
                        return Err(Error::Message(format!(
                            "invalid TCP header config > unknown config id: {other}"
                        )));
                    }
                }
            }
        };
        Ok(TcpConfigBuilt {
            header_type,
            header_config,
            accept_proxy_protocol: self.accept_proxy_protocol,
        })
    }
}

fn extract_ed(path: &str) -> (String, u32) {
    // Go: url.Parse, take ?ed=N as early-data size, drop the parameter.
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), 0);
    };
    let mut ed = 0u32;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("ed=") {
            if !v.is_empty() {
                ed = v.parse::<i64>().unwrap_or(0).max(0) as u32;
                continue;
            }
        }
        if !pair.is_empty() {
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        (base.to_string(), ed)
    } else {
        (format!("{base}?{}", kept.join("&")), ed)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebSocketConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: bool,
    #[serde(default, rename = "heartbeatPeriod")]
    pub heartbeat_period: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebSocketConfigBuilt {
    pub path: String,
    pub host: String,
    pub header: HashMap<String, String>,
    pub accept_proxy_protocol: bool,
    pub ed: u32,
    pub heartbeat_period: u32,
}

impl WebSocketConfig {
    pub fn build(&self) -> Result<WebSocketConfigBuilt> {
        let (path, ed) = extract_ed(&self.path);
        let mut host = self.host.clone();
        let mut headers = self.headers.clone();
        // Go: "host" in headers is deprecated, migrated to host field.
        let host_keys: Vec<String> = headers
            .keys()
            .filter(|k| k.eq_ignore_ascii_case("host"))
            .cloned()
            .collect();
        for key in host_keys {
            if let Some(v) = headers.remove(&key) {
                eprintln!(
                    "[Warning] This feature \"host\" in \"headers\" is deprecated, will be removed soon and being migrated to independent \"host\". Please update your config(s) according to release note and documentation before removal."
                );
                if host.is_empty() {
                    host = v;
                }
            }
        }
        Ok(WebSocketConfigBuilt {
            path,
            host,
            header: headers,
            accept_proxy_protocol: self.accept_proxy_protocol,
            ed,
            heartbeat_period: self.heartbeat_period,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpUpgradeConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpUpgradeConfigBuilt {
    pub path: String,
    pub host: String,
    pub header: HashMap<String, String>,
    pub accept_proxy_protocol: bool,
    pub ed: u32,
}

impl HttpUpgradeConfig {
    pub fn build(&self) -> Result<HttpUpgradeConfigBuilt> {
        if self.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(Error::Message("\"headers\" can't contain \"host\"".into()));
        }
        let (path, ed) = extract_ed(&self.path);
        Ok(HttpUpgradeConfigBuilt {
            path,
            host: self.host.clone(),
            header: self.headers.clone(),
            accept_proxy_protocol: self.accept_proxy_protocol,
            ed,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrpcConfig {
    #[serde(default)]
    pub authority: String,
    #[serde(default, rename = "serviceName")]
    pub service_name: String,
    #[serde(default, rename = "multiMode")]
    pub multi_mode: bool,
    #[serde(default, rename = "idle_timeout")]
    pub idle_timeout: i32,
    #[serde(default, rename = "health_check_timeout")]
    pub health_check_timeout: i32,
    #[serde(default, rename = "permit_without_stream")]
    pub permit_without_stream: bool,
    #[serde(default, rename = "initial_windows_size")]
    pub initial_windows_size: i32,
    #[serde(default, rename = "user_agent")]
    pub user_agent: String,
}

impl GrpcConfig {
    pub fn build(&self) -> Result<Self> {
        let mut built = self.clone();
        if built.idle_timeout <= 0 {
            built.idle_timeout = 0;
        }
        if built.health_check_timeout <= 0 {
            built.health_check_timeout = 0;
        }
        if built.initial_windows_size < 0 {
            built.initial_windows_size = 0;
        }
        Ok(built)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KcpConfig {
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub tti: Option<u32>,
    #[serde(default, rename = "uplinkCapacity")]
    pub uplink_capacity: Option<u32>,
    #[serde(default, rename = "downlinkCapacity")]
    pub downlink_capacity: Option<u32>,
    #[serde(default, rename = "cwndMultiplier")]
    pub cwnd_multiplier: Option<u32>,
    #[serde(default, rename = "maxSendingWindow")]
    pub max_sending_window: Option<u32>,
    #[serde(default)]
    pub header: Option<serde_json::Value>,
    #[serde(default)]
    pub seed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcpConfigBuilt {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
}

impl KcpConfig {
    pub fn build(&self) -> Result<KcpConfigBuilt> {
        // Go defaults from kcp CreateTransportConfig.
        let built = KcpConfigBuilt {
            mtu: self.mtu.unwrap_or(1350),
            tti: self.tti.unwrap_or(50),
            uplink_capacity: self.uplink_capacity.unwrap_or(5),
            downlink_capacity: self.downlink_capacity.unwrap_or(20),
            cwnd_multiplier: self.cwnd_multiplier.unwrap_or(1),
            max_sending_window: self.max_sending_window.unwrap_or(2 * 1024 * 1024),
        };
        if built.mtu < 21 {
            return Err(Error::Message("MTU must be at least 21".into()));
        }
        if !(10..=1000).contains(&built.tti) {
            return Err(Error::Message("TTI must be between 10 and 1000".into()));
        }
        if built.cwnd_multiplier < 1 {
            return Err(Error::Message("CwndMultiplier must be at least 1".into()));
        }
        if built.max_sending_window / built.mtu == 0 {
            return Err(Error::Message(format!(
                "MaxSendingWindow must be at least {}",
                built.mtu
            )));
        }
        Ok(built)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Masquerade {
    #[serde(default, rename = "type")]
    pub typ: String,
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, rename = "rewriteHost")]
    pub rewrite_host: bool,
    #[serde(default, rename = "xForwarded")]
    pub x_forwarded: bool,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default, rename = "statusCode")]
    pub status_code: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HysteriaConfig {
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub auth: String,
    #[serde(default, rename = "udpIdleTimeout")]
    pub udp_idle_timeout: i64,
    #[serde(default)]
    pub masquerade: Masquerade,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HysteriaConfigBuilt {
    pub auth: String,
    pub udp_idle_timeout: i64,
    pub masq_type: String,
    pub masq_file: String,
    pub masq_url: String,
    pub masq_url_rewrite_host: bool,
    pub masq_url_x_forwarded: bool,
    pub masq_url_insecure: bool,
    pub masq_string: String,
    pub masq_string_headers: HashMap<String, String>,
    pub masq_string_status_code: i32,
}

impl HysteriaConfig {
    pub fn build(&self) -> Result<HysteriaConfigBuilt> {
        if self.version != 2 {
            return Err(Error::Message("version != 2".into()));
        }
        if self.udp_idle_timeout != 0 && !(2..=600).contains(&self.udp_idle_timeout) {
            return Err(Error::Message(
                "UdpIdleTimeout must be between 2 and 600".into(),
            ));
        }
        Ok(HysteriaConfigBuilt {
            auth: self.auth.clone(),
            udp_idle_timeout: if self.udp_idle_timeout == 0 {
                60
            } else {
                self.udp_idle_timeout
            },
            masq_type: self.masquerade.typ.clone(),
            masq_file: self.masquerade.dir.clone(),
            masq_url: self.masquerade.url.clone(),
            masq_url_rewrite_host: self.masquerade.rewrite_host,
            masq_url_x_forwarded: self.masquerade.x_forwarded,
            masq_url_insecure: self.masquerade.insecure,
            masq_string: self.masquerade.content.clone(),
            masq_string_headers: self.masquerade.headers.clone(),
            masq_string_status_code: self.masquerade.status_code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidth_like_go() {
        assert_eq!(bandwidth_bps("").unwrap(), 0);
        assert_eq!(bandwidth_bps("100mbps").unwrap(), 12_500_000);
        assert_eq!(bandwidth_bps("1.5gbps").unwrap(), 187_500_000);
        assert_eq!(bandwidth_bps("512kbps").unwrap(), 64_000);
        assert!(bandwidth_bps("10xb").is_err());
    }

    #[test]
    fn method_builds_like_go() {
        let kcp = KcpConfig::default().build().unwrap();
        assert_eq!((kcp.mtu, kcp.tti), (1350, 50));
        assert!(
            KcpConfig {
                mtu: Some(20),
                ..Default::default()
            }
            .build()
            .is_err()
        );
        let hy = HysteriaConfig {
            version: 2,
            auth: "pw".into(),
            ..Default::default()
        }
        .build()
        .unwrap();
        assert_eq!(hy.udp_idle_timeout, 60);
        assert!(
            HysteriaConfig {
                version: 1,
                ..Default::default()
            }
            .build()
            .is_err()
        );
        let ws = WebSocketConfig {
            path: "/ws?ed=2048&x=1".into(),
            headers: [("Host".to_string(), "example.com".to_string())]
                .into_iter()
                .collect(),
            ..Default::default()
        }
        .build()
        .unwrap();
        assert_eq!(ws.ed, 2048);
        assert_eq!(ws.path, "/ws?x=1");
        assert_eq!(ws.host, "example.com");
        assert!(
            HttpUpgradeConfig {
                headers: [("host".to_string(), "example.com".to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            }
            .build()
            .is_err()
        );
    }
}
