//! JSON detour builders for the API CLI. These construct the canonical Xray
//! HandlerService protobuf envelope. This is a bounded subset of Xray's config
//! conversion; fields not represented by the API builders must be rejected or
//! documented as an explicit parity gap.
use crate::{
    common::{
        errors::{Error, Result},
        serial::TypedMessage,
    },
    core::{config_pb, wire},
    infra::conf::{
        self,
        dokodemo::DokodemoDoorConfig,
        shadowsocks::{ShadowsocksOutboundConfig, ShadowsocksServerConfig},
    },
    proxy::ssh,
};
use prost::Message;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

fn typed<M: Message>(name: &str, message: &M) -> TypedMessage {
    TypedMessage::new(name, message.encode_to_vec())
}
fn string_field<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(Error::Config(format!("{key} must be a string"))),
    }
}
fn uint32_field(object: &serde_json::Map<String, Value>, key: &str) -> Result<u32> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| Error::Config(format!("{key} must be an unsigned 32-bit integer"))),
        Some(_) => Err(Error::Config(format!(
            "{key} must be an unsigned 32-bit integer"
        ))),
    }
}
fn bool_field(object: &serde_json::Map<String, Value>, key: &str) -> Result<bool> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(Error::Config(format!("{key} must be a boolean"))),
    }
}
fn check_object_keys(value: &Value, allowed: &[&str], context: &str) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| Error::Config(format!("{context} must be an object")))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::Unsupported(format!("{context} {key}")));
    }
    Ok(())
}
fn check_object_array_keys(
    value: &Value,
    field: &str,
    allowed: &[&str],
    context: &str,
) -> Result<()> {
    if let Some(Value::Array(entries)) = value.get(field) {
        for (index, entry) in entries.iter().enumerate() {
            check_object_keys(entry, allowed, &format!("{context}.{field}[{index}]"))?;
        }
    }
    Ok(())
}
fn ip_or_domain(host: &str) -> Result<wire::common::net::IpOrDomain> {
    use wire::common::net::ip_or_domain::Address;
    let host = host.trim();
    if host.is_empty() {
        return Err(Error::Config("empty listen address".into()));
    }
    let address = if host == "localhost" {
        Address::Domain(host.into())
    } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(ip) => Address::Ip(ip.octets().to_vec()),
            std::net::IpAddr::V6(ip) => Address::Ip(ip.octets().to_vec()),
        }
    } else {
        return Err(Error::Unsupported(
            "domain/Unix API inbound listener".into(),
        ));
    };
    Ok(wire::common::net::IpOrDomain {
        address: Some(address),
    })
}
fn stream(
    value: Option<&Value>,
    inbound: bool,
) -> Result<Option<wire::transport::internet::StreamConfig>> {
    let Some(value) = value else { return Ok(None) };
    let object = value
        .as_object()
        .ok_or_else(|| Error::Config("streamSettings must be an object".into()))?;
    let allowed = [
        "network",
        "method",
        "security",
        "slowdnsSettings",
        "tlsSettings",
    ];
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::Unsupported(format!(
            "API detour streamSettings.{key}"
        )));
    }
    let network = string_field(object, "method")?
        .or(string_field(object, "network")?)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let security = string_field(object, "security")?
        .unwrap_or("none")
        .to_ascii_lowercase();
    if object.contains_key("tlsSettings") && security != "tls" {
        return Err(Error::Config("tlsSettings requires security=tls".into()));
    }
    if !matches!(security.as_str(), "" | "none")
        && !(security == "tls" && matches!(network.as_str(), "tcp" | "raw"))
    {
        return Err(Error::Unsupported("API detour stream security".into()));
    }
    match network.as_str() {
        "tcp" | "raw" => {
            if object.contains_key("slowdnsSettings") {
                return Err(Error::Config(
                    "slowdnsSettings requires network=slowdns".into(),
                ));
            }
            let mut stream = wire::transport::internet::StreamConfig {
                protocol_name: "tcp".into(),
                ..Default::default()
            };
            if security == "tls" {
                let tls = match object.get("tlsSettings") {
                    None | Some(Value::Null) => conf::TlsSettingsConfig::default(),
                    Some(settings) => {
                        check_object_keys(
                            settings,
                            &[
                                "serverName",
                                "allowInsecure",
                                "pinnedPeerCertSha256",
                                "verifyPeerCertByName",
                                "alpn",
                                "fingerprint",
                                "certificates",
                                "disableSystemRoot",
                                "useSystemCA",
                                "useSystemCa",
                                "minVersion",
                                "maxVersion",
                            ],
                            "TLS option",
                        )?;
                        check_object_array_keys(
                            settings,
                            "certificates",
                            &[
                                "usage",
                                "certificateFile",
                                "keyFile",
                                "certificate",
                                "key",
                                "oneTimeLoading",
                                "ocspStapling",
                                "buildChain",
                            ],
                            "TLS",
                        )?;
                        serde_json::from_value(settings.clone())
                            .map_err(|e| Error::Config(e.to_string()))?
                    }
                };
                stream.security_type = crate::transport::internet::tls::CONFIG_TYPE.into();
                stream
                    .security_settings
                    .push(typed(&stream.security_type, &tls.build()?));
            }
            Ok(Some(stream))
        }
        "slowdns" => {
            let settings: crate::transport::internet::slowdns::config::JsonSettings =
                serde_json::from_value(object.get("slowdnsSettings").cloned().ok_or_else(
                    || Error::Config("streamSettings.slowdnsSettings is required".into()),
                )?)
                .map_err(|e| Error::Config(e.to_string()))?;
            let payload = settings.build_protobuf(inbound)?;
            Ok(Some(wire::transport::internet::StreamConfig {
                protocol_name: "slowdns".into(),
                transport_settings: vec![wire::transport::internet::TransportConfig {
                    protocol_name: "slowdns".into(),
                    settings: Some(payload.typed_message()),
                }],
                ..Default::default()
            }))
        }
        _ => Err(Error::Unsupported(format!("API detour network {network}"))),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountInput {
    #[serde(default, alias = "user")]
    username: String,
    #[serde(default, alias = "pass")]
    password: String,
}
fn accounts(value: Option<&Value>, key: &str) -> Result<HashMap<String, String>> {
    let Some(value) = value else {
        return Ok(HashMap::new());
    };
    let entries: Vec<AccountInput> =
        serde_json::from_value(value.clone()).map_err(|e| Error::Config(format!("{key}: {e}")))?;
    Ok(entries
        .into_iter()
        .map(|e| (e.username, e.password))
        .collect())
}

/// Build VLESS accounts for `adu` using Xray's canonical account protobuf.
/// Fields unsupported by the runtime are rejected instead of being dropped.
pub(super) fn vless_users(settings: &Value) -> Result<Vec<crate::common::protocol::user_pb::User>> {
    let object = settings
        .as_object()
        .ok_or_else(|| Error::Config("VLESS settings must be an object".into()))?;
    let allowed = [
        "clients",
        "users",
        "decryption",
        "fallbacks",
        "flow",
        "testseed",
    ];
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::Unsupported(format!("VLESS inbound setting {key}")));
    }
    let decryption = string_field(object, "decryption")?.unwrap_or("");
    if decryption != "none" {
        return Err(Error::Unsupported("VLESS inbound decryption".into()));
    }
    if let Some(fallbacks) = object.get("fallbacks").filter(|value| !value.is_null()) {
        if !fallbacks.is_array() {
            return Err(Error::Config("VLESS fallbacks must be an array".into()));
        }
        check_object_array_keys(
            settings,
            "fallbacks",
            &["name", "alpn", "path", "type", "dest", "xver"],
            "VLESS settings",
        )?;
    }
    let client_keys = [
        "id",
        "flow",
        "email",
        "level",
        "encryption",
        "xorMode",
        "seconds",
        "padding",
        "testpre",
        "testseed",
        "reverse",
    ];
    for field in ["clients", "users"] {
        if object
            .get(field)
            .is_some_and(|value| !value.is_null() && !value.is_array())
        {
            return Err(Error::Config(format!("VLESS {field} must be an array")));
        }
        check_object_array_keys(settings, field, &client_keys, "VLESS settings")?;
    }
    let config: crate::infra::conf::vless::VlessServerConfig =
        serde_json::from_value(settings.clone())
            .map_err(|error| Error::Config(format!("invalid VLESS settings: {error}")))?;
    config.build_users()
}

/// Build SSH users for `adu`: JSON clients already deserialize to
/// generic `xray.common.protocol.User`s carrying the canonical
/// `xray.proxy.ssh.Account` (email = login username).
pub(super) fn ssh_users(settings: &Value) -> Result<Vec<crate::common::protocol::user_pb::User>> {
    let settings: ssh::InboundSettings = serde_json::from_value(settings.clone())
        .map_err(|error| Error::Config(format!("Invalid SSH settings: {error}")))?;
    Ok(settings.clients)
}

fn http_server(settings: Value) -> Result<TypedMessage> {
    let obj = settings
        .as_object()
        .ok_or_else(|| Error::Config("HTTP settings must be an object".into()))?;
    if let Some(k) = obj
        .keys()
        .find(|k| !["users", "accounts", "allowTransparent", "userLevel"].contains(&k.as_str()))
    {
        return Err(Error::Unsupported(format!("HTTP inbound setting {k}")));
    }
    let entries = obj
        .get("accounts")
        .filter(|v| !v.is_null())
        .or_else(|| obj.get("users"));
    let mut map = accounts(entries, "HTTP accounts")?;
    Ok(typed(
        "xray.proxy.http.ServerConfig",
        &wire::proxy::http::ServerConfig {
            accounts: std::mem::take(&mut map),
            allow_transparent: bool_field(obj, "allowTransparent")?,
            user_level: uint32_field(obj, "userLevel")?,
        },
    ))
}
fn socks_server(settings: Value) -> Result<TypedMessage> {
    let obj = settings
        .as_object()
        .ok_or_else(|| Error::Config("SOCKS settings must be an object".into()))?;
    if let Some(k) = obj
        .keys()
        .find(|k| !["auth", "users", "accounts", "udp", "ip", "userLevel"].contains(&k.as_str()))
    {
        return Err(Error::Unsupported(format!("SOCKS inbound setting {k}")));
    }
    let auth = string_field(obj, "auth")?.unwrap_or("noauth");
    let auth_type = if auth == "password" { 1 } else { 0 };
    let entries = obj
        .get("accounts")
        .filter(|v| !v.is_null())
        .or_else(|| obj.get("users"));
    let accounts = accounts(entries, "SOCKS accounts")?;
    let address = string_field(obj, "ip")?.map(ip_or_domain).transpose()?;
    Ok(typed(
        "xray.proxy.socks.ServerConfig",
        &wire::proxy::socks::ServerConfig {
            auth_type,
            accounts,
            address,
            udp_enabled: bool_field(obj, "udp")?,
            user_level: uint32_field(obj, "userLevel")?,
        },
    ))
}

pub(super) fn inbound(config: Value) -> Result<config_pb::InboundHandlerConfig> {
    let object = config
        .as_object()
        .ok_or_else(|| Error::Config("inbound detour must be an object".into()))?;
    if let Some(k) = object.keys().find(|k| {
        ![
            "tag",
            "port",
            "listen",
            "protocol",
            "settings",
            "streamSettings",
            "sniffing",
        ]
        .contains(&k.as_str())
    }) {
        return Err(Error::Unsupported(format!("inbound detour field {k}")));
    }
    let tag = string_field(object, "tag")?.unwrap_or("").to_owned();
    let ports = crate::infra::conf::router::port_list(object.get("port").cloned())?
        .ok_or_else(|| Error::Config("inbound port not specified".into()))?;
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Config("inbound protocol not specified".into()))?;
    let listen = object
        .get("listen")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .ok_or_else(|| Error::Config("inbound listen must be a string".into()))
        })
        .transpose()?;
    let receiver = wire::app::proxyman::ReceiverConfig {
        listen: listen.map(ip_or_domain).transpose()?,
        port_list: Some(ports),
        stream_settings: stream(object.get("streamSettings"), true)?,
        ..Default::default()
    };
    if object.get("sniffing").is_some_and(|v| !v.is_null()) {
        return Err(Error::Unsupported("API detour sniffing".into()));
    }
    let settings = object
        .get("settings")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut receive_original_destination = false;
    let proxy = match protocol.to_ascii_lowercase().as_str() {
        "trojan" => {
            check_object_keys(
                &settings,
                &["clients", "users", "fallbacks"],
                "Trojan inbound setting",
            )?;
            for name in ["clients", "users"] {
                check_object_array_keys(
                    &settings,
                    name,
                    &["password", "email", "level", "flow"],
                    "Trojan inbound settings",
                )?;
            }
            if settings
                .get("fallbacks")
                .is_some_and(|value| !value.is_null())
            {
                check_object_array_keys(
                    &settings,
                    "fallbacks",
                    &["name", "alpn", "path", "type", "dest", "xver"],
                    "Trojan inbound fallbacks",
                )?;
            }
            let config: conf::trojan::TrojanServerConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            typed(crate::proxy::trojan::config::INBOUND, &config.build()?)
        }
        "shadowsocks" => {
            check_object_keys(
                &settings,
                &[
                    "method", "password", "level", "email", "users", "clients", "network",
                    "iv_check",
                ],
                "Shadowsocks inbound setting",
            )?;
            let account_keys = ["method", "password", "level", "email", "address", "port"];
            check_object_array_keys(
                &settings,
                "users",
                &account_keys,
                "Shadowsocks inbound settings",
            )?;
            check_object_array_keys(
                &settings,
                "clients",
                &account_keys,
                "Shadowsocks inbound settings",
            )?;
            let c: ShadowsocksServerConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            typed("xray.proxy.shadowsocks.ServerConfig", &c.build()?)
        }
        "http" => http_server(settings)?,
        "socks" | "socks5" => socks_server(settings)?,
        "ssh" => {
            let s: ssh::InboundSettings = serde_json::from_value(settings)
                .map_err(|e| Error::Config(format!("Invalid SSH settings: {e}")))?;
            let p = ssh::config_pb::InboundConfig {
                users: s.clients,
                max_channels: Some(s.max_channels as u32),
                authentication_timeout: Some(s.authentication_timeout),
                idle_timeout: Some(s.idle_timeout),
                banner: s.banner,
                ssh_id: s.ssh_id,
            };
            ssh::config::inbound_typed_message(&p)
        }
        "dokodemo-door" | "dokodemo" => {
            let obj = settings
                .as_object()
                .ok_or_else(|| Error::Config("dokodemo settings must be an object".into()))?;
            if let Some(k) = obj.keys().find(|k| {
                ![
                    "address",
                    "port",
                    "network",
                    "rewriteAddress",
                    "rewritePort",
                    "allowedNetwork",
                    "portMap",
                    "timeout",
                    "followRedirect",
                    "follow_redirect",
                    "userLevel",
                    "user_level",
                ]
                .contains(&k.as_str())
            }) {
                return Err(Error::Unsupported(format!("dokodemo setting {k}")));
            }
            let c: DokodemoDoorConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            receive_original_destination = c.follow_redirect.unwrap_or(false);
            typed("xray.proxy.dokodemo.Config", &c.build()?)
        }
        other => return Err(Error::Unsupported(format!("API inbound protocol {other}"))),
    };
    let mut receiver = receiver;
    receiver.receive_original_destination = receive_original_destination;
    Ok(config_pb::InboundHandlerConfig {
        tag,
        receiver_settings: Some(typed("xray.app.proxyman.ReceiverConfig", &receiver)),
        proxy_settings: Some(proxy),
    })
}

fn target_strategy(value: Option<&Value>) -> Result<i32> {
    let strategy = value
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    Ok(match strategy.as_str() {
        "" | "asis" => 0,
        "useip" => 1,
        "useipv4" => 2,
        "useipv6" => 3,
        "useipv4v6" => 4,
        "useipv6v4" => 5,
        "forceip" => 6,
        "forceipv4" => 7,
        "forceipv6" => 8,
        "forceipv4v6" => 9,
        "forceipv6v4" => 10,
        _ => {
            return Err(Error::Config(format!(
                "unsupported target domain strategy: {strategy}"
            )));
        }
    })
}

pub(super) fn outbound(config: Value) -> Result<config_pb::OutboundHandlerConfig> {
    let object = config
        .as_object()
        .ok_or_else(|| Error::Config("outbound detour must be an object".into()))?;
    if let Some(k) = object.keys().find(|k| {
        ![
            "tag",
            "protocol",
            "settings",
            "streamSettings",
            "mux",
            "targetStrategy",
        ]
        .contains(&k.as_str())
    }) {
        return Err(Error::Unsupported(format!("outbound detour field {k}")));
    }
    let tag = object
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Config("outbound protocol not specified".into()))?;
    if object
        .get("mux")
        .is_some_and(|v| !v.is_null() && v != &Value::Bool(false) && v != &serde_json::json!({}))
    {
        return Err(Error::Unsupported("legacy mux API outbound setting".into()));
    }
    let strategy = target_strategy(object.get("targetStrategy"))?;
    let stream = stream(object.get("streamSettings"), false)?;
    let settings = object
        .get("settings")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let proxy = match protocol.to_ascii_lowercase().as_str() {
        "freedom" | "direct" => {
            let obj = settings
                .as_object()
                .ok_or_else(|| Error::Config("freedom settings must be an object".into()))?;
            if let Some(k) = obj.keys().find(|k| {
                !["domainStrategy", "userLevel", "firewall", "finalRules"].contains(&k.as_str())
            }) {
                return Err(Error::Unsupported(format!("freedom API setting {k}")));
            }
            let domain = string_field(obj, "domainStrategy")?
                .unwrap_or("")
                .to_ascii_lowercase();
            let domain = match domain.as_str() {
                "" | "asis" => 0,
                "useip" => 1,
                "useipv4" => 2,
                "useipv6" => 3,
                _ => {
                    return Err(Error::Unsupported(format!(
                        "freedom domain strategy {domain}"
                    )));
                }
            };
            let c: conf::freedom::FreedomConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            if c.redirect.as_deref().is_some_and(|s| !s.is_empty())
                || c.fragment.is_some()
                || c.noise.is_some()
                || c.noises.is_some()
                || c.proxy_protocol.is_some()
            {
                return Err(Error::Unsupported(
                    "freedom API redirect/fragment/noise/proxyProtocol".into(),
                ));
            }
            typed(
                "xray.proxy.freedom.Config",
                &wire::proxy::freedom::Config {
                    domain_strategy: domain,
                    user_level: c.user_level.unwrap_or(0),
                    firewall: c.build_firewall(None)?,
                    ..Default::default()
                },
            )
        }
        "trojan" => {
            check_object_keys(
                &settings,
                &[
                    "servers", "address", "port", "password", "email", "level", "flow",
                ],
                "Trojan outbound setting",
            )?;
            check_object_array_keys(
                &settings,
                "servers",
                &["address", "port", "password", "email", "level", "flow"],
                "Trojan outbound settings",
            )?;
            let config: conf::trojan::TrojanOutboundConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            typed(crate::proxy::trojan::config::OUTBOUND, &config.build()?)
        }
        "shadowsocks" => {
            check_object_keys(
                &settings,
                &[
                    "servers", "address", "port", "method", "password", "level", "email", "uot",
                ],
                "Shadowsocks outbound setting",
            )?;
            let server_keys = [
                "address", "port", "method", "password", "level", "email", "uot",
            ];
            check_object_array_keys(
                &settings,
                "servers",
                &server_keys,
                "Shadowsocks outbound settings",
            )?;
            let uot_enabled = settings.get("uot").and_then(Value::as_bool) == Some(true)
                || settings
                    .get("servers")
                    .and_then(Value::as_array)
                    .is_some_and(|servers| {
                        servers
                            .iter()
                            .any(|server| server.get("uot").and_then(Value::as_bool) == Some(true))
                    });
            if uot_enabled {
                return Err(Error::Unsupported(
                    "Shadowsocks UOT API outbound setting".into(),
                ));
            }
            let c: ShadowsocksOutboundConfig =
                serde_json::from_value(settings).map_err(|e| Error::Config(e.to_string()))?;
            typed("xray.proxy.shadowsocks.ClientConfig", &c.build()?)
        }
        "http" => {
            check_object_keys(
                &settings,
                &[
                    "address", "port", "level", "email", "user", "pass", "servers", "headers",
                ],
                "HTTP outbound setting",
            )?;
            check_object_array_keys(
                &settings,
                "servers",
                &["address", "port", "users"],
                "HTTP outbound settings",
            )?;
            if let Some(servers) = settings.get("servers").and_then(Value::as_array) {
                for server in servers {
                    check_object_array_keys(
                        server,
                        "users",
                        &["user", "pass"],
                        "HTTP outbound server users",
                    )?;
                }
            }
            let c: conf::http::HttpClientConfig = serde_json::from_value(settings)
                .map_err(|e| Error::Config(format!("Invalid HTTP outbound settings: {e}")))?;
            typed("xray.proxy.http.ClientConfig", &c.build()?)
        }
        "socks" | "socks5" => {
            check_object_keys(
                &settings,
                &[
                    "address", "port", "level", "email", "user", "pass", "servers",
                ],
                "SOCKS outbound setting",
            )?;
            check_object_array_keys(
                &settings,
                "servers",
                &["address", "port", "users"],
                "SOCKS outbound settings",
            )?;
            if let Some(servers) = settings.get("servers").and_then(Value::as_array) {
                for server in servers {
                    check_object_array_keys(
                        server,
                        "users",
                        &["user", "pass", "level", "email"],
                        "SOCKS outbound server users",
                    )?;
                }
            }
            let c: conf::socks::SocksClientConfig = serde_json::from_value(settings)
                .map_err(|e| Error::Config(format!("Invalid SOCKS outbound settings: {e}")))?;
            typed("xray.proxy.socks.ClientConfig", &c.build()?)
        }
        "ssh" => {
            let s: ssh::Settings = serde_json::from_value(settings)
                .map_err(|e| Error::Config(format!("Invalid SSH settings: {e}")))?;
            let p = ssh::config_pb::OutboundConfig {
                address: s.address,
                port: Some(s.port.into()),
                username: s.username,
                password: s.password,
                host_key: s.host_key,
                connect_timeout: Some(s.connect_timeout),
                keep_alive: Some(s.keep_alive),
                compression: Some(s.compression),
                udp_gateway_host: Some(s.udp_gateway_host),
                udp_gateway_ports: s.udp_gateway_ports.into_iter().map(u32::from).collect(),
                udp_enabled: Some(s.udp_enabled),
                dns_over_tcp: Some(s.dns_over_tcp),
            };
            ssh::config::outbound_typed_message(&p)
        }
        other => return Err(Error::Unsupported(format!("API outbound protocol {other}"))),
    };
    let sender = wire::app::proxyman::SenderConfig {
        stream_settings: stream,
        target_strategy: strategy,
        ..Default::default()
    };
    Ok(config_pb::OutboundHandlerConfig {
        tag,
        sender_settings: Some(typed("xray.app.proxyman.SenderConfig", &sender)),
        proxy_settings: Some(proxy),
        expire: 0,
        comment: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_adu_builds_canonical_vless_users_and_inherits_settings() {
        let users = vless_users(&serde_json::json!({
            "decryption": "none",
            "flow": "xtls-rprx-vision",
            "testseed": [1, 2, 3, 4],
            "clients": [{
                "id": "66AD4540-B58C-4AD2-9926-EA63445A9B57",
                "email": "vless-user",
                "level": 9,
                "xorMode": 2,
                "seconds": 30,
                "padding": "p",
                "testpre": 3,
                "testseed": [8]
            }]
        }))
        .unwrap();
        assert_eq!(users.len(), 1);
        let user = &users[0];
        assert_eq!(user.email, "vless-user");
        assert_eq!(user.level, 9);
        let typed = user.account.as_ref().unwrap();
        assert_eq!(typed.type_name(), "xray.proxy.vless.Account");
        let account =
            crate::proxy::vless::account::AccountProto::decode(typed.value.as_slice()).unwrap();
        assert_eq!(account.id, "66ad4540-b58c-4ad2-9926-ea63445a9b57");
        assert_eq!(account.flow, "xtls-rprx-vision");
        assert_eq!(account.xor_mode, 2);
        assert_eq!(account.seconds, 30);
        assert_eq!(account.padding, "p");
        assert_eq!(account.testpre, 3);
        assert_eq!(account.testseed, vec![1, 2, 3, 4]);
    }

    #[test]
    fn api_adu_builds_canonical_ssh_users() {
        let users = ssh_users(&serde_json::json!({
            "clients": [
                {"email": "alice@example.com", "password": "secret", "level": 5},
                {"email": "bob@example.com", "password": "hunter2"}
            ],
            "sshId": "SSH-2.0-OpenSSH_9.6"
        }))
        .unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].email, "alice@example.com");
        assert_eq!(users[0].level, 5);
        assert_eq!(users[1].level, 0);
        let typed = users[0].account.as_ref().unwrap();
        assert_eq!(typed.type_name(), "xray.proxy.ssh.Account");
        let account = ssh::config_pb::Account::decode(typed.value.as_slice()).unwrap();
        assert_eq!(account.password, "secret");
        // Removed key-auth fields stay rejected, not silently dropped.
        assert!(ssh_users(&serde_json::json!({
            "clients": [{"email": "a@example.com", "password": "x", "publicKey": "ssh-ed25519 AAAA"}]
        }))
        .is_err());
    }

    #[test]
    fn api_adu_rejects_unsupported_vless_account_settings() {
        for settings in [
            serde_json::json!({"decryption":"none","clients":[{"id":"not-a-uuid"}]}),
            serde_json::json!({"decryption":"none","clients":[{"id":"66ad4540-b58c-4ad2-9926-ea63445a9b57","encryption":"none"}]}),
            serde_json::json!({"decryption":"none","clients":[{"id":"66ad4540-b58c-4ad2-9926-ea63445a9b57","ignored":true}]}),
        ] {
            assert!(vless_users(&settings).is_err(), "{settings}");
        }
        // Reverse users are supported since increment 181.
        let users = vless_users(&serde_json::json!({
            "decryption": "none",
            "clients": [{
                "id": "66ad4540-b58c-4ad2-9926-ea63445a9b57",
                "reverse": {"tag": "portal"}
            }]
        }))
        .unwrap();
        assert_eq!(users.len(), 1);
    }

    #[test]
    fn api_inbound_keeps_port_list_order_ranges_and_duplicates() {
        let config =
            inbound(serde_json::json!({"protocol":"http","port":"12345, 10001-10002, 12345"}))
                .unwrap();
        let receiver = wire::app::proxyman::ReceiverConfig::decode(
            config.receiver_settings.unwrap().value.as_slice(),
        )
        .unwrap();
        let ports = receiver
            .port_list
            .unwrap()
            .range
            .into_iter()
            .map(|r| (r.from, r.to))
            .collect::<Vec<_>>();
        assert_eq!(ports, [(12345, 12345), (10001, 10002), (12345, 12345)]);
        for port in ["x", "80-", "65536", "1-99999"] {
            assert!(inbound(serde_json::json!({"protocol":"http","port":port})).is_err());
        }
    }

    #[test]
    fn api_inbound_builders_emit_canonical_handler_messages() {
        let http = inbound(serde_json::json!({
            "tag":"http-api","listen":"127.0.0.1","port":12345,"protocol":"http",
            "settings":{"accounts":[{"user":"u","pass":"p"}],"allowTransparent":true,"userLevel":7}
        }))
        .unwrap();
        let receiver = wire::app::proxyman::ReceiverConfig::decode(
            http.receiver_settings.unwrap().value.as_slice(),
        )
        .unwrap();
        assert_eq!(receiver.port_list.unwrap().range[0].from, 12345);
        assert_eq!(
            http.proxy_settings.as_ref().unwrap().type_name(),
            "xray.proxy.http.ServerConfig"
        );
        let proxy =
            wire::proxy::http::ServerConfig::decode(http.proxy_settings.unwrap().value.as_slice())
                .unwrap();
        assert_eq!(proxy.accounts.get("u").map(String::as_str), Some("p"));
        assert!(proxy.allow_transparent);
        assert_eq!(proxy.user_level, 7);

        let ss=inbound(serde_json::json!({"tag":"ss","port":12346,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"secret","email":"one"}})).unwrap();
        assert_eq!(
            ss.proxy_settings.unwrap().type_name(),
            "xray.proxy.shadowsocks.ServerConfig"
        );
        let socks=inbound(serde_json::json!({"tag":"socks","port":12347,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"u","pass":"p"}],"udp":true}})).unwrap();
        let socks = wire::proxy::socks::ServerConfig::decode(
            socks.proxy_settings.unwrap().value.as_slice(),
        )
        .unwrap();
        assert_eq!(socks.auth_type, 1);
        assert!(socks.udp_enabled);
        assert_eq!(socks.accounts.get("u").map(String::as_str), Some("p"));
    }

    #[test]
    fn api_outbound_builders_emit_canonical_typed_settings_and_refuse_loss() {
        let freedom = outbound(serde_json::json!({"tag":"direct","protocol":"freedom"})).unwrap();
        assert_eq!(
            freedom.proxy_settings.unwrap().type_name(),
            "xray.proxy.freedom.Config"
        );
        let socks = outbound(serde_json::json!({
            "tag":"socks-api", "protocol":"socks",
            "settings":{"servers":[{"address":"127.0.0.1","port":1080,"users":[{
                "user":"api-user","pass":"api-pass","level":7,"email":"api@example.test"
            }]}]}
        }))
        .unwrap();
        let typed = socks.proxy_settings.unwrap();
        assert_eq!(typed.type_name(), "xray.proxy.socks.ClientConfig");
        let config = wire::proxy::socks::ClientConfig::decode(typed.value.as_slice()).unwrap();
        let user = config.server.unwrap().user.unwrap();
        assert_eq!(user.level, 7);
        assert_eq!(user.email, "api@example.test");
        let account = user.account.unwrap();
        assert_eq!(account.type_name(), "xray.proxy.socks.Account");
        let account = wire::proxy::socks::Account::decode(account.value.as_slice()).unwrap();
        assert_eq!(account.username, "api-user");
        assert_eq!(account.password, "api-pass");
        assert!(
            outbound(
                serde_json::json!({"protocol":"socks","settings":{"servers":[
                    {"address":"127.0.0.1","port":1080},{"address":"127.0.0.1","port":1081}
                ]}})
            )
            .is_err()
        );
        let socks_slowdns = outbound(serde_json::json!({
            "tag":"socks-slowdns", "protocol":"socks",
            "settings":{"address":"127.0.0.1","port":1080},
            "streamSettings":{"network":"slowdns","slowdnsSettings":{
                "domain":"t.example","publicKey":"2a".repeat(32),
                "resolver":"127.0.0.1","qtype":"TXT"
            }}
        }))
        .unwrap();
        let sender = wire::app::proxyman::SenderConfig::decode(
            socks_slowdns.sender_settings.unwrap().value.as_slice(),
        )
        .unwrap();
        assert_eq!(
            sender.stream_settings.unwrap().transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .type_name(),
            "xray.transport.internet.slowdns.Config"
        );
        let ssh=outbound(serde_json::json!({"tag":"ssh","protocol":"ssh","settings":{"address":"127.0.0.1","username":"u","password":"p"},"streamSettings":{"network":"slowdns","slowdnsSettings":{"domain":"t.example","publicKey":"2a".repeat(32),"resolver":"127.0.0.1","qtype":"TXT"}}})).unwrap();
        let sender = wire::app::proxyman::SenderConfig::decode(
            ssh.sender_settings.unwrap().value.as_slice(),
        )
        .unwrap();
        assert_eq!(
            sender.stream_settings.unwrap().transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .type_name(),
            "xray.transport.internet.slowdns.Config"
        );
        assert_eq!(
            ssh.proxy_settings.unwrap().type_name(),
            ssh::config::OUTBOUND_TYPE_URL
        );
        assert!(outbound(
            serde_json::json!({"tag":"x","protocol":"freedom","streamSettings":{"network":"ws"}})
        )
        .is_err());
        assert!(inbound(serde_json::json!({"tag":"x","port":1234,"protocol":"http","streamSettings":{"network":"tcp","tlsSettings":{}}})).is_err());
        assert!(inbound(serde_json::json!({"tag":"x","port":1234,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"p","unmodeled":true}})).is_err());
        assert!(outbound(serde_json::json!({"tag":"x","protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":1234,"method":"aes-128-gcm","password":"p","uot":true}})).is_err());
    }
}
