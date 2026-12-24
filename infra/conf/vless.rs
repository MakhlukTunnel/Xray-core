use crate::common::{
    errors::{Error, Result},
    protocol::user_pb::User,
    serial::TypedMessage,
};
use prost::Message;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessClient {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub level: Option<u32>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub testpre: u32,
    #[serde(default, rename = "xorMode")]
    pub xor_mode: u32,
    #[serde(default)]
    pub seconds: u32,
    #[serde(default)]
    pub padding: String,
    #[serde(default)]
    pub testseed: Vec<u32>,
    #[serde(default)]
    pub reverse: Option<VlessReverseConfig>,
}

/// Go `VLessReverseConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessReverseConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub sniffing: Option<serde_json::Value>,
}

impl VlessReverseConfig {
    /// Go `VLessReverseConfig.Build` validation.
    pub fn build(&self) -> Result<crate::proxy::vless::account::ReverseProto> {
        if self.tag.is_empty() {
            return Err(Error::Config(
                "VLESS reverse: \"tag\" can't be empty".into(),
            ));
        }
        let sniffing = match &self.sniffing {
            None => None,
            Some(value) if value.is_null() => None,
            Some(value) => {
                let object = value.as_object().ok_or_else(|| {
                    Error::Config("VLESS reverse: invalid \"sniffing\" config".into())
                })?;
                // Go VLessReverseConfig.Build runs the same
                // SniffingConfig.Build as inbounds.
                let str_list = |key: &str| -> Vec<String> {
                    match object.get(key) {
                        Some(serde_json::Value::String(one)) => vec![one.clone()],
                        Some(serde_json::Value::Array(values)) => values
                            .iter()
                            .filter_map(|value| value.as_str().map(str::to_owned))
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
                                return Err(Error::Config(format!(
                                    "VLESS reverse: invalid \"sniffing\" config > infra/conf: unknown protocol: {protocol}"
                                )));
                            }
                        }
                        .to_owned(),
                    );
                }
                Some(crate::proxy::vless::account::SniffingConfigProto {
                    enabled: object
                        .get("enabled")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    destination_override,
                    domains_excluded: crate::common::geodata::rule_parser::parse_domain_rules(
                        &str_list("domainsExcluded"),
                        None,
                    )
                    .map_err(|e| {
                        Error::Config(format!("VLESS reverse: invalid \"sniffing\" config > {e}"))
                    })?,
                    metadata_only: object
                        .get("metadataOnly")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    route_only: object
                        .get("routeOnly")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    ips_excluded: crate::common::geodata::rule_parser::parse_ip_rules(
                        &str_list("ipsExcluded"),
                        None,
                    )
                    .map_err(|e| {
                        Error::Config(format!("VLESS reverse: invalid \"sniffing\" config > {e}"))
                    })?,
                })
            }
        };
        Ok(crate::proxy::vless::account::ReverseProto {
            tag: self.tag.clone(),
            sniffing,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessFallback {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, rename = "type")]
    pub r#type: Option<String>,
    #[serde(default)]
    pub dest: Option<serde_json::Value>,
    #[serde(default)]
    pub xver: Option<u64>,
}

impl VlessFallback {
    /// Go infra/conf VLessInboundConfig.Build fallback normalization:
    /// dest number/string, type inference (serve/unix/@@/localhost/tcp),
    /// path and xver validation with Go error texts.
    pub fn build(self) -> Result<crate::proxy::vless::inbound::Fallback> {
        let path = self.path.unwrap_or_default();
        if !path.is_empty() && !path.starts_with('/') {
            return Err(Error::Config(
                "VLESS fallbacks: \"path\" must be empty or start with \"/\"".into(),
            ));
        }
        let mut dest = match self.dest {
            Some(serde_json::Value::String(s)) => s,
            Some(serde_json::Value::Number(n)) => n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .map(|p| p.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let mut network = self.r#type.unwrap_or_default();
        if network.is_empty() && !dest.is_empty() {
            if dest == "serve-ws-none" {
                network = "serve".into();
            } else if dest.starts_with('/')
                || std::path::Path::new(&dest).is_absolute()
                || dest.starts_with('@')
            {
                network = "unix".into();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if dest.starts_with("@@") {
                    let mut bytes = dest.into_bytes();
                    bytes.remove(0);
                    bytes.resize(108, 0);
                    dest = String::from_utf8(bytes)
                        .map_err(|_| Error::Config("invalid Unix fallback address".into()))?;
                }
            } else {
                if dest.parse::<isize>().is_ok() {
                    dest = format!("localhost:{dest}");
                }
                if super::dokodemo::split_host_port(&dest).is_ok() {
                    network = "tcp".into();
                }
            }
        }
        if network.is_empty() {
            return Err(Error::Config(
                "VLESS fallbacks: please fill in a valid value for every \"dest\"".into(),
            ));
        }
        let xver = self.xver.unwrap_or(0);
        if xver > 2 {
            return Err(Error::Config(
                "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
                    .into(),
            ));
        }
        Ok(crate::proxy::vless::inbound::Fallback {
            name: self.name.unwrap_or_default(),
            alpn: self.alpn.unwrap_or_default(),
            path,
            r#type: network,
            dest,
            xver,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessServerConfig {
    #[serde(default)]
    pub clients: Option<Vec<VlessClient>>,
    #[serde(default)]
    pub users: Option<Vec<VlessClient>>,
    #[serde(default)]
    pub decryption: Option<String>,
    #[serde(default)]
    pub fallbacks: Option<Vec<VlessFallback>>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub testseed: Vec<u32>,
}

impl VlessServerConfig {
    pub fn build_fallbacks(&self) -> Result<Vec<crate::proxy::vless::inbound::Fallback>> {
        self.fallbacks
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(VlessFallback::build)
            .collect()
    }
    pub fn build_users(&self) -> Result<Vec<User>> {
        // Go Build parses decryption (and rejects fallbacks with it)
        // before building users.
        let decryption = parse_decryption(self.decryption.as_deref().unwrap_or(""))?;
        if decryption.is_some() && self.fallbacks.is_some() {
            return Err(Error::Config(
                "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"".into(),
            ));
        }
        let global_flow = self.flow.as_deref().unwrap_or("");
        if !matches!(global_flow, "" | "xtls-rprx-vision") {
            return Err(Error::Config(format!(
                "unsupported VLESS flow: {global_flow}"
            )));
        }
        let clients = self
            .clients
            .as_deref()
            .or(self.users.as_deref())
            .unwrap_or_default();
        // Go processes clients with task.ParallelForN into indexed
        // config.Users slots.
        let slots: Vec<std::sync::Mutex<Option<User>>> = (0..clients.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        crate::common::task::parallel_for_n(clients.len(), |index| {
            let client = &clients[index];
            let user = (|| {
                let id = crate::common::uuid::Uuid::parse_str(&client.id)
                    .map_err(|error| Error::Config(format!("VLESS user[{index}].id: {error}")))?;
                let requested_flow = client.flow.as_deref().unwrap_or("");
                let flow = if requested_flow.is_empty() {
                    global_flow
                } else {
                    requested_flow
                };
                if !matches!(flow, "" | "xtls-rprx-vision") {
                    return Err(Error::Config(format!(
                        "unsupported VLESS user flow: {flow}"
                    )));
                }
                if client
                    .encryption
                    .as_deref()
                    .is_some_and(|encryption| !encryption.is_empty())
                {
                    return Err(Error::Config(
                        "VLESS inbound users must not specify encryption".into(),
                    ));
                }
                let reverse = match &client.reverse {
                    None => None,
                    Some(reverse) => {
                        if reverse.tag.is_empty() {
                            return Err(Error::Config(
                                "VLESS users: \"tag\" can't be empty for \"reverse\"".into(),
                            ));
                        }
                        if reverse
                            .sniffing
                            .as_ref()
                            .is_some_and(|sniffing| !sniffing.is_null())
                        {
                            return Err(Error::Config(
                                "VLESS users: inbound's \"reverse\" can't have \"sniffing\"".into(),
                            ));
                        }
                        Some(crate::proxy::vless::account::ReverseProto {
                            tag: reverse.tag.clone(),
                            sniffing: None,
                        })
                    }
                };
                let testseed = if client.testseed.len() < 4 {
                    self.testseed.clone()
                } else {
                    client.testseed.clone()
                };
                let account = crate::proxy::vless::account::AccountProto {
                    id: id.to_string(),
                    flow: flow.to_owned(),
                    xor_mode: client.xor_mode,
                    seconds: client.seconds,
                    padding: client.padding.clone(),
                    testpre: client.testpre,
                    testseed,
                    reverse,
                    ..Default::default()
                };
                Ok(User {
                    level: client.level.unwrap_or_default(),
                    email: client.email.clone().unwrap_or_default(),
                    account: Some(TypedMessage::new(
                        "xray.proxy.vless.Account",
                        account.encode_to_vec(),
                    )),
                })
            })()?;
            *slots[index].lock().unwrap() = Some(user);
            Ok(())
        })?;
        Ok(slots
            .into_iter()
            .map(|slot| slot.into_inner().unwrap().expect("every client processed"))
            .collect())
    }
}

pub type VlessInboundConfig = VlessServerConfig;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessMultiplexConfig {
    // Go v26.12.22 renamed (xudp)Concurrency to (xudp)MaxInnerConns and
    // added (xudp)MaxReuseTimes (default 1024). Old names stay as aliases
    // so existing configs keep working; the new name wins when both set.
    #[serde(default, rename = "maxInnerConns")]
    pub concurrency: i32,
    // Legacy name in its own field: a serde alias would make a config
    // carrying both names a duplicate-field error instead of letting
    // the new name win in normalize().
    #[serde(default, rename = "concurrency", skip_serializing)]
    pub concurrency_legacy: i32,
    #[serde(default, rename = "xudpMaxInnerConns")]
    pub xudp_concurrency: i32,
    #[serde(default, rename = "xudpConcurrency", skip_serializing)]
    pub xudp_concurrency_legacy: i32,
    #[serde(default, rename = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: String,
    #[serde(default, rename = "maxReuseTimes")]
    pub max_reuse_times: i32,
    #[serde(default, rename = "xudpMaxReuseTimes")]
    pub xudp_max_reuse_times: i32,
}

impl VlessMultiplexConfig {
    /// Go `Multiplex.NormalizeConfig`: validate, default reuse to 1024.
    /// Returns (maxInnerConns, xudpMaxInnerConns, maxReuseTimes,
    /// xudpMaxReuseTimes, xudpProxyUDP443).
    pub fn normalize(&self) -> crate::common::errors::Result<(usize, usize, usize, usize, String)> {
        use crate::common::errors::Error;
        let concurrency = if self.concurrency != 0 {
            self.concurrency
        } else {
            self.concurrency_legacy
        };
        let xudp_concurrency = if self.xudp_concurrency != 0 {
            self.xudp_concurrency
        } else {
            self.xudp_concurrency_legacy
        };
        if concurrency < 0
            || xudp_concurrency < 0
            || self.max_reuse_times < 0
            || self.xudp_max_reuse_times < 0
        {
            return Err(Error::Config(
                "multiplex \"maxInnerConns\", \"xudpMaxInnerConns\", \"maxReuseTimes\" and \"xudpMaxReuseTimes\" must be non-negative".into(),
            ));
        }
        match self.xudp_proxy_udp443.as_str() {
            "" | "reject" | "allow" | "skip" => {}
            policy => {
                return Err(Error::Config(format!(
                    "unknown \"xudpProxyUDP443\": {policy}"
                )));
            }
        }
        let reuse = |v: i32| if v == 0 { 1024 } else { v as usize };
        Ok((
            concurrency as usize,
            xudp_concurrency as usize,
            reuse(self.max_reuse_times),
            reuse(self.xudp_max_reuse_times),
            self.xudp_proxy_udp443.clone(),
        ))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessOutboundTarget {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub users: Vec<VlessClient>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessOutboundConfig {
    #[serde(default)]
    pub vnext: Vec<VlessOutboundTarget>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub testpre: u32,
    #[serde(default)]
    pub multiplex: Option<VlessMultiplexConfig>,
}

/// Parsed Go `mlkem768x25519plus.<mode>.<seconds>[.<padding>].<keys>`
/// inbound decryption config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDecryption {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds_from: i64,
    pub seconds_to: i64,
    pub padding: String,
}

/// Parsed Go `mlkem768x25519plus.<mode>.<0rtt|1rtt>[.<padding>].<keys>`
/// outbound encryption config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEncryption {
    pub keys: Vec<Vec<u8>>,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding: String,
}

fn parse_xor_mode(mode: &str) -> Option<u32> {
    match mode {
        "native" => Some(0),
        "xorpub" => Some(1),
        "random" => Some(2),
        _ => None,
    }
}

/// Go infra/conf/vless.go key/padding tail parsing: short segments
/// (< 20 chars) before the keys are the padding config, the rest
/// must base64-raw-url decode to a valid key length.
fn parse_keys_tail(
    value: &str,
    segments: &[&str],
    seconds_segment: &str,
    key_lens: &[usize],
) -> Option<(Vec<Vec<u8>>, String)> {
    use crate::common::base64::Engine;
    let mut padding = 0usize;
    let mut keys = Vec::new();
    for segment in &segments[3..] {
        if segment.len() < 20 {
            padding += segment.len() + 1;
            continue;
        }
        let decoded = crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segment)
            .ok()?;
        if !key_lens.contains(&decoded.len()) {
            return None;
        }
        keys.push(decoded);
    }
    if keys.is_empty() {
        return None;
    }
    // Go: config.Decryption = config.Decryption[27+len(s[2]):]
    // (all modes are 6 chars), then padding is split off the front.
    let rest = &value[27 + seconds_segment.len()..];
    let padding = if padding > 0 {
        rest[..padding - 1].to_string()
    } else {
        String::new()
    };
    Some((keys, padding))
}

/// Go `VLessInboundConfig.Build` decryption parsing. `Ok(None)` is
/// `"none"`; empty and unsupported values error like Go.
pub fn parse_decryption(value: &str) -> Result<Option<ParsedDecryption>> {
    let parsed = (|| {
        let s: Vec<&str> = value.split('.').collect();
        if s.len() < 4 || s[0] != "mlkem768x25519plus" {
            return None;
        }
        let xor_mode = parse_xor_mode(s[1])?;
        let t: Vec<&str> = s[2]
            .strip_suffix('s')
            .unwrap_or(s[2])
            .splitn(2, '-')
            .collect();
        let seconds_from: i64 = t[0].parse().ok()?;
        let seconds_to: i64 = if t.len() == 2 { t[1].parse().ok()? } else { 0 };
        let (keys, padding) = parse_keys_tail(value, &s, s[2], &[32, 64])?;
        Some(ParsedDecryption {
            keys,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
        })
    })();
    match parsed {
        Some(parsed) => Ok(Some(parsed)),
        None if value == "none" => Ok(None),
        None if value.is_empty() => Err(Error::Config(
            "VLESS settings: please add/set \"decryption\":\"none\" to every settings".into(),
        )),
        None => Err(Error::Config(format!(
            "VLESS settings: unsupported \"decryption\": {value}"
        ))),
    }
}

/// Go `VLessOutboundConfig.Build` encryption parsing. `Ok(None)` is
/// `"none"`; empty and unsupported values error like Go.
pub fn parse_encryption(value: &str) -> Result<Option<ParsedEncryption>> {
    let parsed = (|| {
        let s: Vec<&str> = value.split('.').collect();
        if s.len() < 4 || s[0] != "mlkem768x25519plus" {
            return None;
        }
        let xor_mode = parse_xor_mode(s[1])?;
        let seconds = match s[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            _ => return None,
        };
        let (keys, padding) = parse_keys_tail(value, &s, s[2], &[32, 1184])?;
        Some(ParsedEncryption {
            keys,
            xor_mode,
            seconds,
            padding,
        })
    })();
    match parsed {
        Some(parsed) => Ok(Some(parsed)),
        None if value == "none" => Ok(None),
        None if value.is_empty() => Err(Error::Config(
            "VLESS users: please add/set \"encryption\":\"none\" for every user".into(),
        )),
        None => Err(Error::Config(format!(
            "VLESS users: unsupported \"encryption\": {value}"
        ))),
    }
}
