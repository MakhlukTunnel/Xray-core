use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Int32Range {
    #[serde(default)]
    pub from: i32,
    #[serde(default)]
    pub to: i32,
}

/// Go `Int32Range` JSON: a range string ("1-2") or a plain integer.
fn deserialize_range_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RangeValue {
        Text(String),
        Number(i64),
    }
    Ok(
        Option::<RangeValue>::deserialize(deserializer)?.map(|value| match value {
            RangeValue::Text(text) => text,
            RangeValue::Number(number) => number.to_string(),
        }),
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentConfig {
    #[serde(default)]
    pub packets: Option<String>,
    #[serde(default, deserialize_with = "deserialize_range_string")]
    pub length: Option<String>,
    #[serde(default, deserialize_with = "deserialize_range_string")]
    pub interval: Option<String>,
    #[serde(
        default,
        alias = "maxSplit",
        deserialize_with = "deserialize_range_string"
    )]
    pub max_split: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseConfig {
    #[serde(default, rename = "type")]
    pub noise_type: Option<String>,
    #[serde(default)]
    pub packet: Option<String>,
    #[serde(default, deserialize_with = "deserialize_range_string")]
    pub delay: Option<String>,
    #[serde(default, alias = "applyTo", alias = "apply_to")]
    pub apply_to: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreedomConfig {
    #[serde(default, alias = "domainStrategy", alias = "domain_strategy")]
    pub domain_strategy: Option<String>,
    #[serde(default, alias = "targetStrategy", alias = "target_strategy")]
    pub target_strategy: Option<String>,
    #[serde(default)]
    pub timeout: Option<u32>,
    #[serde(default)]
    pub redirect: Option<String>,
    #[serde(default, alias = "userLevel", alias = "user_level")]
    pub user_level: Option<u32>,
    #[serde(default)]
    pub fragment: Option<FragmentConfig>,
    #[serde(default)]
    pub noise: Option<NoiseConfig>,
    #[serde(default)]
    pub noises: Option<Vec<NoiseConfig>>,
    #[serde(default, alias = "proxyProtocol", alias = "proxy_protocol")]
    pub proxy_protocol: Option<u32>,
    pub firewall: Option<Vec<FreedomFirewallConfig>>,
    #[serde(default, alias = "finalRules")]
    pub final_rules: Option<Vec<FreedomFirewallConfig>>,
}

/// JSON rule builder. Canonical protobuf rules are shared with the Handler API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreedomFirewallConfig {
    #[serde(default)]
    pub action: String,
    pub network: Option<serde_json::Value>,
    pub port: Option<serde_json::Value>,
    pub ip: Option<serde_json::Value>,
    pub delay: Option<serde_json::Value>,
    pub block_delay: Option<serde_json::Value>,
    #[serde(default)]
    pub log_level: String,
    pub reply: Option<FreedomReplyConfig>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreedomReplyConfig {
    #[serde(default, rename = "type")]
    pub reply_type: String,
    #[serde(default)]
    pub custom_response_data: String,
}
fn firewall_error(message: impl Into<String>) -> crate::common::errors::Error {
    crate::common::errors::Error::Config(message.into())
}
fn string_list(value: &serde_json::Value) -> crate::common::errors::Result<Vec<String>> {
    match value {
        serde_json::Value::String(s) => Ok(s.split(',').map(str::to_owned).collect()),
        serde_json::Value::Array(array) => array
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| firewall_error("expected string list"))
            })
            .collect(),
        _ => Err(firewall_error("expected string list")),
    }
}
fn firewall_range(value: &serde_json::Value) -> crate::common::errors::Result<(i32, i32)> {
    let (left, right) = if let Some(n) = value.as_i64() {
        let n = i32::try_from(n).map_err(|_| firewall_error("invalid integer range"))?;
        (n, n)
    } else if let Some(s) = value.as_str() {
        if s.is_empty() {
            (0, 0)
        } else if let Ok(n) = s.parse::<i64>() {
            (n as i32, n as i32)
        } else {
            let split = s
                .char_indices()
                .skip(1)
                .find(|&(_, c)| c == '-')
                .map(|(i, _)| i)
                .ok_or_else(|| firewall_error("invalid range string"))?;
            let a = s[..split]
                .parse::<i64>()
                .map_err(|_| firewall_error("invalid range string"))? as i32;
            let b = s[split + 1..]
                .parse::<i64>()
                .map_err(|_| firewall_error("invalid range string"))? as i32;
            (a, b)
        }
    } else {
        return Err(firewall_error("invalid integer range"));
    };
    Ok((left.min(right), left.max(right)))
}
impl FreedomFirewallConfig {
    pub fn build(
        &self,
        asset_dir: Option<&std::path::Path>,
    ) -> crate::common::errors::Result<crate::core::wire::proxy::freedom::FirewallConfig> {
        use crate::common::base64::Engine;
        use crate::core::wire::{
            common::net::{PortList, PortRange},
            proxy::freedom::{FirewallConfig, Range, Reply},
        };
        let action = match self.action.to_lowercase().as_str() {
            "allow" => 0,
            "block" => 1,
            _ => return Err(firewall_error("unknown firewall action")),
        };
        let networks = self
            .network
            .as_ref()
            .map(string_list)
            .transpose()?
            .unwrap_or_default()
            .iter()
            .map(|n| match n.to_lowercase().as_str() {
                "tcp" => 2,
                "udp" => 3,
                "unix" => 4,
                _ => 0,
            })
            .collect();
        let port_list = self
            .port
            .as_ref()
            .map(|value| -> crate::common::errors::Result<PortList> {
                let mut ranges = Vec::new();
                if let Some(n) = value.as_u64() {
                    let n = u32::try_from(n).map_err(|_| firewall_error("invalid port"))?;
                    if n != 0 {
                        ranges.push(PortRange { from: n, to: n });
                    }
                } else if let Some(s) = value.as_str() {
                    for part in s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let resolved;
                        let part = if let Some(key) = part.strip_prefix("env:") {
                            resolved = std::env::var(key).unwrap_or_default();
                            resolved.as_str()
                        } else {
                            part
                        };
                        let (a, b) = part.split_once('-').unwrap_or((part, part));
                        let from = a
                            .parse::<u16>()
                            .map_err(|_| firewall_error("invalid port"))?;
                        let to = b
                            .parse::<u16>()
                            .map_err(|_| firewall_error("invalid port"))?;
                        ranges.push(PortRange {
                            from: from as u32,
                            to: to as u32,
                        });
                    }
                } else {
                    return Err(firewall_error("invalid port list"));
                }
                Ok(PortList { range: ranges })
            })
            .transpose()?;
        let ip = self
            .ip
            .as_ref()
            .map(string_list)
            .transpose()?
            .map(|r| crate::common::geodata::rule_parser::parse_ip_rules(&r, asset_dir))
            .transpose()?
            .unwrap_or_default();
        let delay = self.block_delay.as_ref().or(self.delay.as_ref());
        if action == 0 && (delay.is_some() || !self.log_level.is_empty() || self.reply.is_some()) {
            return Err(firewall_error(
                "delay, logLevel and reply require action block",
            ));
        }
        let mut config = FirewallConfig {
            action,
            networks,
            port_list,
            ip,
            ..Default::default()
        };
        if action == 0 {
            return Ok(config);
        }
        config.delay = delay
            .map(firewall_range)
            .transpose()?
            .map(|(min, max)| Range {
                min: min as u64,
                max: max as u64,
            });
        config.log_level = Some(match self.log_level.to_lowercase().as_str() {
            "" | "info" => 3,
            "none" => 0,
            "debug" => 4,
            "warning" => 2,
            "error" => 1,
            _ => return Err(firewall_error("unknown firewall.logLevel")),
        });
        config.reply = self
            .reply
            .as_ref()
            .map(|r| -> crate::common::errors::Result<Reply> {
                let mut reply = Reply::default();
                reply.r#type = match r.reply_type.to_lowercase().as_str() {
                    "" | "none" => "none",
                    "http" => "http",
                    "custom" => "custom",
                    _ => return Err(firewall_error("unknown firewall reply")),
                }
                .into();
                if reply.r#type == "custom" {
                    reply.custom_response_data =
                        crate::common::base64::engine::general_purpose::STANDARD
                            .decode(r.custom_response_data.replace(['\r', '\n'], ""))
                            .map_err(|_| firewall_error("invalid custom response base64"))?;
                }
                Ok(reply)
            })
            .transpose()?;
        Ok(config)
    }
}
/// Go `ParseRangeString`: "114" -> (114, 114), "" -> (0, 0),
/// "114-514" -> (114, 514), negatives like "-1919--810" included.
/// Callers order the pair (Go `Int32Range.ensureOrder`).
fn parse_range_string(value: &str) -> crate::common::errors::Result<(i64, i64)> {
    if let Ok(number) = value.parse::<i64>() {
        return Ok((number, number));
    }
    if value.is_empty() {
        return Ok((0, 0));
    }
    let split = if let Some(rest) = value.strip_prefix('-') {
        rest.find('-').map(|index| index + 1)
    } else {
        value.find('-')
    };
    if let Some(split) = split
        && let (Ok(left), Ok(right)) = (value[..split].parse::<i64>(), value[split + 1..].parse())
    {
        return Ok((left, right));
    }
    Err(firewall_error(format!("invalid range string: {value}")))
}

fn ordered_range(value: &str) -> crate::common::errors::Result<(u64, u64)> {
    let (left, right) = parse_range_string(value)?;
    Ok((left.min(right) as u64, left.max(right) as u64))
}

/// Go `ParseNoise`.
fn parse_noise(
    noise: &NoiseConfig,
) -> crate::common::errors::Result<crate::core::wire::proxy::freedom::Noise> {
    use crate::common::base64::Engine;
    let mut built = crate::core::wire::proxy::freedom::Noise::default();
    let packet = noise.packet.as_deref().unwrap_or("").trim();
    match noise.noise_type.as_deref().unwrap_or("") {
        "rand" => {
            let (min, max) = parse_range_string(packet)
                .map_err(|e| firewall_error(format!("invalid value for rand Length: {e}")))?;
            built.length_min = min as u64;
            built.length_max = max as u64;
            if built.length_min == 0 {
                return Err(firewall_error("rand lengthMin or lengthMax cannot be 0"));
            }
        }
        "str" => built.packet = packet.as_bytes().to_vec(),
        "hex" => {
            built.packet = crate::common::hex::decode(packet)
                .map_err(|_| firewall_error("Invalid hex string"))?;
        }
        "base64" => {
            let normalized = packet.replace('+', "-").replace('/', "_").replace('=', "");
            built.packet = crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(normalized)
                .map_err(|_| firewall_error("Invalid base64 string"))?;
        }
        _ => {
            return Err(firewall_error(
                "Invalid packet, only rand/str/hex/base64 are supported",
            ));
        }
    }
    if let Some(delay) = &noise.delay {
        (built.delay_min, built.delay_max) = ordered_range(delay)?;
    }
    built.apply_to = match noise
        .apply_to
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "ip" | "all" => "ip",
        "ipv4" => "ipv4",
        "ipv6" => "ipv6",
        _ => {
            return Err(firewall_error(
                "Invalid applyTo, only ip/ipv4/ipv6 are supported",
            ));
        }
    }
    .into();
    Ok(built)
}

impl FreedomConfig {
    /// Go `FreedomConfig.Build` fragment section: packets
    /// tlshello/empty/range, length and interval required.
    pub fn build_fragment(
        &self,
    ) -> crate::common::errors::Result<Option<crate::core::wire::proxy::freedom::Fragment>> {
        let Some(fragment) = &self.fragment else {
            return Ok(None);
        };
        crate::common::errors::print_deprecated_feature_warning(
            "\"fragment\" in Freedom",
            "\"fragment\" in \"streamSettings.finalmask.tcp\"",
        );
        let mut built = crate::core::wire::proxy::freedom::Fragment::default();
        match fragment
            .packets
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "tlshello" => {
                built.packets_from = 0;
                built.packets_to = 1;
            }
            "" => {
                built.packets_from = 0;
                built.packets_to = 0;
            }
            packets => {
                let (from, to) = parse_range_string(packets)
                    .map_err(|e| firewall_error(format!("Invalid PacketsFrom: {e}")))?;
                built.packets_from = from as u64;
                built.packets_to = to as u64;
                if built.packets_from == 0 {
                    return Err(firewall_error("PacketsFrom can't be 0"));
                }
            }
        }
        let length = fragment
            .length
            .as_deref()
            .ok_or_else(|| firewall_error("Length can't be empty"))?;
        (built.length_min, built.length_max) = ordered_range(length)?;
        if built.length_min == 0 {
            return Err(firewall_error("LengthMin can't be 0"));
        }
        let interval = fragment
            .interval
            .as_deref()
            .ok_or_else(|| firewall_error("Interval can't be empty"))?;
        (built.interval_min, built.interval_max) = ordered_range(interval)?;
        if let Some(max_split) = &fragment.max_split {
            (built.max_split_min, built.max_split_max) = ordered_range(max_split)?;
        }
        Ok(Some(built))
    }

    /// Go `FreedomConfig.Build` noises section: the singular
    /// `noise` is a removed-feature error; each `noises` entry is
    /// `ParseNoise` (rand length range, or str/hex/base64 packet
    /// bytes, delay range, applyTo ip/ipv4/ipv6).
    pub fn build_noises(
        &self,
    ) -> crate::common::errors::Result<Vec<crate::core::wire::proxy::freedom::Noise>> {
        if self.noise.is_some() {
            return Err(crate::common::errors::print_removed_feature_error(
                "noise = { ... }",
                "noises = [ { ... } ]",
            ));
        }
        let Some(noises) = &self.noises else {
            return Ok(Vec::new());
        };
        crate::common::errors::print_deprecated_feature_warning(
            "\"noises\" in Freedom",
            "\"noise\" in \"streamSettings.finalmask.udp\"",
        );
        noises.iter().map(parse_noise).collect()
    }

    pub fn build_firewall(
        &self,
        asset_dir: Option<&std::path::Path>,
    ) -> crate::common::errors::Result<Vec<crate::core::wire::proxy::freedom::FirewallConfig>> {
        self.firewall
            .as_ref()
            .or(self.final_rules.as_ref())
            .map_or(Ok(Vec::new()), |rules| {
                rules.iter().map(|rule| rule.build(asset_dir)).collect()
            })
    }
}
