use super::common::{address, expand_env};
use crate::{
    common::errors::{Error, Result},
    core::wire::common::{
        geodata::{self, domain_rule},
        net::Endpoint,
    },
    proxy::dns::config_pb::{Config, DnsRuleConfig, RuleAction},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProxyRuleConfig {
    #[serde(default, deserialize_with = "null_default")]
    pub action: String,
    #[serde(default)]
    pub q_type: Option<Value>,
    #[serde(default)]
    pub domain: Option<Value>,
    #[serde(default, deserialize_with = "null_default")]
    pub r_code: u32,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProxyConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub user_level: Option<u32>,
    #[serde(default)]
    pub rewrite_address: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub rewrite_port: u16,
    #[serde(default, deserialize_with = "null_default")]
    pub rewrite_network: String,
    #[serde(default)]
    pub rules: Option<Vec<DnsProxyRuleConfig>>,
    #[serde(default)]
    #[serde(rename = "nonIPQuery")]
    pub non_ip_query: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "block_types")]
    pub block_types: Option<Vec<i32>>,
}
fn null_default<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
fn block_types<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<i32>>, D::Error> {
    Ok(Option::<Vec<Option<i32>>>::deserialize(deserializer)?
        .map(|values| values.into_iter().map(Option::unwrap_or_default).collect()))
}
fn invalid(message: impl Into<String>) -> Error {
    Error::Message(format!("infra/conf: {}", message.into()))
}
fn qtypes(value: Option<&Value>) -> Result<Vec<i32>> {
    let Some(value) = value else {
        return Ok(vec![]);
    };
    if let Some(number) = value.as_u64() {
        let number = u32::try_from(number).map_err(|_| invalid("invalid port"))?;
        return Ok(if number == 0 {
            vec![]
        } else {
            vec![number as i32]
        });
    }
    let text = value.as_str().ok_or_else(|| invalid("invalid port"))?;
    let mut result = Vec::new();
    for part in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let range = part.contains('-') || part.contains("env:");
        if !range {
            let number: u16 =
                serde_json::from_str(part).map_err(|_| invalid(format!("invalid port: {part}")))?;
            result.push(i32::from(number));
            continue;
        }
        let part = expand_env(part);
        let (from, to) = part.split_once('-').unwrap_or((&part, &part));
        let parse = |value: &str| -> Result<u16> {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid(format!("invalid port: {value}")));
            }
            value
                .parse()
                .map_err(|_| invalid(format!("invalid port: {value}")))
        };
        let (from, to) = (parse(from)?, parse(to)?);
        for value in from..=to {
            result.push(i32::from(value));
        }
    }
    Ok(result)
}
fn domains(value: Option<&Value>) -> Result<Vec<geodata::DomainRule>> {
    let Some(value) = value else {
        return Ok(vec![]);
    };
    let names: Vec<&str> = if let Some(text) = value.as_str() {
        text.split(',').collect()
    } else {
        value
            .as_array()
            .ok_or_else(|| invalid("unknown format of a string list"))?
            .iter()
            .map(|v| {
                (if v.is_null() { Some("") } else { v.as_str() })
                    .ok_or_else(|| invalid("unknown format of a string list"))
            })
            .collect::<Result<_>>()?
    };
    names
        .into_iter()
        .map(|name| {
            if name.starts_with("geosite:")
                || ["ext:", "ext-domain:", "ext-site:"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            {
                let name = name
                    .strip_prefix("geosite:")
                    .map(|code| format!("geosite.dat:{code}"))
                    .unwrap_or_else(|| name.split_once(':').unwrap().1.to_owned());
                let (file, code) = name
                    .split_once(':')
                    .ok_or_else(|| invalid("illegal domain rule: syntax error"))?;
                let (code, attrs) = code.split_once('@').unwrap_or((code, ""));
                if file.is_empty() || code.is_empty() || name.ends_with('@') || name.contains("@@")
                {
                    return Err(invalid("illegal domain rule"));
                }
                crate::common::geodata::geodat_loader::check_file(
                    file,
                    &code.to_uppercase(),
                    None,
                )?;
                return Ok(geodata::DomainRule {
                    value: Some(domain_rule::Value::Geosite(geodata::GeoSiteRule {
                        file: file.into(),
                        code: code.to_uppercase(),
                        attrs: attrs.to_lowercase(),
                    })),
                });
            }
            let (kind, value) = if let Some(value) = name.strip_prefix("regexp:") {
                (1, value.to_owned())
            } else if let Some(value) = name.strip_prefix("domain:") {
                (2, value.to_owned())
            } else if let Some(value) = name.strip_prefix("full:") {
                (3, value.to_owned())
            } else if let Some(value) = name.strip_prefix("keyword:") {
                (0, value.to_owned())
            } else if let Some(value) = name.strip_prefix("dotless:") {
                if value.contains('.') {
                    return Err(invalid("substr in dotless rule should not contain a dot"));
                }
                (
                    1,
                    if value.is_empty() {
                        "^[^.]*$".into()
                    } else {
                        format!("^[^.]*{value}[^.]*$")
                    },
                )
            } else {
                (0, name.to_owned())
            };
            Ok(geodata::DomainRule {
                value: Some(domain_rule::Value::Custom(geodata::Domain {
                    r#type: kind,
                    value,
                    attribute: vec![],
                })),
            })
        })
        .collect()
}
impl DnsProxyRuleConfig {
    pub fn build(&self) -> Result<DnsRuleConfig> {
        let action = match self.action.to_lowercase().as_str() {
            "direct" => RuleAction::Direct,
            "drop" => RuleAction::Drop,
            "return" => RuleAction::Return,
            "hijack" => RuleAction::Hijack,
            _ => return Err(invalid(format!("unknown action: {}", self.action))),
        };
        let q_type = qtypes(self.q_type.as_ref())?;
        let domain = domains(self.domain.as_ref())?;
        if self.r_code > 65535 {
            return Err(invalid(format!("rCode out of range: {}", self.r_code)));
        }
        Ok(DnsRuleConfig {
            action: action as i32,
            q_type,
            domain,
            r_code: self.r_code,
        })
    }
}
impl DnsProxyConfig {
    pub fn build(&self) -> Result<Config> {
        let network = self
            .network
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.rewrite_network);
        let network = match network.to_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        };
        let rewrite_server = Endpoint {
            network,
            address: self
                .address
                .as_deref()
                .or(self.rewrite_address.as_deref())
                .map(address),
            port: u32::from(self.port.filter(|p| *p != 0).unwrap_or(self.rewrite_port)),
        };
        let mut config = Config {
            user_level: self.user_level.unwrap_or(0),
            rule: vec![],
            rewrite_server: Some(rewrite_server),
        };
        if self.non_ip_query.is_some() || self.block_types.is_some() {
            if self.rules.is_some() {
                return Err(invalid(
                    "legacy nonIPQuery and blockTypes cannot be mixed with rules",
                ));
            }
            let mode = self
                .non_ip_query
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("reject");
            if !matches!(mode, "reject" | "drop" | "skip") {
                return Err(invalid(format!("unknown nonIPQuery: {mode}")));
            }
            if let Some(types) = self.block_types.as_ref().filter(|v| !v.is_empty()) {
                for kind in types {
                    if !(0..=65535).contains(kind) {
                        return Err(invalid(format!(
                            "legacy blockTypes qType out of range: {kind}"
                        )));
                    }
                }
                config.rule.push(DnsRuleConfig {
                    action: if mode == "reject" { 2 } else { 1 },
                    q_type: types.clone(),
                    domain: vec![],
                    r_code: if mode == "reject" { 5 } else { 0 },
                });
            }
            config.rule.push(DnsRuleConfig {
                action: 3,
                q_type: vec![1, 28],
                ..Default::default()
            });
            config.rule.push(DnsRuleConfig {
                action: match mode {
                    "drop" => 1,
                    "skip" => 0,
                    _ => 2,
                },
                r_code: if mode == "reject" { 5 } else { 0 },
                ..Default::default()
            });
        } else if let Some(rules) = &self.rules {
            for rule in rules {
                config.rule.push(rule.build()?);
            }
        }
        Ok(config)
    }
}
