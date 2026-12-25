use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterRuleConfig {
    #[serde(default)]
    pub outbound_tag: Option<String>,
    #[serde(default)]
    pub balancer_tag: Option<String>,
    #[serde(default)]
    pub domain: Option<Vec<String>>,
    #[serde(default)]
    pub ip: Option<Vec<String>>,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub protocol: Option<Vec<String>>,
    #[serde(default)]
    pub inbound_tag: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterRuleConfigWrapper(pub RouterRuleConfig);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default)]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub rules: Vec<RouterRuleConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebhookRuleConfig {
    #[serde(default, rename = "url")]
    pub url: String,
    #[serde(default)]
    pub deduplication: u32,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
}

pub(crate) fn string_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    Ok(optional_string_list(deserializer)?.unwrap_or_default())
}

pub(crate) fn optional_string_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Values(Vec<String>),
        Text(String),
    }
    Ok(
        Option::<List>::deserialize(deserializer)?.map(|value| match value {
            List::Values(values) => values,
            List::Text(text) => text.split(',').map(str::to_owned).collect(),
        }),
    )
}

pub(crate) fn port_list(
    value: Option<serde_json::Value>,
) -> crate::common::errors::Result<Option<crate::core::wire::common::net::PortList>> {
    use crate::common::errors::Error;
    use crate::core::wire::common::net::{PortList, PortRange};
    let Some(value) = value else { return Ok(None) };
    let invalid = || Error::Config(format!("invalid port: {value}"));
    let mut range = Vec::new();
    match &value {
        serde_json::Value::Number(number) => {
            let port = number
                .as_u64()
                .filter(|port| *port <= u32::MAX as u64)
                .ok_or_else(invalid)? as u32;
            // Primary PortList retains numeric uint32 values and omits numeric 0.
            if port != 0 {
                range.push(PortRange {
                    from: port,
                    to: port,
                });
            }
        }
        serde_json::Value::String(text) => {
            for part in text
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
            {
                let parse = |text: &str| -> crate::common::errors::Result<u32> {
                    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(invalid());
                    }
                    text.parse::<u16>().map(u32::from).map_err(|_| invalid())
                };
                if part.contains('-') || part.contains("env:") {
                    let expanded = part
                        .strip_prefix("env:")
                        .map(|name| std::env::var(name).unwrap_or_default());
                    let part = expanded.as_deref().unwrap_or(part);
                    let (from, to) = match part.split_once('-') {
                        Some((from, to)) => (parse(from)?, parse(to)?),
                        None => {
                            let port = parse(part)?;
                            (port, port)
                        }
                    };
                    // The primary PortList does not reorder a descending range.
                    range.push(PortRange { from, to });
                } else {
                    // JSON integer syntax is deliberately stricter than ParseUint.
                    let number: u32 = serde_json::from_str(part).map_err(|_| invalid())?;
                    let port = u16::try_from(number).map_err(|_| invalid())? as u32;
                    range.push(PortRange {
                        from: port,
                        to: port,
                    });
                }
            }
        }
        _ => return Err(invalid()),
    }
    Ok(Some(PortList { range }))
}

impl super::conf::RuleConfig {
    pub fn build(
        self,
    ) -> crate::common::errors::Result<crate::app::router::config_pb::RoutingRule> {
        self.build_with_asset_dir(None)
    }

    pub(crate) fn build_with_asset_dir(
        self,
        asset_dir: Option<&std::path::Path>,
    ) -> crate::common::errors::Result<crate::app::router::config_pb::RoutingRule> {
        use crate::app::router::config_pb::{RoutingRule, routing_rule::TargetTag};
        use crate::common::errors::Error;
        use crate::common::geodata::rule_parser::{parse_domain_rules, parse_ip_rules};
        let target_tag = if !self.outbound_tag.is_empty() {
            TargetTag::Tag(self.outbound_tag)
        } else if let Some(tag) = self.balancer_tag.filter(|tag| !tag.is_empty()) {
            TargetTag::BalancingTag(tag)
        } else {
            return Err(Error::Message(
                "infra/conf: invalid field rule > infra/conf: neither outboundTag nor balancerTag is specified in routing rule".into(),
            ));
        };
        let ips =
            |values: Option<Vec<String>>| parse_ip_rules(&values.unwrap_or_default(), asset_dir);
        Ok(RoutingRule {
            target_tag: Some(target_tag),
            rule_tag: self.rule_tag.unwrap_or_default(),
            domain: parse_domain_rules(
                &self.domains.or(self.domain).unwrap_or_default(),
                asset_dir,
            )?,
            ip: ips(self.ip)?,
            source_ip: ips(self.source_ip.or(self.source))?,
            local_ip: ips(self.local_ip)?,
            port_list: port_list(self.port)?,
            source_port_list: port_list(self.source_port)?,
            local_port_list: port_list(self.local_port)?,
            vless_route_list: port_list(self.vless_route)?,
            networks: self
                .network
                .unwrap_or_default()
                .iter()
                .map(|network| match network.to_lowercase().as_str() {
                    "tcp" => 2,
                    "udp" => 3,
                    "unix" => 4,
                    _ => 0,
                })
                .collect(),
            inbound_tag: self.inbound_tag.unwrap_or_default(),
            protocol: self.protocol.unwrap_or_default(),
            user_email: self.user.unwrap_or_default(),
            process: self.process.unwrap_or_default(),
            local_os: self.local_os.unwrap_or_default(),
            attributes: self.attributes,
            webhook: self
                .webhook
                .filter(|value| !value.url.is_empty())
                .map(|value| crate::app::router::config_pb::WebhookConfig {
                    url: value.url,
                    deduplication: value.deduplication,
                    headers: value.headers,
                }),
        })
    }
}

impl super::conf::RoutingConfig {
    pub fn build(self) -> crate::common::errors::Result<crate::app::router::config_pb::Config> {
        use crate::common::errors::Error;
        if !self.script.is_empty()
            && (self.domain_strategy.is_some()
                || self.rules.as_ref().is_some_and(|rules| !rules.is_empty()))
        {
            return Err(Error::Message(
                "infra/conf: routing script cannot be used with domainStrategy or rules".into(),
            ));
        }
        let domain_strategy = match self
            .domain_strategy
            .unwrap_or_default()
            .to_lowercase()
            .as_str()
        {
            "ipifnonmatch" => 2,
            "ipondemand" => 3,
            _ => 0,
        };
        let rule = self
            .rules
            .unwrap_or_default()
            .into_iter()
            .map(super::conf::RuleConfig::build)
            .collect::<crate::common::errors::Result<Vec<_>>>()?;
        let balancing_rule = self
            .balancers
            .unwrap_or_default()
            .into_iter()
            .map(|balancer| {
                if balancer.tag.is_empty() {
                    return Err(Error::Message("infra/conf: empty balancer tag".into()));
                }
                if balancer.selector.is_empty() {
                    return Err(Error::Message("infra/conf: empty selector list".into()));
                }
                let strategy_config = balancer.strategy;
                let strategy = strategy_config
                    .as_ref()
                    .and_then(|strategy| strategy.strategy_type.clone())
                    .unwrap_or_default()
                    .to_lowercase();
                let strategy = match strategy.as_str() {
                    "" => "random".to_owned(),
                    "random" | "roundrobin" | "leastping" | "leastload" => strategy,
                    _ => {
                        return Err(Error::Message(format!(
                            "infra/conf: unknown balancing strategy: {strategy}"
                        )));
                    }
                };
                let strategy_settings = build_strategy_settings(
                    &strategy,
                    strategy_config
                        .as_ref()
                        .and_then(|strategy| strategy.settings.as_ref()),
                )?;
                Ok(crate::app::router::config_pb::BalancingRule {
                    tag: balancer.tag,
                    outbound_selector: balancer.selector,
                    strategy,
                    strategy_settings,
                    fallback_tag: balancer.fallback_tag.unwrap_or_default(),
                })
            })
            .collect::<crate::common::errors::Result<Vec<_>>>()?;
        Ok(crate::app::router::config_pb::Config {
            domain_strategy,
            rule,
            balancing_rule,
            script: self.script,
        })
    }
}

/// Parse balancer strategy settings JSON into the canonical TypedMessage,
/// mirroring Go infra/conf strategyConfigLoader: only leastload carries
/// settings; the other strategies use an empty config. A missing settings
/// object is treated as `{}`.
pub fn build_strategy_settings(
    strategy: &str,
    settings: Option<&serde_json::Value>,
) -> crate::common::errors::Result<Option<crate::core::wire::common::serial::TypedMessage>> {
    use crate::common::errors::Error;
    use prost::Message;
    if strategy != "leastload" {
        return Ok(None);
    }
    #[derive(Deserialize, Default)]
    struct Cost {
        #[serde(default)]
        regexp: bool,
        #[serde(default, rename = "match")]
        match_: String,
        #[serde(default)]
        value: f32,
    }
    #[derive(Deserialize, Default)]
    struct LeastLoadSettings {
        #[serde(default)]
        costs: Vec<Cost>,
        #[serde(default)]
        baselines: Vec<String>,
        #[serde(default)]
        expected: i32,
        #[serde(default, rename = "maxRTT")]
        max_rtt: Option<String>,
        #[serde(default)]
        tolerance: f64,
    }
    let parsed: LeastLoadSettings = match settings {
        Some(value) => serde::Deserialize::deserialize(value).map_err(|e: serde_json::Error| {
            Error::Message(format!(
                "infra/conf: failed to parse to strategy config: {e}"
            ))
        })?,
        None => LeastLoadSettings::default(),
    };
    let parse = |value: &str| {
        super::cfgcommon::duration::parse_duration_ns(value).ok_or_else(|| {
            Error::Message(format!(
                "infra/conf: failed to parse to strategy config: invalid duration: {value}"
            ))
        })
    };
    let mut baselines = Vec::new();
    for baseline in &parsed.baselines {
        let ns = parse(baseline)?;
        if ns > 0 {
            baselines.push(ns);
        }
    }
    let max_rtt = match &parsed.max_rtt {
        Some(value) => parse(value)?.max(0),
        None => 0,
    };
    let config = crate::app::router::config_pb::StrategyLeastLoadConfig {
        costs: parsed
            .costs
            .into_iter()
            .map(|cost| crate::app::router::config_pb::StrategyWeight {
                regexp: cost.regexp,
                r#match: cost.match_,
                value: cost.value,
            })
            .collect(),
        baselines,
        expected: parsed.expected.max(0),
        max_rtt,
        tolerance: (parsed.tolerance as f32).clamp(0.0, 1.0),
    };
    Ok(Some(crate::core::wire::common::serial::TypedMessage::new(
        "xray.app.router.StrategyLeastLoadConfig",
        config.encode_to_vec(),
    )))
}
