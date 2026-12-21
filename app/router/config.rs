use crate::common::errors::log_warning;
use crate::common::geodata::ip_registry::{DynamicIpMatcher, IP_REG};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default)]
    pub domain_strategy: String,
    #[serde(default)]
    pub domain_matcher: String,
}

impl RouterConfig {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledCondition {
    rule: super::config_pb::RoutingRule,
    target: Option<std::sync::Arc<DynamicIpMatcher>>,
    source: Option<std::sync::Arc<DynamicIpMatcher>>,
    local: Option<std::sync::Arc<DynamicIpMatcher>>,
    attributes: std::collections::HashMap<String, regex::Regex>,
    domains: Option<std::sync::Arc<crate::common::geodata::domain_registry::DynamicDomainMatcher>>,
    users: Vec<String>,
    user_patterns: Vec<regex::Regex>,
}

impl CompiledCondition {
    pub fn build(rule: &super::config_pb::RoutingRule) -> crate::common::errors::Result<Self> {
        Self::build_with_registry(rule, &crate::common::geodata::domain_registry::DOMAIN_REG)
    }
    pub(crate) fn build_with_registry(
        rule: &super::config_pb::RoutingRule,
        registry: &crate::common::geodata::domain_registry::DomainRegistry,
    ) -> crate::common::errors::Result<Self> {
        use crate::common::errors::Error;
        if rule.webhook.is_some() {
            return Err(Error::Unsupported("routing webhook integration".into()));
        }
        let domains = registry.optional(&rule.domain)?;
        if rule.local_os.is_empty()
            && rule.inbound_tag.is_empty()
            && rule.networks.is_empty()
            && rule.protocol.is_empty()
            && rule.port_list.is_none()
            && rule.source_port_list.is_none()
            && rule.local_port_list.is_none()
            && rule.vless_route_list.is_none()
            && rule.user_email.is_empty()
            && rule.ip.is_empty()
            && rule.source_ip.is_empty()
            && rule.local_ip.is_empty()
            && rule.attributes.is_empty()
            && rule.domain.is_empty()
            && rule.process.is_empty()
        {
            return Err(Error::Config("this rule has no effective fields".into()));
        }
        let ip = |rules: &[_]| {
            if rules.is_empty() {
                Ok(None)
            } else {
                IP_REG.build_ip_matcher(rules).map(Some)
            }
        };
        let mut users = Vec::new();
        let mut user_patterns = Vec::new();
        for user in &rule.user_email {
            if user.is_empty() {
                continue;
            }
            if let Some(pattern) = user.strip_prefix("regexp:").filter(|s| !s.is_empty()) {
                // The primary silently ignores invalid user patterns. Bare
                // `regexp:` is an ordinary literal email, not an empty regex.
                if let Ok(pattern) = regex::Regex::new(pattern) {
                    user_patterns.push(pattern);
                }
            } else {
                users.push(user.clone());
            }
        }
        let attributes = rule
            .attributes
            .iter()
            .map(|(key, value)| {
                regex::Regex::new(value)
                    .map(|pattern| (key.to_lowercase(), pattern))
                    .map_err(|error| Error::Config(error.to_string()))
            })
            .collect::<crate::common::errors::Result<_>>()?;
        let local = ip(&rule.local_ip)?;
        if local.is_some() {
            log_warning(
                "Due to some limitations, in UDP connections, localIP is always equal to listen interface IP, so \"localIP\" rule condition does not work properly on UDP inbound connections that listen on all interfaces",
            );
        }
        Ok(Self {
            rule: rule.clone(),
            target: ip(&rule.ip)?,
            source: ip(&rule.source_ip)?,
            local,
            attributes,
            domains,
            users,
            user_patterns,
        })
    }
    pub fn needs_target_ip(&self) -> bool {
        self.target.is_some()
    }
    pub fn matches(
        &self,
        ctx: &dyn crate::features::routing::RoutingContext,
        resolved: &[std::net::IpAddr],
    ) -> bool {
        let r = &self.rule;
        let port = |list: &Option<crate::core::wire::common::net::PortList>, value: u16| {
            list.as_ref().is_none_or(|list| {
                list.range
                    .iter()
                    .any(|range| (range.from as u16..=range.to as u16).contains(&value))
            })
        };
        let mut basic = super::Rule::new("");
        basic.local_os = r.local_os.clone();
        basic.process = r.process.clone();
        if !basic.matches_local_os()
            || (!r.inbound_tag.is_empty()
                && (ctx.get_inbound_tag().is_empty()
                    || !r.inbound_tag.iter().any(|s| s == ctx.get_inbound_tag())))
        {
            return false;
        }
        let network = ctx.get_network_value();
        if !r.networks.is_empty() && !r.networks.contains(&network) {
            return false;
        }
        if !port(&r.port_list, ctx.get_target_port())
            || !port(&r.source_port_list, ctx.get_source_port())
            || !port(&r.local_port_list, ctx.get_local_port())
            || !port(&r.vless_route_list, ctx.get_vless_route())
        {
            return false;
        }
        if !self.attributes.is_empty() {
            let attributes: std::collections::HashMap<_, _> = ctx
                .get_attributes()
                .iter()
                .map(|(key, value)| (key.to_lowercase(), value))
                .collect();
            if self.attributes.iter().any(|(key, pattern)| {
                !attributes
                    .get(key)
                    .is_some_and(|value| pattern.is_match(value))
            }) {
                return false;
            }
        }
        if !r.protocol.is_empty()
            && !ctx.get_protocol().is_some_and(|p| {
                !p.is_empty()
                    && r.protocol
                        .iter()
                        .any(|prefix| !prefix.is_empty() && p.starts_with(prefix))
            })
        {
            return false;
        }
        if !r.user_email.is_empty()
            && !ctx.get_user().is_some_and(|u| {
                !u.is_empty()
                    && (self.users.iter().any(|user| user == u)
                        || self.user_patterns.iter().any(|pattern| pattern.is_match(u)))
            })
        {
            return false;
        }
        if !r.process.is_empty()
            && !basic.matches_process(
                ctx.get_source_ips()
                    .first()
                    .map(|ip| std::net::SocketAddr::new(*ip, ctx.get_source_port())),
                network == 2,
            )
        {
            return false;
        }
        if let Some(matcher) = &self.target {
            let ips = if resolved.is_empty() {
                ctx.get_target_ips()
            } else {
                resolved.to_vec()
            };
            if !matcher.any_match(&ips) {
                return false;
            }
        }
        if self
            .source
            .as_ref()
            .is_some_and(|m| !m.any_match(&ctx.get_source_ips()))
        {
            return false;
        }
        if self
            .local
            .as_ref()
            .is_some_and(|m| !m.any_match(&ctx.get_local_ips()))
        {
            return false;
        }
        self.domains.as_ref().is_none_or(|domains| {
            ctx.get_target_domain().is_some_and(|d| {
                !d.is_empty()
                    && domains.match_any(&crate::common::geodata::strmatcher::lowercase(&d))
            })
        })
    }
}
