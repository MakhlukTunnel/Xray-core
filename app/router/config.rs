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
    // Only the fields matching needs; the full RoutingRule
    // (domain/ip rule lists, attributes, user emails) is not
    // retained a second time next to the compiled matchers.
    local_os: Vec<String>,
    inbound_tag: Vec<String>,
    networks: Vec<i32>,
    protocol: Vec<String>,
    process: Vec<String>,
    port_list: Option<crate::core::wire::common::net::PortList>,
    source_port_list: Option<crate::core::wire::common::net::PortList>,
    local_port_list: Option<crate::core::wire::common::net::PortList>,
    vless_route_list: Option<crate::core::wire::common::net::PortList>,
    has_user_email: bool,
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
            local_os: rule.local_os.clone(),
            inbound_tag: rule.inbound_tag.clone(),
            networks: rule.networks.clone(),
            protocol: rule.protocol.clone(),
            process: rule.process.clone(),
            port_list: rule.port_list.clone(),
            source_port_list: rule.source_port_list.clone(),
            local_port_list: rule.local_port_list.clone(),
            vless_route_list: rule.vless_route_list.clone(),
            has_user_email: !rule.user_email.is_empty(),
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
        let r = self;
        let port = |list: &Option<crate::core::wire::common::net::PortList>, value: u16| {
            list.as_ref().is_none_or(|list| {
                list.range
                    .iter()
                    .any(|range| (range.from as u16..=range.to as u16).contains(&value))
            })
        };
        if !super::condition::local_os_matches(&r.local_os)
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
        if !self.attributes.is_empty()
            && self.attributes.iter().any(|(key, pattern)| {
                !ctx.get_attributes()
                    .iter()
                    .find(|(k, _)| super::condition::lower_cow(k) == key.as_str())
                    .is_some_and(|(_, value)| pattern.is_match(value))
            })
        {
            return false;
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
        if r.has_user_email
            && !ctx.get_user().is_some_and(|u| {
                !u.is_empty()
                    && (self.users.iter().any(|user| user == u)
                        || self.user_patterns.iter().any(|pattern| pattern.is_match(u)))
            })
        {
            return false;
        }
        if !r.process.is_empty()
            && !super::condition::process_matches(
                &r.process,
                ctx.get_source_ip()
                    .map(|ip| std::net::SocketAddr::new(ip, ctx.get_source_port())),
                network == 2,
            )
        {
            return false;
        }
        if let Some(matcher) = &self.target {
            let owned;
            let ips: &[std::net::IpAddr] = if resolved.is_empty() {
                owned = ctx.get_target_ips();
                &owned
            } else {
                resolved
            };
            if !matcher.any_match(ips) {
                return false;
            }
        }
        if let Some(matcher) = &self.source {
            match ctx.get_source_ip() {
                Some(ip) if matcher.any_match(&[ip]) => {}
                _ => return false,
            }
        }
        if let Some(matcher) = &self.local {
            match ctx.get_local_ip() {
                Some(ip) if matcher.any_match(&[ip]) => {}
                _ => return false,
            }
        }
        self.domains.as_ref().is_none_or(|domains| {
            ctx.get_target_domain().is_some_and(|d| {
                !d.is_empty()
                    && domains.match_any(&crate::common::geodata::strmatcher::lowercase(d))
            })
        })
    }
}
