//! Static DNS responses share the domain registry with nameserver selection.
use crate::{
    common::{
        errors::{Error, Result, log_debug_fmt, log_error_fmt},
        geodata::{
            domain_registry::{DOMAIN_REG, DynamicDomainMatcher},
            strmatcher::lowercase,
        },
    },
    core::wire::common::geodata::{Domain, DomainRule, domain_rule::Value},
};
use std::{
    net::IpAddr,
    sync::{Arc, RwLock},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Ips(Vec<IpAddr>),
    Domain(String),
    Code(u16),
}
#[derive(Default)]
struct Table {
    rules: Vec<DomainRule>,
    responses: Vec<Response>,
    matcher: Option<Arc<DynamicDomainMatcher>>,
}
impl Table {
    fn lookup(&self, domain: &str, depth: usize) -> Result<Option<Response>> {
        let Some(matcher) = &self.matcher else {
            return Ok(None);
        };
        let hits = matcher.matches(&lowercase(domain));
        if hits.is_empty() {
            return Ok(None);
        }
        let mut ips = Vec::new();
        let mut aliases = Vec::new();
        for hit in hits {
            match &self.responses[hit as usize] {
                Response::Code(0) => return Err(Error::DnsEmptyResponse),
                Response::Code(code) => return Err(Error::DnsRCode(*code)),
                Response::Domain(name) => aliases.push(name),
                Response::Ips(values) => ips.extend_from_slice(values),
            }
        }
        if let [name] = aliases.as_slice()
            && ips.is_empty()
        {
            log_debug_fmt(format_args!(
                "found replaced domain: {} -> {name}. Try to unwrap it",
                lowercase(domain)
            ));
            if depth > 0
                && let Some(response) = self.lookup(name, depth - 1)?
            {
                return Ok(Some(response));
            }
            return Ok(Some(Response::Domain((*name).clone())));
        }
        Ok(Some(Response::Ips(ips)))
    }
}
#[derive(Default)]
pub struct StaticHosts {
    table: RwLock<Table>,
}
impl StaticHosts {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_protobuf(mappings: Vec<super::config_pb::config::HostMapping>) -> Result<Self> {
        let mut rules = Vec::with_capacity(mappings.len());
        let mut responses = Vec::with_capacity(mappings.len());
        for mapping in mappings {
            let response = if let Some(code) = mapping.proxied_domain.strip_prefix('#') {
                Response::Code(
                    code.parse::<i64>()
                        .map_err(|_| Error::Config("invalid DNS host RCode".into()))?
                        as u16,
                )
            } else if !mapping.proxied_domain.is_empty() {
                Response::Domain(mapping.proxied_domain)
            } else {
                let rule = mapping
                    .domain
                    .as_ref()
                    .map(|rule| format!("{rule:?}"))
                    .unwrap_or_default();
                Response::Ips(
                    mapping
                        .ip
                        .into_iter()
                        .filter_map(|ip| {
                            let addr = crate::common::net::address::ip_address_from_bytes(&ip)
                                .and_then(|addr| addr.as_ip());
                            if addr.is_none() {
                                let bytes: Vec<String> =
                                    ip.iter().map(ToString::to_string).collect();
                                log_error_fmt(format_args!(
                                    "invalid IP address in static hosts: [{}], ignore this ip for rule: {rule}",
                                    bytes.join(" ")
                                ));
                            }
                            addr
                        })
                        .collect(),
                )
            };
            rules.push(
                mapping
                    .domain
                    .ok_or_else(|| Error::Config("missing DNS host rule".into()))?,
            );
            responses.push(response);
        }
        let matcher = DOMAIN_REG.optional(&rules)?;
        Ok(Self {
            table: RwLock::new(Table {
                rules,
                responses,
                matcher,
            }),
        })
    }
    fn add(&self, kind: i32, name: &str, ips: Vec<IpAddr>) {
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        let rule = DomainRule {
            value: Some(Value::Custom(Domain {
                r#type: kind,
                value: lowercase(name),
                attribute: vec![],
            })),
        };
        if kind == 3
            && let Some(index) = table.rules.iter().position(|r| *r == rule)
        {
            table.responses[index] = Response::Ips(ips);
            return;
        }
        table.rules.push(rule);
        match DOMAIN_REG.build_domain_matcher(&table.rules) {
            Ok(matcher) => {
                table.matcher = Some(matcher);
                table.responses.push(Response::Ips(ips));
            }
            Err(e) => {
                table.rules.pop();
                crate::common::errors::log_warning_fmt(format_args!(
                    "failed to update DNS hosts: {e}"
                ));
            }
        }
    }
    pub fn add_exact(&self, domain: &str, ips: Vec<IpAddr>) {
        self.add(3, domain, ips);
    }
    pub fn add_domain_suffix(&self, suffix: &str, ips: Vec<IpAddr>) {
        self.add(2, suffix, ips);
    }
    pub fn add_keyword(&self, keyword: &str, ips: Vec<IpAddr>) {
        self.add(0, keyword, ips);
    }
    pub(crate) fn resolve(&self, domain: &str) -> Result<Option<Response>> {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(domain, 5)
    }
    pub fn lookup(&self, domain: &str) -> Option<Vec<IpAddr>> {
        match self.resolve(domain) {
            Ok(Some(Response::Ips(ips))) => Some(ips),
            _ => None,
        }
    }
}
