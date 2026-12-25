use crate::app::dns::config::QueryStrategy;
use crate::app::dns::fakedns::FakeDnsHolder;
use crate::app::dns::hosts::{Response, StaticHosts};
use crate::app::dns::nameserver::NameServer;
use crate::app::dns::nameserver_doh::{DohNameServer, DohRoutingCtx};
use crate::app::dns::nameserver_fakedns::FakeDnsNameServer;
use crate::app::dns::nameserver_local::LocalNameServer;
use crate::app::dns::nameserver_quic::QuicNameServer;
use crate::app::dns::nameserver_tcp::TcpNameServer;
use crate::app::dns::nameserver_udp::UdpNameServer;
use crate::common::errors::{
    Error, Result, error_is, log_debug_fmt, log_error_fmt, log_info_fmt, log_info_inner,
    log_warning_fmt,
};
use crate::common::geodata::{
    domain_registry::{DOMAIN_REG, DynamicDomainMatcher},
    ip_registry::{DynamicIpMatcher, IP_REG},
    rule_parser::{parse_domain_rules, parse_ip_rules},
    strmatcher::lowercase,
};
use crate::core::wire::common::geodata::{DomainRule, IpRule};
use crate::features::dns::client::{DnsClient as DnsClientTrait, IPOption};
use crate::features::feature::{Feature, TYPE_DNS_CLIENT};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Default)]
pub struct DnsServerConfig {
    pub address: String,
    pub id: String,
    pub policy_id: u32,
    pub timeout_ms: u64,
    pub domains: Vec<String>,
    pub expect_ips: Vec<String>,
    pub unexpected_ips: Vec<String>,
    pub act_prior: bool,
    pub act_unprior: bool,
    pub final_query: bool,
    pub skip_fallback: bool,
    pub query_strategy: Option<QueryStrategy>,
    pub tag: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub disable_cache: Option<bool>,
    pub serve_stale: Option<bool>,
    pub serve_expired_ttl: Option<u32>,
}

pub(crate) struct ServerEntry {
    pub(super) id: String,
    policy_id: u32,
    timeout: std::time::Duration,
    pub(super) ns: Arc<dyn NameServer>,
    domain_rules: Vec<DomainRule>,
    expected_ips: Option<Arc<DynamicIpMatcher>>,
    unexpected_ips: Option<Arc<DynamicIpMatcher>>,
    act_prior: bool,
    act_unprior: bool,
    final_query: bool,
    skip_fallback: bool,
    pub(super) query_strategy: Option<QueryStrategy>,
    is_fakedns: bool,
}

pub struct DnsClient {
    script: Option<super::script::ScriptEngine>,
    hosts: Arc<StaticHosts>,
    servers: Vec<DnsServerConfig>,
    entries: Vec<Arc<ServerEntry>>,
    enable_parallel_query: bool,
    domain_matcher: Option<Arc<DynamicDomainMatcher>>,
    matcher_clients: Vec<usize>,
    nameservers: Vec<Arc<dyn NameServer>>,
    query_strategy: QueryStrategy,
    disable_cache: bool,
    serve_stale: bool,
    serve_expired_ttl: u32,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    fakedns_holder: Option<Arc<FakeDnsHolder>>,
    routing_ctx: Arc<OnceLock<DohRoutingCtx>>,
    tag: String,
}

impl Default for DnsClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsClient {
    pub fn new() -> Self {
        Self {
            hosts: Arc::new(StaticHosts::new()),
            script: None,
            servers: Vec::new(),
            entries: Vec::new(),
            enable_parallel_query: false,
            domain_matcher: None,
            matcher_clients: Vec::new(),
            nameservers: Vec::new(),
            query_strategy: QueryStrategy::UseIP,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            disable_fallback: false,
            disable_fallback_if_match: false,
            fakedns_holder: None,
            routing_ctx: Arc::new(OnceLock::new()),
            tag: format!("xray.system.{}", crate::common::uuid::Uuid::new_v4()),
        }
    }
    pub fn from_protobuf(cfg: super::config_pb::Config) -> Result<Self> {
        use crate::{
            common::net::address::ip_address_from_bytes,
            core::wire::common::net::{Network, ip_or_domain::Address},
        };
        let parse_ip = |bytes: &[u8]| ip_address_from_bytes(bytes).and_then(|addr| addr.as_ip());
        let default_ip = parse_ip(&cfg.client_ip);
        if !cfg.client_ip.is_empty() && default_ip.is_none() {
            return Err(Error::Config("unexpected DNS client IP length".into()));
        }
        let mut client = Self::new();
        client.query_strategy = super::config_pb::QueryStrategy::try_from(cfg.query_strategy)
            .map_err(|_| Error::Config("unexpected DNS query strategy".into()))?
            .into();
        client.set_hosts(StaticHosts::from_protobuf(cfg.static_hosts)?);
        client.set_tag(&cfg.tag);
        client.disable_cache = cfg.disable_cache;
        client.serve_stale = cfg.serve_stale;
        client.serve_expired_ttl = cfg.serve_expired_ttl;
        client.disable_fallback = cfg.disable_fallback;
        client.disable_fallback_if_match = cfg.disable_fallback_if_match;
        client.enable_parallel_query = cfg.enable_parallel_query;
        let mut ids = Vec::new();
        for ns in cfg.name_server {
            ids.push(ns.id.clone());
            let strategy = ns.query_strategy().into();
            let endpoint = ns
                .address
                .ok_or_else(|| Error::Config("missing DNS endpoint".into()))?;
            let network = endpoint.network();
            let address = match endpoint.address.and_then(|v| v.address) {
                Some(Address::Ip(ip)) => {
                    if !matches!(network, Network::Udp | Network::Unknown) {
                        return Err(Error::Config("unexpected classic DNS network".into()));
                    }
                    let ip = parse_ip(&ip)
                        .ok_or_else(|| Error::Config("invalid DNS server IP".into()))?;
                    if endpoint.port == 0 {
                        ip.to_string()
                    } else {
                        SocketAddr::new(ip, endpoint.port as u16).to_string()
                    }
                }
                Some(Address::Domain(domain)) => domain,
                None => return Err(Error::Config("missing DNS server address".into())),
            };
            let server = DnsServerConfig {
                address,
                id: ns.id.clone(),
                policy_id: ns.policy_id,
                timeout_ms: ns.timeout_ms,
                act_prior: ns.act_prior,
                act_unprior: ns.act_unprior,
                final_query: ns.final_query,
                skip_fallback: ns.skip_fallback,
                query_strategy: Some(strategy),
                tag: Some(ns.tag),
                client_ip: parse_ip(&ns.client_ip).or(default_ip),
                disable_cache: ns.disable_cache,
                serve_stale: ns.serve_stale,
                serve_expired_ttl: ns.serve_expired_ttl,
                ..Default::default()
            };
            client.append_compiled(server, ns.domain, &ns.expected_ip, &ns.unexpected_ip)?;
        }
        client.rebuild_domains()?;
        client.validate_query_strategies()?;
        if !cfg.script.is_empty() {
            if ids.is_empty() {
                client.add_nameserver(Arc::new(LocalNameServer::new()))?;
                ids.push("localhost".into());
            }
            if ids.len() != client.entries.len() {
                return Err(Error::Config("invalid DNS script server address".into()));
            }
            client.script = Some(super::script::ScriptEngine::new(&cfg.script, ids)?);
        }
        Ok(client)
    }
    pub fn attach_dispatcher(
        &self,
        dispatcher: &Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.routing_ctx
            .set(DohRoutingCtx {
                dispatcher: Arc::downgrade(dispatcher),
            })
            .map_err(|_| Error::Config("DNS dispatcher already initialized".into()))
    }
    /// Mirrors DNS.MayUseSystemResolver. A rule can select localhost even
    /// when an independent server is the default for other domains.
    pub fn may_use_system_resolver(&self) -> bool {
        self.nameservers.is_empty() || self.nameservers.iter().any(|ns| ns.uses_system_resolver())
    }
    pub(crate) async fn start_scripts(self: &Arc<Self>) -> Result<()> {
        if self.script.is_none() {
            return Ok(());
        }
        let dns = self.clone();
        tokio::task::spawn_blocking(move || dns.start())
            .await
            .map_err(|e| Error::Other(e.to_string()))?
    }
    pub fn shutdown(&self) {
        if let Some(script) = &self.script {
            script.close();
        }
        for nameserver in &self.nameservers {
            nameserver.shutdown();
        }
    }
    pub fn set_tag(&mut self, tag: &str) {
        if !tag.is_empty() {
            self.tag = tag.to_owned();
        }
    }
    pub fn with_hosts(hosts_map: HashMap<String, Vec<IpAddr>>) -> Self {
        let client = Self::new();
        for (domain, ips) in hosts_map {
            client.hosts.add_exact(&domain, ips);
        }
        client
    }
    pub fn set_query_strategy(&mut self, strategy: QueryStrategy) {
        self.query_strategy = strategy;
    }
    pub fn set_disable_cache(&mut self, disable: bool) {
        self.disable_cache = disable;
    }
    pub fn set_serve_stale(&mut self, serve: bool) {
        self.serve_stale = serve;
    }
    pub fn set_serve_expired_ttl(&mut self, seconds: u32) {
        self.serve_expired_ttl = seconds;
    }
    fn cached_server(
        &self,
        server: Arc<dyn NameServer>,
        disable: bool,
        stale: bool,
        expired: u32,
    ) -> Arc<dyn NameServer> {
        if server.is_disable_cache() {
            return server;
        }
        Arc::new(super::nameserver_cached::CachedNameServer::with_options(
            server,
            disable,
            stale,
            std::time::Duration::from_secs(expired.into()),
        ))
    }
    pub fn set_enable_parallel_query(&mut self, enable: bool) {
        self.enable_parallel_query = enable;
    }
    pub fn set_disable_fallback(&mut self, disable: bool) {
        self.disable_fallback = disable;
    }
    pub fn set_disable_fallback_if_match(&mut self, disable: bool) {
        self.disable_fallback_if_match = disable;
    }
    pub fn set_fakedns_holder(&mut self, holder: Arc<FakeDnsHolder>) {
        self.fakedns_holder = Some(holder);
    }
    pub fn query_strategy(&self) -> QueryStrategy {
        self.query_strategy
    }
    pub(crate) fn validate_query_strategies(&self) -> Result<()> {
        for (index, entry) in self.entries.iter().enumerate() {
            let server = entry.query_strategy.unwrap_or_default();
            if matches!(
                (self.query_strategy, server),
                (QueryStrategy::UseIPv4, QueryStrategy::UseIPv6)
                    | (QueryStrategy::UseIPv6, QueryStrategy::UseIPv4)
            ) {
                return Err(Error::Config(format!(
                    "no QueryStrategy available for dns.servers[{index}]"
                )));
            }
        }
        Ok(())
    }
    pub(crate) fn set_hosts(&mut self, hosts: StaticHosts) {
        self.hosts = Arc::new(hosts);
    }
    pub fn add_host(&self, domain: &str, ips: Vec<IpAddr>) {
        if let Some(d) = domain.strip_prefix("domain:") {
            self.hosts.add_domain_suffix(d, ips);
        } else if let Some(d) = domain.strip_prefix("full:") {
            self.hosts.add_exact(d, ips);
        } else if let Some(k) = domain.strip_prefix("keyword:") {
            self.hosts.add_keyword(k, ips);
        } else {
            self.hosts.add_exact(domain, ips);
        }
    }
    fn rebuild_domains(&mut self) -> Result<()> {
        let mut rules = Vec::new();
        let mut clients = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            rules.extend_from_slice(&entry.domain_rules);
            clients.resize(rules.len(), index);
        }
        self.domain_matcher = DOMAIN_REG.optional(&rules)?;
        self.matcher_clients = clients;
        Ok(())
    }
    pub fn add_nameserver(&mut self, ns: Arc<dyn NameServer>) -> Result<()> {
        let ns = self.cached_server(
            ns,
            self.disable_cache,
            self.serve_stale,
            self.serve_expired_ttl,
        );
        self.entries.push(Arc::new(ServerEntry {
            id: if ns.name() == "localhost" {
                "localhost".into()
            } else {
                String::new()
            },
            policy_id: 0,
            timeout: std::time::Duration::from_secs(4),
            ns: ns.clone(),
            domain_rules: if ns.name() == "localhost" {
                super::config::local_rules()
            } else {
                vec![]
            },
            expected_ips: None,
            unexpected_ips: None,
            act_prior: false,
            act_unprior: false,
            final_query: false,
            skip_fallback: false,
            query_strategy: None,
            is_fakedns: false,
        }));
        if let Err(error) = self.rebuild_domains() {
            self.entries.pop();
            return Err(error);
        }
        self.nameservers.push(ns);
        Ok(())
    }
    fn ip_filter(rules: &[IpRule]) -> Result<Option<Arc<DynamicIpMatcher>>> {
        if rules.is_empty() {
            return Ok(None);
        }
        IP_REG.build_ip_matcher(rules).map(Some)
    }
    pub fn add_server(&mut self, server: DnsServerConfig) -> Result<()> {
        self.add_servers([server])
    }
    pub(crate) fn add_servers(
        &mut self,
        servers: impl IntoIterator<Item = DnsServerConfig>,
    ) -> Result<()> {
        let before = (
            self.servers.len(),
            self.entries.len(),
            self.nameservers.len(),
            self.fakedns_holder.clone(),
        );
        let result = servers
            .into_iter()
            .try_for_each(|s| self.append_server(s))
            .and_then(|_| self.rebuild_domains());
        if result.is_err() {
            self.servers.truncate(before.0);
            self.entries.truncate(before.1);
            self.nameservers.truncate(before.2);
            self.fakedns_holder = before.3;
        }
        result
    }
    fn append_server(&mut self, server: DnsServerConfig) -> Result<()> {
        let domains = parse_domain_rules(&server.domains, None)?;
        let expected = parse_ip_rules(&server.expect_ips, None)?;
        let unexpected = parse_ip_rules(&server.unexpected_ips, None)?;
        self.append_compiled(server, domains, &expected, &unexpected)
    }
    fn append_compiled(
        &mut self,
        mut server: DnsServerConfig,
        domains: Vec<DomainRule>,
        expected: &[IpRule],
        unexpected: &[IpRule],
    ) -> Result<()> {
        let mut domain_rules = if matches!(
            server.address.trim().to_ascii_lowercase().as_str(),
            "local" | "localhost"
        ) {
            super::config::local_rules()
        } else {
            Vec::new()
        };
        domain_rules.extend(domains);
        let expected_ips = Self::ip_filter(expected)?;
        let unexpected_ips = Self::ip_filter(unexpected)?;
        if server.tag.as_ref().is_none_or(String::is_empty) {
            server.tag = Some(self.tag.clone());
        }
        let addr = server.address.trim();
        let mut is_fakedns = false;
        let parse_sa = |s: &str| {
            s.parse::<SocketAddr>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        };
        let ns: Option<Arc<dyn NameServer>> = if addr.eq_ignore_ascii_case("fakedns") {
            is_fakedns = true;
            let holder = self.fakedns_holder.get_or_insert_with(|| {
                Arc::new(FakeDnsHolder::new("198.18.0.0/15").expect("valid default FakeDNS CIDR"))
            });
            Some(Arc::new(FakeDnsNameServer::new(holder.clone())))
        } else if let Some(doh) = DohNameServer::from_address(
            addr,
            server.tag.clone(),
            self.routing_ctx.clone(),
            server.client_ip,
        )? {
            Some(Arc::new(doh))
        } else if addr.eq_ignore_ascii_case("local") || addr.eq_ignore_ascii_case("localhost") {
            Some(Arc::new(LocalNameServer::new()))
        } else if let Some(server) = QuicNameServer::from_address(addr, server.client_ip)? {
            Some(server)
        } else if let Some(s) = addr.strip_prefix("tcp+local://") {
            parse_sa(s)
                .map(|sa| Arc::new(TcpNameServer::new_local_with_ecs(sa, server.client_ip)) as _)
        } else if let Some(s) = addr.strip_prefix("tcp://") {
            parse_sa(s).map(|sa| {
                Arc::new(TcpNameServer::new_routed(
                    sa,
                    server.tag.clone(),
                    self.routing_ctx.clone(),
                    server.client_ip,
                )) as _
            })
        } else if let Some(s) = addr.strip_prefix("udp+local://") {
            parse_sa(s)
                .map(|sa| Arc::new(UdpNameServer::new_local_with_ecs(sa, server.client_ip)) as _)
        } else {
            parse_sa(addr.strip_prefix("udp://").unwrap_or(addr)).map(|sa| {
                Arc::new(UdpNameServer::new_routed(
                    sa,
                    server.tag.clone(),
                    self.routing_ctx.clone(),
                    server.client_ip,
                )) as _
            })
        };
        if let Some(ns) = ns {
            if let Some(client_ip) = server.client_ip {
                log_info_fmt(format_args!(
                    "DNS: client {} uses clientIP {client_ip}",
                    server.address.trim()
                ));
            }
            let ns = self.cached_server(
                ns,
                server.disable_cache.unwrap_or(self.disable_cache),
                server.serve_stale.unwrap_or(self.serve_stale),
                server.serve_expired_ttl.unwrap_or(self.serve_expired_ttl),
            );
            self.entries.push(Arc::new(ServerEntry {
                id: server.id.clone(),
                policy_id: server.policy_id,
                timeout: std::time::Duration::from_millis(if server.timeout_ms == 0 {
                    4000
                } else {
                    server.timeout_ms
                }),
                ns: ns.clone(),
                domain_rules,
                expected_ips,
                unexpected_ips,
                act_prior: server.act_prior,
                act_unprior: server.act_unprior,
                final_query: server.final_query,
                skip_fallback: server.skip_fallback,
                query_strategy: server.query_strategy,
                is_fakedns,
            }));
            self.nameservers.push(ns);
        }
        self.servers.push(server);
        Ok(())
    }
    pub(super) fn resolve_ip_flags(strategy: QueryStrategy, option: &IPOption) -> (bool, bool) {
        match strategy {
            QueryStrategy::UseIPv4 => (option.ipv4_enable, false),
            QueryStrategy::UseIPv6 => (false, option.ipv6_enable),
            QueryStrategy::UseSys => {
                let (v4, v6) = crate::common::utils::probe_routes::check_routes();
                (option.ipv4_enable && v4, option.ipv6_enable && v6)
            }
            QueryStrategy::UseIP => (option.ipv4_enable, option.ipv6_enable),
        }
    }
    fn filter_ips_with_strategy(
        strategy: QueryStrategy,
        ips: &[IpAddr],
        option: &IPOption,
    ) -> Vec<IpAddr> {
        let (v4, v6) = Self::resolve_ip_flags(strategy, option);
        ips.iter()
            .copied()
            .filter(|ip| if ip.is_ipv4() { v4 } else { v6 })
            .collect()
    }
    fn filter_ips(&self, ips: &[IpAddr], option: &IPOption) -> Vec<IpAddr> {
        Self::filter_ips_with_strategy(self.query_strategy, ips, option)
    }
    fn matched_clients(&self, domain: &str) -> Vec<usize> {
        self.matched_clients_from_hits(self.domain_hits(domain))
    }
    fn domain_hits(&self, domain: &str) -> Vec<u32> {
        let Some(matcher) = &self.domain_matcher else {
            return Vec::new();
        };
        let mut hits = matcher.matches(&lowercase(domain));
        hits.sort_unstable();
        hits
    }
    fn matched_clients_from_hits(&self, hits: Vec<u32>) -> Vec<usize> {
        let mut clients: Vec<_> = hits
            .into_iter()
            .map(|hit| self.matcher_clients[hit as usize])
            .collect();
        clients.dedup();
        clients
    }
    fn sorted_entries(&self, domain: &str, log_decision: bool) -> Vec<&Arc<ServerEntry>> {
        let mut domain_rules: Vec<String> = Vec::new();
        let mut client_names: Vec<String> = Vec::new();
        // Matcher runs once; hits feed both the decision log and
        // the client selection.
        let hits = self.domain_hits(domain);
        if log_decision && self.domain_matcher.is_some() {
            let rules: Vec<&DomainRule> = self
                .entries
                .iter()
                .flat_map(|entry| entry.domain_rules.iter())
                .collect();
            for &hit in &hits {
                if let (Some(rule), Some(&index)) = (
                    rules.get(hit as usize),
                    self.matcher_clients.get(hit as usize),
                ) {
                    domain_rules.push(format!("{rule:?}(DNS idx:{index})"));
                }
            }
        }
        let mut entries = Vec::new();
        let mut used = vec![false; self.entries.len()];
        for index in self.matched_clients_from_hits(hits) {
            let entry = &self.entries[index];
            used[index] = true;
            entries.push(entry);
            if log_decision {
                client_names.push(entry.ns.name().to_owned());
            }
            if entry.final_query {
                if log_decision {
                    log_sort_decision(domain, &domain_rules, &client_names);
                }
                return entries;
            }
        }
        let has_match = !entries.is_empty();
        if !(self.disable_fallback || self.disable_fallback_if_match && has_match) {
            for (index, entry) in self.entries.iter().enumerate() {
                if used[index] || entry.skip_fallback {
                    continue;
                }
                entries.push(entry);
                if log_decision {
                    client_names.push(entry.ns.name().to_owned());
                }
                if entry.final_query {
                    if log_decision {
                        log_sort_decision(domain, &domain_rules, &client_names);
                    }
                    return entries;
                }
            }
        }
        if log_decision {
            log_sort_decision(domain, &domain_rules, &client_names);
        }
        if entries.is_empty() {
            if let Some(first) = self.entries.first() {
                entries.push(first);
                if log_decision {
                    client_names.push(first.ns.name().to_owned());
                    log_warning_fmt(format_args!(
                        "domain {domain} will use the first DNS: {}",
                        go_slice(&client_names)
                    ));
                }
            } else if log_decision {
                log_error_fmt(format_args!(
                    "no DNS clients available for domain {domain} and no default clients configured"
                ));
            }
        }
        entries
    }
    fn entry_flags(&self, entry: &ServerEntry, option: &IPOption) -> (bool, bool) {
        let (ipv4_enable, ipv6_enable) = Self::resolve_ip_flags(self.query_strategy, option);
        Self::resolve_ip_flags(
            entry.query_strategy.unwrap_or(QueryStrategy::UseIP),
            &IPOption {
                ipv4_enable,
                ipv6_enable,
                fake_enable: option.fake_enable,
            },
        )
    }
    fn filter_entry_ips(
        entry: &ServerEntry,
        domain: &str,
        mut ips: Vec<IpAddr>,
        log: bool,
    ) -> Result<Vec<IpAddr>> {
        // Apply both hard filters before either preference (nameserver.go QueryIP).
        for prefer in [false, true] {
            if let Some(m) = &entry.expected_ips
                && entry.act_prior == prefer
            {
                let (matched, _) = m.filter_ips(&ips)?;
                if !prefer || !matched.is_empty() {
                    ips = matched;
                    if log {
                        log_debug_fmt(format_args!(
                            "domain {domain} {} {} matched at server {}",
                            if prefer { "priorIPs" } else { "expectedIPs" },
                            go_slice(&ips),
                            entry.ns.name()
                        ));
                    }
                }
            }
            if let Some(m) = &entry.unexpected_ips
                && entry.act_unprior == prefer
            {
                let (_, unmatched) = m.filter_ips(&ips)?;
                if !prefer || !unmatched.is_empty() {
                    ips = unmatched;
                    if log {
                        log_debug_fmt(format_args!(
                            "domain {domain} {} {} matched at server {}",
                            if prefer {
                                "unpriorIPs"
                            } else {
                                "unexpectedIPs"
                            },
                            go_slice(&ips),
                            entry.ns.name()
                        ));
                    }
                }
            }
        }
        Ok(ips)
    }
    async fn query_entry(
        &self,
        entry: &ServerEntry,
        clean: &str,
        option: &IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        Self::query_server(entry, clean, self.entry_flags(entry, option)).await
    }
    pub(super) async fn query_server(
        entry: &ServerEntry,
        clean: &str,
        (v4, v6): (bool, bool),
    ) -> Result<(Vec<IpAddr>, u32)> {
        if !v4 && !v6 {
            return Err(Error::DnsEmptyResponse);
        }
        let deadline = tokio::time::Instant::now() + entry.timeout;
        let (ips, ttl) = entry.ns.query_ip_until(clean, v4, v6, deadline).await?;
        let filtered = ips
            .into_iter()
            .filter(|ip| if ip.is_ipv4() { v4 } else { v6 })
            .collect();
        let filtered = Self::filter_entry_ips(entry, clean, filtered, true)?;
        if filtered.is_empty() {
            return Err(Error::DnsEmptyResponse);
        }
        Ok((filtered, if entry.is_fakedns { 1 } else { ttl }))
    }
    fn get_cached(&self, clean: &str, option: &IPOption) -> Option<Vec<IpAddr>> {
        self.sorted_entries(clean, false)
            .into_iter()
            .find_map(|entry| {
                if entry.is_fakedns && !option.fake_enable {
                    return None;
                }
                let (v4, v6) = self.entry_flags(entry, option);
                if !v4 && !v6 {
                    return None;
                }
                let ips = entry.ns.cached_ips(clean, v4, v6)?;
                let ips = Self::filter_entry_ips(entry, clean, ips, false).ok()?;
                (!ips.is_empty()).then_some(ips)
            })
    }
    pub fn lookup_cached_or_hosts(&self, domain: &str) -> Vec<IpAddr> {
        let (clean, opt) = (domain.trim_end_matches('.'), IPOption::default());
        for ips in [self.hosts.lookup(clean), self.get_cached(clean, &opt)]
            .into_iter()
            .flatten()
        {
            let filtered = self.filter_ips(&ips, &opt);
            if !filtered.is_empty() {
                return filtered;
            }
        }
        Vec::new()
    }
    pub fn lookup_hosts_or_cache_ipv6(&self, domain: &str) -> Vec<IpAddr> {
        let (clean, opt) = (
            domain.trim_end_matches('.'),
            IPOption {
                ipv4_enable: false,
                ipv6_enable: true,
                fake_enable: false,
            },
        );
        for ips in [self.hosts.lookup(clean), self.get_cached(clean, &opt)]
            .into_iter()
            .flatten()
        {
            let filtered = self.filter_ips(&ips, &opt);
            if !filtered.is_empty() {
                return filtered;
            }
        }
        Vec::new()
    }
    pub async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.lookup_ip_with_option(domain, IPOption::default())
            .await
            .map(|(ips, _)| ips)
    }
    pub async fn lookup_for_dialer(&self, domain: &str) -> Result<Vec<IpAddr>> {
        if self.script.is_some() {
            return self.lookup_ip(domain).await;
        }
        let (clean, option) = (domain.trim_end_matches('.'), IPOption::default());
        for ips in [self.hosts.lookup(clean), self.get_cached(clean, &option)]
            .into_iter()
            .flatten()
        {
            let filtered = self.filter_ips(&ips, &option);
            if !filtered.is_empty() {
                return Ok(filtered);
            }
        }
        let mut tried = vec![false; self.entries.len()];
        for idx in self.matched_clients(clean) {
            let entry = &self.entries[idx];
            if !entry.is_fakedns && !entry.ns.routes_via_proxy() {
                tried[idx] = true;
                if let Ok((ips, _)) = self.query_entry(entry, clean, &option).await {
                    return Ok(ips);
                }
            }
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            if !tried[idx]
                && !entry.is_fakedns
                && !entry.ns.routes_via_proxy()
                && let Ok((ips, _)) = self.query_entry(entry, clean, &option).await
            {
                return Ok(ips);
            }
        }
        Err(Error::NotFound(format!(
            "No direct/local IP found for dialer domain: {}",
            domain
        )))
    }
    async fn parallel_query(
        &self,
        clean: &str,
        option: IPOption,
        clients: Vec<&Arc<ServerEntry>>,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let count = clients.len();
        if count == 0 {
            return Err(Error::DnsEmptyResponse);
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(count);
        let domain: Arc<str> = clean.into();
        // All selected servers start immediately. A slower group may still
        // populate its cache after an earlier group has returned a winner.
        for (index, entry) in clients.iter().copied().enumerate() {
            if entry.is_fakedns && !option.fake_enable {
                log_debug_fmt(format_args!(
                    "skip DNS resolution for domain {clean} at server {}",
                    entry.ns.name()
                ));
                let _ = tx.try_send((index, Err(Error::DnsEmptyResponse)));
                continue;
            }
            let flags = self.entry_flags(entry, &option);
            let entry = Arc::clone(entry);
            let tx = tx.clone();
            let domain = domain.clone();
            tokio::spawn(async move {
                let result = Self::query_server(&entry, &domain, flags).await;
                let _ = tx.send((index, result)).await;
            });
        }
        drop(tx);
        let mut results: Vec<_> = (0..count).map(|_| None).collect();
        let mut errors = Vec::new();
        let mut start = 0;
        for group in clients.chunk_by(|a, b| a.policy_id == b.policy_id) {
            // Only adjacent equivalent policies race. Results already waiting
            // when this group becomes eligible are checked in server order.
            let end = start + group.len();
            loop {
                let current = &mut results[start..end];
                if let Some(winner) = current.iter_mut().find(|r| matches!(r, Some(Ok(_)))) {
                    return winner.take().unwrap();
                }
                if current.iter().all(Option::is_some) {
                    for (offset, result) in current.iter_mut().enumerate() {
                        let error = result.take().unwrap().unwrap_err();
                        log_info_inner(
                            &error,
                            format!(
                                "failed to lookup ip for domain {clean} at server {} in parallel query mode",
                                clients[start + offset].ns.name()
                            ),
                        );
                        errors.push(error);
                    }
                    break;
                }
                let Some((index, result)) = rx.recv().await else {
                    return Err(Error::DnsEmptyResponse);
                };
                results[index] = Some(result);
            }
            start = end;
        }
        Err(merge_query_errors(clean, errors))
    }
    pub async fn lookup_ip_with_option(
        &self,
        domain: &str,
        option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let clean = domain.strip_suffix('.').unwrap_or(domain);
        if clean.is_empty() {
            return Err(Error::DnsEmptyDomain);
        }
        let (ipv4_enable, ipv6_enable) = Self::resolve_ip_flags(self.query_strategy, &option);
        let option = IPOption {
            ipv4_enable,
            ipv6_enable,
            fake_enable: option.fake_enable,
        };
        if !ipv4_enable && !ipv6_enable {
            return Err(Error::DnsEmptyResponse);
        }
        let replacement;
        let clean = match self.hosts.resolve(clean) {
            Ok(Some(Response::Ips(ips))) => {
                let filtered = self.filter_ips(&ips, &option);
                return if filtered.is_empty() {
                    Err(Error::DnsEmptyResponse)
                } else {
                    log_info_fmt(format_args!(
                        "returning {} IP(s) for domain {clean} -> {}",
                        filtered.len(),
                        go_slice(&filtered)
                    ));
                    Ok((filtered, 10))
                };
            }
            Ok(Some(Response::Domain(name))) => {
                log_info_fmt(format_args!("domain replaced: {clean} -> {name}"));
                replacement = name;
                replacement.as_str()
            }
            Ok(Some(Response::Code(_))) => {
                unreachable!("host response codes are returned as errors")
            }
            Err(Error::DnsEmptyResponse) => return Err(Error::DnsEmptyResponse),
            Err(error) => {
                return Err(error.context(format!("app/dns: returning nil for domain {clean}")));
            }
            Ok(None) => clean,
        };
        if let Some(script) = &self.script {
            return script.query(clean, option).await;
        }
        let clients = self.sorted_entries(
            clean,
            crate::common::log::severity_enabled(crate::common::log::Severity::Debug),
        );
        if self.enable_parallel_query && !self.entries.is_empty() {
            return self.parallel_query(clean, option, clients).await;
        }
        let mut errors = Vec::new();
        for entry in clients {
            if entry.is_fakedns && !option.fake_enable {
                log_debug_fmt(format_args!(
                    "skip DNS resolution for domain {clean} at server {}",
                    entry.ns.name()
                ));
                continue;
            }
            match self.query_entry(entry, clean, &option).await {
                Ok(result) => return Ok(result),
                Err(error) => {
                    log_info_inner(
                        &error,
                        format!(
                            "failed to lookup ip for domain {clean} at server {} in serial query mode",
                            entry.ns.name()
                        ),
                    );
                    errors.push(error);
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        if self.entries.is_empty() {
            match LocalNameServer::new()
                .query_ip_with_opt(clean, ipv4_enable, ipv6_enable)
                .await
            {
                Ok(answer) => return Ok(answer),
                Err(error) => errors.push(error),
            }
        }
        Err(merge_query_errors(clean, errors))
    }
    pub fn r#type(&self) -> &'static str {
        TYPE_DNS_CLIENT
    }
    pub fn is_own_link(&self, inbound_tag: &str) -> bool {
        self.servers
            .iter()
            .any(|s| s.tag.as_deref() == Some(inbound_tag))
    }
    /// Server list exposed to Lua scripts backed by this client, mirroring
    /// Go's `luaServers` over the configured DNS clients.
    pub(crate) fn lua_servers(&self) -> (Vec<(String, Arc<ServerEntry>)>, QueryStrategy) {
        (
            self.entries
                .iter()
                .map(|entry| (entry.id.clone(), entry.clone()))
                .collect(),
            self.query_strategy,
        )
    }
}

impl Feature for DnsClient {
    fn feature_type(&self) -> &'static str {
        TYPE_DNS_CLIENT
    }
    fn start(&self) -> Result<()> {
        if let Some(script) = &self.script {
            script.start(&self.entries, self.query_strategy)?;
        }
        Ok(())
    }
    fn close(&self) -> Result<()> {
        self.shutdown();
        Ok(())
    }
}

#[async_trait]
impl DnsClientTrait for DnsClient {
    fn is_own_link(&self, inbound_tag: &str) -> bool {
        DnsClient::is_own_link(self, inbound_tag)
    }
    async fn lookup_ip_with_option(
        &self,
        domain: &str,
        option: IPOption,
    ) -> Result<(Vec<IpAddr>, u32)> {
        DnsClient::lookup_ip_with_option(self, domain, option).await
    }
}

/// Go `%+v` of a slice: `[a b c]`, no commas.
fn go_slice<T: std::fmt::Display>(items: &[T]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    format!("[{}]", items.join(" "))
}

/// Go logDecision in sortClients.
fn log_sort_decision(domain: &str, domain_rules: &[String], client_names: &[String]) {
    if !domain_rules.is_empty() {
        log_debug_fmt(format_args!(
            "domain {domain} matches following rules: {}",
            go_slice(domain_rules)
        ));
    }
    if !client_names.is_empty() {
        log_debug_fmt(format_args!(
            "domain {domain} will use DNS in order: {}",
            go_slice(client_names)
        ));
    }
}

pub(super) fn merge_query_errors(_domain: &str, errors: Vec<Error>) -> Error {
    // Go mergeQueryErrors (#7639): record-not-found is ignored, a single
    // consistent empty/RCode error survives, anything else is SERVFAIL.
    if errors.is_empty() {
        return Error::DnsEmptyResponse;
    }
    let mut result: Option<Error> = None;
    for error in errors {
        if error_is(&error, &Error::DnsRecordNotFound) {
            continue;
        }
        if !error_is(&error, &Error::DnsEmptyResponse) {
            match &error {
                Error::DnsRCode(code) if *code != 0 => {}
                _ => return Error::DnsRCode(2),
            }
        }
        if let Some(prior) = &result {
            if !error_is(&error, prior) {
                return Error::DnsRCode(2);
            }
        } else {
            result = Some(error);
        }
    }
    result.unwrap_or(Error::DnsRCode(2))
}

#[cfg(test)]
#[path = "dns_serial_test.rs"]
mod serial_test;
