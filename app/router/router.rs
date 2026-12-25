use super::balancing::Balancer;
use super::condition::Rule;
use crate::common::errors::{Error, Result};
use crate::common::net::Address;
use crate::common::protocol::SessionContext;
use crate::features::feature::{Feature, TYPE_ROUTER};
use crate::features::routing::context::RoutingContext;
use crate::features::routing::{Router as CoreRouterTrait, RouterFeature};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl DomainStrategy {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ipifnonmatch" | "ip_if_non_match" => Self::IpIfNonMatch,
            "ipondemand" | "ip_on_demand" => Self::IpOnDemand,
            _ => Self::AsIs,
        }
    }
}

pub type DomainIpResolverFn = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

#[derive(Clone)]
struct RouterState {
    rules: Vec<Rule>,
    balancers: HashMap<String, Arc<Balancer>>,
}

/// Build a balancer strategy following Go's BalancingRule.Build plus
/// InjectContext: leastping/leastload always require the observatory
/// feature, random/roundrobin only when a fallback tag is configured
/// (otherwise they never consult it). Go fails startup with unresolved
/// dependencies when the observatory is missing in those cases.
pub fn build_balancing_strategy(
    strategy: &str,
    strategy_settings: Option<&crate::core::wire::common::serial::TypedMessage>,
    fallback_tag: &str,
    observatory: Option<Arc<crate::app::observatory::Observatory>>,
) -> Result<Arc<dyn super::balancing::BalancingStrategy>> {
    let fallback = (!fallback_tag.is_empty()).then(|| fallback_tag.to_string());
    let require_observatory = |observatory: Option<Arc<crate::app::observatory::Observatory>>| {
        observatory.ok_or_else(|| {
            Error::Message(
                "app/router: observatory feature is required for this balancer strategy".into(),
            )
        })
    };
    match strategy.to_lowercase().as_str() {
        "" | "random" => {
            let observatory = if fallback.is_some() {
                Some(require_observatory(observatory)?)
            } else {
                None
            };
            Ok(Arc::new(super::balancing::RandomStrategy::with_fallback(
                fallback,
                observatory,
            )))
        }
        "roundrobin" => {
            let observatory = if fallback.is_some() {
                Some(require_observatory(observatory)?)
            } else {
                None
            };
            Ok(Arc::new(
                super::balancing::RoundRobinStrategy::with_observatory(fallback, observatory),
            ))
        }
        "leastping" => Ok(Arc::new(super::balancing::LeastPingStrategy::new(
            require_observatory(observatory)?,
            fallback,
        ))),
        "leastload" => {
            let settings = decode_leastload_settings(strategy_settings)?;
            Ok(Arc::new(
                super::strategy_leastload::LeastLoadStrategy::with_config(
                    settings,
                    fallback,
                    Some(require_observatory(observatory)?),
                ),
            ))
        }
        _ => Err(Error::Message(
            "app/router: unrecognized balancer type".into(),
        )),
    }
}

fn decode_leastload_settings(
    strategy_settings: Option<&crate::core::wire::common::serial::TypedMessage>,
) -> Result<super::strategy_leastload::StrategyLeastLoadConfig> {
    use prost::Message;
    let Some(settings) = strategy_settings else {
        // Go GetInstance on a nil TypedMessage yields an error; the JSON
        // config path always supplies settings (possibly empty).
        return Err(Error::Message(
            "app/router: not a StrategyLeastLoadConfig".into(),
        ));
    };
    if settings.r#type != "xray.app.router.StrategyLeastLoadConfig" {
        return Err(Error::Message(
            "app/router: not a StrategyLeastLoadConfig".into(),
        ));
    }
    let decoded = super::config_pb::StrategyLeastLoadConfig::decode(settings.value.as_slice())
        .map_err(|e| Error::Message(format!("app/router: {e}")))?;
    Ok(super::strategy_leastload::StrategyLeastLoadConfig {
        costs: decoded
            .costs
            .into_iter()
            .map(|cost| super::weight::StrategyWeight {
                pattern: cost.r#match,
                value: cost.value as f64,
                is_regexp: cost.regexp,
            })
            .collect(),
        baselines_ns: decoded.baselines,
        expected: decoded.expected,
        max_rtt_ns: decoded.max_rtt,
        tolerance: decoded.tolerance,
    })
}

#[derive(Clone)]
pub struct Router {
    domain_strategy: Arc<RwLock<DomainStrategy>>,
    state: Arc<RwLock<Arc<RouterState>>>,
    mutation: Arc<Mutex<()>>,
    pub default_tag: Option<String>,
    script: Option<Arc<super::script::ScriptEngine>>,
    ip_resolver: Option<DomainIpResolverFn>,
    outbound_selector:
        Arc<RwLock<Option<std::sync::Weak<dyn crate::features::outbound::HandlerSelector>>>>,
    observatory: Arc<RwLock<Option<Arc<crate::app::observatory::Observatory>>>>,
}

impl Router {
    pub fn new(rules: Vec<Rule>, default_tag: Option<String>) -> Self {
        Self {
            domain_strategy: Arc::new(RwLock::new(DomainStrategy::AsIs)),
            state: Arc::new(RwLock::new(Arc::new(RouterState {
                rules,
                balancers: HashMap::new(),
            }))),
            mutation: Arc::new(Mutex::new(())),
            default_tag,
            script: None,
            ip_resolver: None,
            outbound_selector: Arc::new(RwLock::new(None)),
            observatory: Arc::new(RwLock::new(None)),
        }
    }
    pub fn with_balancers(
        rules: Vec<Rule>,
        balancers: HashMap<String, Arc<Balancer>>,
        default_tag: Option<String>,
    ) -> Self {
        Self {
            domain_strategy: Arc::new(RwLock::new(DomainStrategy::AsIs)),
            state: Arc::new(RwLock::new(Arc::new(RouterState { rules, balancers }))),
            mutation: Arc::new(Mutex::new(())),
            default_tag,
            script: None,
            ip_resolver: None,
            outbound_selector: Arc::new(RwLock::new(None)),
            observatory: Arc::new(RwLock::new(None)),
        }
    }
    pub fn set_observatory(&self, observatory: Arc<crate::app::observatory::Observatory>) {
        *self.observatory.write().unwrap() = Some(observatory);
    }
    pub fn observatory(&self) -> Option<Arc<crate::app::observatory::Observatory>> {
        self.observatory.read().unwrap().clone()
    }
    pub fn attach_outbound_selector(
        &self,
        selector: std::sync::Weak<dyn crate::features::outbound::HandlerSelector>,
    ) {
        let _mutation = self.mutation.lock().unwrap();
        *self.outbound_selector.write().unwrap() = Some(selector.clone());
        for balancer in self.snapshot().balancers.values() {
            balancer.attach_selector(selector.clone());
        }
    }
    fn balancer(&self, tag: &str) -> Result<Arc<Balancer>> {
        self.snapshot()
            .balancers
            .get(tag)
            .cloned()
            .ok_or_else(|| Error::Message("app/router: cannot find tag".into()))
    }
    pub fn set_override_target(&self, tag: &str, target: &str) -> Result<()> {
        self.balancer(tag)?.set_override(target);
        Ok(())
    }
    pub fn get_override_target(&self, tag: &str) -> Result<String> {
        Ok(self.balancer(tag)?.get_override())
    }
    pub fn get_principle_target(&self, tag: &str) -> Result<Vec<String>> {
        self.balancer(tag)?.principle_target()
    }
    pub fn set_domain_strategy(&self, strategy: DomainStrategy) {
        *self.domain_strategy.write().unwrap() = strategy;
    }
    pub fn domain_strategy(&self) -> DomainStrategy {
        *self.domain_strategy.read().unwrap()
    }
    pub fn set_ip_resolver(&mut self, resolver: DomainIpResolverFn) {
        self.ip_resolver = Some(resolver);
    }
    pub fn add_balancer(&mut self, tag: impl Into<String>, balancer: Arc<Balancer>) {
        let _mutation = self.mutation.lock().unwrap();
        if let Some(selector) = self.outbound_selector.read().unwrap().clone() {
            balancer.attach_selector(selector);
        }
        let mut state = self.state.write().unwrap();
        Arc::make_mut(&mut state)
            .balancers
            .insert(tag.into(), balancer);
    }
    pub fn add_rule(&mut self, rule: Rule, append: bool) {
        let _mutation = self.mutation.lock().unwrap();
        let mut state = self.state.write().unwrap();
        let rules = &mut Arc::make_mut(&mut state).rules;
        if append {
            rules.push(rule);
        } else {
            rules.insert(0, rule);
        }
    }
    pub fn remove_rule(&self, rule_tag: &str) -> Result<()> {
        if rule_tag.is_empty() {
            return Err(Error::Other("empty tag name!".into()));
        }
        let _mutation = self.mutation.lock().unwrap();
        let mut state = self.state.write().unwrap();
        Arc::make_mut(&mut state)
            .rules
            .retain(|rule| rule.rule_tag != rule_tag);
        Ok(())
    }
    pub fn reload_rules(&self, config: super::config_pb::Config, append: bool) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap();
        let mut next = if append {
            self.snapshot().as_ref().clone()
        } else {
            RouterState {
                rules: Vec::new(),
                balancers: HashMap::new(),
            }
        };
        for item in config.balancing_rule {
            if next.balancers.contains_key(&item.tag) {
                return Err(Error::Message("app/router: duplicate balancer tag".into()));
            }
            let strategy = build_balancing_strategy(
                &item.strategy,
                item.strategy_settings.as_ref(),
                &item.fallback_tag,
                self.observatory(),
            )?;
            let selector = self
                .outbound_selector
                .read()
                .unwrap()
                .clone()
                .ok_or_else(|| {
                    Error::Unsupported("dynamic balancer needs live outbound selector".into())
                })?;
            let balancer = Arc::new(Balancer::new(
                item.tag.clone(),
                item.outbound_selector,
                strategy,
                Some(item.fallback_tag),
            ));
            balancer.attach_selector(selector);
            next.balancers.insert(item.tag, balancer);
        }
        let mut tags: std::collections::HashSet<_> =
            next.rules.iter().map(|r| r.rule_tag.clone()).collect();
        for item in config.rule {
            let condition = super::config::CompiledCondition::build(&item)?;
            if !item.rule_tag.is_empty() && !tags.insert(item.rule_tag.clone()) {
                return Err(Error::Config(format!(
                    "duplicate ruleTag {}",
                    item.rule_tag
                )));
            }
            let mut rule = Rule::new("");
            match item.target_tag {
                Some(super::config_pb::routing_rule::TargetTag::Tag(tag)) => rule.tag = tag,
                Some(super::config_pb::routing_rule::TargetTag::BalancingTag(tag))
                    if !tag.is_empty() =>
                {
                    if !next.balancers.contains_key(&tag) {
                        return Err(Error::Config(format!("balancer {tag} not found")));
                    }
                    rule.balancer_tag = Some(tag);
                }
                _ => {}
            }
            rule.rule_tag = item.rule_tag;
            rule.compiled = Some(condition);
            next.rules.push(rule);
        }
        // Compilation may read geodata from disk. Readers continue using the
        // previous snapshot until the complete batch is ready to publish.
        *self.state.write().unwrap() = Arc::new(next);
        Ok(())
    }
    fn snapshot(&self) -> Arc<RouterState> {
        self.state.read().unwrap().clone()
    }
    pub fn list_rule(&self) -> Vec<Rule> {
        self.snapshot().rules.clone()
    }
    pub fn r#type(&self) -> &'static str {
        TYPE_ROUTER
    }
    /// Compile a routing Lua script, mirroring Go's Router.Init script
    /// preparation. The pool starts in `start()`, as in Go's Router.Start.
    pub fn set_script(
        &mut self,
        path: &str,
        dns: Option<Arc<crate::app::dns::DnsClient>>,
    ) -> Result<()> {
        let state = self.state.clone();
        let balancers: super::lua::BalancerLookup = Arc::new(move |tag: &str| {
            let snapshot = state.read().unwrap().clone();
            snapshot.balancers.get(tag).map(|balancer| balancer.pick())
        });
        self.script = Some(Arc::new(super::script::ScriptEngine::new(
            path, dns, balancers,
        )?));
        Ok(())
    }
    pub fn has_script(&self) -> bool {
        self.script.is_some()
    }
    pub fn start(&self) -> Result<()> {
        if let Some(script) = &self.script {
            script.start()?;
        }
        Ok(())
    }
    pub fn close(&self) -> Result<()> {
        if let Some(script) = &self.script {
            script.close();
        }
        Ok(())
    }
    fn session_domain(session: &SessionContext) -> Option<&str> {
        session
            .route_target
            .as_ref()
            .and_then(|d| match &d.address {
                Address::Domain(s) => Some(s.as_str()),
                _ => None,
            })
            .or(session.sniffed_domain.as_deref())
            .or(match &session.destination.address {
                Address::Domain(s) => Some(s.as_str()),
                _ => None,
            })
            .or_else(|| {
                session
                    .original_destination
                    .as_ref()
                    .and_then(|d| match &d.address {
                        Address::Domain(s) => Some(s.as_str()),
                        _ => None,
                    })
            })
    }
    fn resolve_domain_ips(&self, domain: &str, port: u16) -> Vec<IpAddr> {
        if let Some(ref f) = self.ip_resolver {
            let ips = f(domain);
            if !ips.is_empty() {
                return ips;
            }
        }
        (domain, port)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect())
            .unwrap_or_default()
    }
    fn resolve_rule_target(state: &RouterState, rule: &Rule) -> Option<String> {
        if let Some(tag) = &rule.balancer_tag {
            return state
                .balancers
                .get(tag)
                .and_then(|balancer| balancer.pick());
        }
        // A canonical rule with an empty target is still a successful match.
        // The dispatcher must try that tag (and fail if absent), rather than
        // continuing to a later rule or using the default outbound.
        (rule.compiled.is_some() || !rule.tag.is_empty()).then(|| rule.tag.clone())
    }
}

impl Feature for Router {
    fn feature_type(&self) -> &'static str {
        TYPE_ROUTER
    }
}

impl RouterFeature for Router {
    fn pick_outbound(&self, session: &SessionContext) -> Option<String> {
        self.pick_outbound_detailed(session).map(|(tag, _)| tag)
    }

    fn pick_outbound_detailed(&self, session: &SessionContext) -> Option<(String, Option<String>)> {
        if let Some(script) = &self.script {
            let snapshot = super::lua::RouteSnapshot::from_context(
                &crate::features::routing::SessionRouteContext::new(session),
            );
            return match script.pick_route_blocking(snapshot) {
                Ok((tag, rule)) => Some((tag, (!rule.is_empty()).then_some(rule))),
                // No clue falls through to the default handler, as in Go's
                // dispatcher. Any other script error is terminal: an empty
                // tag fails handler lookup instead of silently using the
                // default outbound.
                Err(err) if err.to_string().contains(crate::common::common::ERR_NO_CLUE) => None,
                Err(_) => Some((String::new(), None)),
            };
        }
        let state = self.snapshot();
        let mut cached_ips: Option<Vec<IpAddr>> = None;
        let mut cached_proc = None;
        for rule in &state.rules {
            let extra_ips: &[IpAddr] = if !session.skip_dns_resolve
                && self.domain_strategy() == DomainStrategy::IpOnDemand
                && (!rule.ip_matchers.is_empty()
                    || rule.compiled.as_ref().is_some_and(|c| c.needs_target_ip()))
            {
                if cached_ips.is_none() {
                    cached_ips = Some(
                        Self::session_domain(session)
                            .map(|d| self.resolve_domain_ips(d, session.destination.port))
                            .unwrap_or_default(),
                    );
                }
                cached_ips.as_deref().unwrap_or(&[])
            } else {
                &[]
            };
            if rule.matches_with_cache(session, extra_ips, &mut cached_proc) {
                return Self::resolve_rule_target(&state, rule).map(|tag| {
                    (
                        tag,
                        (!rule.rule_tag.is_empty()).then(|| rule.rule_tag.clone()),
                    )
                });
            }
        }
        if self.domain_strategy() == DomainStrategy::IpIfNonMatch
            && !session.skip_dns_resolve
            && let Some(domain) = Self::session_domain(session)
        {
            let ips = self.resolve_domain_ips(domain, session.destination.port);
            if !ips.is_empty() {
                for rule in &state.rules {
                    if rule.matches_with_cache(session, &ips, &mut cached_proc) {
                        return Self::resolve_rule_target(&state, rule).map(|tag| {
                            (
                                tag,
                                (!rule.rule_tag.is_empty()).then(|| rule.rule_tag.clone()),
                            )
                        });
                    }
                }
            }
        }
        self.default_tag.clone().map(|tag| (tag, None))
    }
}

impl Router {
    pub(crate) fn pick_route_with_context<'a>(
        &'a self,
        original: &'a dyn RoutingContext,
    ) -> Result<(String, RoutedContext<'a>)> {
        if let Some(script) = &self.script {
            // The script receives the original context: no implicit DNS
            // resolution, matching Go's script pickRoute.
            let snapshot = super::lua::RouteSnapshot::from_context(original);
            let (tag, _rule_tag) = script.pick_route_blocking(snapshot)?;
            let routed = RoutedContext {
                original,
                router: self,
                resolve: std::sync::atomic::AtomicBool::new(false),
                resolved: Arc::new(std::sync::OnceLock::new()),
            };
            return Ok((tag, routed));
        }
        let routed = RoutedContext {
            original,
            router: self,
            resolve: std::sync::atomic::AtomicBool::new(
                self.domain_strategy() == DomainStrategy::IpOnDemand
                    && !original.get_skip_dns_resolve(),
            ),
            resolved: Arc::new(std::sync::OnceLock::new()),
        };
        let ctx: &dyn RoutingContext = &routed;
        let state = self.snapshot();
        let in_tag = ctx.get_inbound_tag();
        let target_port = ctx.get_target_port();
        let target_domain = ctx.get_target_domain();
        let net = ctx.get_network();
        let proto = ctx.get_protocol();
        let user = ctx.get_user();
        let src_ips = ctx.get_source_ips();
        let src_port = ctx.get_source_port();
        let src_addr = (!src_ips.is_empty() && src_port > 0)
            .then(|| std::net::SocketAddr::new(src_ips[0], src_port));
        let is_tcp = net == crate::common::net::Network::Tcp;
        // Per-evaluation caches: target IPs (may resolve DNS) and
        // process lookup are computed at most once across rules.
        let target_ips_cache: std::cell::RefCell<Option<Vec<IpAddr>>> =
            std::cell::RefCell::new(None);
        let proc_cache: std::cell::RefCell<
            Option<Option<crate::common::net::find_process::ProcessInfo>>,
        > = std::cell::RefCell::new(None);
        let eval_pass = |ips: &[IpAddr]| -> Option<Result<String>> {
            for rule in &state.rules {
                if let Some(condition) = &rule.compiled {
                    if condition.matches(ctx, ips) {
                        return Some(Self::resolve_rule_target(&state, rule).ok_or_else(|| {
                            Error::Message(
                                "app/router: balancing strategy returns empty tag".into(),
                            )
                        }));
                    }
                    continue;
                }
                if !rule.matches_local_os() {
                    continue;
                }
                if !rule.process.is_empty() {
                    let mut cache = proc_cache.borrow_mut();
                    let info = cache.get_or_insert_with(|| {
                        src_addr.and_then(|src| {
                            crate::common::net::ProcessFinder::find_process_by_socket(src, is_tcp)
                                .unwrap_or_default()
                        })
                    });
                    if !rule.matches_process_info(info.as_ref()) {
                        continue;
                    }
                }
                if !rule.inbound_tags.is_empty() && !rule.inbound_tags.iter().any(|t| t == in_tag) {
                    continue;
                }
                if rule.network.is_some_and(|r_net| r_net != net) {
                    continue;
                }
                if (!rule.ports.is_empty() || !rule.port_ranges.is_empty())
                    && !rule.ports.contains(&target_port)
                    && !rule
                        .port_ranges
                        .iter()
                        .any(|&(s, e)| (s..=e).contains(&target_port))
                {
                    continue;
                }
                if (!rule.source_ports.is_empty() || !rule.source_port_ranges.is_empty())
                    && !rule.source_ports.contains(&src_port)
                    && !rule
                        .source_port_ranges
                        .iter()
                        .any(|&(s, e)| (s..=e).contains(&src_port))
                {
                    continue;
                }
                if !rule.source_ip_matchers.is_empty()
                    && !src_ips
                        .iter()
                        .any(|ip| rule.source_ip_matchers.iter().any(|m| m.matches(ip)))
                {
                    continue;
                }
                if !rule.protocols.is_empty() && !proto.is_some_and(|p| rule.matches_protocol(p)) {
                    continue;
                }
                if !rule.user_emails.is_empty() && !user.is_some_and(|u| rule.matches_user(u)) {
                    continue;
                }
                if !rule.domain_matchers.is_empty()
                    && !target_domain
                        .is_some_and(|d| rule.domain_matchers.iter().any(|m| m.matches(d)))
                {
                    continue;
                }
                if !rule.ip_matchers.is_empty() {
                    let mut cache = target_ips_cache.borrow_mut();
                    let target_ips = cache.get_or_insert_with(|| ctx.get_target_ips());
                    if !target_ips.iter().any(|ip| rule.matches_destination_ip(ip)) {
                        continue;
                    }
                }
                if rule.balancer_tag.is_some() {
                    return Some(Self::resolve_rule_target(&state, rule).ok_or_else(|| {
                        Error::Message("app/router: balancing strategy returns empty tag".into())
                    }));
                }
                if !rule.tag.is_empty() {
                    return Some(Ok(rule.tag.clone()));
                }
            }
            None
        };
        if let Some(picked) = eval_pass(&[]) {
            return picked.map(|tag| (tag, routed));
        }
        if !ctx.get_skip_dns_resolve()
            && self.domain_strategy() == DomainStrategy::IpIfNonMatch
            && target_domain.is_some_and(|domain| !domain.is_empty())
        {
            routed
                .resolve
                .store(true, std::sync::atomic::Ordering::Relaxed);
            // Resolution state changed: cached target IPs are stale.
            *target_ips_cache.borrow_mut() = None;
            if let Some(picked) = eval_pass(&[]) {
                return picked.map(|tag| (tag, routed));
            }
        }
        self.default_tag
            .clone()
            .map(|tag| (tag, routed))
            .ok_or_else(|| {
                Error::Message("common: not enough information for making a decision".into())
            })
    }
}

impl Router {
    /// Pick a route with its rule tag. Script routing runs on a blocking
    /// thread; rule routing keeps the synchronous evaluation.
    #[cfg(test)]
    pub(crate) async fn pick_route_tagged(
        &self,
        ctx: &dyn RoutingContext,
    ) -> Result<(String, String)> {
        if let Some(script) = &self.script {
            let snapshot = super::lua::RouteSnapshot::from_context(ctx);
            return script.pick_route_async(snapshot).await;
        }
        let (tag, _routed) = self.pick_route_with_context(ctx)?;
        Ok((tag, String::new()))
    }
}

#[async_trait]
impl CoreRouterTrait for Router {
    async fn pick_route(&self, ctx: &dyn RoutingContext) -> Result<String> {
        if let Some(script) = &self.script {
            let snapshot = super::lua::RouteSnapshot::from_context(ctx);
            return script.pick_route_async(snapshot).await.map(|(tag, _)| tag);
        }
        self.pick_route_with_context(ctx).map(|(tag, _)| tag)
    }
}

impl crate::features::routing::balancer::BalancerOverrider for Router {
    fn set_override_target(&self, tag: &str, target: &str) -> Result<()> {
        Router::set_override_target(self, tag, target)
    }
    fn get_override_target(&self, tag: &str) -> Result<String> {
        Router::get_override_target(self, tag)
    }
}
impl crate::features::routing::balancer::BalancerPrincipleTarget for Router {
    fn get_principle_target(&self, tag: &str) -> Result<Vec<String>> {
        Router::get_principle_target(self, tag)
    }
}

/// DNS is evaluated lazily, only when an IP condition or response projection
/// requests target IPs. The same cache is shared by matching and projection.
pub(crate) struct RoutedContext<'a> {
    original: &'a dyn RoutingContext,
    router: &'a Router,
    resolve: std::sync::atomic::AtomicBool,
    resolved: Arc<std::sync::OnceLock<Option<Vec<IpAddr>>>>,
}
impl RoutedContext<'_> {
    /// Keep the selected route's DNS cache alive for deferred statistics
    /// projection, without borrowing the request or eagerly resolving its domain.
    pub(crate) fn target_ip_resolver(&self) -> Arc<dyn Fn() -> Option<Vec<IpAddr>> + Send + Sync> {
        let enabled = self.resolve.load(std::sync::atomic::Ordering::Relaxed);
        let domain = self
            .original
            .get_target_domain()
            .unwrap_or_default()
            .to_owned();
        let port = self.original.get_target_port();
        let router = self.router.clone();
        let cache = self.resolved.clone();
        Arc::new(move || {
            if !enabled {
                return None;
            }
            cache
                .get_or_init(|| {
                    if domain.is_empty() {
                        return None;
                    }
                    let ips = router.resolve_domain_ips(&domain, port);
                    (!ips.is_empty()).then_some(ips)
                })
                .clone()
        })
    }
    pub(crate) fn resolved_ips(&self) -> Option<Vec<IpAddr>> {
        if !self.resolve.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        self.resolved
            .get_or_init(|| {
                let domain = self
                    .original
                    .get_target_domain()
                    .filter(|domain| !domain.is_empty())?;
                let ips = self
                    .router
                    .resolve_domain_ips(domain, self.original.get_target_port());
                (!ips.is_empty()).then_some(ips)
            })
            .clone()
    }
}
impl RoutingContext for RoutedContext<'_> {
    fn get_inbound_tag(&self) -> &str {
        self.original.get_inbound_tag()
    }
    fn get_source_ips(&self) -> Vec<IpAddr> {
        self.original.get_source_ips()
    }
    fn get_target_ips(&self) -> Vec<IpAddr> {
        self.resolved_ips()
            .unwrap_or_else(|| self.original.get_target_ips())
    }
    fn get_local_ips(&self) -> Vec<IpAddr> {
        self.original.get_local_ips()
    }
    fn get_source_port(&self) -> u16 {
        self.original.get_source_port()
    }
    fn get_target_port(&self) -> u16 {
        self.original.get_target_port()
    }
    fn get_original_target(&self) -> Option<(std::net::IpAddr, u16)> {
        self.original.get_original_target()
    }
    fn get_local_port(&self) -> u16 {
        self.original.get_local_port()
    }
    fn get_vless_route(&self) -> u16 {
        self.original.get_vless_route()
    }
    fn get_target_domain(&self) -> Option<&str> {
        self.original.get_target_domain()
    }
    fn get_network(&self) -> crate::common::net::Network {
        self.original.get_network()
    }
    fn get_network_value(&self) -> i32 {
        self.original.get_network_value()
    }
    fn get_protocol(&self) -> Option<&str> {
        self.original.get_protocol()
    }
    fn get_user(&self) -> Option<&str> {
        self.original.get_user()
    }
    fn get_attributes(&self) -> &std::collections::HashMap<String, String> {
        self.original.get_attributes()
    }
    fn get_skip_dns_resolve(&self) -> bool {
        self.original.get_skip_dns_resolve()
    }
}
