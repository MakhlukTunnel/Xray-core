use super::{
    cache_controller::CacheController,
    dnscommon::{IPRecord, fqdn},
    nameserver::{NameServer, QueryBatch},
};
use crate::{
    common::errors::{Error, MultiError, Result, log_debug, log_debug_inner},
    features::dns::IPOption,
};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct QueryResult {
    pub ips: Vec<IpAddr>,
    pub ttl: i32,
    pub error: Option<Error>,
}

fn record_result(record: Option<&IPRecord>) -> QueryResult {
    let Some(record) = record else {
        return QueryResult {
            error: Some(Error::DnsRecordNotFound),
            ..Default::default()
        };
    };
    let error = if record.rcode != 0 {
        Some(Error::DnsRCode(record.rcode.into()))
    } else if record.ips.is_empty() {
        Some(Error::DnsEmptyResponse)
    } else {
        None
    };
    QueryResult {
        ips: if error.is_none() {
            record.ips.clone()
        } else {
            Vec::new()
        },
        ttl: record.signed_ttl(),
        error,
    }
}

pub fn merge(
    option: IPOption,
    a: Option<&IPRecord>,
    aaaa: Option<&IPRecord>,
    mut errors: Vec<Error>,
) -> QueryResult {
    let dual = option.ipv4_enable && option.ipv6_enable;
    let mut result = QueryResult {
        ttl: 300,
        ..Default::default()
    };
    for (enabled, record) in [(option.ipv4_enable, a), (option.ipv6_enable, aaaa)] {
        if !enabled {
            continue;
        }
        let next = record_result(record);
        if !dual || matches!(next.error, Some(Error::DnsRecordNotFound)) {
            return next;
        }
        result.ttl = result.ttl.min(next.ttl);
        if !next.ips.is_empty() {
            result.ips.extend(next.ips);
        } else if let Some(error) = next.error {
            errors.push(error);
        }
    }
    if !result.ips.is_empty() {
        return result;
    }
    result.error = if errors.len() == 2 && equal_error(&errors[0], &errors[1]) {
        Some(errors.remove(0))
    } else if errors.is_empty() {
        None
    } else {
        let mut combined = MultiError::new();
        for error in errors {
            combined.add(error);
        }
        Some(Error::Multi(combined))
    };
    result
}

fn equal_error(a: &Error, b: &Error) -> bool {
    matches!(
        (a, b),
        (Error::DnsEmptyResponse, Error::DnsEmptyResponse)
            | (Error::DnsRecordNotFound, Error::DnsRecordNotFound)
    ) || matches!((a,b),(Error::DnsRCode(a),Error::DnsRCode(b)) if a==b)
}

impl QueryResult {
    fn into_result(self) -> Result<(Vec<IpAddr>, u32)> {
        if let Some(error) = self.error {
            return Err(error);
        }
        Ok((self.ips, self.ttl.max(1) as u32))
    }
}

#[derive(Default)]
struct Flights {
    active: Mutex<HashMap<String, watch::Sender<Option<Arc<QueryResult>>>>>,
    shutdown: CancellationToken,
}

pub struct CachedNameServer {
    server: Arc<dyn NameServer>,
    cache: Arc<CacheController>,
    flights: Arc<Flights>,
    ttl_override: Option<Duration>,
}

impl CachedNameServer {
    pub fn new(server: Arc<dyn NameServer>, ttl: Duration) -> Self {
        let mut wrapper = Self::with_options(server, false, false, Duration::ZERO);
        wrapper.ttl_override = Some(ttl);
        wrapper
    }
    pub fn with_options(
        server: Arc<dyn NameServer>,
        disable_cache: bool,
        serve_stale: bool,
        expired: Duration,
    ) -> Self {
        Self {
            cache: Arc::new(CacheController::new(
                server.name().into(),
                disable_cache,
                serve_stale,
                expired,
            )),
            server,
            flights: Arc::new(Flights::default()),
            ttl_override: None,
        }
    }
    fn cached(&self, domain: &str, option: IPOption) -> Option<(QueryResult, bool)> {
        if self.cache.disable_cache {
            return None;
        }
        let records = self.cache.find_records(domain)?;
        let mut result = merge(
            option,
            records.a.as_ref(),
            records.aaaa.as_ref(),
            Vec::new(),
        );
        if matches!(result.error, Some(Error::DnsRecordNotFound)) {
            return None;
        }
        if result.ttl > 0 {
            return Some((result, false));
        }
        let threshold = self.cache.expired_threshold();
        // Go stores serveExpiredTTL as a negative int32 and compares it to ttl.
        if self.cache.serve_stale && (threshold == 0 || threshold < result.ttl) {
            result.ttl = 1;
            return Some((result, true));
        }
        None
    }
    fn fetch(
        &self,
        domain: String,
        system_name: Option<String>,
        option: IPOption,
        deadline: tokio::time::Instant,
    ) -> watch::Receiver<Option<Arc<QueryResult>>> {
        let key = format!(
            "{}{}",
            domain,
            match (option.ipv4_enable, option.ipv6_enable) {
                (true, true) => "46",
                (true, false) => "4",
                (false, true) => "6",
                _ => "",
            }
        );
        let mut active = self.flights.active.lock().unwrap();
        if let Some(sender) = active.get(&key) {
            return sender.subscribe();
        }
        let (sender, receive) = watch::channel(None);
        active.insert(key.clone(), sender.clone());
        drop(active);
        let server = self.server.clone();
        let cache = self.cache.clone();
        let flights = self.flights.clone();
        let ttl_override = self.ttl_override;
        tokio::spawn(async move {
            let batch = Arc::new(QueryBatch::new(deadline));
            // Subscribe before sending, as doFetch/registerSubscribers do upstream.
            let mut events4 = cache.subscribe(&domain, 1);
            let mut events6 = cache.subscribe(&domain, 28);
            let (errors_tx, mut errors_rx) = tokio::sync::mpsc::channel(2);
            for (enabled, qtype) in [(option.ipv4_enable, 1), (option.ipv6_enable, 28)] {
                if !enabled {
                    continue;
                }
                let server = server.clone();
                let cache = cache.clone();
                let domain = domain.clone();
                let system_name = system_name.clone();
                let errors_tx = errors_tx.clone();
                let shutdown = flights.shutdown.clone();
                let batch = batch.clone();
                tokio::spawn(async move {
                    let start = std::time::Instant::now();
                    let result = tokio::select! {
                        _=shutdown.cancelled()=>return,
                        result=tokio::time::timeout_at(deadline,server.query_batch_record(system_name.as_deref().unwrap_or(&domain),qtype,&batch))=>result.unwrap_or(Err(Error::Timeout)),
                    };
                    match result {
                        Ok(mut record) => {
                            if let Some(ttl) = ttl_override {
                                record.expire = tokio::time::Instant::now() + ttl;
                            }
                            cache.update_record_timed(&domain, qtype, record, start);
                        }
                        Err(error) => {
                            let _ = errors_tx.send(error).await;
                        }
                    }
                });
            }
            let operation = async {
                async fn on_event(
                    enabled: bool,
                    events: &mut crate::common::signal::pubsub::Subscriber<IPRecord>,
                    errors: &mut tokio::sync::mpsc::Receiver<Error>,
                ) -> Result<Option<IPRecord>> {
                    if !enabled {
                        return Ok(None);
                    }
                    tokio::select! {
                        Some(error)=errors.recv()=>Err(error),
                        record=events.recv()=>{events.close()?;record.map(Some)},
                    }
                }
                let a = on_event(option.ipv4_enable, &mut events4, &mut errors_rx).await;
                let aaaa = on_event(option.ipv6_enable, &mut events6, &mut errors_rx).await;
                let mut errors = Vec::new();
                let mut take = |result: Result<Option<IPRecord>>| match result {
                    Ok(record) => record,
                    Err(error) => {
                        errors.push(error);
                        None
                    }
                };
                let a = take(a);
                let aaaa = take(aaaa);
                merge(option, a.as_ref(), aaaa.as_ref(), errors)
            };
            let result = tokio::select! {
                biased;
                _=flights.shutdown.cancelled()=>QueryResult{error:Some(Error::Closed),..Default::default()},
                // Go doFetch merges a missing family when the leader expires.
                result = tokio::time::timeout_at(deadline, operation) => result.unwrap_or_else(|_| QueryResult {
                    error: Some(Error::DnsRecordNotFound), ..Default::default()
                }),
            };
            sender.send_replace(Some(Arc::new(result)));
            flights.active.lock().unwrap().remove(&key);
        });
        receive
    }
}

#[async_trait]
impl NameServer for CachedNameServer {
    fn uses_system_resolver(&self) -> bool {
        self.server.uses_system_resolver()
    }
    fn name(&self) -> &str {
        self.server.name()
    }
    fn is_disable_cache(&self) -> bool {
        self.cache.disable_cache
    }
    fn routes_via_proxy(&self) -> bool {
        self.server.routes_via_proxy()
    }
    fn shutdown(&self) {
        self.flights.shutdown.cancel();
        self.server.shutdown();
    }
    fn cached_ips(&self, domain: &str, ipv4: bool, ipv6: bool) -> Option<Vec<IpAddr>> {
        let (result, stale) = self.cached(
            &fqdn(domain),
            IPOption {
                ipv4_enable: ipv4,
                ipv6_enable: ipv6,
                fake_enable: false,
            },
        )?;
        (!stale && result.error.is_none()).then_some(result.ips)
    }
    async fn query_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.query_ip_with_opt(domain, true, false)
            .await
            .map(|(ips, _)| ips)
    }
    async fn query_ip_with_opt(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        self.query_ip_until(
            domain,
            ipv4,
            ipv6,
            tokio::time::Instant::now() + Duration::from_secs(8),
        )
        .await
    }
    async fn query_ip_until(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        deadline: tokio::time::Instant,
    ) -> Result<(Vec<IpAddr>, u32)> {
        if self.flights.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        // Cache and wire DNS keys are absolute. An explicitly wrapped OS
        // resolver must still receive the original search name (e.g. localhost).
        let system_name = self
            .server
            .uses_system_resolver()
            .then(|| domain.to_owned());
        let domain = fqdn(domain);
        let option = IPOption {
            ipv4_enable: ipv4,
            ipv6_enable: ipv6,
            fake_enable: false,
        };
        if self.cache.disable_cache {
            log_debug(format!(
                "DNS cache is disabled. Querying IP for {domain} at {}",
                self.cache.name
            ));
        }
        if let Some((result, stale)) = self.cached(&domain, option) {
            let ips: Vec<String> = result.ips.iter().map(ToString::to_string).collect();
            let message = format!(
                "{} cache {} {domain} -> [{}]",
                self.cache.name,
                if stale { "OPTIMISTE" } else { "HIT" },
                ips.join(" ")
            );
            match &result.error {
                Some(error) => log_debug_inner(error, message),
                None => log_debug(message),
            }
            if stale {
                // Upstream pull() detaches from the lookup and gets eight seconds.
                self.fetch(
                    domain,
                    system_name,
                    option,
                    tokio::time::Instant::now() + Duration::from_secs(8),
                );
            }
            return result.into_result();
        }
        let mut receive = self.fetch(domain, system_name, option, deadline);
        loop {
            if let Some(result) = receive.borrow_and_update().clone() {
                return (*result).clone().into_result();
            }
            // singleflight.Group.Do waits for the original fetch, even when
            // a later caller supplies a shorter deadline.
            receive.changed().await.map_err(|_| Error::Closed)?;
        }
    }
}

impl Drop for CachedNameServer {
    fn drop(&mut self) {
        self.flights.shutdown.cancel();
    }
}
