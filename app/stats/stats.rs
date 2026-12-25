use super::counter::Counter;
use std::sync::Arc;

pub const STATS_INBOUND_UPLINK: &str = "inbound>>>uplink";
pub const STATS_INBOUND_DOWNLINK: &str = "inbound>>>downlink";
pub const STATS_OUTBOUND_UPLINK: &str = "outbound>>>uplink";
pub const STATS_OUTBOUND_DOWNLINK: &str = "outbound>>>downlink";

pub fn inbound_uplink_name(tag: &str) -> String {
    format!("inbound>>>{tag}>>>traffic>>>uplink")
}

pub fn inbound_downlink_name(tag: &str) -> String {
    format!("inbound>>>{tag}>>>traffic>>>downlink")
}

pub fn outbound_uplink_name(tag: &str) -> String {
    format!("outbound>>>{tag}>>>traffic>>>uplink")
}

pub fn outbound_downlink_name(tag: &str) -> String {
    format!("outbound>>>{tag}>>>traffic>>>downlink")
}

#[derive(Default, Clone)]
pub(crate) struct TrafficCounters {
    pub uplink: Option<Arc<Counter>>,
    pub downlink: Option<Arc<Counter>>,
}

impl TrafficCounters {
    pub fn wrap_inbound(
        &self,
        stream: crate::common::net::BoxStream,
    ) -> crate::common::net::BoxStream {
        if self.uplink.is_none() && self.downlink.is_none() {
            return stream;
        }
        Box::pin(crate::transport::internet::stat::StatStream::new(
            stream,
            self.uplink.clone(),
            self.downlink.clone(),
        ))
    }
}

#[derive(Clone)]
pub(crate) struct SystemCounters {
    manager: Arc<dyn crate::features::stats::StatsManagerTrait>,
    policy: crate::features::policy::SystemStats,
}

impl SystemCounters {
    pub fn new(
        manager: Arc<dyn crate::features::stats::StatsManagerTrait>,
        policy: crate::features::policy::SystemStats,
    ) -> Self {
        Self { manager, policy }
    }
    fn counter(&self, tag: &str, enabled: bool, name: fn(&str) -> String) -> Option<Arc<Counter>> {
        if enabled && !tag.is_empty() {
            self.manager.get_or_register_counter(&name(tag)).ok()
        } else {
            None
        }
    }
    pub fn inbound(&self, tag: &str) -> TrafficCounters {
        TrafficCounters {
            uplink: self.counter(tag, self.policy.inbound_uplink, inbound_uplink_name),
            downlink: self.counter(tag, self.policy.inbound_downlink, inbound_downlink_name),
        }
    }
    pub fn outbound(&self, tag: &str) -> TrafficCounters {
        TrafficCounters {
            uplink: self.counter(tag, self.policy.outbound_uplink, outbound_uplink_name),
            downlink: self.counter(tag, self.policy.outbound_downlink, outbound_downlink_name),
        }
    }
}

pub fn user_uplink_name(email: &str) -> String {
    format!("user>>>{email}>>>traffic>>>uplink")
}

pub fn user_downlink_name(email: &str) -> String {
    format!("user>>>{email}>>>traffic>>>downlink")
}

pub fn get_or_register_counter(
    mgr: &StatsManager,
    name: &str,
) -> crate::common::errors::Result<Arc<Counter>> {
    mgr.get_or_register_counter(name)
}

use super::StatsChannel;
use crate::common::errors::{Error, Result};
use crate::features::feature::{Feature, TYPE_STATS_MANAGER};
use crate::features::stats::{Channel, OnlineMap, StatsManagerTrait, StatsValue};
use std::collections::HashMap;
use std::sync::RwLock;

pub struct StatsManager {
    state: RwLock<ManagerState>,
}
#[derive(Default)]
struct ManagerState {
    running: bool,
    counters: HashMap<String, Arc<Counter>>,
    online_maps: HashMap<String, Arc<dyn OnlineMap>>,
    channels: HashMap<String, Arc<dyn Channel>>,
}

impl StatsManager {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ManagerState::default()),
        }
    }
    pub fn register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        self.counter(name, false)
    }
    pub fn get_or_register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        self.counter(name, true)
    }
    fn counter(&self, name: &str, reuse: bool) -> Result<Arc<Counter>> {
        // Read-lock fast path: per-connection registration of an
        // existing counter must not serialize on the write lock.
        if reuse && let Some(counter) = self.state.read().unwrap().counters.get(name) {
            return Ok(counter.clone());
        }
        let mut state = self.state.write().unwrap();
        if let Some(counter) = state.counters.get(name) {
            return if reuse {
                Ok(counter.clone())
            } else {
                Err(duplicate("Counter", name))
            };
        }
        let counter = Arc::new(Counter::new());
        state.counters.insert(name.to_owned(), counter.clone());
        Ok(counter)
    }
    pub fn unregister_counter(&self, name: &str) -> Result<()> {
        self.state.write().unwrap().counters.remove(name);
        Ok(())
    }
    pub fn get_counter(&self, name: &str) -> Option<Arc<Counter>> {
        self.state.read().unwrap().counters.get(name).cloned()
    }
    /// Visitor holds the manager read lock, as in the primary.
    pub fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<Counter>) -> bool) {
        let state = self.state.read().unwrap();
        for (name, counter) in &state.counters {
            if !visitor(name, counter) {
                break;
            }
        }
    }
    pub fn register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        self.online_map(name, false)
    }
    pub fn get_or_register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        self.online_map(name, true)
    }
    fn online_map(&self, name: &str, reuse: bool) -> Result<Arc<dyn OnlineMap>> {
        if reuse && let Some(map) = self.state.read().unwrap().online_maps.get(name) {
            return Ok(map.clone());
        }
        let mut state = self.state.write().unwrap();
        if let Some(map) = state.online_maps.get(name) {
            return if reuse {
                Ok(map.clone())
            } else {
                Err(duplicate("OnlineMap", name))
            };
        }
        let map: Arc<dyn OnlineMap> = Arc::new(super::online_map::OnlineMap::new());
        state.online_maps.insert(name.to_owned(), map.clone());
        Ok(map)
    }
    pub fn unregister_online_map(&self, name: &str) -> Result<()> {
        self.state.write().unwrap().online_maps.remove(name);
        Ok(())
    }
    pub fn get_online_map(&self, name: &str) -> Option<Arc<dyn OnlineMap>> {
        self.state.read().unwrap().online_maps.get(name).cloned()
    }
    pub fn visit_online_maps(&self, visitor: &mut dyn FnMut(&str, &Arc<dyn OnlineMap>) -> bool) {
        let state = self.state.read().unwrap();
        for (name, map) in &state.online_maps {
            if !visitor(name, map) {
                break;
            }
        }
    }
    pub fn get_all_online_users(&self) -> Vec<String> {
        let state = self.state.read().unwrap();
        state
            .online_maps
            .iter()
            .filter(|(_, map)| map.count() > 0)
            .map(|(name, _)| name.clone())
            .collect()
    }
    pub fn register_channel(&self, name: &str) -> Result<Arc<dyn Channel>> {
        self.channel(name, false)
    }
    pub fn get_or_register_channel(&self, name: &str) -> Result<Arc<dyn Channel>> {
        self.channel(name, true)
    }
    fn channel(&self, name: &str, reuse: bool) -> Result<Arc<dyn Channel>> {
        let mut state = self.state.write().unwrap();
        if let Some(channel) = state.channels.get(name) {
            return if reuse {
                Ok(channel.clone())
            } else {
                Err(duplicate("Channel", name))
            };
        }
        let channel: Arc<dyn Channel> = Arc::new(StatsChannel::<StatsValue>::from_config(
            &super::ChannelConfig::new(false, 0, 64),
        ));
        // Preserve the primary's different publication order on Start failure.
        if !reuse {
            state.channels.insert(name.to_owned(), channel.clone());
        }
        if state.running {
            channel.start()?;
        }
        if reuse {
            state.channels.insert(name.to_owned(), channel.clone());
        }
        Ok(channel)
    }
    pub fn unregister_channel(&self, name: &str) -> Result<()> {
        if let Some(channel) = self.state.write().unwrap().channels.remove(name) {
            channel.close();
        }
        Ok(())
    }
    pub fn get_channel(&self, name: &str) -> Option<Arc<dyn Channel>> {
        self.state.read().unwrap().channels.get(name).cloned()
    }
    pub fn start(&self) -> Result<()> {
        let mut state = self.state.write().unwrap();
        state.running = true;
        let errors: Vec<_> = state
            .channels
            .values()
            .filter_map(|channel| channel.start().err())
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::Message(
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            ))
        }
    }
    pub fn close(&self) -> Result<()> {
        let mut state = self.state.write().unwrap();
        state.running = false;
        state.online_maps.clear();
        for (_, channel) in state.channels.drain() {
            channel.close();
        }
        Ok(())
    }
    pub fn all_counters(&self) -> Vec<(String, Arc<Counter>)> {
        let mut counters = Vec::new();
        self.visit_counters(&mut |name, counter| {
            counters.push((name.to_owned(), counter.clone()));
            true
        });
        counters
    }
    pub async fn get_all_stats(&self) -> HashMap<String, i64> {
        let mut result = HashMap::new();
        self.visit_counters(&mut |name, counter| {
            result.insert(name.to_owned(), counter.value());
            true
        });
        result
    }
}
fn duplicate(kind: &str, name: &str) -> Error {
    Error::Message(format!("app/stats: {kind} {name} already registered."))
}
impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}
impl Feature for StatsManager {
    fn feature_type(&self) -> &'static str {
        TYPE_STATS_MANAGER
    }
    fn start(&self) -> Result<()> {
        StatsManager::start(self)
    }
    fn close(&self) -> Result<()> {
        StatsManager::close(self)
    }
}
impl StatsManagerTrait for StatsManager {
    fn register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        StatsManager::register_counter(self, name)
    }
    fn get_or_register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        StatsManager::get_or_register_counter(self, name)
    }
    fn unregister_counter(&self, name: &str) -> Result<()> {
        StatsManager::unregister_counter(self, name)
    }
    fn get_counter(&self, name: &str) -> Option<Arc<Counter>> {
        StatsManager::get_counter(self, name)
    }
    fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<Counter>) -> bool) {
        StatsManager::visit_counters(self, visitor);
    }
    fn register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        StatsManager::register_online_map(self, name)
    }
    fn get_or_register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        StatsManager::get_or_register_online_map(self, name)
    }
    fn unregister_online_map(&self, name: &str) -> Result<()> {
        StatsManager::unregister_online_map(self, name)
    }
    fn get_online_map(&self, name: &str) -> Option<Arc<dyn OnlineMap>> {
        StatsManager::get_online_map(self, name)
    }
    fn visit_online_maps(&self, visitor: &mut dyn FnMut(&str, &Arc<dyn OnlineMap>) -> bool) {
        StatsManager::visit_online_maps(self, visitor);
    }
    fn register_channel(&self, name: &str) -> Result<Arc<dyn Channel>> {
        StatsManager::register_channel(self, name)
    }
    fn get_or_register_channel(&self, name: &str) -> Result<Arc<dyn Channel>> {
        StatsManager::get_or_register_channel(self, name)
    }
    fn unregister_channel(&self, name: &str) -> Result<()> {
        StatsManager::unregister_channel(self, name)
    }
    fn get_channel(&self, name: &str) -> Option<Arc<dyn Channel>> {
        StatsManager::get_channel(self, name)
    }
    fn get_all_online_users(&self) -> Vec<String> {
        StatsManager::get_all_online_users(self)
    }
}
