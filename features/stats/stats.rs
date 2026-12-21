use crate::common::errors::{Error, Result};
use crate::features::feature::{Feature, TYPE_STATS_MANAGER};
use std::collections::HashMap;
use std::sync::Arc;

pub use crate::app::stats::counter::Counter;
pub use crate::app::stats::online_map::OnlineMap as DefaultOnlineMap;
pub use crate::app::stats::stats::StatsManager as DefaultStatsManager;

pub trait OnlineMap: Send + Sync {
    fn count(&self) -> usize;
    fn add_ip(&self, ip: &str);
    fn remove_ip(&self, ip: &str);
    /// Runs under the map lock, matching the primary callback contract.
    fn for_each(&self, visitor: &mut dyn FnMut(&str, i64) -> bool);
    fn list(&self) -> Vec<String> {
        let mut ips = Vec::new();
        self.for_each(&mut |ip, _| {
            ips.push(ip.to_owned());
            true
        });
        ips
    }
    fn ip_time_map(&self) -> HashMap<String, i64> {
        let mut times = HashMap::new();
        self.for_each(&mut |ip, time| {
            times.insert(ip.to_owned(), time);
            true
        });
        times
    }
}

/// The primary channel accepts arbitrary values, including routing.Route.
pub type StatsValue = Arc<dyn std::any::Any + Send + Sync>;
pub type StatsSubscription = crate::app::stats::channel::Subscription<StatsValue>;

#[async_trait::async_trait]
pub trait Channel: Send + Sync {
    fn start(&self) -> crate::common::errors::Result<()>;
    fn close(&self);
    fn is_running(&self) -> bool;
    fn subscribe(&self) -> crate::common::errors::Result<StatsSubscription>;
    fn subscribe_runnable(&self) -> crate::common::errors::Result<StatsSubscription>;
    fn unsubscribe(&self, subscriber: &StatsSubscription);
    async fn publish_with_cancel(
        &self,
        value: StatsValue,
        cancel: tokio_util::sync::CancellationToken,
    );
    /// Legacy integer caller convenience; canonical publication uses context.
    fn publish(&self, value: i64);
    fn subscriber_count(&self) -> usize;
}

pub trait StatsManagerTrait: Feature {
    fn register_counter(&self, name: &str) -> Result<Arc<Counter>>;
    fn get_or_register_counter(&self, name: &str) -> Result<Arc<Counter>>;
    fn unregister_counter(&self, name: &str) -> Result<()>;
    fn get_counter(&self, name: &str) -> Option<Arc<Counter>>;
    fn visit_counters(&self, visitor: &mut dyn FnMut(&str, &Arc<Counter>) -> bool);
    fn register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>>;
    fn get_or_register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>>;
    fn unregister_online_map(&self, name: &str) -> Result<()>;
    fn get_online_map(&self, name: &str) -> Option<Arc<dyn OnlineMap>>;
    fn visit_online_maps(&self, visitor: &mut dyn FnMut(&str, &Arc<dyn OnlineMap>) -> bool);
    fn register_channel(&self, name: &str) -> Result<Arc<dyn Channel>>;
    fn get_or_register_channel(&self, name: &str) -> Result<Arc<dyn Channel>>;
    fn unregister_channel(&self, name: &str) -> Result<()>;
    fn get_channel(&self, name: &str) -> Option<Arc<dyn Channel>>;
    fn get_all_online_users(&self) -> Vec<String>;
}

pub type StatsManager = DefaultStatsManager;

#[derive(Default, Clone, Debug)]
pub struct NoopStatsManager;

impl NoopStatsManager {
    pub fn new() -> Self {
        Self
    }
    pub fn register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        StatsManagerTrait::register_counter(self, name)
    }
    pub fn get_counter(&self, name: &str) -> Option<Arc<Counter>> {
        StatsManagerTrait::get_counter(self, name)
    }
    pub fn all_counters(&self) -> Vec<(String, Arc<Counter>)> {
        Vec::new()
    }
    pub fn register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        StatsManagerTrait::register_online_map(self, name)
    }
    pub fn get_online_map(&self, name: &str) -> Option<Arc<dyn OnlineMap>> {
        StatsManagerTrait::get_online_map(self, name)
    }
    pub fn get_all_online_users(&self) -> Vec<String> {
        Vec::new()
    }
}

impl Feature for NoopStatsManager {
    fn feature_type(&self) -> &'static str {
        TYPE_STATS_MANAGER
    }
}

impl StatsManagerTrait for NoopStatsManager {
    fn register_counter(&self, _name: &str) -> Result<Arc<Counter>> {
        Err(not_implemented())
    }
    fn get_or_register_counter(&self, name: &str) -> Result<Arc<Counter>> {
        self.register_counter(name)
    }
    fn unregister_counter(&self, _name: &str) -> Result<()> {
        Ok(())
    }
    fn get_counter(&self, _name: &str) -> Option<Arc<Counter>> {
        None
    }
    fn visit_counters(&self, _visitor: &mut dyn FnMut(&str, &Arc<Counter>) -> bool) {}
    fn register_online_map(&self, _name: &str) -> Result<Arc<dyn OnlineMap>> {
        Err(not_implemented())
    }
    fn get_or_register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>> {
        self.register_online_map(name)
    }
    fn unregister_online_map(&self, _name: &str) -> Result<()> {
        Ok(())
    }
    fn get_online_map(&self, _name: &str) -> Option<Arc<dyn OnlineMap>> {
        None
    }
    fn visit_online_maps(&self, _visitor: &mut dyn FnMut(&str, &Arc<dyn OnlineMap>) -> bool) {}
    fn register_channel(&self, _name: &str) -> Result<Arc<dyn Channel>> {
        Err(not_implemented())
    }
    fn get_or_register_channel(&self, name: &str) -> Result<Arc<dyn Channel>> {
        self.register_channel(name)
    }
    fn unregister_channel(&self, _name: &str) -> Result<()> {
        Ok(())
    }
    fn get_channel(&self, _name: &str) -> Option<Arc<dyn Channel>> {
        None
    }
    fn get_all_online_users(&self) -> Vec<String> {
        Vec::new()
    }
}

fn not_implemented() -> Error {
    Error::Message("features/stats: not implemented".into())
}

pub fn get_or_register_counter(mgr: &dyn StatsManagerTrait, name: &str) -> Result<Arc<Counter>> {
    mgr.get_or_register_counter(name)
}
pub fn get_or_register_online_map(
    mgr: &dyn StatsManagerTrait,
    name: &str,
) -> Result<Arc<dyn OnlineMap>> {
    mgr.get_or_register_online_map(name)
}
pub fn get_or_register_channel(
    mgr: &dyn StatsManagerTrait,
    name: &str,
) -> Result<Arc<dyn Channel>> {
    mgr.get_or_register_channel(name)
}
pub fn manager_type() -> &'static str {
    TYPE_STATS_MANAGER
}
