pub mod balancing;
pub mod balancing_override;
#[cfg(not(feature = "client-only"))]
pub mod command;
pub mod condition;
pub mod condition_geoip;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod geo;
pub mod geosite_compact;
pub(crate) mod lua;
pub mod router;
pub(crate) mod script;
pub mod strategy_leastload;
pub mod strategy_leastping;
pub mod strategy_random;
pub mod webhook;
pub mod weight;

#[cfg(test)]
pub mod condition_geoip_test;
#[cfg(test)]
pub mod condition_serialize_test;
#[cfg(test)]
pub mod condition_test;
#[cfg(test)]
pub mod router_test;
#[cfg(test)]
pub mod strategy_leastload_test;
#[cfg(test)]
pub mod weight_test;

pub use balancing::{Balancer, BalancingStrategy, RoundRobinStrategy};
pub use balancing_override::BalancingOverride;
pub use condition::{DomainMatcher, IpMatcher, Rule};
pub use condition_geoip::{Cidr, GeoIpMatcher, HeuristicGeoIpMatcher};
pub use config::RouterConfig;
pub use geo::{GeoDatabase, GeoIpGroup, GeoSiteGroup};
pub use geosite_compact::GeoSiteCompactList;
pub use router::{Router, build_balancing_strategy};
pub use strategy_leastload::LeastLoadStrategy;
pub use strategy_leastping::LeastPingStrategy;
pub use strategy_random::RandomStrategy;
pub use webhook::{WebhookConfig, WebhookEvent, WebhookNotifier, parse_url, resolve_socket_path};
pub use weight::{StrategyWeight, WeightManager};
#[cfg(test)]
mod geo_test;
#[cfg(all(test, not(feature = "client-only")))]
mod log_geosite_compact_test;
#[cfg(test)]
mod lua_benchmark_test;
#[cfg(test)]
mod lua_test;
#[cfg(all(test, not(feature = "client-only")))]
mod router_balancer_policy_test;
#[cfg(test)]
mod scen_router_test;
#[cfg(test)]
mod script_test;
#[cfg(test)]
mod weight_webhook_worker_test;
