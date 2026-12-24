#[path = "config.pb.rs"]
pub mod config_pb;
pub mod connections;
pub mod default;
pub mod dispatcher;
pub mod fakednssniffer;
pub mod sniffer;
pub mod stats;

#[cfg(test)]
pub mod stats_test;

#[cfg(test)]
pub mod dispatcher_test;

pub use config_pb::{Config as DispatcherConfig, SessionConfig};
pub use connections::{
    ConnectionGuard, ConnectionInfo, ConnectionRegistry, ConnectionSnapshot, OutboundAccounting,
    OutboundAccountingSnapshot,
};
pub use default::DefaultDispatcher;
pub use dispatcher::DispatcherBuilder;
pub use fakednssniffer::FakeDnsSniffer;
pub use sniffer::{SniffResult, Sniffer};
pub use stats::SizeStatCounter;
#[cfg(test)]
mod sniffer_cache_test;
