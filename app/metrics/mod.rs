#[path = "config.pb.rs"]
pub mod config;
#[cfg(all(test, not(feature = "client-only")))]
mod metrics_test;
#[cfg(not(feature = "client-only"))]
pub mod outbound;
#[cfg(all(test, not(feature = "client-only")))]
mod version_metrics_test;

pub use config::Config;
#[cfg(not(feature = "client-only"))]
pub use outbound::{MetricsOutbound, Outbound, OutboundListener};
#[cfg(not(feature = "client-only"))]
pub mod metrics;
#[cfg(not(feature = "client-only"))]
pub use metrics::*;
