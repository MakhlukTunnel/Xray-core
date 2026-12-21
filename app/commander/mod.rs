#[cfg(not(feature = "client-only"))]
pub mod commander;
#[cfg(all(test, not(feature = "client-only")))]
mod commander_pipe_test;
#[cfg(all(test, not(feature = "client-only")))]
mod commander_services_test;
#[cfg(all(test, not(feature = "client-only")))]
pub mod commander_test;
#[path = "config.pb.rs"]
pub mod config_pb;
#[cfg(not(feature = "client-only"))]
pub mod grpc;
#[cfg(not(feature = "client-only"))]
pub mod outbound;
#[cfg(not(feature = "client-only"))]
pub mod reflection;
#[cfg(not(feature = "client-only"))]
pub mod service;

#[cfg(not(feature = "client-only"))]
pub use commander::*;
pub use config_pb::{Config as CommanderConfig, ReflectionConfig};
#[cfg(not(feature = "client-only"))]
pub use outbound::CommanderOutbound;
