pub mod blackhole;
#[cfg(test)]
pub mod blackhole_test;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
#[cfg(test)]
pub mod config_test;

pub use blackhole::BlackholeHandler;
pub use blackhole::*;
pub use config::{BlackholeConfig, ResponseType};
