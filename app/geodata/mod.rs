#[path = "config.pb.rs"]
pub mod config_pb;
pub(crate) mod download;
pub(crate) mod geodata;

pub use config_pb::{Asset, Config};
pub use geodata::Instance;

#[cfg(test)]
mod download_test;
