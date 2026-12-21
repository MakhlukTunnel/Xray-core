pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;

pub use config::{Account, MemoryAccount, MemoryUser, Validator};
