pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod inbound;

pub use config::InboundConfig;
pub use inbound::{Fallback, Handler, Handler as Server, VlessInboundServer};
