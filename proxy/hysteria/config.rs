//! Go `proxy/hysteria/config.go` shapes: ClientConfig carries the
//! server endpoint, ServerConfig the users. The legacy
//! `HysteriaConfig` (auth/up/down) is kept only as a serde shim
//! for old callers; runtime config comes from hysteriaSettings.

use serde::{Deserialize, Serialize};

use crate::common::net::Destination;
use crate::common::protocol::user_pb::User;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server: Option<Destination>,
}

#[derive(Debug, Clone, Default)]
pub struct ServerConfig {
    pub users: Vec<User>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteriaConfig {
    #[serde(default)]
    pub auth: String,
    #[serde(default = "default_speed")]
    pub up_mbps: u64,
    #[serde(default = "default_speed")]
    pub down_mbps: u64,
}

fn default_speed() -> u64 {
    100
}

impl HysteriaConfig {
    pub fn new(auth: impl Into<String>, up_mbps: u64, down_mbps: u64) -> Self {
        Self {
            auth: auth.into(),
            up_mbps,
            down_mbps,
        }
    }
}
