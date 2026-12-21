// Mirrors transport/internet/finalmask/salamander/config.proto
// (prost tags follow the .proto field numbers).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub password: String,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct GeckoConfig {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub password: String,
    /// Proto field `MinPacketSize`.
    #[prost(int32, tag = "2")]
    #[serde(default)]
    pub min_packet_size: i32,
    /// Proto field `MaxPacketSize`.
    #[prost(int32, tag = "3")]
    #[serde(default)]
    pub max_packet_size: i32,
}
