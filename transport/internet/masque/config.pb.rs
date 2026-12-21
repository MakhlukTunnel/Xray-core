// Mirrors transport/internet/masque/config.proto (prost tags follow
// the .proto; the xmux field is splithttp.XmuxConfig, mirrored here
// with its own prost tags from splithttp/config.proto).
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct RangeConfig {
    #[prost(int32, tag = "1")]
    #[serde(default)]
    pub from: i32,
    #[prost(int32, tag = "2")]
    #[serde(default)]
    pub to: i32,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct XmuxConfig {
    #[prost(message, optional, tag = "1")]
    #[serde(default)]
    pub max_concurrency: Option<RangeConfig>,
    #[prost(message, optional, tag = "2")]
    #[serde(default)]
    pub max_connections: Option<RangeConfig>,
    #[prost(message, optional, tag = "3")]
    #[serde(default)]
    pub c_max_reuse_times: Option<RangeConfig>,
    #[prost(message, optional, tag = "4")]
    #[serde(default)]
    pub h_max_request_times: Option<RangeConfig>,
    #[prost(message, optional, tag = "5")]
    #[serde(default)]
    pub h_max_reusable_secs: Option<RangeConfig>,
    #[prost(int64, tag = "6")]
    #[serde(default)]
    pub h_keep_alive_period: i64,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Warp {
    #[prost(bytes = "vec", tag = "1")]
    #[serde(default)]
    pub private_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    #[serde(default)]
    pub public_key: Vec<u8>,
    #[prost(string, repeated, tag = "3")]
    #[serde(default)]
    pub address: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub host: String,
    #[prost(string, tag = "2")]
    #[serde(default)]
    pub path: String,
    #[prost(map = "string, string", tag = "3")]
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[prost(message, optional, tag = "4")]
    #[serde(default)]
    pub warp: Option<Warp>,
    #[prost(message, optional, tag = "5")]
    #[serde(default)]
    pub xmux: Option<XmuxConfig>,
}
