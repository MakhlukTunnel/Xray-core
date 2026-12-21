// Mirrors app/observatory/config.proto (prost tags follow the .proto).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct HealthPingMeasurementResult {
    #[prost(int64, tag = "1")]
    #[serde(default)]
    pub all: i64,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub fail: i64,
    #[prost(int64, tag = "3")]
    #[serde(default)]
    pub deviation: i64,
    #[prost(int64, tag = "4")]
    #[serde(default)]
    pub average: i64,
    #[prost(int64, tag = "5")]
    #[serde(default)]
    pub max: i64,
    #[prost(int64, tag = "6")]
    #[serde(default)]
    pub min: i64,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct OutboundStatus {
    #[prost(bool, tag = "1")]
    #[serde(default)]
    pub alive: bool,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub delay: i64,
    #[prost(string, tag = "3")]
    #[serde(default)]
    pub last_error_reason: String,
    #[prost(string, tag = "4")]
    #[serde(default)]
    pub outbound_tag: String,
    #[prost(int64, tag = "5")]
    #[serde(default)]
    pub last_seen_time: i64,
    #[prost(int64, tag = "6")]
    #[serde(default)]
    pub last_try_time: i64,
    #[prost(message, optional, tag = "7")]
    #[serde(default)]
    pub health_ping: Option<HealthPingMeasurementResult>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct ObservationResult {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub status: Vec<OutboundStatus>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct ProbeResult {
    #[prost(bool, tag = "1")]
    #[serde(default)]
    pub alive: bool,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub delay: i64,
    #[prost(string, tag = "3")]
    #[serde(default)]
    pub last_error_reason: String,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Intensity {
    #[prost(uint32, tag = "1")]
    #[serde(default)]
    pub probe_interval: u32,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(string, repeated, tag = "2")]
    #[serde(default)]
    pub subject_selector: Vec<String>,
    #[prost(string, tag = "3")]
    #[serde(default)]
    pub probe_url: String,
    #[prost(int64, tag = "4")]
    #[serde(default)]
    pub probe_interval: i64,
    #[prost(bool, tag = "5")]
    #[serde(default)]
    pub enable_concurrency: bool,
}
