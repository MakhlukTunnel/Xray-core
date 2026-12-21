use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct HealthPingConfig {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub destination: String,
    #[serde(default)]
    #[prost(string, tag = "2")]
    pub connectivity: String,
    #[serde(default)]
    #[prost(int64, tag = "3")]
    pub interval: i64,
    #[serde(default)]
    #[prost(int32, tag = "4")]
    pub sampling_count: i32,
    #[serde(default)]
    #[prost(int64, tag = "5")]
    pub timeout: i64,
    #[serde(default)]
    #[prost(string, tag = "6")]
    pub http_method: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[serde(default)]
    #[prost(string, repeated, tag = "2")]
    pub subject_selector: Vec<String>,
    #[serde(default)]
    #[prost(message, optional, tag = "3")]
    pub ping_config: Option<HealthPingConfig>,
}
