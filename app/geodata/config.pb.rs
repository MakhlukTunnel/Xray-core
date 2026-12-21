// Mirrors app/geodata/config.proto (prost tags follow the .proto).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Asset {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub url: String,
    #[prost(string, tag = "2")]
    #[serde(default)]
    pub file: String,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub cron: String,
    #[prost(string, tag = "2")]
    #[serde(default)]
    pub outbound: String,
    #[prost(message, repeated, tag = "3")]
    #[serde(default)]
    pub assets: Vec<Asset>,
}
