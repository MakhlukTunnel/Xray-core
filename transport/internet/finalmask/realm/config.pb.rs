// Mirrors transport/internet/finalmask/realm/config.proto
// (prost tags follow the .proto field numbers).
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::prost::Enumeration, Serialize, Deserialize)]
#[repr(i32)]
pub enum Family {
    Dual = 0,
    V4 = 1,
    V6 = 2,
}

impl Family {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Dual => "Dual",
            Self::V4 => "V4",
            Self::V6 => "V6",
        }
    }
    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "Dual" => Some(Self::Dual),
            "V4" => Some(Self::V4),
            "V6" => Some(Self::V6),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct PortMapping {
    #[prost(bool, tag = "1")]
    #[serde(default)]
    pub enabled: bool,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub timeout: i64,
    #[prost(int64, tag = "3")]
    #[serde(default)]
    pub lifetime: i64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    pub scheme: String,
    #[prost(string, tag = "2")]
    pub host: String,
    #[prost(string, tag = "3")]
    pub port: String,
    #[prost(string, tag = "4")]
    pub token: String,
    #[prost(string, tag = "5")]
    pub id: String,
    #[prost(string, repeated, tag = "6")]
    pub stun_servers: Vec<String>,
    #[prost(message, optional, tag = "7")]
    pub tls_config: Option<crate::transport::internet::tls::config_pb::Config>,
    #[prost(string, tag = "8")]
    pub ip_mode: String,
    #[prost(message, optional, tag = "9")]
    pub port_mapping: Option<PortMapping>,
}
