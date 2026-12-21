use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Second {
    #[serde(default)]
    #[prost(uint32, tag = "1")]
    pub value: u32,
}

impl Second {
    pub fn new(value: u32) -> Self {
        Self { value }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct PolicyTimeout {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub handshake: Option<Second>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub connection_idle: Option<Second>,
    #[serde(default)]
    #[prost(message, optional, tag = "3")]
    pub uplink_only: Option<Second>,
    #[serde(default)]
    #[prost(message, optional, tag = "4")]
    pub downlink_only: Option<Second>,
}

#[allow(non_camel_case_types)]
pub type Policy_Timeout = PolicyTimeout;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct PolicyStats {
    #[serde(default)]
    #[prost(bool, tag = "1")]
    pub user_uplink: bool,
    #[serde(default)]
    #[prost(bool, tag = "2")]
    pub user_downlink: bool,
    #[serde(default)]
    #[prost(bool, tag = "3")]
    pub user_online: bool,
}

#[allow(non_camel_case_types)]
pub type Policy_Stats = PolicyStats;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct PolicyBuffer {
    #[serde(default)]
    #[prost(int32, tag = "1")]
    pub connection: i32,
}

#[allow(non_camel_case_types)]
pub type Policy_Buffer = PolicyBuffer;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Policy {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub timeout: Option<PolicyTimeout>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub stats: Option<PolicyStats>,
    #[serde(default)]
    #[prost(message, optional, tag = "3")]
    pub buffer: Option<PolicyBuffer>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct SystemPolicyStats {
    #[serde(default)]
    #[prost(bool, tag = "1")]
    pub inbound_uplink: bool,
    #[serde(default)]
    #[prost(bool, tag = "2")]
    pub inbound_downlink: bool,
    #[serde(default)]
    #[prost(bool, tag = "3")]
    pub outbound_uplink: bool,
    #[serde(default)]
    #[prost(bool, tag = "4")]
    pub outbound_downlink: bool,
}

#[allow(non_camel_case_types)]
pub type SystemPolicy_Stats = SystemPolicyStats;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct SystemPolicy {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub stats: Option<SystemPolicyStats>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[serde(default)]
    #[prost(map = "uint32, message", tag = "1")]
    pub level: HashMap<u32, Policy>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub system: Option<SystemPolicy>,
}
