use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct FakeDnsPool {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub ip_pool: String,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub lru_size: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct FakeDnsPoolMulti {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub pools: Vec<FakeDnsPool>,
}
