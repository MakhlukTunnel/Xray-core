// Mirrors transport/internet/finalmask/mkcp/header/config.proto
// (prost tags follow the .proto field numbers).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(int32, tag = "1")]
    #[serde(default, rename = "ID")]
    pub id: i32,
    #[prost(string, tag = "2")]
    #[serde(default)]
    pub domain: String,
}
