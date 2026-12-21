use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[serde(rename = "core_version", alias = "coreVersion", default)]
    #[prost(string, tag = "1")]
    pub core_version: String,
    #[serde(rename = "min_version", alias = "minVersion", default)]
    #[prost(string, tag = "2")]
    pub min_version: String,
    #[serde(rename = "max_version", alias = "maxVersion", default)]
    #[prost(string, tag = "3")]
    pub max_version: String,
}
