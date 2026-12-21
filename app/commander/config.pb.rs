use crate::common::serial::TypedMessage;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(default)]
    #[prost(string, tag = "3")]
    pub listen: String,
    #[serde(default)]
    #[prost(message, repeated, tag = "2")]
    pub service: Vec<TypedMessage>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct ReflectionConfig {}
