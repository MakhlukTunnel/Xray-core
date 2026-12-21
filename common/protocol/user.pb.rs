use crate::common::serial::TypedMessage;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct User {
    #[serde(default)]
    #[prost(uint32, tag = "1")]
    pub level: u32,
    #[serde(default)]
    #[prost(string, tag = "2")]
    pub email: String,
    #[serde(default)]
    #[prost(message, optional, tag = "3")]
    pub account: Option<TypedMessage>,
}
