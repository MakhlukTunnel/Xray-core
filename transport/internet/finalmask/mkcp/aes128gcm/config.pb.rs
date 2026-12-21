use serde::{Deserialize, Serialize};

/// Mirrors mkcp/aes128gcm/config.proto (`password` = 1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    #[serde(default, alias = "password")]
    pub key: String,
}
