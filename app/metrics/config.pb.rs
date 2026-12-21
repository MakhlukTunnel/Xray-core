// Mirrors app/metrics/config.proto (prost tags follow the .proto).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    /// Tag of the outbound handler that handles metrics http connections.
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub tag: String,
    #[prost(string, tag = "2")]
    #[serde(default)]
    pub listen: String,
}

impl Config {
    pub fn new(tag: impl Into<String>, listen: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
        }
    }
}
