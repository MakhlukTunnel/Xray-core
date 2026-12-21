use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
#[serde(from = "std::collections::HashMap<String, serde::de::IgnoredAny>")]
pub struct Config {}

impl From<std::collections::HashMap<String, serde::de::IgnoredAny>> for Config {
    fn from(_: std::collections::HashMap<String, serde::de::IgnoredAny>) -> Self {
        Self {}
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelConfig {
    #[serde(rename = "Blocking", default)]
    pub blocking: bool,
    #[serde(rename = "SubscriberLimit", default)]
    pub subscriber_limit: i32,
    #[serde(rename = "BufferSize", default)]
    pub buffer_size: i32,
}

impl ChannelConfig {
    pub fn new(blocking: bool, subscriber_limit: i32, buffer_size: i32) -> Self {
        Self {
            blocking,
            subscriber_limit,
            buffer_size,
        }
    }
}
