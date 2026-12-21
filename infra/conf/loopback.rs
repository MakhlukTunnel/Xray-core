use serde::{Deserialize, Serialize};

/// Go infra/conf LoopbackConfig: inboundTag + sniffing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LoopbackConfig {
    #[serde(default, rename = "inboundTag", alias = "inbound_tag")]
    pub inbound_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<serde_json::Value>,
}

impl LoopbackConfig {
    pub fn new(inbound_tag: impl Into<String>) -> Self {
        Self {
            inbound_tag: inbound_tag.into(),
            sniffing: None,
        }
    }
}
