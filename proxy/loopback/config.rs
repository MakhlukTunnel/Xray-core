use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LoopbackConfig {
    #[serde(default, rename = "inboundTag", alias = "inbound_tag")]
    pub inbound_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<serde_json::Value>,
}
