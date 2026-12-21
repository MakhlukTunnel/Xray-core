// Mirrors app/observatory/command/command.proto (prost tags follow the .proto).
use crate::app::observatory::config_pb::ObservationResult;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct GetOutboundStatusRequest {}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct GetOutboundStatusResponse {
    #[prost(message, optional, tag = "1")]
    #[serde(default)]
    pub status: Option<ObservationResult>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusItem {
    pub outbound_tag: String,
    pub alive: bool,
    pub delay: i64,
    pub last_seen_time: i64,
    pub last_try_time: i64,
}
