use crate::common::{protocol::user_pb::User, serial::TypedMessage};
use crate::core::config_pb::{InboundHandlerConfig, OutboundHandlerConfig};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AddUserOperation {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub user: Option<User>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct RemoveUserOperation {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub email: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AddInboundRequest {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub inbound: Option<InboundHandlerConfig>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AddInboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct RemoveInboundRequest {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct RemoveInboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AlterInboundRequest {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub operation: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AlterInboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct ListInboundsRequest {
    #[serde(default, alias = "isOnlyTags")]
    #[prost(bool, tag = "1")]
    pub is_only_tags: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct ListInboundsResponse {
    #[serde(default)]
    #[prost(message, repeated, tag = "1")]
    pub inbounds: Vec<InboundHandlerConfig>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct GetInboundUserRequest {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(default)]
    #[prost(string, tag = "2")]
    pub email: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct GetInboundUserResponse {
    #[serde(default)]
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<User>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct GetInboundUsersCountResponse {
    #[serde(default)]
    #[prost(int64, tag = "1")]
    pub count: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AddOutboundRequest {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub outbound: Option<OutboundHandlerConfig>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AddOutboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct RemoveOutboundRequest {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct RemoveOutboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AlterOutboundRequest {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub operation: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct AlterOutboundResponse {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct ListOutboundsRequest {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct ListOutboundsResponse {
    #[serde(default)]
    #[prost(message, repeated, tag = "1")]
    pub outbounds: Vec<OutboundHandlerConfig>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {}
