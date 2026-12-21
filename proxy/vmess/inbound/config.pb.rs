//! Wire types for proxy/vmess/inbound/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DetourConfig {
    #[prost(string, tag = "1")]
    pub to: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DefaultConfig {
    #[prost(uint32, tag = "2")]
    pub level: u32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub user: Vec<crate::common::protocol::user_pb::User>,
    #[prost(message, optional, tag = "2")]
    pub default: Option<DefaultConfig>,
}
