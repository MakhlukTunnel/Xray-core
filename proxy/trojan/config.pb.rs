//! Wire types for proxy/trojan/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub password: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Fallback {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub alpn: String,
    #[prost(string, tag = "3")]
    pub path: String,
    #[prost(string, tag = "4")]
    pub r#type: String,
    #[prost(string, tag = "5")]
    pub dest: String,
    #[prost(uint64, tag = "6")]
    pub xver: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientConfig {
    #[prost(message, optional, tag = "1")]
    pub server: Option<crate::core::wire::common::protocol::ServerEndpoint>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(message, repeated, tag = "2")]
    pub fallbacks: Vec<Fallback>,
}
