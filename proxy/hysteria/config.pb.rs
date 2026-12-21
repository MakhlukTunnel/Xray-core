//! Wire types for proxy/hysteria/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientConfig {
    #[prost(message, optional, tag = "1")]
    pub server: Option<crate::core::wire::common::protocol::ServerEndpoint>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
}
