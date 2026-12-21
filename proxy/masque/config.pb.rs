//! Wire types for proxy/masque/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientConfig {
    #[prost(message, optional, tag = "1")]
    pub server: Option<crate::core::wire::common::protocol::ServerEndpoint>,
    #[prost(string, repeated, tag = "2")]
    pub remote_dns: Vec<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub password: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(string, repeated, tag = "2")]
    pub address: Vec<String>,
    #[prost(uint32, tag = "3")]
    pub mtu: u32,
}
