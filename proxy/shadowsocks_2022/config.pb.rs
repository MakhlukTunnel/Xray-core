//! Message fields from Xray-core proxy/shadowsocks_2022/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(string, tag = "3")]
    pub email: String,
    #[prost(int32, tag = "4")]
    pub level: i32,
    #[prost(
        enumeration = "crate::core::wire::common::net::Network",
        repeated,
        tag = "5"
    )]
    pub network: Vec<i32>,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MultiUserServerConfig {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(message, repeated, tag = "3")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(
        enumeration = "crate::core::wire::common::net::Network",
        repeated,
        tag = "4"
    )]
    pub network: Vec<i32>,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RelayDestination {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(message, optional, tag = "2")]
    pub address: Option<crate::core::wire::common::net::IpOrDomain>,
    #[prost(uint32, tag = "3")]
    pub port: u32,
    #[prost(string, tag = "4")]
    pub email: String,
    #[prost(int32, tag = "5")]
    pub level: i32,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RelayServerConfig {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(message, repeated, tag = "3")]
    pub destinations: Vec<RelayDestination>,
    #[prost(
        enumeration = "crate::core::wire::common::net::Network",
        repeated,
        tag = "4"
    )]
    pub network: Vec<i32>,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub key: String,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientConfig {
    #[prost(message, optional, tag = "1")]
    pub address: Option<crate::core::wire::common::net::IpOrDomain>,
    #[prost(uint32, tag = "2")]
    pub port: u32,
    #[prost(string, tag = "3")]
    pub method: String,
    #[prost(string, tag = "4")]
    pub key: String,
}
