//! Message fields and enum values from Xray-core proxy/shadowsocks/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub password: String,
    #[prost(enumeration = "CipherType", tag = "2")]
    pub cipher_type: i32,
    #[prost(bool, tag = "3")]
    pub iv_check: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::prost::Enumeration)]
#[repr(i32)]
pub enum CipherType {
    Unknown = 0,
    Aes128Gcm = 5,
    Aes256Gcm = 6,
    Chacha20Poly1305 = 7,
    Xchacha20Poly1305 = 8,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(
        enumeration = "crate::core::wire::common::net::Network",
        repeated,
        tag = "2"
    )]
    pub network: Vec<i32>,
}
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientConfig {
    #[prost(message, optional, tag = "1")]
    pub server: Option<crate::core::wire::common::protocol::ServerEndpoint>,
}
