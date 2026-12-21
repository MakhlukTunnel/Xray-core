//! Wire types for proxy/vless/outbound/config.proto.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(message, optional, tag = "1")]
    pub vnext: Option<crate::core::wire::common::protocol::ServerEndpoint>,
    #[prost(message, optional, tag = "2")]
    pub multiplex: Option<crate::proxy::vless::account::MultiplexProto>,
}
