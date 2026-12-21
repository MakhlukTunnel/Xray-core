//! Xray-style extension schema; not part of the primary Go baseline.
//! Mixed has no Go proto (the JSON runtime is the SOCKS server,
//! which also dispatches HTTP on the same listener), so this
//! mirrors `xray.proxy.socks.ServerConfig` field-for-field under
//! its own type name to preserve the mixed/socks distinction.

pub const TYPE_NAME: &str = "xray.proxy.mixed.ServerConfig";

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ServerConfig {
    #[prost(enumeration = "AuthType", tag = "1")]
    pub auth_type: i32,
    #[prost(map = "string, string", tag = "2")]
    pub accounts: std::collections::HashMap<String, String>,
    #[prost(message, optional, tag = "3")]
    pub address: Option<crate::core::wire::common::net::IpOrDomain>,
    #[prost(bool, tag = "4")]
    pub udp_enabled: bool,
    #[prost(uint32, tag = "6")]
    pub user_level: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuthType {
    NoAuth = 0,
    Password = 1,
}
