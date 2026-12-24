//! Go proxy/wireguard/config.proto prost mirror.

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PeerConfig {
    #[prost(string, tag = "1")]
    pub public_key: String,
    #[prost(string, tag = "2")]
    pub pre_shared_key: String,
    #[prost(string, tag = "3")]
    pub endpoint: String,
    #[prost(string, tag = "4")]
    pub keep_alive: String,
    #[prost(string, repeated, tag = "5")]
    pub allowed_ips: Vec<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DeviceConfig {
    #[prost(string, tag = "1")]
    pub secret_key: String,
    #[prost(string, repeated, tag = "2")]
    pub endpoint: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub peers: Vec<PeerConfig>,
    #[prost(int32, tag = "4")]
    pub mtu: i32,
    #[prost(message, repeated, tag = "5")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(bytes = "vec", tag = "6")]
    pub reserved: Vec<u8>,
    #[prost(bool, tag = "8")]
    pub is_client: bool,
    #[prost(bool, tag = "9")]
    pub no_kernel_tun: bool,
    #[prost(string, repeated, tag = "10")]
    pub dns: Vec<String>,
}
