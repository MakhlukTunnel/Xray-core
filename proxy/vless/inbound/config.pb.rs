//! Wire types for proxy/vless/inbound/config.proto.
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
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<crate::common::protocol::user_pb::User>,
    #[prost(message, repeated, tag = "2")]
    pub fallbacks: Vec<Fallback>,
    #[prost(string, tag = "3")]
    pub decryption: String,
    #[prost(uint32, tag = "4")]
    pub xor_mode: u32,
    #[prost(int64, tag = "5")]
    pub seconds_from: i64,
    #[prost(int64, tag = "6")]
    pub seconds_to: i64,
    #[prost(string, tag = "7")]
    pub padding: String,
}
