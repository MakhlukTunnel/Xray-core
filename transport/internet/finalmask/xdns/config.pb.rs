// Mirrors transport/internet/finalmask/xdns/config.proto
// (prost tags follow the .proto field numbers).

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DomainProto {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(int32, tag = "2")]
    pub len_limit: i32,
    #[prost(int32, tag = "3")]
    pub label_limit: i32,
    #[prost(int32, repeated, tag = "4")]
    pub types: Vec<i32>,
    #[prost(int32, tag = "5")]
    pub edns0: i32,
    #[prost(string, tag = "6")]
    pub alphabet: String,
}

/// Mirror of transport/internet/config.proto QuicParams (the shared
/// Rust type is not a prost message, so xdns carries its own).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct QuicParams {
    #[prost(string, tag = "1")]
    pub congestion: String,
    #[prost(string, tag = "2")]
    pub bbr_profile: String,
    #[prost(uint64, tag = "3")]
    pub brutal_up: u64,
    #[prost(uint64, tag = "4")]
    pub brutal_down: u64,
    #[prost(bool, tag = "5")]
    pub brutal_disable_loss_compensation: bool,
    #[prost(uint64, tag = "6")]
    pub init_stream_receive_window: u64,
    #[prost(uint64, tag = "7")]
    pub max_stream_receive_window: u64,
    #[prost(uint64, tag = "8")]
    pub init_conn_receive_window: u64,
    #[prost(uint64, tag = "9")]
    pub max_conn_receive_window: u64,
    #[prost(int64, tag = "10")]
    pub max_idle_timeout: i64,
    #[prost(int64, tag = "11")]
    pub keep_alive_period: i64,
    #[prost(bool, tag = "12")]
    pub disable_path_mtu_discovery: bool,
    #[prost(bool, tag = "13")]
    pub disable_chrome_parrot: bool,
    #[prost(bool, tag = "14")]
    pub disable_gso: bool,
    #[prost(int64, tag = "15")]
    pub max_incoming_streams: i64,
    #[prost(bool, tag = "16")]
    pub disable_stateless_reset: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ResolverProto {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(string, tag = "2")]
    pub addr: String,
    #[prost(int32, tag = "3")]
    pub worker: i32,
    #[prost(message, optional, tag = "4")]
    pub tls_config: Option<crate::transport::internet::tls::config_pb::Config>,
    #[prost(message, optional, tag = "5")]
    pub quic_config: Option<QuicParams>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub domains: Vec<DomainProto>,
    #[prost(message, repeated, tag = "2")]
    pub resolvers: Vec<ResolverProto>,
    #[prost(int32, tag = "3")]
    pub extra_poll: i32,
}
