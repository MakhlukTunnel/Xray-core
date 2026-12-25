//! Xray-style extension schema; not part of the primary Go baseline.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    pub domain: String,
    #[prost(string, tag = "2")]
    pub server: String,
    #[prost(string, tag = "3")]
    pub pubkey: String,
    #[prost(string, tag = "4")]
    pub privkey: String,
    #[prost(string, tag = "5")]
    pub private_key_file: String,
    #[prost(string, tag = "6")]
    pub qtype: String,
    #[prost(string, tag = "7")]
    pub transport: String,
    #[prost(string, tag = "8")]
    pub utls: String,
    #[prost(uint32, tag = "9")]
    pub mtu: u32,
    #[prost(uint32, tag = "10")]
    pub max_sessions: u32,
    #[prost(uint32, tag = "11")]
    pub max_streams: u32,
    #[prost(uint32, tag = "12")]
    pub max_streams_per_session: u32,
    #[prost(uint32, tag = "13")]
    pub inbound_queue_bytes: u32,
    #[prost(uint32, tag = "14")]
    pub outbound_queue_bytes: u32,
    #[prost(uint32, tag = "15")]
    pub smux_send_buffer: u32,
    #[prost(uint32, tag = "16")]
    pub parallel_polls: u32,
    #[prost(uint32, tag = "17")]
    pub kcp_window: u32,
}
