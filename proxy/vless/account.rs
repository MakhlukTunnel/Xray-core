use serde::{Deserialize, Serialize};

/// The canonical Xray account payload carried by `common.protocol.User`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AccountProto {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub flow: String,
    #[prost(string, tag = "3")]
    pub encryption: String,
    #[prost(uint32, tag = "4")]
    pub xor_mode: u32,
    #[prost(uint32, tag = "5")]
    pub seconds: u32,
    #[prost(string, tag = "6")]
    pub padding: String,
    #[prost(message, optional, tag = "7")]
    pub reverse: Option<ReverseProto>,
    #[prost(uint32, tag = "8")]
    pub testpre: u32,
    #[prost(uint32, repeated, tag = "9")]
    pub testseed: Vec<u32>,
}

/// Go `vless.Reverse`: tag of the public endpoint (inbound user) or of the
/// intranet inbound identity (outbound user), plus optional sniffing for
/// traffic arriving through the reverse carrier.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ReverseProto {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(message, optional, tag = "2")]
    pub sniffing: Option<SniffingConfigProto>,
}

/// `xray.app.proxyman.SniffingConfig` as carried by a reverse
/// account, excluded rule lists included (Go BuildSniffingRequest
/// compiles them at outbound start).
#[derive(Clone, PartialEq, prost::Message)]
pub struct SniffingConfigProto {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(string, repeated, tag = "2")]
    pub destination_override: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub domains_excluded: Vec<crate::common::geodata::DomainRule>,
    #[prost(bool, tag = "4")]
    pub metadata_only: bool,
    #[prost(bool, tag = "5")]
    pub route_only: bool,
    #[prost(message, repeated, tag = "6")]
    pub ips_excluded: Vec<crate::common::geodata::IpRule>,
}

/// A message that consumes a nested protobuf while ignoring its fields.
#[derive(Clone, PartialEq, prost::Message)]
pub struct OpaqueProto {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub flow: String,
}

impl Account {
    pub fn new(id: impl Into<String>, flow: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            flow: flow.into(),
        }
    }
}

/// Go `vless.Multiplex` (proxy/vless/account.proto).
#[derive(Clone, PartialEq, prost::Message)]
pub struct MultiplexProto {
    #[prost(int32, tag = "1")]
    pub concurrency: i32,
    #[prost(int32, tag = "2")]
    pub xudp_concurrency: i32,
    #[prost(string, tag = "3")]
    pub xudp_proxy_udp443: String,
    #[prost(int32, tag = "4")]
    pub max_reuse_times: i32,
    #[prost(int32, tag = "5")]
    pub xudp_max_reuse_times: i32,
}
