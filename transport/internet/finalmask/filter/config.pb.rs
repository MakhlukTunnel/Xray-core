// Mirrors transport/internet/finalmask/filter/config.proto
// (prost tags follow the .proto field numbers).
use crate::core::wire::common::geodata::IpRule;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub blocked_source_ips: Vec<IpRule>,
    #[prost(message, repeated, tag = "2")]
    pub allowed_source_ips: Vec<IpRule>,
}
