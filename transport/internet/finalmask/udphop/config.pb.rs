// Mirrors transport/internet/finalmask/udphop/config.proto
// (prost tags follow the .proto field numbers; field 1 reserved).

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Config {
    #[prost(bool, tag = "2")]
    pub local: bool,
    #[prost(bool, tag = "3")]
    pub remote: bool,
    #[prost(bool, tag = "4")]
    pub remote_once: bool,
    #[prost(int64, tag = "5")]
    pub interval_min: i64,
    #[prost(int64, tag = "6")]
    pub interval_max: i64,
    #[prost(string, repeated, tag = "7")]
    pub remote_ips: Vec<String>,
    #[prost(uint32, repeated, tag = "8")]
    pub remote_ports: Vec<u32>,
}
