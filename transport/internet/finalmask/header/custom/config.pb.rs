// Mirrors transport/internet/finalmask/header/custom/config.proto
// (prost tags follow the .proto field numbers).
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Expr {
    #[prost(string, tag = "1")]
    #[serde(default)]
    pub op: String,
    #[prost(message, repeated, tag = "2")]
    #[serde(default)]
    pub args: Vec<ExprArg>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct ExprArg {
    #[prost(oneof = "expr_arg::Value", tags = "1, 2, 3, 4, 5")]
    #[serde(default)]
    pub value: Option<expr_arg::Value>,
}

pub mod expr_arg {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, PartialEq, Eq, ::prost::Oneof, Serialize, Deserialize)]
    pub enum Value {
        #[prost(bytes = "vec", tag = "1")]
        Bytes(Vec<u8>),
        #[prost(uint64, tag = "2")]
        U64(u64),
        #[prost(string, tag = "3")]
        Var(String),
        #[prost(string, tag = "4")]
        Metadata(String),
        #[prost(message, tag = "5")]
        Expr(Box<super::Expr>),
    }
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct TCPItem {
    #[prost(int64, tag = "1")]
    #[serde(default)]
    pub delay_min: i64,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub delay_max: i64,
    #[prost(int32, tag = "3")]
    #[serde(default)]
    pub rand: i32,
    #[prost(int32, tag = "4")]
    #[serde(default)]
    pub rand_min: i32,
    #[prost(int32, tag = "5")]
    #[serde(default)]
    pub rand_max: i32,
    #[prost(bytes = "vec", tag = "6")]
    #[serde(default)]
    pub packet: Vec<u8>,
    #[prost(string, tag = "7")]
    #[serde(default)]
    pub save: String,
    #[prost(string, tag = "8")]
    #[serde(default)]
    pub var: String,
    #[prost(message, optional, tag = "9")]
    #[serde(default)]
    pub expr: Option<Expr>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct TCPSequence {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub sequence: Vec<TCPItem>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct TCPConfig {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub clients: Vec<TCPSequence>,
    #[prost(message, repeated, tag = "2")]
    #[serde(default)]
    pub servers: Vec<TCPSequence>,
    #[prost(message, repeated, tag = "3")]
    #[serde(default)]
    pub errors: Vec<TCPSequence>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct UDPItem {
    #[prost(int32, tag = "1")]
    #[serde(default)]
    pub rand: i32,
    #[prost(int32, tag = "2")]
    #[serde(default)]
    pub rand_min: i32,
    #[prost(int32, tag = "3")]
    #[serde(default)]
    pub rand_max: i32,
    #[prost(bytes = "vec", tag = "4")]
    #[serde(default)]
    pub packet: Vec<u8>,
    #[prost(string, tag = "5")]
    #[serde(default)]
    pub save: String,
    #[prost(string, tag = "6")]
    #[serde(default)]
    pub var: String,
    #[prost(message, optional, tag = "7")]
    #[serde(default)]
    pub expr: Option<Expr>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct UDPConfig {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub client: Vec<UDPItem>,
    #[prost(message, repeated, tag = "2")]
    #[serde(default)]
    pub server: Vec<UDPItem>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct UDPStandaloneConfig {
    #[prost(message, repeated, tag = "1")]
    #[serde(default)]
    pub client: Vec<UDPItem>,
    #[prost(message, repeated, tag = "2")]
    #[serde(default)]
    pub server: Vec<UDPItem>,
}
