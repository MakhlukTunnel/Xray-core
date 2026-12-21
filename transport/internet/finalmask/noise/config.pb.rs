// Mirrors transport/internet/finalmask/noise/config.proto
// (prost tags follow the .proto field numbers).
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::prost::Enumeration, Serialize, Deserialize)]
#[repr(i32)]
pub enum SegmentKind {
    Bytes = 0,
    Random = 1,
    RandomAscii = 2,
    RandomDigit = 3,
    Timestamp = 4,
    Counter = 5,
    Nonce = 6,
}

impl SegmentKind {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Bytes => "BYTES",
            Self::Random => "RANDOM",
            Self::RandomAscii => "RANDOM_ASCII",
            Self::RandomDigit => "RANDOM_DIGIT",
            Self::Timestamp => "TIMESTAMP",
            Self::Counter => "COUNTER",
            Self::Nonce => "NONCE",
        }
    }
    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "BYTES" => Some(Self::Bytes),
            "RANDOM" => Some(Self::Random),
            "RANDOM_ASCII" => Some(Self::RandomAscii),
            "RANDOM_DIGIT" => Some(Self::RandomDigit),
            "TIMESTAMP" => Some(Self::Timestamp),
            "COUNTER" => Some(Self::Counter),
            "NONCE" => Some(Self::Nonce),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Segment {
    #[prost(enumeration = "SegmentKind", tag = "1")]
    #[serde(default)]
    pub kind: i32,
    #[prost(bytes = "vec", tag = "2")]
    #[serde(default)]
    pub bytes: Vec<u8>,
    #[prost(int64, tag = "3")]
    #[serde(default)]
    pub min_size: i64,
    #[prost(int64, tag = "4")]
    #[serde(default)]
    pub max_size: i64,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Item {
    #[prost(int64, tag = "1")]
    #[serde(default)]
    pub rand_min: i64,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub rand_max: i64,
    #[prost(int32, tag = "3")]
    #[serde(default)]
    pub rand_range_min: i32,
    #[prost(int32, tag = "4")]
    #[serde(default)]
    pub rand_range_max: i32,
    #[prost(bytes = "vec", tag = "5")]
    #[serde(default)]
    pub packet: Vec<u8>,
    #[prost(int64, tag = "6")]
    #[serde(default)]
    pub delay_min: i64,
    #[prost(int64, tag = "7")]
    #[serde(default)]
    pub delay_max: i64,
    #[prost(message, repeated, tag = "8")]
    #[serde(default)]
    pub segments: Vec<Segment>,
}

#[derive(Clone, PartialEq, Eq, ::prost::Message, Serialize, Deserialize)]
pub struct Config {
    #[prost(int64, tag = "1")]
    #[serde(default)]
    pub reset_min: i64,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub reset_max: i64,
    #[prost(message, repeated, tag = "3")]
    #[serde(default)]
    pub items: Vec<Item>,
    #[prost(string, tag = "4")]
    #[serde(default)]
    pub script: String,
}
