use serde::{Deserialize, Serialize};

/// Mirrors fragment/config.proto. `length_min`/`length_max` and
/// `delay_min`/`delay_max` (tags 3-6, removed upstream) are runtime
/// mirrors of the first lengths/delays entries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[prost(int64, tag = "1")]
    #[serde(default)]
    pub packets_from: i64,
    #[prost(int64, tag = "2")]
    #[serde(default)]
    pub packets_to: i64,
    #[prost(int64, tag = "3")]
    #[serde(default)]
    pub length_min: i64,
    #[prost(int64, tag = "4")]
    #[serde(default)]
    pub length_max: i64,
    #[prost(int64, tag = "5")]
    #[serde(default)]
    pub delay_min: i64,
    #[prost(int64, tag = "6")]
    #[serde(default)]
    pub delay_max: i64,
    #[prost(int64, tag = "7")]
    #[serde(default)]
    pub max_split_min: i64,
    #[prost(int64, tag = "8")]
    #[serde(default)]
    pub max_split_max: i64,
    #[prost(int64, repeated, tag = "9")]
    #[serde(default)]
    pub lengths_min: Vec<i64>,
    #[prost(int64, repeated, tag = "10")]
    #[serde(default)]
    pub lengths_max: Vec<i64>,
    #[prost(int64, repeated, tag = "11")]
    #[serde(default)]
    pub delays_min: Vec<i64>,
    #[prost(int64, repeated, tag = "12")]
    #[serde(default)]
    pub delays_max: Vec<i64>,
}
