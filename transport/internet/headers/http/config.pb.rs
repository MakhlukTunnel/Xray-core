use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct Header {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub name: String,
    #[serde(default)]
    #[prost(string, repeated, tag = "2")]
    pub value: Vec<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct Version {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub value: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct Method {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub value: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct Status {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub code: String,
    #[serde(default)]
    #[prost(string, tag = "2")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct RequestConfig {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub version: Option<Version>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub method: Option<Method>,
    #[serde(default)]
    #[prost(string, repeated, tag = "3")]
    pub uri: Vec<String>,
    #[serde(default)]
    #[prost(message, repeated, tag = "4")]
    pub header: Vec<Header>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct ResponseConfig {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub version: Option<Version>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub status: Option<Status>,
    #[serde(default)]
    #[prost(message, repeated, tag = "3")]
    pub header: Vec<Header>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, prost::Message)]
pub struct Config {
    #[serde(default)]
    #[prost(message, optional, tag = "1")]
    pub request: Option<RequestConfig>,
    #[serde(default)]
    #[prost(message, optional, tag = "2")]
    pub response: Option<ResponseConfig>,
}
