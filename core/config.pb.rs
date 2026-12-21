use crate::common::serial::TypedMessage;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct InboundHandlerConfig {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(rename = "receiver_settings", alias = "receiverSettings", default)]
    #[prost(message, optional, tag = "2")]
    pub receiver_settings: Option<TypedMessage>,
    #[serde(rename = "proxy_settings", alias = "proxySettings", default)]
    #[prost(message, optional, tag = "3")]
    pub proxy_settings: Option<TypedMessage>,
}

impl InboundHandlerConfig {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            receiver_settings: None,
            proxy_settings: None,
        }
    }

    pub fn get_tag(&self) -> &str {
        &self.tag
    }

    pub fn get_receiver_settings(&self) -> Option<&TypedMessage> {
        self.receiver_settings.as_ref()
    }

    pub fn get_proxy_settings(&self) -> Option<&TypedMessage> {
        self.proxy_settings.as_ref()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct OutboundHandlerConfig {
    #[serde(default)]
    #[prost(string, tag = "1")]
    pub tag: String,
    #[serde(rename = "sender_settings", alias = "senderSettings", default)]
    #[prost(message, optional, tag = "2")]
    pub sender_settings: Option<TypedMessage>,
    #[serde(rename = "proxy_settings", alias = "proxySettings", default)]
    #[prost(message, optional, tag = "3")]
    pub proxy_settings: Option<TypedMessage>,
    #[serde(default)]
    #[prost(int64, tag = "4")]
    pub expire: i64,
    #[serde(default)]
    #[prost(string, tag = "5")]
    pub comment: String,
}

impl OutboundHandlerConfig {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            sender_settings: None,
            proxy_settings: None,
            expire: 0,
            comment: String::new(),
        }
    }

    pub fn get_tag(&self) -> &str {
        &self.tag
    }

    pub fn get_sender_settings(&self) -> Option<&TypedMessage> {
        self.sender_settings.as_ref()
    }

    pub fn get_proxy_settings(&self) -> Option<&TypedMessage> {
        self.proxy_settings.as_ref()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ::prost::Message)]
pub struct Config {
    #[serde(default)]
    #[prost(message, repeated, tag = "1")]
    pub inbound: Vec<InboundHandlerConfig>,
    #[serde(default)]
    #[prost(message, repeated, tag = "2")]
    pub outbound: Vec<OutboundHandlerConfig>,
    #[serde(default)]
    #[prost(message, repeated, tag = "4")]
    pub app: Vec<TypedMessage>,
    #[serde(default)]
    #[prost(message, repeated, tag = "6")]
    pub extension: Vec<TypedMessage>,
}

impl Config {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_inbound(&self) -> &[InboundHandlerConfig] {
        &self.inbound
    }

    pub fn get_outbound(&self) -> &[OutboundHandlerConfig] {
        &self.outbound
    }

    pub fn get_app(&self) -> &[TypedMessage] {
        &self.app
    }

    pub fn get_extension(&self) -> &[TypedMessage] {
        &self.extension
    }
}
