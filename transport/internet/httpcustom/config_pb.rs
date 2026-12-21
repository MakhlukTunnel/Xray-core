//! Xray-style extension schema; not part of the primary Go baseline.
//! HTTP Custom is an xray-rs/fork carrier with no Go proto, so this
//! mirrors the JSON `httpcustomSettings` shape (path/host/rawRequest
//! template + response timeout/readResponse) the same way the SSH
//! and SlowDNS extension schemas mirror their JSON settings.

use super::{RawRequest, RequestOptions, Settings};
use crate::common::errors::Result;

pub const TYPE_NAME: &str = "xray.transport.internet.httpcustom.Config";

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Config {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(string, optional, tag = "2")]
    pub host: Option<String>,
    #[prost(string, tag = "3")]
    pub raw_request_template: String,
    #[prost(uint32, tag = "4")]
    pub response_timeout_ms: u32,
    #[prost(bool, optional, tag = "5")]
    pub read_response: Option<bool>,
    #[prost(string, optional, tag = "6")]
    pub response: Option<String>,
}

impl Config {
    pub fn typed_message(&self) -> crate::common::serial::TypedMessage {
        use prost::Message;
        crate::common::serial::TypedMessage::new(TYPE_NAME, self.encode_to_vec())
    }

    /// JSON settings -> extension proto, with the same validation
    /// the JSON runtime applies before dialing.
    pub fn from_settings(settings: &Settings) -> Result<Self> {
        // Outbound settings validate as outbound; inbound
        // settings (response only) validate as inbound.
        if settings.raw_request.is_some() {
            settings.validate()?;
        } else {
            settings.validate_inbound()?;
        }
        Ok(Self {
            path: settings.path.clone(),
            host: settings.host.clone(),
            raw_request_template: settings
                .raw_request
                .as_ref()
                .map(|raw| raw.template().to_owned())
                .unwrap_or_default(),
            response_timeout_ms: settings
                .raw_request
                .as_ref()
                .map(|raw| raw.timeout_ms())
                .unwrap_or(0),
            read_response: Some(settings.read_response),
            response: settings.response.clone(),
        })
    }

    /// Extension proto -> JSON settings. Empty path/timeout take
    /// the JSON defaults (`/` and 10000 ms); an absent
    /// read_response takes the JSON default (true).
    pub fn into_settings(self) -> Result<Settings> {
        let settings = Settings {
            path: if self.path.is_empty() {
                "/".into()
            } else {
                self.path
            },
            host: self.host,
            raw_request: (!self.raw_request_template.is_empty()).then_some({
                RawRequest::Options(RequestOptions {
                    template: self.raw_request_template,
                    response_timeout_ms: if self.response_timeout_ms == 0 {
                        10_000
                    } else {
                        self.response_timeout_ms
                    },
                })
            }),
            read_response: self.read_response.unwrap_or(true),
            response: self.response,
        };
        if settings.raw_request.is_some() {
            settings.validate()?;
        } else {
            settings.validate_inbound()?;
        }
        Ok(settings)
    }
}
