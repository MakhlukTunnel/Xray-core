//! Go infra/conf XDriveConfig.Build (transport_method.go).

use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XDriveS3Config {
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default, rename = "pathStyle")]
    pub path_style: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct XDriveConfig {
    pub remote_folder: String,
    pub service: String,
    pub secrets: Vec<String>,
    pub segment_bytes: u32,
    pub flush_interval_ms: u32,
    pub poll_interval_ms: u32,
    pub max_poll_interval_ms: u32,
    #[serde(rename = "sessionTtlSeconds")]
    pub session_ttl_seconds: u32,
    pub concurrency: u32,
    pub eager_window_ms: u32,
    pub hole_timeout_ms: u32,
    pub template: Option<serde_json::Value>,
    pub s3: Option<XDriveS3Config>,
    pub xmux: Option<serde_json::Value>,
}

impl XDriveConfig {
    pub fn build(&self) -> Result<crate::transport::internet::xdrive::Config> {
        let service = match self.service.as_str() {
            "local" => "local",
            "Google Drive" => "google-drive",
            "google-drive" => {
                if self.secrets.len() != 3 {
                    return Err(Error::Config(
                        "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                            .into(),
                    ));
                }
                "google-drive"
            }
            "template" => {
                if self.template.is_none() {
                    return Err(Error::Config(
                        "service \"template\" needs a \"template\" object".into(),
                    ));
                }
                "template"
            }
            "s3" => {
                if self.s3.is_none() {
                    return Err(Error::Config(
                        "service \"s3\" needs an \"s3\" object".into(),
                    ));
                }
                "s3"
            }
            other => {
                return Err(Error::Config(format!(
                    "unknown \"service\": \"{other}\", use \"google-drive\", \"template\", \"s3\" or \"local\""
                )));
            }
        };
        if service == "google-drive" && self.secrets.len() != 3 {
            return Err(Error::Config(
                "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                    .into(),
            ));
        }
        // xmux maxConnections/maxConcurrency exclusivity (Go).
        if let Some(xmux) = &self.xmux {
            let range_to = |key: &str| -> i64 {
                match &xmux[key] {
                    serde_json::Value::Number(n) => n.as_i64().unwrap_or(0),
                    serde_json::Value::String(s) => s
                        .rsplit('-')
                        .next()
                        .and_then(|part| part.trim().parse().ok())
                        .unwrap_or(0),
                    _ => 0,
                }
            };
            if range_to("maxConnections") > 0 && range_to("maxConcurrency") > 0 {
                return Err(Error::Config(
                    "maxConnections cannot be specified together with maxConcurrency".into(),
                ));
            }
        }
        let config = crate::transport::internet::xdrive::Config {
            remote_folder: self.remote_folder.clone(),
            service: service.to_string(),
            secrets: self.secrets.clone(),
            segment_bytes: self.segment_bytes,
            flush_interval_ms: self.flush_interval_ms,
            poll_interval_ms: self.poll_interval_ms,
            max_poll_interval_ms: self.max_poll_interval_ms,
            session_ttl_seconds: self.session_ttl_seconds,
            concurrency: self.concurrency,
            eager_window_ms: self.eager_window_ms,
            hole_timeout_ms: self.hole_timeout_ms,
            template: self
                .template
                .as_ref()
                .map(|value| value.to_string())
                .unwrap_or_default(),
            xmux: None,
            s3: self
                .s3
                .as_ref()
                .map(|s3| crate::transport::internet::xdrive::S3Config {
                    endpoint: s3.endpoint.clone(),
                    region: s3.region.clone(),
                    bucket: s3.bucket.clone(),
                    path_style: s3.path_style.unwrap_or(true),
                }),
        };
        if service == "s3" {
            crate::transport::internet::xdrive::validate_s3_config(&config)?;
        }
        if service == "template" {
            // Validate template shape at build like Go newTemplateStorage.
            crate::transport::internet::xdrive::TemplateStorage::new(&config)?;
        }
        Ok(config)
    }
}
