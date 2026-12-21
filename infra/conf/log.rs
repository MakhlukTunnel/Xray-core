use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub loglevel: Option<String>,
    #[serde(default, rename = "dnsLog")]
    pub dns_log: bool,
    #[serde(default, rename = "maskAddress")]
    pub mask_address: Option<String>,
}
