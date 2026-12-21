use serde::{Deserialize, Serialize};

/// Go `infra/conf.LimitFallback` (JSON keys match the Go field
/// names case-insensitively; the canonical spellings are used).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitFallbackConfig {
    #[serde(default, rename = "afterBytes", alias = "AfterBytes")]
    pub after_bytes: u64,
    #[serde(default, rename = "bytesPerSec", alias = "BytesPerSec")]
    pub bytes_per_sec: u64,
    #[serde(default, rename = "burstBytesPerSec", alias = "BurstBytesPerSec")]
    pub burst_bytes_per_sec: u64,
}

/// Go `REALITYConfig.Dest`/`Target` are `json.RawMessage`: a
/// string or a bare port number.
fn dest_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        Some(other) => Some(other.to_string()),
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityConfig {
    #[serde(default, rename = "masterKeyLog")]
    pub master_key_log: Option<String>,
    #[serde(default, rename = "show")]
    pub show: bool,
    #[serde(default, rename = "dest", deserialize_with = "dest_string")]
    pub dest: Option<String>,
    #[serde(default, rename = "target", deserialize_with = "dest_string")]
    pub target: Option<String>,
    #[serde(default, rename = "type")]
    pub dest_type: Option<String>,
    #[serde(default, rename = "xver")]
    pub xver: u64,
    #[serde(default, rename = "serverName")]
    pub server_name: Option<String>,
    #[serde(default, rename = "serverNames")]
    pub server_names: Vec<String>,
    #[serde(default, rename = "privateKey")]
    pub private_key: Option<String>,
    #[serde(default, rename = "publicKey", alias = "password")]
    pub public_key: Option<String>,
    #[serde(default, rename = "fingerprint")]
    pub fingerprint: Option<String>,
    #[serde(default, rename = "minClientVer")]
    pub min_client_ver: Option<String>,
    #[serde(default, rename = "maxClientVer")]
    pub max_client_ver: Option<String>,
    #[serde(default, rename = "maxTimeDiff")]
    pub max_time_diff: Option<u64>,
    #[serde(default, rename = "shortId")]
    pub short_id: Option<String>,
    #[serde(default, rename = "shortIds")]
    pub short_ids: Vec<String>,
    #[serde(default, rename = "spiderX")]
    pub spider_x: Option<String>,
    #[serde(default, rename = "mldsa65Seed")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, rename = "mldsa65Verify")]
    pub mldsa65_verify: Option<String>,
    #[serde(default, rename = "limitFallbackUpload")]
    pub limit_fallback_upload: Option<LimitFallbackConfig>,
    #[serde(default, rename = "limitFallbackDownload")]
    pub limit_fallback_download: Option<LimitFallbackConfig>,
}
