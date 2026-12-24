use super::common::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeConfig {
    pub from: i32,
    pub to: i32,
}
impl Serialize for RangeConfig {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&if self.from == self.to {
            self.from.to_string()
        } else {
            format!("{}-{}", self.from, self.to)
        })
    }
}

impl RangeConfig {
    pub fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }
    pub fn rand(&self) -> i32 {
        if self.from >= self.to {
            return self.from;
        }
        use rand::RngExt;
        // Go crypto.RandBetween uses [from,to), with an equal-bound special case.
        rand::rng().random_range(self.from..self.to)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmuxConfig {
    pub max_concurrency: Option<RangeConfig>,
    pub max_connections: Option<RangeConfig>,
    pub c_max_reuse_times: Option<RangeConfig>,
    pub h_max_request_times: Option<RangeConfig>,
    pub h_max_reusable_secs: Option<RangeConfig>,
    #[serde(default)]
    pub h_keep_alive_period: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitHttpConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub x_padding_bytes: Option<RangeConfig>,
    #[serde(default)]
    #[serde(rename = "noGRPCHeader")]
    pub no_grpc_header: bool,
    #[serde(default)]
    #[serde(rename = "noSSEHeader")]
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: Option<RangeConfig>,
    pub sc_min_posts_interval_ms: Option<RangeConfig>,
    #[serde(default)]
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: Option<RangeConfig>,
    pub xmux: Option<XmuxConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_extra"
    )]
    pub extra: Option<serde_json::Value>,
    #[serde(default)]
    pub download_settings: Option<serde_json::Value>,
    #[serde(default, rename = "h2Params")]
    pub h2_params: Option<serde_json::Value>,
    #[serde(default, rename = "sessionIDTable")]
    pub session_id_table: String,
    #[serde(default, rename = "sessionIDLength")]
    pub session_id_length: Option<RangeConfig>,
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default)]
    pub x_padding_key: String,
    #[serde(default)]
    pub x_padding_header: String,
    #[serde(default)]
    pub x_padding_placement: String,
    #[serde(default)]
    pub x_padding_method: String,
    #[serde(default)]
    #[serde(rename = "uplinkHTTPMethod")]
    pub uplink_http_method: String,
    #[serde(default)]
    #[serde(rename = "sessionIDPlacement")]
    pub session_placement: String,
    #[serde(default)]
    #[serde(rename = "sessionIDKey")]
    pub session_key: String,
    #[serde(default)]
    pub seq_placement: String,
    #[serde(default)]
    pub seq_key: String,
    #[serde(default)]
    pub uplink_data_placement: String,
    #[serde(default)]
    pub uplink_data_key: String,
    pub uplink_chunk_size: Option<RangeConfig>,
    #[serde(default)]
    pub server_max_header_bytes: i32,
    #[serde(default)]
    pub max_upload_size: usize,
    #[serde(default)]
    pub max_concurrent_uploads: usize,
}

pub type Config = SplitHttpConfig;

impl SplitHttpConfig {
    pub fn new(path: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            host: host.into(),
            headers: HashMap::new(),
            max_upload_size: 1024 * 1024,
            max_concurrent_uploads: 8,
            ..Default::default()
        }
    }
    pub fn get_normalized_path(&self) -> String {
        let parts: Vec<&str> = self.path.splitn(2, '?').collect();
        let mut path = parts[0].to_string();
        if path.is_empty() || !path.starts_with('/') {
            path = format!("/{}", path);
        }
        if (self.get_normalized_session_placement() == PLACEMENT_PATH
            || self.get_normalized_seq_placement() == PLACEMENT_PATH)
            && !path.ends_with('/')
        {
            path.push('/');
        }
        path
    }
    pub fn get_normalized_query(&self) -> String {
        let parts: Vec<&str> = self.path.splitn(2, '?').collect();
        if parts.len() > 1 {
            parts[1].to_string()
        } else {
            String::new()
        }
    }
    pub fn get_normalized_uplink_http_method(&self) -> &str {
        if self.uplink_http_method.is_empty() {
            "POST"
        } else {
            &self.uplink_http_method
        }
    }
    pub fn get_normalized_sc_max_each_post_bytes(&self) -> RangeConfig {
        match self.sc_max_each_post_bytes {
            Some(rc) if rc.to > 0 => rc,
            _ => RangeConfig::new(1_000_000, 1_000_000),
        }
    }
    pub fn get_normalized_sc_min_posts_interval_ms(&self) -> RangeConfig {
        match self.sc_min_posts_interval_ms {
            Some(rc) if rc.to > 0 => rc,
            _ => RangeConfig::new(30, 30),
        }
    }
    pub fn get_normalized_sc_max_buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts <= 0 {
            30
        } else {
            self.sc_max_buffered_posts as usize
        }
    }
    pub fn get_normalized_sc_stream_up_server_secs(&self) -> RangeConfig {
        match self.sc_stream_up_server_secs {
            Some(rc) if rc.to != 0 => rc,
            _ => RangeConfig::new(20, 80),
        }
    }
    pub fn get_normalized_session_placement(&self) -> &str {
        if self.session_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.session_placement
        }
    }
    pub fn get_normalized_seq_placement(&self) -> &str {
        if self.seq_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.seq_placement
        }
    }
    pub fn get_normalized_uplink_data_placement(&self) -> &str {
        if self.uplink_data_placement.is_empty() {
            PLACEMENT_BODY
        } else {
            &self.uplink_data_placement
        }
    }
    pub fn get_normalized_session_key(&self) -> &str {
        if !self.session_key.is_empty() {
            return &self.session_key;
        }
        match self.get_normalized_session_placement() {
            PLACEMENT_HEADER => "X-Session",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_session",
            _ => "",
        }
    }
    pub fn get_normalized_seq_key(&self) -> &str {
        if !self.seq_key.is_empty() {
            return &self.seq_key;
        }
        match self.get_normalized_seq_placement() {
            PLACEMENT_HEADER => "X-Seq",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_seq",
            _ => "",
        }
    }
    pub fn get_normalized_server_max_header_bytes(&self) -> usize {
        if self.server_max_header_bytes <= 0 {
            8192
        } else {
            self.server_max_header_bytes as usize
        }
    }
    pub fn append_to_path(path: &str, value: &str) -> String {
        if path.ends_with('/') {
            format!("{}{}", path, value)
        } else {
            format!("{}/{}", path, value)
        }
    }
    pub fn extract_meta_from_request(
        &self,
        req_path: &str,
        base_path: &str,
        headers: &HashMap<String, String>,
        query_pairs: &HashMap<String, String>,
        cookies: &HashMap<String, String>,
    ) -> (String, String) {
        let (sp, qp) = (
            self.get_normalized_session_placement(),
            self.get_normalized_seq_placement(),
        );
        let subpath: Vec<&str> =
            if (sp == PLACEMENT_PATH || qp == PLACEMENT_PATH) && req_path.starts_with(base_path) {
                req_path[base_path.len()..]
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                Vec::new()
            };
        let mut path_part = 0;
        let mut get_field = |placement: &str, key: &str| -> String {
            match placement {
                PLACEMENT_PATH => {
                    let v = subpath.get(path_part).copied().unwrap_or("");
                    if !v.is_empty() {
                        path_part += 1;
                    }
                    v.to_string()
                }
                PLACEMENT_QUERY => query_pairs.get(key).cloned().unwrap_or_default(),
                PLACEMENT_HEADER => headers
                    .get(key)
                    .or_else(|| headers.get(&key.to_ascii_lowercase()))
                    .cloned()
                    .unwrap_or_default(),
                PLACEMENT_COOKIE => cookies.get(key).cloned().unwrap_or_default(),
                _ => String::new(),
            }
        };
        let session_id = get_field(sp, self.get_normalized_session_key());
        let seq_str = get_field(qp, self.get_normalized_seq_key());
        (session_id, seq_str)
    }
}

impl<'de> Deserialize<'de> for RangeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let parse = || -> Option<Self> {
            if let Some(n) = value.as_i64() {
                let n = i32::try_from(n).ok()?;
                return Some(Self::new(n, n));
            }
            if let Some(s) = value.as_str() {
                if s.is_empty() {
                    return Some(Self::new(0, 0));
                }
                if let Ok(n) = s.parse::<i32>() {
                    return Some(Self::new(n, n));
                }
                let at = s.char_indices().skip(1).find(|(_, ch)| *ch == '-')?.0;
                return Some(Self::new(s[..at].parse().ok()?, s[at + 1..].parse().ok()?));
            }
            None
        };
        let mut range = parse().ok_or_else(|| serde::de::Error::custom("invalid XHTTP range"))?;
        if range.from > range.to {
            std::mem::swap(&mut range.from, &mut range.to);
        }
        Ok(range)
    }
}
fn present_extra<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}
impl SplitHttpConfig {
    pub fn normalized(&self) -> crate::common::errors::Result<Self> {
        use crate::common::errors::Error;
        let mut c = if let Some(extra) = &self.extra {
            // Go's json.RawMessage distinguishes an absent extra from null.
            // Unmarshalling null into a fresh config leaves its zero value.
            let mut c: Self = if extra.is_null() {
                Self::default()
            } else {
                serde_json::from_value(extra.clone()).map_err(|e| Error::Config(e.to_string()))?
            };
            c.host = self.host.clone();
            c.path = self.path.clone();
            c.mode = self.mode.clone();
            c.extra = None;
            c
        } else {
            self.clone()
        };
        if !matches!(
            c.mode.as_str(),
            "" | "auto" | "packet-up" | "stream-up" | "stream-one"
        ) {
            return Err(Error::Config("unsupported XHTTP mode".into()));
        }
        if let Some(download) = &c.download_settings {
            if c.mode == "stream-one" {
                return Err(Error::Config(
                    "downloadSettings cannot be used with stream-one".into(),
                ));
            }
            super::download::validate(download)?;
        }
        if let Some(r) = c.sc_max_each_post_bytes
            && (r.from < 0 || r.to < 0 || (r.to > 0 && r.from <= 0))
        {
            return Err(Error::Config(
                "`scMaxEachPostBytes` must be greater than 0".into(),
            ));
        }
        if let Some(h2_params) = &c.h2_params {
            // Go parseH2Params: JSON into net/http HTTP2Config.
            let object = h2_params.as_object().ok_or_else(|| {
                Error::Config("failed to parse HTTP2Config: not an object".into())
            })?;
            for (key, value) in object {
                let numeric = matches!(
                    key.as_str(),
                    "MaxConcurrentStreams"
                        | "maxConcurrentStreams"
                        | "InitialWindowSize"
                        | "initialWindowSize"
                        | "MaxFrameSize"
                        | "maxFrameSize"
                        | "MaxHeaderListSize"
                        | "maxHeaderListSize"
                        | "MaxReadFrameSize"
                        | "maxReadFrameSize"
                        | "MaxDecoderHeaderTableSize"
                        | "maxDecoderHeaderTableSize"
                        | "MaxEncoderHeaderTableSize"
                        | "maxEncoderHeaderTableSize"
                );
                if numeric && !value.is_number() {
                    return Err(Error::Config(format!(
                        "failed to parse HTTP2Config: {key} must be a number"
                    )));
                }
            }
        }
        if c.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(Error::Config("XHTTP headers cannot contain host".into()));
        }
        if c.x_padding_bytes
            .is_some_and(|r| r != RangeConfig::default() && (r.from <= 0 || r.to <= 0))
        {
            return Err(Error::Config("xPaddingBytes cannot be disabled".into()));
        }
        if c.uplink_data_placement.is_empty() {
            c.uplink_data_placement = "auto".into();
        }
        if c.xmux.as_ref().is_none_or(|x| {
            x.h_keep_alive_period == 0
                && [
                    x.max_concurrency,
                    x.max_connections,
                    x.c_max_reuse_times,
                    x.h_max_request_times,
                    x.h_max_reusable_secs,
                ]
                .into_iter()
                .all(|r| r.is_none_or(|r| r == RangeConfig::default()))
        }) {
            c.xmux = Some(XmuxConfig {
                max_connections: Some(RangeConfig::new(3, 3)),
                h_max_request_times: Some(RangeConfig::new(600, 900)),
                h_max_reusable_secs: Some(RangeConfig::new(1800, 3000)),
                ..Default::default()
            });
        }
        if let Some(xmux) = &c.xmux
            && xmux.max_connections.is_some_and(|r| r.to > 0)
            && xmux.max_concurrency.is_some_and(|r| r.to > 0)
        {
            return Err(Error::Config(
                "XHTTP maxConnections cannot be specified with maxConcurrency".into(),
            ));
        }
        if !c.session_id_table.is_empty() {
            c.session_id_table = match c.session_id_table.as_str() {
                "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "HEX" => "0123456789ABCDEF",
                "alphabet" => "abcdefghijklmnopqrstuvwxyz",
                "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
                "hex" => "0123456789abcdef",
                "number" => "0123456789",
                other => other,
            }
            .to_owned();
            let length = c.session_id_length.unwrap_or_default();
            if !c.session_id_table.is_ascii() || length.from <= 0 {
                return Err(Error::Config(
                    "invalid XHTTP sessionIDTable/sessionIDLength".into(),
                ));
            }
            // Compare the geometric sum with Go's 2<<30 threshold, saturating
            // once it is reached instead of allocating arbitrarily large ints.
            let threshold = 2u64 << 30;
            let base = c.session_id_table.len() as u64;
            let mut term = base.saturating_pow(length.from as u32).min(threshold);
            let mut room = 0u64;
            if base == 1 {
                room = (i64::from(length.to) - i64::from(length.from) + 1).max(0) as u64;
            } else {
                for _ in length.from..=length.to {
                    room = room.saturating_add(term);
                    if room >= threshold {
                        break;
                    }
                    term = term.saturating_mul(base).min(threshold);
                }
            }
            if room < threshold {
                return Err(Error::Config("XHTTP session ID space is too small".into()));
            }
        }
        for placement in [&c.session_placement, &c.seq_placement] {
            if !matches!(
                placement.as_str(),
                "" | "path" | "query" | "header" | "cookie"
            ) {
                return Err(Error::Config("unsupported XHTTP metadata placement".into()));
            }
        }
        if !matches!(
            c.x_padding_placement.as_str(),
            "" | "header" | "cookie" | "query" | "queryInHeader"
        ) || !matches!(c.x_padding_method.as_str(), "" | "repeat-x" | "tokenish")
        {
            return Err(Error::Config("unsupported XHTTP padding".into()));
        }
        if !matches!(
            c.uplink_data_placement.as_str(),
            "" | "auto" | "body" | "header" | "cookie"
        ) {
            return Err(Error::Config("unsupported XHTTP payload placement".into()));
        }
        if matches!(c.uplink_data_placement.as_str(), "header" | "cookie") && c.mode != "packet-up"
        {
            return Err(Error::Config(
                "XHTTP header/cookie payload requires packet-up".into(),
            ));
        }
        c.uplink_http_method = c.get_normalized_uplink_http_method().to_ascii_uppercase();
        if c.uplink_http_method == "GET" && c.mode != "packet-up" {
            return Err(Error::Config("XHTTP GET upload requires packet-up".into()));
        }
        if c.server_max_header_bytes < 0 {
            return Err(Error::Config("negative XHTTP max header bytes".into()));
        }
        Ok(c)
    }
    pub fn padding_range(&self) -> RangeConfig {
        self.x_padding_bytes
            .filter(|r| r.to != 0)
            .unwrap_or(RangeConfig::new(100, 1000))
    }
    pub fn payload_key(&self) -> &str {
        if self.uplink_data_key.is_empty() {
            if self.uplink_data_placement == "cookie" {
                "x_data"
            } else {
                "X-Data"
            }
        } else {
            &self.uplink_data_key
        }
    }
    pub fn generate_session_id(&self) -> String {
        use rand::RngExt;
        if !self.session_id_table.is_empty() {
            let length = self.session_id_length.unwrap_or_default().rand();
            if length > 0 {
                let mut rng = rand::rng();
                let table = self.session_id_table.as_bytes();
                return (0..length)
                    .map(|_| table[rng.random_range(0..table.len())] as char)
                    .collect();
            }
        }
        crate::common::uuid::Uuid::new_v4().to_string()
    }
    pub fn chunk_range(&self) -> RangeConfig {
        let range = self
            .uplink_chunk_size
            .filter(|r| r.to != 0)
            .unwrap_or_else(|| match self.uplink_data_placement.as_str() {
                "cookie" => RangeConfig::new(2048, 3072),
                "header" => RangeConfig::new(3000, 4000),
                _ => self.get_normalized_sc_max_each_post_bytes(),
            });
        RangeConfig::new(range.from.max(64), range.to.max(64))
    }
}
