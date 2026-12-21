use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcConfig {
    #[serde(default)]
    pub authority: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub multi_mode: bool,
    #[serde(default)]
    pub idle_timeout: u32,
    #[serde(default)]
    pub health_check_timeout: u32,
    #[serde(default)]
    pub permit_without_stream: bool,
    #[serde(default)]
    pub initial_windows_size: i32,
    #[serde(default)]
    pub user_agent: String,
}

impl GrpcConfig {
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            idle_timeout: 10,
            health_check_timeout: 20,
            ..Default::default()
        }
    }

    /// Go `Config.getServiceName` (config.go): a plain name is
    /// path-escaped as one segment; a name starting with `/` is a
    /// custom path whose middle segments (everything between the
    /// first and last `/`) form the service name, each escaped.
    pub fn get_service_name(&self) -> String {
        if !self.service_name.starts_with('/') {
            return path_escape(&self.service_name);
        }
        let last_index = match self.service_name.rfind('/') {
            Some(index) if index >= 1 => index,
            _ => 1,
        };
        let raw = &self.service_name[1..last_index];
        raw.split('/')
            .map(path_escape)
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Go `Config.getTunStreamName`: `Tun` for a plain name; for a
    /// custom path, the part after the last `/` up to the first `|`.
    pub fn get_tun_stream_name(&self) -> String {
        if !self.service_name.starts_with('/') {
            return "Tun".to_string();
        }
        let ending = &self.service_name[self.service_name.rfind('/').unwrap() + 1..];
        path_escape(ending.split('|').next().unwrap_or_default())
    }

    /// Go `Config.getTunMultiStreamName`: `TunMulti` for a plain
    /// name; for a custom path, the part after the last `/` — the
    /// whole ending on the client side (no `|`), or the second
    /// `|`-separated part on the server side.
    pub fn get_tun_multi_stream_name(&self) -> String {
        if !self.service_name.starts_with('/') {
            return "TunMulti".to_string();
        }
        let ending = &self.service_name[self.service_name.rfind('/').unwrap() + 1..];
        let parts: Vec<&str> = ending.split('|').collect();
        if parts.len() == 1 {
            path_escape(parts[0])
        } else {
            path_escape(parts[1])
        }
    }

    /// The `:path` of the Tun (or TunMulti, when `multi`) stream:
    /// `/{service}/{stream}`, as built by Go
    /// `encoding.TunCustomName` / `TunMultiCustomName`.
    pub fn stream_path(&self, multi: bool) -> String {
        let stream = if multi {
            self.get_tun_multi_stream_name()
        } else {
            self.get_tun_stream_name()
        };
        format!("/{}/{}", self.get_service_name(), stream)
    }
}

/// Go `url.PathEscape` (encodePathSegment): unreserved bytes plus
/// the sub-delims `$ & + : = @` pass through; everything else is
/// `%XX` with uppercase hex. Note `/`, `;`, `,` and `?` are escaped.
pub fn path_escape(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let unescaped = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@'
            );
        if unescaped {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
