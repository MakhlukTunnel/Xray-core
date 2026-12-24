//! MASQUE transport configuration: mirrors
//! `transport/internet/masque/config.go` plus the JSON build in
//! `infra/conf/transport_method.go` (`MasqueConfig.Build`).

use super::config_pb::{Config, RangeConfig, Warp, XmuxConfig};
use crate::common::base64::Engine;
use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

pub const PROTOCOL_NAME: &str = "masque";
pub const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
pub const WARP_HOST: &str = "cloudflareaccess.com";
pub const WARP_PATH: &str = "/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAlive {
    Default,
    Period(Duration),
    Disabled,
}

impl KeepAlive {
    /// Resolve against the dialer default; `None` disables.
    pub fn resolve(self, default: Duration) -> Option<Duration> {
        match self {
            KeepAlive::Default => Some(default),
            KeepAlive::Period(period) => Some(period),
            KeepAlive::Disabled => None,
        }
    }
}

impl Config {
    /// Protocol config creator default, like Go's registered creator.
    pub fn default_config() -> Self {
        Self {
            path: DEFAULT_PATH.to_string(),
            ..Default::default()
        }
    }

    /// Go `Config.keepAlivePeriod` is signed: zero (or no xmux)
    /// selects the dialer default, positive is the period, and
    /// negative disables keepalive entirely.
    pub fn keep_alive_period(&self) -> KeepAlive {
        match &self.xmux {
            None => KeepAlive::Default,
            Some(xmux) => match xmux.h_keep_alive_period {
                0 => KeepAlive::Default,
                secs if secs > 0 => KeepAlive::Period(Duration::from_secs(secs as u64)),
                _ => KeepAlive::Disabled,
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueWarpSettings {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub address: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueXmuxSettings {
    #[serde(default)]
    pub max_concurrency: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    #[serde(default)]
    pub max_connections: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    #[serde(default)]
    pub c_max_reuse_times: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    #[serde(default)]
    pub h_max_request_times: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    #[serde(default)]
    pub h_max_reusable_secs: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    #[serde(default)]
    pub h_keep_alive_period: i64,
}

impl MasqueXmuxSettings {
    fn range(
        value: Option<crate::transport::internet::splithttp::config::RangeConfig>,
    ) -> RangeConfig {
        match value {
            Some(range) => RangeConfig {
                from: range.from,
                to: range.to,
            },
            None => RangeConfig { from: 0, to: 0 },
        }
    }

    fn is_zero(&self) -> bool {
        let zero = |r: &Option<crate::transport::internet::splithttp::config::RangeConfig>| {
            r.is_none_or(|range| range.from == 0 && range.to == 0)
        };
        zero(&self.max_concurrency)
            && zero(&self.max_connections)
            && zero(&self.c_max_reuse_times)
            && zero(&self.h_max_request_times)
            && zero(&self.h_max_reusable_secs)
            && self.h_keep_alive_period == 0
    }
}

/// JSON `masqueSettings`, mirroring Go `MasqueConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueSettings {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub pass: String,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub warp: Option<MasqueWarpSettings>,
    #[serde(default)]
    pub xmux: MasqueXmuxSettings,
}

impl MasqueSettings {
    /// Go `MasqueConfig.Build`, error texts included.
    pub fn build(&self) -> Result<Config> {
        let mut warp = None;
        let mut host = self.host.clone();
        let mut path = self.path.clone();
        if let Some(warp_settings) = &self.warp {
            if !self.user.is_empty() || !self.pass.is_empty() {
                return Err(Error::Config(
                    "\"user\" and \"pass\" can't be used with \"warp\"".into(),
                ));
            }
            let private_key = parse_warp_private_key(&warp_settings.private_key).map_err(|e| {
                Error::Config(format!(
                    "invalid \"privateKey\" in \"warp\" > {}",
                    strip_config_prefix(&e)
                ))
            })?;
            let public_key = parse_warp_public_key(&warp_settings.public_key).map_err(|e| {
                Error::Config(format!(
                    "invalid \"publicKey\" in \"warp\" > {}",
                    strip_config_prefix(&e)
                ))
            })?;
            let address = parse_warp_address(&warp_settings.address)?;
            warp = Some(Warp {
                private_key,
                public_key,
                address,
            });
            if host.is_empty() {
                host = WARP_HOST.to_string();
            }
            if path.is_empty() {
                path = WARP_PATH.to_string();
            }
        }
        if path.is_empty() {
            path = DEFAULT_PATH.to_string();
        }
        for (from, to) in [
            ("{target}", "*"),
            ("{ipproto}", "*"),
            ("{?target,ipproto}", "?target=*&ipproto=*"),
            ("{?ipproto,target}", "?ipproto=*&target=*"),
            ("{&target,ipproto}", "&target=*&ipproto=*"),
            ("{&ipproto,target}", "&ipproto=*&target=*"),
        ] {
            path = path.replace(from, to);
        }
        if !path.starts_with('/') || path.contains('{') || path.contains('}') {
            return Err(Error::Config(format!(
                "invalid \"path\": {path}, only the variables {{target}} and {{ipproto}} are supported"
            )));
        }
        if !host.is_empty() && !valid_host(&host) {
            return Err(Error::Config(format!("invalid \"host\": {host}")));
        }
        if let Some(headers) = &self.headers {
            for (key, value) in headers {
                if !valid_header_field_name(key) || !valid_header_field_value(value) {
                    return Err(Error::Config(format!(
                        "invalid header in \"headers\": {key:?}"
                    )));
                }
                match key.to_ascii_lowercase().as_str() {
                    "host" | "capsule-protocol" => {
                        return Err(Error::Config(format!(
                            "\"headers\" can't contain \"{key}\""
                        )));
                    }
                    "authorization" if !self.user.is_empty() || !self.pass.is_empty() => {
                        return Err(Error::Config(format!(
                            "\"headers\" can't contain \"{key}\" when \"user\" or \"pass\" is set"
                        )));
                    }
                    _ => {}
                }
            }
        }
        let mut headers = self.headers.clone();
        if !self.user.is_empty() || !self.pass.is_empty() {
            if self.user.contains(':') {
                return Err(Error::Config(format!("invalid \"user\": {}", self.user)));
            }
            let credentials = crate::common::base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", self.user, self.pass));
            headers
                .get_or_insert_with(HashMap::new)
                .insert("Authorization".to_string(), format!("Basic {credentials}"));
        }
        let mut xmux = self.xmux;
        if xmux.max_connections.is_some_and(|r| r.to > 0)
            && xmux.max_concurrency.is_some_and(|r| r.to > 0)
        {
            return Err(Error::Config(
                "maxConnections cannot be specified together with maxConcurrency".into(),
            ));
        }
        if xmux.is_zero() {
            xmux.max_connections =
                Some(crate::transport::internet::splithttp::config::RangeConfig::new(1, 1));
            xmux.h_max_reusable_secs =
                Some(crate::transport::internet::splithttp::config::RangeConfig::new(1800, 3000));
        }
        Ok(Config {
            host,
            path,
            headers: headers.unwrap_or_default(),
            warp,
            xmux: Some(XmuxConfig {
                max_concurrency: Some(MasqueXmuxSettings::range(xmux.max_concurrency)),
                max_connections: Some(MasqueXmuxSettings::range(xmux.max_connections)),
                c_max_reuse_times: Some(MasqueXmuxSettings::range(xmux.c_max_reuse_times)),
                h_max_request_times: Some(MasqueXmuxSettings::range(xmux.h_max_request_times)),
                h_max_reusable_secs: Some(MasqueXmuxSettings::range(xmux.h_max_reusable_secs)),
                h_keep_alive_period: xmux.h_keep_alive_period,
            }),
        })
    }
}

fn strip_config_prefix(err: &Error) -> String {
    let text = err.to_string();
    text.strip_prefix("Configuration error: ")
        .unwrap_or(&text)
        .to_string()
}

/// Go: `url.Parse("https://"+host)` must round-trip `u.Host == host`.
fn valid_host(host: &str) -> bool {
    let Ok(parsed) = crate::common::url::Url::parse(&format!("https://{host}")) else {
        return false;
    };
    if parsed.username() != ""
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(parsed_host) = parsed.host_str() else {
        return false;
    };
    let authority = if parsed_host.contains(':') {
        format!("[{parsed_host}]")
    } else {
        parsed_host.to_string()
    };
    let authority = match parsed.port() {
        Some(port) => format!("{authority}:{port}"),
        None => authority,
    };
    authority.eq_ignore_ascii_case(host)
}

/// golang.org/x/net/http/httpguts.ValidHeaderFieldName (RFC 7230 token).
fn valid_header_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// httpguts.ValidHeaderFieldValue.
fn valid_header_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

fn parse_warp_address(list: &[String]) -> Result<Vec<String>> {
    if list.is_empty() {
        return Err(Error::Config("\"address\" in \"warp\" is not set".into()));
    }
    let mut v4 = false;
    let mut v6 = false;
    let mut address = Vec::with_capacity(list.len());
    for entry in list {
        let prefix = match entry.parse::<super::connectip::Prefix>() {
            Ok(prefix) => prefix,
            Err(_) => match entry.parse::<IpAddr>() {
                Ok(addr) => {
                    let bits = if addr.is_ipv4() { 32 } else { 128 };
                    super::connectip::Prefix::new(addr, bits)
                }
                Err(_) => {
                    return Err(Error::Config(format!(
                        "invalid \"address\" in \"warp\": {entry}"
                    )));
                }
            },
        };
        if (prefix.is_ipv4() && v4) || (!prefix.is_ipv4() && v6) {
            return Err(Error::Config(
                "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address".into(),
            ));
        }
        v4 = v4 || prefix.is_ipv4();
        v6 = v6 || !prefix.is_ipv4();
        address.push(prefix.to_string());
    }
    Ok(address)
}

fn decode_warp_key(value: &str) -> Result<Vec<u8>> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::Config("empty key".into()));
    }
    if let Some(der) = decode_pem(value) {
        return Ok(der);
    }
    crate::common::base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| Error::Config(format!("neither PEM nor base64 > {e}")))
}

/// Go `pem.Decode`: first PEM block wins, surrounding text is ignored.
fn decode_pem(value: &str) -> Option<Vec<u8>> {
    let begin = value.find("-----BEGIN ")?;
    let rest = &value[begin + "-----BEGIN ".len()..];
    let header_end = rest.find("-----")?;
    let after_header = &rest[header_end + 5..];
    let end = after_header.find("-----END ")?;
    let body: String = after_header[..end]
        .lines()
        .filter(|line| !line.contains(':'))
        .collect::<Vec<_>>()
        .join("");
    crate::common::base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .ok()
}

fn parse_warp_public_key(value: &str) -> Result<Vec<u8>> {
    let der = decode_warp_key(value)?;
    if !is_valid_spki(&der) {
        return Err(Error::Config("not a PKIX public key".into()));
    }
    Ok(der)
}

fn parse_warp_private_key(value: &str) -> Result<Vec<u8>> {
    use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    let der = decode_warp_key(value)?;
    let key = p256::SecretKey::from_pkcs8_der(&der)
        .or_else(|_| p256::SecretKey::from_sec1_der(&der))
        .map_err(|_| {
            // Distinguish a well-formed non-P256 key like Go does.
            if looks_like_private_key(&der) {
                Error::Config("not an ECDSA P-256 key".into())
            } else {
                Error::Config("neither a PKCS #8 nor a SEC 1 private key".into())
            }
        })?;
    key.to_pkcs8_der()
        .map(|document| document.as_bytes().to_vec())
        .map_err(|e| Error::Config(e.to_string()))
}

/// Structural DER check used only to pick Go's error text: a SEQUENCE
/// whose first element is an INTEGER (PKCS#8 version / SEC 1 version).
fn looks_like_private_key(der: &[u8]) -> bool {
    let Some((tag, content, _)) = read_tlv(der) else {
        return false;
    };
    if tag != 0x30 {
        return false;
    }
    matches!(read_tlv(content), Some((0x02, _, _)))
}

/// Structural SubjectPublicKeyInfo check (Go `x509.ParsePKIXPublicKey`
/// accepts several algorithms; WARP compares the SPKI bytes later).
pub(crate) fn is_valid_spki(der: &[u8]) -> bool {
    let Some((0x30, content, consumed)) = read_tlv(der) else {
        return false;
    };
    if consumed != der.len() {
        return false;
    }
    let Some((0x30, algorithm, used)) = read_tlv(content) else {
        return false;
    };
    let Some((0x06, _oid, _)) = read_tlv(algorithm) else {
        return false;
    };
    let Some((0x03, bit_string, used2)) = read_tlv(&content[used..]) else {
        return false;
    };
    used + used2 == content.len() && !bit_string.is_empty() && bit_string[0] <= 7
}

/// Read one DER TLV; returns tag, content and total bytes consumed.
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *data.first()?;
    let first_len = *data.get(1)?;
    let (length, header_len) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return None;
        }
        let mut length = 0usize;
        for &byte in &data[2..2 + count] {
            length = (length << 8) | byte as usize;
        }
        (length, 2 + count)
    };
    let end = header_len.checked_add(length)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[header_len..end], end))
}
