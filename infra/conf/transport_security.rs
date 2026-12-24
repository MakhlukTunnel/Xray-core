//! TLS JSON and TypedMessage conversion corresponding to infra/conf/transport_security.go.
use crate::common::errors::{Error, Result};
use crate::transport::internet::tls::config_pb::{Certificate, Config, certificate::Usage};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsCertificateConfig {
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default, rename = "certificateFile")]
    pub certificate_file: Option<String>,
    #[serde(default, rename = "keyFile")]
    pub key_file: Option<String>,
    #[serde(default)]
    pub certificate: Option<Vec<String>>,
    #[serde(default)]
    pub key: Option<Vec<String>>,
    #[serde(default, rename = "oneTimeLoading")]
    pub one_time_loading: bool,
    #[serde(default, rename = "ocspStapling")]
    pub ocsp_stapling: u64,
    #[serde(default, rename = "buildChain")]
    pub build_chain: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsSettingsConfig {
    #[serde(default, rename = "serverName")]
    pub server_name: Option<String>,
    #[serde(default, rename = "allowInsecure")]
    pub allow_insecure: Option<bool>,
    #[serde(default, rename = "pinnedPeerCertSha256")]
    pub pinned_peer_cert_sha256: Option<String>,
    #[serde(default, rename = "verifyPeerCertByName")]
    pub verify_peer_cert_by_name: Option<String>,
    #[serde(default, rename = "enableSessionResumption")]
    pub enable_session_resumption: bool,
    #[serde(default, rename = "disableSystemRoot")]
    pub disable_system_root: bool,
    #[serde(default, rename = "useSystemCA", alias = "useSystemCa")]
    pub use_system_ca: bool,
    #[serde(default, rename = "minVersion")]
    pub min_version: String,
    #[serde(default, rename = "maxVersion")]
    pub max_version: String,
    #[serde(default, deserialize_with = "super::router::optional_string_list")]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub certificates: Option<Vec<TlsCertificateConfig>>,
    #[serde(default, rename = "echServerKeys")]
    pub ech_server_keys: Option<String>,
    #[serde(default, rename = "echConfigList")]
    pub ech_config_list: Option<String>,
    #[serde(default, rename = "echSockopt")]
    pub ech_sockopt: Option<serde_json::Value>,
    #[serde(
        default,
        rename = "curvePreferences",
        deserialize_with = "super::router::optional_string_list"
    )]
    pub curve_preferences: Option<Vec<String>>,
}

fn read_file_or_lines(path: Option<&str>, lines: Option<&[String]>) -> Result<Vec<u8>> {
    if let Some(path) = path.filter(|p| !p.is_empty()) {
        return std::fs::read(path).map_err(Error::Io);
    }
    lines
        .filter(|v| !v.is_empty())
        .map(|v| v.join("\n").into_bytes())
        .ok_or_else(|| Error::Config("both TLS file and bytes are empty".into()))
}

impl TlsCertificateConfig {
    pub(super) fn certificate_bytes(&self) -> Result<Vec<u8>> {
        read_file_or_lines(
            self.certificate_file.as_deref(),
            self.certificate.as_deref(),
        )
    }

    pub(super) fn build(&self) -> Result<Certificate> {
        let certificate = self.certificate_bytes()?;
        let certificate_path = self.certificate_file.clone().unwrap_or_default();
        let key_path = self.key_file.clone().unwrap_or_default();
        let key = if key_path.is_empty() && self.key.as_ref().is_none_or(Vec::is_empty) {
            Vec::new()
        } else {
            read_file_or_lines(Some(&key_path), self.key.as_deref())?
        };
        let usage = match self
            .usage
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "verify" => Usage::AuthorityVerify,
            "issue" => Usage::AuthorityIssue,
            _ => Usage::Encipherment,
        };
        Ok(Certificate {
            certificate,
            key,
            usage: usage as i32,
            one_time_loading: self.one_time_loading
                || (certificate_path.is_empty() && key_path.is_empty()),
            certificate_path,
            key_path,
            ocsp_stapling: self.ocsp_stapling,
            build_chain: self.build_chain,
        })
    }
}

impl TlsSettingsConfig {
    /// The OneRing marker in `serverName`
    /// (`onering:REAL:BUG`), parsed to (real, bug); `None` for
    /// ordinary names. Malformed markers are a config error.
    pub(crate) fn one_ring(&self) -> Result<Option<(String, String)>> {
        match self.server_name.as_deref() {
            Some(name) => crate::transport::internet::tls::parse_one_ring_server_name(name)
                .map_err(Error::Config),
            None => Ok(None),
        }
    }

    /// Resolve the OneRing marker in place, like the mt-box
    /// baseline parser: serverName becomes REAL, the bug name
    /// rides in the internal `onering:BUG` fingerprint (the
    /// configured fingerprint is ignored), ALPN is forced to
    /// http/1.1 and certificate verification is disabled (see
    /// `peer_policy`). Returns the bug name when OneRing was
    /// selected. Callers validate the user-written fingerprint
    /// before calling this, so a directly written
    /// `onering:...` fingerprint stays an unknown-fingerprint
    /// error.
    pub(crate) fn apply_one_ring(&mut self) -> Result<Option<String>> {
        let Some((real, bug)) = self.one_ring()? else {
            return Ok(None);
        };
        if self
            .ech_config_list
            .as_deref()
            .is_some_and(|v| !v.is_empty())
        {
            return Err(Error::Config(
                "OneRing's custom ClientHello cannot be combined with ECH".into(),
            ));
        }
        self.server_name = Some(real);
        self.fingerprint = Some(format!("onering:{bug}"));
        self.alpn = Some(vec!["http/1.1".to_owned()]);
        Ok(Some(bug))
    }

    pub(crate) fn peer_policy(&self) -> Result<crate::transport::internet::tls::PeerPolicy> {
        // Deliberate deviation from Go, user decision 2026-12-19:
        // Go 26.11.9 removed allowInsecure in favour of
        // pinnedPeerCertSha256 / verifyPeerCertByName, but
        // allowInsecure=true stays accepted here (same standing
        // as vless/trojan without TLS). Runtime semantics are
        // Go InsecureSkipVerify: chain/hostname skipped, the
        // CertificateVerify signature still verified. Combining
        // it with pins/names is rejected by PeerPolicy::new.
        fn entries(value: &Option<String>) -> impl Iterator<Item = &str> {
            value
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }
        if self.alpn.as_deref().is_some_and(|values| {
            values.len() > 1 && values.iter().any(|p| p.eq_ignore_ascii_case("fromMitm"))
        }) {
            return Err(Error::Config("fromMitm must be the only ALPN value".into()));
        }
        // OneRing (`onering:REAL:BUG` serverName, or the
        // internal `onering:BUG` fingerprint it resolves to)
        // disables certificate verification and cannot be
        // combined with pins or name constraints (mt-box
        // baseline contract).
        let one_ring = self.one_ring()?.is_some()
            || self
                .fingerprint
                .as_deref()
                .is_some_and(|f| f.to_ascii_lowercase().starts_with("onering:"));
        if one_ring
            && (entries(&self.pinned_peer_cert_sha256).next().is_some()
                || entries(&self.verify_peer_cert_by_name).next().is_some())
        {
            return Err(Error::Config(
                "OneRing disables certificate verification and cannot be combined with certificate pins or name constraints".into(),
            ));
        }
        let pins = entries(&self.pinned_peer_cert_sha256)
            .map(|s| {
                let mut pin = [0; 32];
                crate::common::hex::decode_to_slice(s.replace(':', ""), &mut pin)
                    .map_err(|e| Error::Config(format!("invalid pinnedPeerCertSha256: {e}")))?;
                Ok(pin)
            })
            .collect::<Result<Vec<_>>>()?;
        let names = entries(&self.verify_peer_cert_by_name)
            .map(str::to_owned)
            .collect();
        crate::transport::internet::tls::PeerPolicy::new(
            self.allow_insecure.unwrap_or(false) || one_ring,
            pins,
            names,
        )
    }

    /// Client ECH settings, when `echConfigList` is configured.
    pub(crate) fn ech_settings(&self) -> Option<crate::transport::internet::tls::ech::EchSettings> {
        let config_list = self.ech_config_list.clone().filter(|v| !v.is_empty())?;
        let sockopt = self
            .ech_sockopt
            .as_ref()
            .filter(|v| !v.is_null())
            .and_then(|value| {
                super::transport_sockopt::socket_config_pb(value, "")
                    .ok()
                    .map(|socket| super::transport_sockopt::socket_options_from_pb(&socket))
            });
        Some(crate::transport::internet::tls::ech::EchSettings {
            config_list,
            sockopt,
        })
    }

    /// Decoded `echServerKeys` bytes (empty when unset/invalid
    /// base64; Go rejects invalid base64 at Build, and the
    /// runtime build path validates through `build()`).
    pub(crate) fn ech_server_keys_bytes(&self) -> Vec<u8> {
        self.ech_server_keys
            .as_deref()
            .filter(|v| !v.is_empty())
            .and_then(|value| crate::transport::internet::tls::ech::go_base64_decode(value).ok())
            .unwrap_or_default()
    }

    pub(crate) fn build(&self) -> Result<Config> {
        // Validate the user-written fingerprint first (unless
        // the OneRing marker selects OneRing, which ignores the
        // configured fingerprint): a directly written
        // `onering:...` fingerprint is unknown here; only the
        // serverName marker selects OneRing.
        let raw_fingerprint = self
            .fingerprint
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if self.one_ring()?.is_none()
            && !raw_fingerprint.is_empty()
            && !crate::transport::internet::tls::fingerprint::is_known(&raw_fingerprint)
        {
            return Err(Error::Config(format!(
                "unknown \"fingerprint\": {raw_fingerprint}"
            )));
        }
        // OneRing resolves to REAL + the internal `onering:BUG`
        // fingerprint + forced http/1.1 ALPN, which the
        // protobuf carries as-is; the API builder turns that
        // fingerprint back into the OneRing client (verification
        // off), so an explicit allowInsecure alongside the
        // marker is representable and not an error.
        let mut resolved = self.clone();
        let one_ring = resolved.apply_one_ring()?.is_some();
        let this = if one_ring { &resolved } else { self };
        // The protobuf schema has no allowInsecure field, so a
        // JSON config using it (accepted at runtime per the user
        // decision above) cannot be represented in protobuf.
        // Error explicitly instead of silently dropping it when
        // converting or sending a handler to another process.
        if self.allow_insecure.unwrap_or(false) && !one_ring {
            return Err(Error::Unsupported(
                "allowInsecure in Xray TLS protobuf".into(),
            ));
        }
        let next_protocol = this.alpn.clone().unwrap_or_default();
        let fingerprint = this
            .fingerprint
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let (pinned_peer_cert_sha256, verify_peer_cert_by_name) = match this.peer_policy()? {
            crate::transport::internet::tls::PeerPolicy::Constrained { pins, names } => {
                (pins.into_iter().map(Vec::from).collect(), names)
            }
            _ => (vec![], vec![]),
        };
        // Go TLSConfig.Build ECH fields.
        let ech_server_keys = match this.ech_server_keys.as_deref() {
            Some(value) if !value.is_empty() => {
                crate::transport::internet::tls::ech::go_base64_decode(value)
                    .map_err(|_| Error::Config(format!("invalid ECH Config{value}")))?
            }
            _ => Vec::new(),
        };
        let ech_socket_settings = match &this.ech_sockopt {
            Some(value) if !value.is_null() => Some(
                super::transport_sockopt::socket_config_pb(value, "").map_err(|err| {
                    Error::Config(format!("Failed to build ech sockopt. > {err}"))
                })?,
            ),
            _ => None,
        };
        Ok(Config {
            ech_server_keys,
            ech_config_list: this.ech_config_list.clone().unwrap_or_default(),
            ech_socket_settings,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            certificate: this
                .certificates
                .iter()
                .flatten()
                .map(TlsCertificateConfig::build)
                .collect::<Result<_>>()?,
            server_name: this.server_name.clone().unwrap_or_default(),
            next_protocol,
            fingerprint,
            enable_session_resumption: this.enable_session_resumption,
            disable_system_root: this.disable_system_root,
            use_system_ca: this.use_system_ca,
            min_version: this.min_version.clone(),
            max_version: this.max_version.clone(),
            curve_preferences: this.curve_preferences.clone().unwrap_or_default(),
            ..Default::default()
        })
    }
}
