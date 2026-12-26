//! SlowDNS stream settings shared by all outbound protocols.
use super::dns::codec::compute_capacity;
use crate::common::errors::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};

const QTYPE_NAMES: &[(&str, u16)] = &[
    ("ns", 2),
    ("cname", 5),
    ("soa", 6),
    ("null", 10),
    ("ptr", 12),
    ("hinfo", 13),
    ("mx", 15),
    ("txt", 16),
    ("srv", 33),
    ("naptr", 35),
    ("dname", 39),
    ("rrsig", 46),
    ("dnskey", 48),
    ("svcb", 64),
    ("spf", 99),
    ("uri", 256),
    ("caa", 257),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverTransport {
    Udp,
    Tls,
    Https,
}
impl ResolverTransport {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Udp => 53,
            Self::Tls => 853,
            Self::Https => 443,
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum ResolverAddress {
    Ip(IpAddr),
    Domain(String),
}
impl fmt::Debug for ResolverAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Domain(d) => d.fmt(f),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    pub transport: ResolverTransport,
    pub address: ResolverAddress,
    pub port: u16,
    pub path: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub domain: String,
    pub public_key: Option<[u8; 32]>,
    pub resolvers: Vec<Resolver>,
    pub port: u16,
    pub qtype: u16,
    pub qtype_auto: bool,
    pub udp_limit: u16,
    pub resolver_name: Option<String>,
    pub parallel_polls: usize,
    pub kcp_window: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JsonSettings {
    pub domain: String,
    #[serde(default, rename = "publicKey")]
    pub public_key: String,
    #[serde(default)]
    pub resolver: ResolverInput,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub qtype: Option<String>,
    #[serde(default)]
    pub udp_limit: Option<u16>,
    #[serde(default)]
    pub resolver_name: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_file: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub max_sessions: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub max_streams_per_session: Option<usize>,
    #[serde(default)]
    pub outbound_queue_bytes: Option<usize>,
    #[serde(default)]
    pub parallel_polls: Option<usize>,
    #[serde(default)]
    pub kcp_window: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResolverInput {
    One(String),
    Many(Vec<String>),
}
impl Default for ResolverInput {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}
impl JsonSettings {
    /// Build the transport payload used inside Xray StreamConfig/TypedMessage.
    /// Multiple resolvers and resolverName have no representation in this
    /// extension schema yet; reject them instead of dropping configuration.
    pub fn build_protobuf(&self, inbound: bool) -> Result<super::config_pb::Config> {
        if inbound {
            self.build_server()?;
        } else {
            self.build()?;
        }
        if self.resolver_name.is_some() || self.port.is_some() {
            return Err(Error::Unsupported(
                "SlowDNS protobuf resolverName/port override".into(),
            ));
        }
        let server = match &self.resolver {
            ResolverInput::One(value) if !value.contains(',') => value.clone(),
            ResolverInput::Many(values) if values.len() <= 1 => {
                values.first().cloned().unwrap_or_default()
            }
            _ => {
                return Err(Error::Unsupported(
                    "SlowDNS protobuf multiple resolvers".into(),
                ));
            }
        };
        fn number(value: Option<usize>) -> Result<u32> {
            value
                .unwrap_or(0)
                .try_into()
                .map_err(|_| Error::Config("SlowDNS protobuf value outside uint32".into()))
        }
        Ok(super::config_pb::Config {
            domain: self.domain.clone(),
            server,
            pubkey: self.public_key.clone(),
            privkey: self.private_key.clone().unwrap_or_default(),
            private_key_file: self.private_key_file.clone().unwrap_or_default(),
            qtype: if inbound {
                String::new()
            } else {
                self.qtype.clone().unwrap_or_else(|| "auto".into())
            },
            mtu: u32::from(self.mtu.or(self.udp_limit).unwrap_or(1232)),
            max_sessions: number(self.max_sessions)?,
            max_streams: number(self.max_streams)?,
            max_streams_per_session: number(self.max_streams_per_session)?,
            outbound_queue_bytes: number(self.outbound_queue_bytes)?,
            parallel_polls: number(self.parallel_polls)?,
            kcp_window: self.kcp_window.unwrap_or(0),
            ..Default::default()
        })
    }
    pub fn build_server(&self) -> Result<super::server::Settings> {
        if !self.public_key.is_empty()
            || !matches!(&self.resolver, ResolverInput::Many(v) if v.is_empty())
            || self.port.is_some()
            || self.qtype.is_some()
            || self.resolver_name.is_some()
            || self.parallel_polls.is_some()
        {
            return Err(Error::Config(
                "SlowDNS inbound cannot use client resolver/publicKey/qtype settings".into(),
            ));
        }
        if self.mtu.is_some() && self.udp_limit.is_some() {
            return Err(Error::Config(
                "SlowDNS inbound accepts mtu or udpLimit, not both".into(),
            ));
        }
        // Key optional: no privateKey/privateKeyFile runs the
        // unauthenticated Noise NN mode; a key keeps NK.
        let text = match (&self.private_key, &self.private_key_file) {
            (Some(text), None) => Some(text.clone()),
            (None, Some(path)) => Some(std::fs::read_to_string(path)?),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(Error::Config(
                    "SlowDNS inbound accepts at most one of privateKey/privateKeyFile".into(),
                ));
            }
        };
        let key = match text.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(text) => {
                if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Config(
                        "SlowDNS private key must be 64 hexadecimal characters".into(),
                    ));
                }
                let mut key = [0; 32];
                for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                    key[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
                }
                Some(key)
            }
        };
        let domain = self.domain.trim_end_matches('.').to_ascii_lowercase();
        validate_domain(&domain)?;
        let labels: Vec<_> = domain.split('.').map(|s| s.as_bytes().to_vec()).collect();
        if super::dns::query::max_datagram(&labels, 3) < 80 {
            return Err(Error::Config("SlowDNS domain is too long for KCP".into()));
        }
        let settings = super::server::Settings {
            domain,
            private_key: key,
            udp_limit: usize::from(self.mtu.or(self.udp_limit).unwrap_or(1232)),
            max_sessions: self.max_sessions.unwrap_or(64),
            max_streams: self.max_streams.unwrap_or(256),
            max_streams_per_session: self.max_streams_per_session.unwrap_or(64),
            outbound_queue_bytes: self.outbound_queue_bytes.unwrap_or(4 * 1024 * 1024),
            kcp_window: validate_kcp_window(self.kcp_window, 1024)?,
        };
        settings.validate()?;
        Ok(settings)
    }
    pub fn build(&self) -> Result<Settings> {
        if self.private_key.is_some()
            || self.private_key_file.is_some()
            || self.mtu.is_some()
            || self.max_sessions.is_some()
            || self.max_streams.is_some()
            || self.max_streams_per_session.is_some()
            || self.outbound_queue_bytes.is_some()
        {
            return Err(Error::Config(
                "SlowDNS outbound cannot use server settings".into(),
            ));
        }
        let domain = self.domain.trim_end_matches('.').to_ascii_lowercase();
        validate_domain(&domain)?;
        // Key optional: empty publicKey runs Noise NN.
        let key_text = self.public_key.trim();
        let key = if key_text.is_empty() {
            None
        } else {
            if key_text.len() != 64 || !key_text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Config(
                    "SlowDNS publicKey must be 64 hexadecimal characters".into(),
                ));
            }
            let mut key = [0u8; 32];
            for (i, pair) in key_text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                key[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            Some(key)
        };
        let entries: Vec<&str> = match &self.resolver {
            ResolverInput::One(s) => s.split(',').map(str::trim).collect(),
            ResolverInput::Many(v) => v.iter().map(|s| s.trim()).collect(),
        };
        if entries.is_empty() || entries.iter().any(|s| s.is_empty()) {
            return Err(Error::Config(
                "SlowDNS resolver requires at least one non-empty entry".into(),
            ));
        }
        let resolvers = entries
            .into_iter()
            .map(parse_resolver)
            .collect::<Result<Vec<_>>>()?;
        let port = self.port.unwrap_or(0);
        if port == 0 && self.port.is_some() {
            return Err(Error::Config("SlowDNS port must be 1..=65535".into()));
        }
        let qtype_name = self.qtype.as_deref().unwrap_or("auto").to_ascii_lowercase();
        let qtype_auto = qtype_name == "auto";
        let qtype = if qtype_auto {
            16
        } else {
            QTYPE_NAMES
                .iter()
                .find(|(n, _)| *n == qtype_name)
                .map(|(_, v)| *v)
                .ok_or_else(|| Error::Config("SlowDNS qtype is unsupported".into()))?
        };
        let udp_limit = self.udp_limit.unwrap_or(1232);
        if !(512..=4096).contains(&udp_limit) {
            return Err(Error::Config("SlowDNS udpLimit must be 512..=4096".into()));
        }
        if compute_capacity(qtype, udp_limit as usize) == 0 {
            return Err(Error::Config(
                "SlowDNS settings leave no carrier payload capacity".into(),
            ));
        }
        let resolver_name = self
            .resolver_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| validate_domain(s).map(|_| s.trim_end_matches('.').to_ascii_lowercase()))
            .transpose()?;
        let parallel_polls = self.parallel_polls.unwrap_or(2);
        if !(1..=32).contains(&parallel_polls) {
            return Err(Error::Config("SlowDNS parallelPolls must be 1..=32".into()));
        }
        Ok(Settings {
            domain,
            public_key: key,
            resolvers,
            port,
            qtype,
            qtype_auto,
            udp_limit,
            resolver_name,
            parallel_polls,
            kcp_window: validate_kcp_window(self.kcp_window, 1024)?,
        })
    }
}

fn validate_kcp_window(value: Option<u32>, default: u32) -> Result<u32> {
    let window = value.unwrap_or(default);
    if !(32..=8192).contains(&window) {
        return Err(Error::Config("SlowDNS kcpWindow must be 32..=8192".into()));
    }
    Ok(window)
}

impl super::config_pb::Config {
    pub const TYPE_NAME: &str = "xray.transport.internet.slowdns.Config";

    pub fn typed_message(&self) -> crate::common::serial::TypedMessage {
        use prost::Message;
        crate::common::serial::TypedMessage::new(Self::TYPE_NAME, self.encode_to_vec())
    }

    fn json_settings(&self, inbound: bool) -> Result<JsonSettings> {
        // Incoming queue byte limits are not wired yet. The smux send budget
        // has one fixed value; reject changes instead of ignoring them.
        if self.inbound_queue_bytes != 0 || !matches!(self.smux_send_buffer, 0 | 262144) {
            return Err(Error::Unsupported(
                "SlowDNS protobuf queue/send buffer overrides".into(),
            ));
        }
        if !matches!(self.transport.as_str(), "" | "udp")
            || !matches!(self.utls.as_str(), "" | "none")
        {
            return Err(Error::Unsupported(
                "SlowDNS protobuf requires UDP without uTLS".into(),
            ));
        }
        let mtu = if self.mtu == 0 { 1232 } else { self.mtu };
        let mtu = u16::try_from(mtu)
            .map_err(|_| Error::Config("SlowDNS protobuf mtu outside uint16".into()))?;
        let option = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        let count = |n: u32| (n != 0).then_some(n as usize);
        let settings = JsonSettings {
            domain: self.domain.clone(),
            public_key: self.pubkey.clone(),
            resolver: if self.server.is_empty() {
                ResolverInput::default()
            } else {
                ResolverInput::One(self.server.clone())
            },
            qtype: if inbound {
                if !matches!(self.qtype.as_str(), "" | "TXT" | "txt") {
                    return Err(Error::Unsupported(
                        "SlowDNS inbound protobuf qtype selection".into(),
                    ));
                }
                None
            } else {
                Some(option(&self.qtype).unwrap_or_else(|| "TXT".into()))
            },
            private_key: option(&self.privkey),
            private_key_file: option(&self.private_key_file),
            mtu: inbound.then_some(mtu),
            udp_limit: (!inbound).then_some(mtu),
            max_sessions: count(self.max_sessions),
            max_streams: count(self.max_streams),
            max_streams_per_session: count(self.max_streams_per_session),
            outbound_queue_bytes: count(self.outbound_queue_bytes),
            parallel_polls: if inbound {
                if self.parallel_polls != 0 {
                    return Err(Error::Unsupported(
                        "SlowDNS inbound protobuf parallelPolls".into(),
                    ));
                }
                None
            } else {
                count(self.parallel_polls)
            },
            kcp_window: (self.kcp_window != 0).then_some(self.kcp_window),
            ..Default::default()
        };
        Ok(settings)
    }

    pub fn build_server(&self) -> Result<super::server::Settings> {
        self.json_settings(true)?.build_server()
    }

    pub fn build_client(&self) -> Result<Settings> {
        let settings = self.json_settings(false)?.build()?;
        if settings
            .resolvers
            .iter()
            .any(|r| r.transport != ResolverTransport::Udp)
        {
            return Err(Error::Unsupported(
                "SlowDNS API client currently requires UDP resolvers".into(),
            ));
        }
        Ok(settings)
    }
}

impl Settings {
    pub fn domain_labels(&self) -> Vec<Vec<u8>> {
        self.domain
            .split('.')
            .map(|label| label.as_bytes().to_vec())
            .collect()
    }

    /// Record types attempted in dnstt-compatible auto mode order.
    pub fn qtype_candidates(&self) -> Vec<u16> {
        if self.qtype_auto {
            // TXT first (dnstt order), SVCB second: provider
            // resolvers that drop TXT answers (XL) pass qtype 64,
            // and its capacity is near TXT's.
            const QTYPE_NUMBERS: [u16; 17] = [
                16, 64, 10, 2, 5, 15, 33, 6, 12, 39, 99, 257, 13, 256, 35, 46, 48,
            ];
            QTYPE_NUMBERS.to_vec()
        } else {
            vec![self.qtype]
        }
    }
}
fn validate_domain(domain: &str) -> Result<()> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(Error::Config(
            "SlowDNS domain must be a valid hostname".into(),
        ));
    }
    Ok(())
}
fn parse_resolver(entry: &str) -> Result<Resolver> {
    let (transport, rest) = match entry.split_once("://") {
        Some((scheme, r)) => {
            let t = match scheme.to_ascii_lowercase().as_str() {
                "udp" | "dns" => ResolverTransport::Udp,
                "tls" | "dot" => ResolverTransport::Tls,
                "https" | "doh" => ResolverTransport::Https,
                _ => {
                    return Err(Error::Config(
                        "SlowDNS resolver scheme must be udp, tls/dot or https/doh".into(),
                    ));
                }
            };
            (t, r)
        }
        None => (ResolverTransport::Udp, entry),
    };
    let (authority, path) = if transport == ResolverTransport::Https {
        match rest.split_once('/') {
            Some((a, p)) => (a.to_string(), format!("/{p}")),
            None => (rest.to_string(), String::new()),
        }
    } else {
        if rest.contains('/') {
            return Err(Error::Config(
                "Only DoH SlowDNS resolvers may include a path".into(),
            ));
        }
        (rest.to_string(), String::new())
    };
    let (host, port) = if let Some(v) = authority.strip_prefix('[') {
        let (h, t) = v
            .split_once(']')
            .ok_or_else(|| Error::Config("Invalid bracketed SlowDNS resolver".into()))?;
        let p = if t.is_empty() {
            0
        } else {
            t.strip_prefix(':')
                .ok_or_else(|| Error::Config("Invalid SlowDNS resolver port".into()))?
                .parse()
                .map_err(|_| Error::Config("Invalid SlowDNS resolver port".into()))?
        };
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            (authority, 0)
        } else {
            (
                h.to_string(),
                p.parse()
                    .map_err(|_| Error::Config("Invalid SlowDNS resolver port".into()))?,
            )
        }
    } else {
        (authority, 0)
    };
    if host.is_empty() {
        return Err(Error::Config("SlowDNS resolver host is empty".into()));
    }
    let address = host
        .parse()
        .map(ResolverAddress::Ip)
        .unwrap_or_else(|_| ResolverAddress::Domain(host.to_ascii_lowercase()));
    if let ResolverAddress::Domain(d) = &address {
        validate_domain(d.as_str())?
    };
    Ok(Resolver {
        transport,
        address,
        port,
        path,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    #[test]
    fn defaults_and_resolver_forms() {
        let s = JsonSettings {
            domain: "T.Example.com.".into(),
            public_key: KEY.into(),
            resolver: ResolverInput::Many(vec![
                "1.1.1.1".into(),
                "tls://dns.google".into(),
                "https://doh.example/dns-query".into(),
            ]),
            ..Default::default()
        }
        .build()
        .unwrap();
        assert_eq!(s.domain, "t.example.com");
        assert_eq!(s.qtype, 16);
        assert_eq!(s.udp_limit, 1232);
        assert_eq!(s.parallel_polls, 2);
        assert_eq!(s.kcp_window, 1024);
        assert_eq!(s.resolvers.len(), 3);
        assert_eq!(s.resolvers[1].transport, ResolverTransport::Tls);
        assert_eq!(s.resolvers[2].path, "/dns-query");
    }
    #[test]
    fn invalid_settings_are_rejected() {
        for value in [
            JsonSettings {
                domain: "".into(),
                public_key: KEY.into(),
                resolver: ResolverInput::One("1.1.1.1".into()),
                ..Default::default()
            },
            JsonSettings {
                domain: "t.example".into(),
                public_key: "bad".into(),
                resolver: ResolverInput::One("1.1.1.1".into()),
                ..Default::default()
            },
            JsonSettings {
                domain: "t.example".into(),
                public_key: KEY.into(),
                resolver: ResolverInput::One("".into()),
                ..Default::default()
            },
        ] {
            assert!(value.build().is_err());
        }
    }

    #[test]
    fn tuning_ranges_are_validated() {
        let base = JsonSettings {
            domain: "t.example".into(),
            resolver: ResolverInput::One("127.0.0.1".into()),
            ..Default::default()
        };
        for (polls, window) in [
            (Some(0), None),
            (Some(33), None),
            (None, Some(31)),
            (None, Some(8193)),
        ] {
            let mut config = base.clone();
            config.parallel_polls = polls;
            config.kcp_window = window;
            assert!(config.build().is_err());
        }
        let mut inbound = JsonSettings {
            domain: "t.example".into(),
            parallel_polls: Some(4),
            ..Default::default()
        };
        assert!(inbound.build_server().is_err());
        inbound.parallel_polls = None;
        inbound.kcp_window = Some(31);
        assert!(inbound.build_server().is_err());
    }

    #[test]
    fn auto_qtype_tries_the_dnstt_supported_order() {
        let mut config = JsonSettings {
            domain: "t.example".into(),
            public_key: KEY.into(),
            resolver: ResolverInput::One("127.0.0.1".into()),
            ..Default::default()
        };
        let settings = config.build().unwrap();
        assert_eq!(
            settings.qtype_candidates(),
            vec![
                16, 64, 10, 2, 5, 15, 33, 6, 12, 39, 99, 257, 13, 256, 35, 46, 48
            ]
        );
        config.qtype = Some("ns".into());
        assert_eq!(config.build().unwrap().qtype_candidates(), vec![2]);
        config.qtype = Some("SVCB".into());
        let settings = config.build().unwrap();
        assert_eq!(settings.qtype, 64);
        assert_eq!(settings.qtype_candidates(), vec![64]);
    }

    #[test]
    fn json_to_xray_transport_payload_preserves_settings_and_rejects_loss() {
        let source = JsonSettings {
            domain: "T.Example.".into(),
            public_key: KEY.into(),
            resolver: ResolverInput::One("udp://127.0.0.1:5353".into()),
            qtype: Some("TXT".into()),
            parallel_polls: Some(8),
            kcp_window: Some(2048),
            ..Default::default()
        };
        let proto = source.build_protobuf(false).unwrap();
        assert_eq!(proto.build_client().unwrap(), source.build().unwrap());
        let mut svcb = source.clone();
        svcb.qtype = Some("SVCB".into());
        assert_eq!(
            svcb.build_protobuf(false)
                .unwrap()
                .build_client()
                .unwrap()
                .qtype,
            64
        );
        let mut implicit_auto = source.clone();
        implicit_auto.qtype = None;
        assert!(
            implicit_auto
                .build_protobuf(false)
                .unwrap()
                .build_client()
                .unwrap()
                .qtype_auto
        );
        let mut go_default = proto.clone();
        go_default.qtype.clear();
        assert!(!go_default.build_client().unwrap().qtype_auto);
        let mut multiple = source.clone();
        multiple.resolver = ResolverInput::Many(vec!["127.0.0.1".into(), "127.0.0.2".into()]);
        assert!(multiple.build_protobuf(false).is_err());
        let mut unsupported = proto.clone();
        unsupported.transport = "dot".into();
        assert!(unsupported.build_client().is_err());
        unsupported = proto.clone();
        unsupported.server = "tls://127.0.0.1:853".into();
        assert!(unsupported.build_client().is_err());
        unsupported = proto;
        unsupported.inbound_queue_bytes = 4096;
        assert!(unsupported.build_client().is_err());
        let inbound = JsonSettings {
            domain: "t.example".into(),
            private_key: Some(KEY.into()),
            max_sessions: Some(8),
            max_streams: Some(16),
            max_streams_per_session: Some(4),
            outbound_queue_bytes: Some(8192),
            kcp_window: Some(512),
            ..Default::default()
        };
        let proto = inbound.build_protobuf(true).unwrap();
        let settings = proto.build_server().unwrap();
        assert_eq!(
            settings.private_key.unwrap().as_slice(),
            crate::common::hex::decode(KEY).unwrap().as_slice()
        );
        assert_eq!(settings.max_sessions, 8);
        assert_eq!(settings.max_streams, 16);
        assert_eq!(settings.max_streams_per_session, 4);
        assert_eq!(settings.outbound_queue_bytes, 8192);
        assert_eq!(settings.kcp_window, 512);
        assert!(proto.build_client().is_err());
        assert!(source.build_protobuf(true).is_err());
    }
}
