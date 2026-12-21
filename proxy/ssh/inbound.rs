//! SSH server inbound. SSH direct-tcpip channels enter the regular dispatcher.
use crate::common::{
    errors::{Error, Result},
    net::{Address, BoxStream, Destination},
    protocol::SessionContext,
};
use crate::features::inbound::{InboundHandler, InboundResult};
use async_trait::async_trait;
use russh::{
    Channel,
    keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, key::safe_rng},
    server::{self, Auth, Handler, Msg, Session},
};
use serde::Deserialize;
use std::{collections::HashMap, io::Read, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub(super) fn default_max_channels() -> usize {
    256
}

pub(super) fn default_authentication_timeout() -> u32 {
    60
}

pub(super) fn default_idle_timeout() -> u32 {
    600
}

const MAX_BANNER_BYTES: usize = 16 * 1024;

fn load_banner(source: Option<String>) -> Result<Option<String>> {
    let Some(source) = source else {
        return Ok(None);
    };
    let Some(path) = source.strip_prefix("file:/") else {
        return Err(Error::Config(
            "SSH inbound banner must use file:/<absolute-path>".into(),
        ));
    };
    if path.is_empty() || path.starts_with('/') || path.chars().any(char::is_control) {
        return Err(Error::Config(
            "SSH inbound banner must use file:/<absolute-path>".into(),
        ));
    }

    // file:/C:/... on Windows carries a drive letter after the slash.
    let path = if path.len() > 2 && path.as_bytes()[1] == b':' && path.as_bytes()[2] == b'/' {
        Path::new(path).to_path_buf()
    } else {
        Path::new("/").join(path)
    };
    let mut bytes = Vec::with_capacity(1024);
    std::fs::File::open(path)
        .and_then(|file| {
            file.take((MAX_BANNER_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| Error::Config(format!("Unable to read SSH inbound banner: {error}")))?;
    if bytes.len() > MAX_BANNER_BYTES {
        return Err(Error::Config(format!(
            "SSH inbound banner exceeds the {MAX_BANNER_BYTES}-byte limit"
        )));
    }
    let banner = String::from_utf8(bytes)
        .map_err(|_| Error::Config("SSH inbound banner file must contain UTF-8 text".into()))?;
    if banner
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(Error::Config(
            "SSH inbound banner contains unsupported control characters".into(),
        ));
    }
    Ok(Some(banner))
}

/// Password or public-key account accepted by an SSH inbound.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InboundClient {
    pub username: String,
    pub password: Option<String>,
    pub public_key: Option<String>,
}

/// SSH server credentials and bounded session policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InboundSettings {
    pub clients: Vec<InboundClient>,
    #[serde(default = "default_max_channels")]
    pub max_channels: usize,
    #[serde(default = "default_authentication_timeout")]
    pub authentication_timeout: u32,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: u32,
    #[serde(default)]
    pub banner: Option<String>,
}

struct Account {
    password: Option<String>,
    public_key: Option<PublicKey>,
}

pub struct InboundServer {
    tag: String,
    config: Arc<server::Config>,
    accounts: Arc<HashMap<String, Account>>,
    channels: Arc<Semaphore>,
    banner: Option<String>,
    shutdown: CancellationToken,
    /// HTTP Custom prelude custom response bytes; `Some` only
    /// on `network: "httpcustom"` inbounds (empty = default
    /// upgrade response). tcp/raw/slowdns keep `None` and the
    /// stream enters russh directly, unchanged.
    prelude_custom: Option<Arc<[u8]>>,
}

impl Drop for InboundServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// Host keys generated for a tag are kept for the process lifetime
/// so a reload/restart in-process reuses the previous keys, exactly
/// like rust_proxy `SshServer::create_ssh_config` previous reuse.
static HOST_KEY_REGISTRY: std::sync::Mutex<Option<HashMap<String, Arc<server::Config>>>> =
    std::sync::Mutex::new(None);

fn previous_host_keys(tag: &str) -> Option<Arc<server::Config>> {
    HOST_KEY_REGISTRY
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|map| map.get(tag).cloned())
}

fn remember_host_keys(tag: &str, config: &Arc<server::Config>) {
    HOST_KEY_REGISTRY
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(tag.to_string(), config.clone());
}

/// Port of rust_proxy `create_ssh_config` host-key generation:
/// reuse previous keys when present, otherwise generate Ed25519,
/// ECDSA NIST P-256 and RSA SHA256; a per-algorithm failure is
/// logged and generation continues, error only when all fail.
pub fn create_ssh_config(
    previous: Option<Arc<server::Config>>,
) -> std::io::Result<Vec<PrivateKey>> {
    let mut keys = previous.map(|c| c.keys.clone()).unwrap_or_default();

    // Definisikan algoritma host key yang akan digenerate
    let algorithms = vec![
        Algorithm::Ed25519, // Prioritas 1: Modern, cepat, aman
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }, // Prioritas 2: Standar industri
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }, // Prioritas 3: RSA modern
    ];

    // Generate host keys untuk setiap algoritma
    if keys.is_empty() {
        for algorithm in algorithms {
            match PrivateKey::random(&mut safe_rng(), algorithm.clone()) {
                Ok(key) => {
                    keys.push(key);
                    crate::common::errors::log_debug(format!(
                        "Generated SSH host key with algorithm: {algorithm:?}"
                    ));
                }
                Err(e) => {
                    crate::common::errors::log_error(format!(
                        "Failed to generate key for algorithm {algorithm:?}: {e}"
                    ));
                    // Jangan crash, lanjut ke algoritma berikutnya
                    continue;
                }
            }
        }
    }
    if keys.is_empty() {
        return Err(std::io::Error::other("No SSH host key could be generated"));
    }
    Ok(keys)
}

impl InboundServer {
    pub fn from_protobuf(tag: &str, settings: super::config_pb::InboundConfig) -> Result<Self> {
        Self::new(tag, settings.try_into()?)
    }

    pub fn new(tag: &str, settings: InboundSettings) -> Result<Self> {
        Self::with_previous(tag, settings, previous_host_keys(tag))
    }

    pub fn with_previous(
        tag: &str,
        settings: InboundSettings,
        previous: Option<Arc<server::Config>>,
    ) -> Result<Self> {
        if !(1..=4096).contains(&settings.max_channels)
            || !(1..=600).contains(&settings.authentication_timeout)
            || !(1..=86_400).contains(&settings.idle_timeout)
        {
            return Err(Error::Config(
                "SSH inbound maxChannels must be 1..4096, authenticationTimeout 1..600, and idleTimeout 1..86400".into(),
            ));
        }
        if settings.clients.is_empty() || settings.clients.len() > 100_000 {
            return Err(Error::Config(
                "SSH inbound requires 1..100000 clients".into(),
            ));
        }
        let host_keys = create_ssh_config(previous).map_err(Error::Io)?;
        let banner = load_banner(settings.banner)?;
        let mut accounts = HashMap::with_capacity(settings.clients.len());
        for client in settings.clients {
            if client.username.is_empty()
                || client.username.len() > 255
                || client.username.chars().any(char::is_control)
                || client
                    .password
                    .as_ref()
                    .is_some_and(|p| p.is_empty() || p.len() > 4096)
                || client
                    .public_key
                    .as_ref()
                    .is_some_and(|p| p.is_empty() || p.len() > 16_384)
                || (client.password.is_none() && client.public_key.is_none())
            {
                return Err(Error::Config(
                    "Invalid SSH inbound client credentials".into(),
                ));
            }
            let public_key = client
                .public_key
                .as_deref()
                .map(PublicKey::from_openssh)
                .transpose()
                .map_err(|_| Error::Config("Invalid SSH inbound client publicKey".into()))?;
            if accounts
                .insert(
                    client.username,
                    Account {
                        password: client.password,
                        public_key,
                    },
                )
                .is_some()
            {
                return Err(Error::Config("Duplicate SSH inbound username".into()));
            }
        }

        let mut config = server::Config {
            keys: host_keys,
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(1)),
            authentication_timeout: Some(Duration::from_secs(u64::from(
                settings.authentication_timeout,
            ))),
            inactivity_timeout: Some(Duration::from_secs(u64::from(settings.idle_timeout))),
            keepalive_interval: Some(Duration::from_secs(30)),
            nodelay: true,
            ..Default::default()
        };
        let mut methods = russh::MethodSet::empty();
        if accounts.values().any(|account| account.password.is_some()) {
            methods.push(russh::MethodKind::Password);
        }
        if accounts
            .values()
            .any(|account| account.public_key.is_some())
        {
            methods.push(russh::MethodKind::PublicKey);
        }
        config.methods = methods;

        let config = Arc::new(config);
        remember_host_keys(tag, &config);
        Ok(Self {
            tag: tag.into(),
            config,
            accounts: Arc::new(accounts),
            channels: Arc::new(Semaphore::new(settings.max_channels)),
            banner,
            shutdown: CancellationToken::new(),
            prelude_custom: None,
        })
    }

    /// Enable the HTTP Custom prelude layer (network
    /// httpcustom) with an optional custom upgrade/other
    /// response; empty keeps the rust_proxy default response.
    pub fn with_httpcustom_prelude(mut self, custom_response: Vec<u8>) -> Self {
        self.prelude_custom = Some(custom_response.into());
        self
    }

    pub fn host_key_fingerprints(&self) -> Vec<String> {
        self.config
            .keys
            .iter()
            .map(|key| key.public_key().fingerprint(HashAlg::Sha256).to_string())
            .collect()
    }

    async fn run(
        &self,
        mut stream: BoxStream,
        mut remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<()> {
        if self.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        if let Some(custom) = &self.prelude_custom {
            // HTTP Custom network: classify the connection and
            // answer the prelude (rust_proxy layer) before SSH.
            // TLS, when configured, already terminated in the
            // inbound worker, so the prelude runs inside TLS.
            let accepted = super::prelude::accept(&mut stream, remote_addr, custom)
                .await
                .map_err(|error| {
                    Error::Protocol(format!("SSH httpcustom prelude failed: {error}"))
                })?;
            remote_addr = accepted.request.addr;
            stream = Box::pin(super::prelude::ClientStream::new(
                stream,
                accepted.prefix,
                accepted.request.connection_type,
            ));
        }
        let ssh = SshSession {
            tag: self.tag.clone(),
            accounts: self.accounts.clone(),
            channels: self.channels.clone(),
            dispatcher,
            banner: self.banner.clone(),
            peer: Some(remote_addr),
            sniffing,
        };
        let shutdown = self.shutdown.clone();
        let session = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            result = server::run_stream(self.config.clone(), stream, ssh) => {
                result.map_err(|error| Error::Protocol(format!("SSH inbound handshake failed: {error}")))?
            }
        };
        let mut session = Box::pin(session);
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                session.as_ref().get_ref().abort();
                Ok(())
            },
            result = &mut session => map_session_result(result),
        }
    }
}

fn map_session_result(result: std::result::Result<(), russh::Error>) -> Result<()> {
    match result {
        Ok(()) | Err(russh::Error::Disconnect | russh::Error::HUP) => Ok(()),
        Err(russh::Error::IO(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(Error::Protocol(format!(
            "SSH inbound session failed: {error}"
        ))),
    }
}

#[derive(Clone)]
struct SshSession {
    tag: String,
    accounts: Arc<HashMap<String, Account>>,
    channels: Arc<Semaphore>,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    banner: Option<String>,
    peer: Option<SocketAddr>,
    sniffing: Option<crate::common::session::SniffingRequest>,
}

impl server::Server for SshSession {
    type Handler = Self;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        let mut client = self.clone();
        client.peer = peer_addr;
        client
    }
}

impl Handler for SshSession {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        username: &str,
        public_key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        let accepted = self.accounts.get(username).is_some_and(|account| {
            account
                .public_key
                .as_ref()
                .is_some_and(|allowed| allowed.key_data() == public_key.key_data())
        });
        Ok(if accepted {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_password(
        &mut self,
        username: &str,
        password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(
            if self
                .accounts
                .get(username)
                .is_some_and(|account| account.password.as_deref() == Some(password))
            {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn auth_publickey(
        &mut self,
        username: &str,
        public_key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        let accepted = self.accounts.get(username).is_some_and(|account| {
            account
                .public_key
                .as_ref()
                .is_some_and(|allowed| allowed.key_data() == public_key.key_data())
        });
        Ok(if accepted {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn authentication_banner(&mut self) -> std::result::Result<Option<String>, Self::Error> {
        Ok(self.banner.clone())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let Ok(port) = u16::try_from(port) else {
            return Ok(false);
        };
        if port == 0 || host.is_empty() || host.len() > 255 || host.chars().any(char::is_control) {
            return Ok(false);
        }
        let Ok(address) = host.parse::<Address>() else {
            return Ok(false);
        };
        let Ok(permit) = self.channels.clone().try_acquire_owned() else {
            return Ok(false);
        };

        let mut context = SessionContext::new(self.tag.clone(), Destination::tcp(address, port));
        context.source = self.peer;
        context.sniffing_request = self.sniffing.clone();
        let dispatcher = self.dispatcher.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = dispatcher
                .dispatch(Box::pin(channel.into_stream()), context)
                .await;
        });
        Ok(true)
    }
}

#[async_trait]
impl InboundHandler for InboundServer {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn handle_connection(
        &self,
        _stream: BoxStream,
        _remote_addr: SocketAddr,
    ) -> Result<InboundResult> {
        Err(Error::Unsupported(
            "SSH inbound must be served as an SSH session".into(),
        ))
    }

    async fn close(&self) -> Result<()> {
        self.shutdown.cancel();
        Ok(())
    }

    fn shutdown(&self) {
        self.shutdown.cancel();
    }

    async fn serve_connection(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    ) -> Result<()> {
        self.run(stream, remote_addr, dispatcher, None).await
    }

    async fn serve_connection_with_sniffing(
        &self,
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: crate::common::session::SniffingRequest,
    ) -> Result<()> {
        self.run(stream, remote_addr, dispatcher, Some(sniffing))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempFile(PathBuf);

    impl TempFile {
        fn create(contents: &[u8]) -> Self {
            let path = std::env::temp_dir()
                .join(format!("xray-rs-ssh-banner-{}.txt", rand::random::<u64>()));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }

        fn uri(&self) -> String {
            // file:/<absolute-path>; Windows temp paths need the drive
            // form file:/C:/... with forward slashes.
            format!(
                "file:/{}",
                self.0
                    .display()
                    .to_string()
                    .trim_start_matches('/')
                    .replace('\\', "/")
            )
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn banner_must_be_a_bounded_utf8_file() {
        assert!(load_banner(Some("Welcome".into())).is_err());
        assert!(load_banner(Some("file://tmp/banner.txt".into())).is_err());

        let banner = TempFile::create(b"Authorized access only.\n");
        assert_eq!(
            load_banner(Some(banner.uri())).unwrap().as_deref(),
            Some("Authorized access only.\n")
        );

        let oversized = TempFile::create(&vec![b'x'; MAX_BANNER_BYTES + 1]);
        assert!(load_banner(Some(oversized.uri())).is_err());

        let invalid_utf8 = TempFile::create(&[0xff, 0xfe]);
        assert!(load_banner(Some(invalid_utf8.uri())).is_err());

        let control_char = TempFile::create(b"bad\x1b[31m");
        assert!(load_banner(Some(control_char.uri())).is_err());
    }
}
