//! SSH server inbound. SSH direct-tcpip channels enter the regular dispatcher.
use crate::common::{
    errors::{Error, Result},
    net::{Address, BoxStream, Destination},
    protocol::{SessionContext, user_pb},
};
use crate::features::inbound::{InboundHandler, InboundResult};
use async_trait::async_trait;
use russh::{
    Channel,
    keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, key::safe_rng},
    server::{self, Auth, Handler, Msg, Session},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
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

/// JSON form of one SSH inbound client. Converted immediately to
/// the generic `xray.common.protocol.User` (email = SSH login
/// username and session identity, level = policy level, account =
/// `xray.proxy.ssh.Account{password}`); public-key auth is not
/// supported.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InboundClient {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub level: u32,
}

impl InboundClient {
    pub fn into_user(self) -> user_pb::User {
        super::config_pb::Account {
            password: self.password,
        }
        .to_user(self.email, self.level)
    }
}

fn deserialize_clients<'de, D>(deserializer: D) -> std::result::Result<Vec<user_pb::User>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let clients = Vec::<InboundClient>::deserialize(deserializer)?;
    Ok(clients.into_iter().map(InboundClient::into_user).collect())
}

/// SSH server credentials and bounded session policy. Clients are
/// generic protocol users, exactly as in the protobuf
/// `InboundConfig.users` and the HandlerService user manager.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InboundSettings {
    #[serde(deserialize_with = "deserialize_clients")]
    pub clients: Vec<user_pb::User>,
    #[serde(default = "default_max_channels")]
    pub max_channels: usize,
    #[serde(default = "default_authentication_timeout")]
    pub authentication_timeout: u32,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: u32,
    #[serde(default)]
    pub banner: Option<String>,
    /// SSH identification string sent before key exchange
    /// (RFC 4253 §4.2, e.g. `SSH-2.0-OpenSSH_9.6`). `None` keeps
    /// the russh default (`SSH-2.0-russh_<version>`).
    #[serde(default, alias = "ssh_id")]
    pub ssh_id: Option<String>,
}

/// Validate an RFC 4253 identification string: `SSH-<protoversion>-`
/// `<softwareversion>` plus optional space-separated comments,
/// printable US-ASCII, at most 255 bytes including the CRLF russh
/// appends. Returns the string unchanged for `SshId::Standard`.
fn validate_ssh_id(ssh_id: &str) -> Result<()> {
    let valid = ssh_id.len() <= 253
        && ssh_id
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) || byte == b' ')
        && !ssh_id.starts_with(' ')
        && !ssh_id.ends_with(' ')
        && ssh_id
            .strip_prefix("SSH-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(proto, software)| {
                !proto.is_empty()
                    && !proto.contains(' ')
                    && software
                        .split(' ')
                        .next()
                        .is_some_and(|software| !software.is_empty())
            });
    if valid {
        Ok(())
    } else {
        Err(Error::Config(
            "SSH inbound sshId must be an RFC 4253 identification string like \"SSH-2.0-OpenSSH_9.6\" (printable ASCII, max 253 bytes)".into(),
        ))
    }
}

/// Validate a generic protocol user as an SSH client and return
/// it with a canonical `xray.proxy.ssh.Account` typed message.
fn canonical_user(mut user: user_pb::User) -> Result<user_pb::User> {
    let account = super::config_pb::Account::from_user(&user)?;
    validate_client(&user.email, &account.password)?;
    user.account = Some(account.typed());
    Ok(user)
}

/// Password of a registry user; registry entries are canonical, so
/// decoding cannot fail in practice.
fn user_password(user: &user_pb::User) -> Option<String> {
    super::config_pb::Account::from_user(user)
        .ok()
        .map(|account| account.password)
}

/// Shared credential rules for JSON clients and runtime
/// `AddUserOperation` users: the email is the SSH login username.
fn validate_client(email: &str, password: &str) -> Result<()> {
    let email_valid = email.len() <= 255
        && !email.chars().any(|c| c.is_control() || c.is_whitespace())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if !email_valid || password.is_empty() || password.len() > 4096 {
        return Err(Error::Config(
            "Invalid SSH inbound client credentials: email must be a valid address and password 1..4096 bytes".into(),
        ));
    }
    Ok(())
}

const MAX_CLIENTS: usize = 100_000;

pub struct InboundServer {
    tag: String,
    config: Arc<server::Config>,
    /// Live user registry shared with every SSH session, so
    /// HandlerService add/remove takes effect on new logins
    /// (and new channels) without restarting the inbound.
    accounts: Arc<RwLock<HashMap<String, user_pb::User>>>,
    /// Authenticated sessions that opened at least one
    /// channel, keyed by session id, so removing a user via
    /// gRPC disconnects the whole SSH session, not just its
    /// dispatched channels.
    live_sessions: Arc<Mutex<HashMap<u64, (String, server::Handle)>>>,
    next_session_id: Arc<AtomicU64>,
    channels: Arc<Semaphore>,
    banner: Option<String>,
    shutdown: CancellationToken,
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
        if settings.clients.is_empty() || settings.clients.len() > MAX_CLIENTS {
            return Err(Error::Config(
                "SSH inbound requires 1..100000 clients".into(),
            ));
        }
        let host_keys = create_ssh_config(previous).map_err(Error::Io)?;
        let banner = load_banner(settings.banner)?;
        if let Some(ssh_id) = &settings.ssh_id {
            validate_ssh_id(ssh_id)?;
        }
        let mut accounts = HashMap::with_capacity(settings.clients.len());
        for client in settings.clients {
            let client = canonical_user(client)?;
            if accounts.insert(client.email.clone(), client).is_some() {
                return Err(Error::Config("Duplicate SSH inbound email".into()));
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
        methods.push(russh::MethodKind::Password);
        config.methods = methods;
        if let Some(ssh_id) = settings.ssh_id {
            config.server_id = russh::SshId::Standard(ssh_id.into());
        }

        let config = Arc::new(config);
        remember_host_keys(tag, &config);
        Ok(Self {
            tag: tag.into(),
            config,
            accounts: Arc::new(RwLock::new(accounts)),
            live_sessions: Arc::new(Mutex::new(HashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            channels: Arc::new(Semaphore::new(settings.max_channels)),
            banner,
            shutdown: CancellationToken::new(),
        })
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
        stream: BoxStream,
        remote_addr: SocketAddr,
        dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
        sniffing: Option<crate::common::session::SniffingRequest>,
    ) -> Result<()> {
        if self.shutdown.is_cancelled() {
            return Err(Error::Closed);
        }
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let live_sessions = self.live_sessions.clone();
        let ssh = SshSession {
            tag: self.tag.clone(),
            accounts: self.accounts.clone(),
            live_sessions: live_sessions.clone(),
            session_id,
            channels: self.channels.clone(),
            dispatcher,
            banner: self.banner.clone(),
            peer: Some(remote_addr),
            sniffing,
            user_email: None,
            user_password: None,
            user_level: 0,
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
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                session.as_ref().get_ref().abort();
                Ok(())
            },
            result = &mut session => map_session_result(result),
        };
        live_sessions.lock().unwrap().remove(&session_id);
        result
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
    accounts: Arc<RwLock<HashMap<String, user_pb::User>>>,
    live_sessions: Arc<Mutex<HashMap<u64, (String, server::Handle)>>>,
    session_id: u64,
    channels: Arc<Semaphore>,
    dispatcher: Arc<crate::app::dispatcher::DefaultDispatcher>,
    banner: Option<String>,
    peer: Option<SocketAddr>,
    sniffing: Option<crate::common::session::SniffingRequest>,
    /// Authenticated client email, set by auth_password.
    user_email: Option<String>,
    /// Password accepted at auth time; new channels re-check the
    /// live registry against it so a removed/rotated user cannot
    /// open further channels on an already-authenticated session.
    user_password: Option<String>,
    user_level: u32,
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

    async fn auth_password(
        &mut self,
        username: &str,
        password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        // Login username is the client email.
        let level = self
            .accounts
            .read()
            .unwrap()
            .get(username)
            .filter(|user| user_password(user).as_deref() == Some(password))
            .map(|user| user.level);
        if let Some(level) = level {
            self.user_email = Some(username.to_string());
            self.user_password = Some(password.to_string());
            self.user_level = level;
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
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
        session: &mut Session,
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
        // A user removed (or password-rotated) at runtime must not
        // open new channels on a session authenticated earlier;
        // already-dispatched channels are closed by the handler
        // service's connection registry on removal.
        let still_valid = match (&self.user_email, &self.user_password) {
            (Some(email), Some(password)) => self
                .accounts
                .read()
                .unwrap()
                .get(email)
                .is_some_and(|user| user_password(user).as_ref() == Some(password)),
            _ => false,
        };
        if !still_valid {
            return Ok(false);
        }
        if let Some(email) = &self.user_email {
            self.live_sessions
                .lock()
                .unwrap()
                .insert(self.session_id, (email.clone(), session.handle()));
        }
        let Ok(permit) = self.channels.clone().try_acquire_owned() else {
            return Ok(false);
        };

        let mut context = SessionContext::new(self.tag.clone(), Destination::tcp(address, port));
        context.source = self.peer;
        if let Some(email) = &self.user_email {
            context.user = Some(crate::common::protocol::User::with_email(
                crate::common::uuid::Uuid::nil(),
                email.clone(),
                self.user_level,
            ));
        }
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

/// Runtime user management behind the HandlerService gRPC API
/// (AlterInbound AddUser/RemoveUser, GetInboundUsers[/Count]),
/// same concept as trojan/vless: the enclosing `User` carries the
/// email (here also the SSH login username) and level, the account
/// carries the password. Emails are exact-match, matching SSH
/// username semantics.
impl crate::proxy::UserManager for InboundServer {
    fn add_user(&self, user: crate::common::protocol::user_pb::User) -> Result<()> {
        let user = canonical_user(user)?;
        let mut accounts = self.accounts.write().unwrap();
        if accounts.contains_key(&user.email) {
            return Err(Error::Config(format!(
                "User {} already exists.",
                user.email
            )));
        }
        if accounts.len() >= MAX_CLIENTS {
            return Err(Error::Config(
                "SSH inbound requires 1..100000 clients".into(),
            ));
        }
        accounts.insert(user.email.clone(), user);
        Ok(())
    }

    fn remove_user(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(Error::Config("Email must not be empty.".into()));
        }
        self.accounts
            .write()
            .unwrap()
            .remove(email)
            .ok_or_else(|| Error::NotFound(format!("User {email} not found.")))?;
        // Force-disconnect the removed user's live SSH
        // sessions; dispatched channels are additionally
        // closed by the handler service connection registry.
        let handles: Vec<server::Handle> = {
            let mut sessions = self.live_sessions.lock().unwrap();
            let ids: Vec<u64> = sessions
                .iter()
                .filter(|(_, (user, _))| user == email)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| sessions.remove(&id).map(|(_, handle)| handle))
                .collect()
        };
        if !handles.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                for handle in handles {
                    let _ = handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "user removed".into(),
                            String::new(),
                        )
                        .await;
                }
            });
        }
        Ok(())
    }

    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.accounts.read().unwrap().get(email).cloned()
    }

    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        let mut users: Vec<_> = self.accounts.read().unwrap().values().cloned().collect();
        users.sort_by(|a, b| a.email.cmp(&b.email));
        users
    }

    fn get_users_count(&self) -> usize {
        self.accounts.read().unwrap().len()
    }
}

#[async_trait]
impl InboundHandler for InboundServer {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn user_manager(&self) -> Option<&dyn crate::proxy::UserManager> {
        Some(self)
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
    fn ssh_id_is_optional_validated_and_applied() {
        // JSON: sshId (and the ssh_id alias) parse; absent stays None.
        let settings: InboundSettings = serde_json::from_value(serde_json::json!({
            "clients": [{"email": "alice@example.com", "password": "secret"}],
            "sshId": "SSH-2.0-OpenSSH_9.6"
        }))
        .unwrap();
        assert_eq!(settings.ssh_id.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        let settings: InboundSettings = serde_json::from_value(serde_json::json!({
            "clients": [{"email": "alice@example.com", "password": "secret"}],
            "ssh_id": "SSH-2.0-acme comment"
        }))
        .unwrap();
        assert_eq!(settings.ssh_id.as_deref(), Some("SSH-2.0-acme comment"));
        let settings: InboundSettings = serde_json::from_value(serde_json::json!({
            "clients": [{"email": "alice@example.com", "password": "secret"}]
        }))
        .unwrap();
        assert_eq!(settings.ssh_id, None);

        for invalid in [
            "",
            "OpenSSH_9.6",
            "SSH-2.0",
            "SSH--acme",
            "SSH-2.0-",
            "SSH-2.0-acme\r\nSSH-2.0-evil",
            "SSH-2.0-acme\x1b[31m",
            " SSH-2.0-acme",
        ] {
            assert!(validate_ssh_id(invalid).is_err(), "{invalid:?}");
        }
        assert!(validate_ssh_id(&format!("SSH-2.0-{}", "a".repeat(246))).is_err());

        // Applied to the russh server config; invalid rejects build.
        let server = InboundServer::new(
            "ssh-id-test",
            serde_json::from_value(serde_json::json!({
                "clients": [{"email": "alice@example.com", "password": "secret"}],
                "sshId": "SSH-2.0-OpenSSH_9.6"
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            &server.config.server_id,
            russh::SshId::Standard(id) if id == "SSH-2.0-OpenSSH_9.6"
        ));
        assert!(
            InboundServer::new(
                "ssh-id-test-invalid",
                serde_json::from_value(serde_json::json!({
                    "clients": [{"email": "alice@example.com", "password": "secret"}],
                    "sshId": "not-an-ssh-id"
                }))
                .unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn user_manager_add_remove_list_runtime_users() {
        use crate::proxy::UserManager;
        let server = InboundServer::new(
            "ssh-usermanage-test",
            serde_json::from_value(serde_json::json!({
                "clients": [{"email": "alice@example.com", "password": "secret"}]
            }))
            .unwrap(),
        )
        .unwrap();
        // Exposed through the inbound handler, like other protocols.
        assert!(server.user_manager().is_some());
        let user = |email: &str, password: &str, level: u32| {
            super::super::config_pb::Account {
                password: password.into(),
            }
            .to_user(email.into(), level)
        };
        assert_eq!(server.get_users_count(), 1);
        server
            .add_user(user("bob@example.com", "hunter2", 7))
            .unwrap();
        assert_eq!(server.get_users_count(), 2);
        // List is sorted and carries canonical account + level.
        let users = server.get_users();
        assert_eq!(
            users.iter().map(|u| u.email.as_str()).collect::<Vec<_>>(),
            ["alice@example.com", "bob@example.com"]
        );
        assert_eq!(users[1].level, 7);
        let account = super::super::config_pb::Account::from_user(&users[1]).unwrap();
        assert_eq!(account.password, "hunter2");
        assert_eq!(server.get_user("alice@example.com").unwrap().level, 0);
        assert!(server.get_user("carol@example.com").is_none());
        // Duplicate, invalid credentials, wrong account type.
        assert!(server.add_user(user("bob@example.com", "x", 0)).is_err());
        assert!(server.add_user(user("not-an-email", "x", 0)).is_err());
        assert!(server.add_user(user("carol@example.com", "", 0)).is_err());
        let mut wrong_type = user("carol@example.com", "x", 0);
        wrong_type.account = Some(crate::common::serial::TypedMessage::new(
            "xray.proxy.trojan.Account",
            vec![],
        ));
        assert!(server.add_user(wrong_type).is_err());
        let mut missing = user("carol@example.com", "x", 0);
        missing.account = None;
        assert!(server.add_user(missing).is_err());
        assert_eq!(server.get_users_count(), 2);
        // Remove: exact email, missing/empty rejected.
        assert!(server.remove_user("BOB@example.com").is_err());
        assert!(server.remove_user("").is_err());
        server.remove_user("bob@example.com").unwrap();
        assert!(server.remove_user("bob@example.com").is_err());
        assert_eq!(server.get_users_count(), 1);
        // Registry can drain to zero at runtime and refill.
        server.remove_user("alice@example.com").unwrap();
        assert_eq!(server.get_users_count(), 0);
        server
            .add_user(user("alice@example.com", "new-secret", 1))
            .unwrap();
        assert_eq!(server.get_users_count(), 1);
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
