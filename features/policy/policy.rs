use crate::common::platform::{BUFFER_SIZE, EnvFlag, register_env_reload};
use crate::features::feature::{Feature, TYPE_POLICY_MANAGER};
use std::sync::Once;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

pub(super) static DEFAULT_BUFFER_SIZE: AtomicI32 = AtomicI32::new(0);

pub(crate) fn initialize_env_settings() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| register_env_reload(reload_env_settings));
}

fn reload_env_settings() -> crate::common::errors::Result<()> {
    let size = EnvFlag::new(BUFFER_SIZE).get_value_as_int(-17);
    DEFAULT_BUFFER_SIZE.store(
        buffer_size_for_arch(size, std::env::consts::ARCH),
        Ordering::SeqCst,
    );
    Ok(())
}

pub(super) fn buffer_size_for_arch(size: i32, architecture: &str) -> i32 {
    match size {
        0 => -1,
        -17 => match architecture {
            "arm" | "mips" | "mipsle" | "mips32r6" => 0,
            "aarch64" | "arm64" | "mips64" | "mips64le" | "mips64r6" => 4 * 1024,
            _ => 512 * 1024,
        },
        value => value.wrapping_mul(1024 * 1024),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeout {
    pub handshake: Duration,
    pub connection_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
}

impl Default for Timeout {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(60),
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub user_uplink: bool,
    pub user_downlink: bool,
    pub user_online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Buffer {
    pub per_connection: i32,
}

impl Default for Buffer {
    fn default() -> Self {
        initialize_env_settings();
        Self {
            per_connection: DEFAULT_BUFFER_SIZE.load(Ordering::SeqCst),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemStats {
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPolicy {
    pub stats: SystemStats,
    pub buffer: Buffer,
}

impl Default for SystemPolicy {
    fn default() -> Self {
        // Go's System{} is a zero value, independent of SessionDefault's
        // environment-backed buffer policy.
        Self {
            stats: SystemStats::default(),
            buffer: Buffer { per_connection: 0 },
        }
    }
}

#[cfg(test)]
pub(crate) fn set_cached_buffer_for_test(size: i32) {
    initialize_env_settings();
    DEFAULT_BUFFER_SIZE.store(size, Ordering::SeqCst);
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionPolicy {
    pub timeouts: Timeout,
    pub stats: Stats,
    pub buffer: Buffer,
}

pub type Policy = SessionPolicy;

pub fn default_buffer_policy() -> Buffer {
    Buffer::default()
}

pub fn session_default() -> SessionPolicy {
    SessionPolicy::default()
}

pub trait PolicyManager: Feature {
    fn for_level(&self, level: u32) -> SessionPolicy;
    fn for_system(&self) -> SystemPolicy;
}

pub fn manager_type() -> &'static str {
    TYPE_POLICY_MANAGER
}
