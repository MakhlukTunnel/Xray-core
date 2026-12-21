//! Route availability used by DNS UseSystem. UDP connect asks the kernel
//! for a route without sending a datagram.
use std::{
    net::UdpSocket,
    sync::{LazyLock, Mutex, OnceLock},
    time::{Duration, Instant},
};

fn probe_routes() -> (bool, bool) {
    let v4 = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.33.4.12:53"))
        .is_ok();
    let v6 = UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:500:2::c]:53"))
        .is_ok();
    (v4, v6)
}
fn gui_platform() -> bool {
    if cfg!(any(
        target_os = "android",
        target_os = "ios",
        target_os = "windows",
        target_os = "macos"
    )) {
        return true;
    }
    cfg!(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd"
    )) && (matches!(
        std::env::var("XDG_SESSION_TYPE").as_deref(),
        Ok("x11" | "wayland")
    ) || ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty())))
}
pub fn check_routes() -> (bool, bool) {
    static GUI: LazyLock<bool> = LazyLock::new(gui_platform);
    static FIXED: OnceLock<(bool, bool)> = OnceLock::new();
    static CACHE: Mutex<Option<(Instant, (bool, bool))>> = Mutex::new(None);
    if !*GUI {
        return *FIXED.get_or_init(probe_routes);
    }
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if let Some((expiry, flags)) = *cache
        && expiry > now
    {
        return flags;
    }
    let flags = probe_routes();
    *cache = Some((now + Duration::from_millis(100), flags));
    flags
}
