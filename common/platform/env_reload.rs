use crate::common::errors::{Error, Result};
use std::sync::{OnceLock, RwLock};

type ReloadHandler = fn() -> Result<()>;

fn registry() -> &'static RwLock<Vec<ReloadHandler>> {
    static HANDLERS: OnceLock<RwLock<Vec<ReloadHandler>>> = OnceLock::new();
    HANDLERS.get_or_init(|| RwLock::new(Vec::new()))
}

/// Register once at package initialization and run the handler immediately.
/// Invoke callbacks outside the registry lock, including during registration.
pub fn register_env_reload(handler: ReloadHandler) {
    registry()
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .push(handler);
    if let Err(error) = handler() {
        panic!("environment initialization failed: {error}");
    }
}

/// Refresh every registered package, retaining all reported errors.
pub fn reload_env_settings() -> Result<()> {
    crate::features::policy::policy::initialize_env_settings();
    crate::common::xudp::initialize_env_settings();
    let handlers = registry()
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let errors = handlers
        .into_iter()
        .filter_map(|handler| handler().err())
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Error::Message(errors.join("\n")))
    }
}
