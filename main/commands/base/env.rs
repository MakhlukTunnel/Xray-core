use std::env;
use std::sync::RwLock;

pub fn get_env_var(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Port of Go `base.CommandEnv`: executable name is fixed to "xray",
/// and the full name of the command being executed is recorded before
/// dispatch (the external config loader consults it: the config file
/// extension check only applies to the `run` command).
pub struct CommandEnvHolder {
    pub exec: &'static str,
    pub command_name: String,
    pub commands_width: usize,
}

static COMMAND_ENV: RwLock<CommandEnvHolder> = RwLock::new(CommandEnvHolder {
    exec: "xray",
    command_name: String::new(),
    commands_width: 0,
});

pub fn set_command_name(name: &str) {
    if let Ok(mut guard) = COMMAND_ENV.write() {
        guard.command_name = name.to_string();
    }
}

pub fn command_name() -> String {
    COMMAND_ENV
        .read()
        .map(|guard| guard.command_name.clone())
        .unwrap_or_default()
}
