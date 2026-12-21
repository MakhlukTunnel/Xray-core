use super::api::api::cmd_api;
use super::base64::cmd_base64;
use super::buildmphcache::cmd_build_mph_cache;
use super::convert::convert::cmd_convert;
use super::mldsa65::cmd_mldsa65;
use super::mlkem768::cmd_mlkem768;
use super::slowdns::cmd_slowdns;
use super::tls::cmd_tls;
use super::uuid::cmd_uuid;
use super::vlessenc::cmd_vlessenc;
use super::wg::cmd_wg;
use super::x25519::cmd_x25519;
use crate::main::commands::base::command::Command;

pub fn all_commands() -> Vec<Command> {
    // TODO: Restore cmd_lua() and cmd_ed25519() when Lua privileged
    // signature authorization is re-enabled, mirroring upstream
    // main/commands/all/commands.go where both entries are commented out.
    vec![
        cmd_base64(),
        cmd_uuid(),
        cmd_x25519(),
        cmd_wg(),
        cmd_mldsa65(),
        cmd_mlkem768(),
        cmd_vlessenc(),
        cmd_slowdns(),
        cmd_build_mph_cache(),
        cmd_api(),
        cmd_tls(),
        cmd_convert(),
    ]
}
