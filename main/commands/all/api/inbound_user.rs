use crate::main::commands::base::command::Command;

pub fn cmd_inbound_user() -> Command {
    super::cli::command("inbound_user")
}
