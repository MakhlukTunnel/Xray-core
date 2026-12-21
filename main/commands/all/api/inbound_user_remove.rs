use crate::main::commands::base::command::Command;

pub fn cmd_inbound_user_remove() -> Command {
    super::cli::command("inbound_user_remove")
}
