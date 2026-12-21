use crate::main::commands::base::command::Command;

pub fn cmd_inbound_user_count() -> Command {
    super::cli::command("inbound_user_count")
}
