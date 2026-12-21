use crate::main::commands::base::command::Command;

pub fn cmd_outbounds_remove() -> Command {
    super::cli::command("outbounds_remove")
}
