use crate::main::commands::base::command::Command;

pub fn cmd_inbounds_remove() -> Command {
    super::cli::command("inbounds_remove")
}
