use crate::main::commands::base::command::Command;

pub fn cmd_outbounds_add() -> Command {
    super::cli::command("outbounds_add")
}
