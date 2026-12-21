use crate::main::commands::base::command::Command;

pub fn cmd_inbounds_list() -> Command {
    super::cli::command("inbounds_list")
}
