use crate::main::commands::base::command::Command;

pub fn cmd_outbounds_list() -> Command {
    super::cli::command("outbounds_list")
}
