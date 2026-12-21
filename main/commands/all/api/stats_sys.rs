use crate::main::commands::base::command::Command;

pub fn cmd_stats_sys() -> Command {
    super::cli::command("stats_sys")
}
