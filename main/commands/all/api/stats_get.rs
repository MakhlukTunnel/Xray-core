use crate::main::commands::base::command::Command;

pub fn cmd_stats_get() -> Command {
    super::cli::command("stats_get")
}
