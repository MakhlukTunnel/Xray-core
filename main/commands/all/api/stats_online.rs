use crate::main::commands::base::command::Command;

pub fn cmd_stats_online() -> Command {
    super::cli::command("stats_online")
}
