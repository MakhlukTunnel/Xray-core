use crate::main::commands::base::command::Command;

pub fn cmd_stats_query() -> Command {
    super::cli::command("stats_query")
}
