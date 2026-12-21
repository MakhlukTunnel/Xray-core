use crate::main::commands::base::command::Command;

pub fn cmd_stats_get_all_online_users() -> Command {
    super::cli::command("stats_get_all_online_users")
}
