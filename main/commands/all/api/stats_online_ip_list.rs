use crate::main::commands::base::command::Command;

pub fn cmd_stats_online_ip_list() -> Command {
    super::cli::command("stats_online_ip_list")
}
