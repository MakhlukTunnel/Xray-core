use crate::main::commands::base::command::Command;

pub fn cmd_rules_list() -> Command {
    super::cli::command("rules_list")
}
