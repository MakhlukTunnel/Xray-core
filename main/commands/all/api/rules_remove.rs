use crate::main::commands::base::command::Command;

pub fn cmd_rules_remove() -> Command {
    super::cli::command("rules_remove")
}
