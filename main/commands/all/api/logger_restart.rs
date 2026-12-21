use crate::main::commands::base::command::Command;

pub fn cmd_logger_restart() -> Command {
    super::cli::command("logger_restart")
}
