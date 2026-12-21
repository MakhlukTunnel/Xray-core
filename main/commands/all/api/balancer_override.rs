use crate::main::commands::base::command::Command;

pub fn cmd_balancer_override() -> Command {
    super::cli::command("balancer_override")
}

pub(super) async fn execute(options: &super::cli::Options) -> Result<String, super::cli::Failure> {
    use super::{
        cli::{Failure, string},
        client::Client,
    };
    let balancer = options.get("balancer");
    if balancer.is_empty() {
        return Err(Failure::fatal("balancer tag not specified"));
    }
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    let target = if options.boolean("remove") {
        ""
    } else {
        // The primary indexes args[0] and panics for this invalid invocation.
        // Return an explicit diagnostic rather than manufacture a target.
        options
            .rest
            .first()
            .ok_or_else(|| Failure::fatal("outbound target not specified"))?
    };
    client
        .unary(
            "xray.app.router.command.RoutingService",
            "OverrideBalancerTarget",
            [string(1, balancer), string(2, target)].concat(),
        )
        .await
        .map_err(|error| {
            Failure::fatal(format!("failed to perform balancer health checks: {error}"))
        })?;
    // Go intentionally emits neither a JSON response nor a success line.
    Ok(String::new())
}
