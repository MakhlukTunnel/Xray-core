use crate::main::commands::base::command::Command;

pub fn cmd_balancer_info() -> Command {
    super::cli::command("balancer_info")
}

pub(super) async fn execute(
    options: &super::cli::Options,
    stream: bool,
) -> Result<String, super::cli::Failure> {
    use super::{cli::Failure, client::Client, json, shared::Output};
    let mut output = Output::new(stream);
    let tags = if options.rest.is_empty() {
        output.write("set balancer tag\n")?;
        vec![String::new()]
    } else {
        options.rest.clone()
    };
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    for tag in tags {
        let data = client
            .unary(
                "xray.app.router.command.RoutingService",
                "GetBalancerInfo",
                super::cli::string(1, &tag),
            )
            .await
            .map_err(|error| {
                Failure::fatal(format!("failed to get health information: {error}"))
            })?;
        let response_type = "xray.app.router.command.GetBalancerInfoResponse";
        let text = if options.boolean("json") {
            json::format(response_type, &data)
        } else {
            json::decode(response_type, &data).and_then(|response| {
                let balancer = response
                    .get("balancer")
                    .ok_or("missing balancer in RPC response")?;
                let mut text = String::new();
                if let Some(override_info) = balancer.get("override") {
                    text.push_str("  - Selecting Override:\n");
                    let value = override_info
                        .get("target")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    text.push_str(&format!("    {:<4}{value:<14}\n", 1));
                }
                text.push_str("  - Selects:\n");
                if let Some(tags) = balancer
                    .get("principleTarget")
                    .and_then(|v| v.get("tag"))
                    .and_then(serde_json::Value::as_array)
                {
                    for (index, value) in tags.iter().enumerate() {
                        let value = value.as_str().ok_or("invalid principle target tag")?;
                        text.push_str(&format!("    {:<4}{value:<14}\n", index + 1));
                    }
                }
                Ok(text)
            })
        }
        .map_err(|error| Failure::fatal(format!("error encode json: {error}")))?;
        output.write(&text)?;
    }
    Ok(output.finish())
}
