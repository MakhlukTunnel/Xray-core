use super::{
    cli::{Failure, Options},
    client::Client,
    json, shared,
    shared::Output,
};

pub(super) async fn execute(
    name: &str,
    options: &Options,
    stream: bool,
) -> Result<String, Failure> {
    let mut output = Output::new(stream);
    let args = if options.rest.is_empty() {
        output.write("reading from stdin:\n")?;
        vec!["stdin:".to_owned()]
    } else {
        options.rest.clone()
    };
    let mut tags = Vec::new();
    for arg in args {
        if name == "rmrules" {
            // Upstream prints a stdin prompt but uses stdin: as a literal tag.
            tags.push(arg);
        } else if let Ok(data) = shared::load_arg(&arg).await {
            tags.extend(
                shared::removal_tags(&data, name == "rmi")
                    .map_err(|error| Failure::fatal(format!("failed to decode {arg}: {error}")))?,
            );
        } else {
            // Every load failure, including HTTP status errors, becomes a tag.
            tags.push(arg);
        }
    }
    let (service, method, response, prefix) = match name {
        "rmi" => {
            if tags.is_empty() {
                return Err(Failure::fatal("no inbound to remove"));
            }
            output.write(&format!("removing inbounds: [{}]\n", tags.join(" ")))?;
            (
                "xray.app.proxyman.command.HandlerService",
                "RemoveInbound",
                "xray.app.proxyman.command.RemoveInboundResponse",
                "failed to remove inbound",
            )
        }
        "rmo" => {
            if tags.is_empty() {
                return Err(Failure::fatal("no outbound to remove"));
            }
            (
                "xray.app.proxyman.command.HandlerService",
                "RemoveOutbound",
                "xray.app.proxyman.command.RemoveOutboundResponse",
                "failed to remove outbound",
            )
        }
        "rmrules" => (
            "xray.app.router.command.RoutingService",
            "RemoveRule",
            "xray.app.router.command.RemoveRuleResponse",
            "failed to perform RemoveRule",
        ),
        _ => unreachable!(),
    };
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    for tag in tags {
        if name != "rmrules" {
            output.write(&format!("removing: {tag}\n"))?;
        }
        let data = client
            .unary(service, method, super::cli::string(1, &tag))
            .await
            .map_err(|error| Failure::fatal(format!("{prefix}: {error}")))?;
        output.write(
            &json::format(response, &data)
                .map_err(|error| Failure::fatal(format!("error encode json: {error}")))?,
        )?;
    }
    Ok(output.finish())
}
