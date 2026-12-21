use crate::main::commands::base::command::Command;

pub fn cmd_source_ip_block() -> Command {
    super::cli::command("source_ip_block")
}

pub(super) async fn execute(
    options: &super::cli::Options,
    stream: bool,
) -> Result<String, super::cli::Failure> {
    use super::{cli::Failure, client::Client, shared::Output};
    use prost::Message;
    let mut output = Output::new(stream);
    let sources = if options.rest.is_empty() {
        output.write("reading from stdin:\n")?;
        vec!["stdin:".to_owned()]
    } else {
        options.rest.clone()
    };
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    let inbound: Vec<_> = if options.get("inbound").is_empty() {
        vec![]
    } else {
        vec![options.get("inbound")]
    };
    // The primary JSON-escapes source addresses and inbound tags but interpolates
    // ruleTag/outboundTag literally. Retain that parsing behavior.
    let document = format!(
        "{{\"routing\":{{\"rules\":[{{\"ruleTag\":\"{}\",\"outboundTag\":\"{}\",\"inboundTag\":{},\"source\":{}}}]}}}}",
        options.get("ruletag"),
        options.get("outbound"),
        serde_json::to_string(&inbound).unwrap(),
        serde_json::to_string(&sources).unwrap()
    );
    let config = super::rules_add::decode(document.as_bytes())?
        .build()
        .map_err(|error| Failure::fatal(format!("failed to build conf: {error}")))?;
    if options.boolean("reset") {
        let request = crate::app::router::command::command_pb::RemoveRuleRequest {
            rule_tag: options.get("ruletag").into(),
        };
        let data = client
            .unary(
                "xray.app.router.command.RoutingService",
                "RemoveRule",
                request.encode_to_vec(),
            )
            .await
            .map_err(|error| Failure::fatal(format!("failed to perform RemoveRule: {error}")))?;
        output.write(
            &super::json::format("xray.app.router.command.RemoveRuleResponse", &data)
                .map_err(|error| Failure::fatal(format!("error encode json: {error}")))?,
        )?;
    }
    super::rules_add::send(&mut client, config, true, &mut output).await?;
    Ok(output.finish())
}
