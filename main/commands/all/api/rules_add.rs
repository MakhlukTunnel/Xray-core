use crate::main::commands::base::command::Command;

pub fn cmd_rules_add() -> Command {
    super::cli::command("rules_add")
}

pub(super) fn decode(
    data: &[u8],
) -> Result<crate::infra::conf::RoutingConfig, super::cli::Failure> {
    use serde::Deserialize;
    #[derive(Default, Deserialize)]
    struct Envelope {
        #[serde(default)]
        routing: Option<crate::infra::conf::RoutingConfig>,
    }
    let filtered = crate::infra::conf::json::reader::filter_comments(data);
    let mut decoder =
        serde_json::Deserializer::from_slice(&filtered).into_iter::<Option<Envelope>>();
    let config = decoder
        .next()
        .unwrap_or_else(|| Err(<serde_json::Error as serde::de::Error>::custom("EOF")))
        .map_err(|error| {
            let detail = if filtered.iter().all(u8::is_ascii_whitespace) {
                "EOF".into()
            } else if error.is_eof() {
                "unexpected EOF".into()
            } else {
                error.to_string()
            };
            super::cli::Failure::fatal(format!(
                "infra/conf/serial: failed to read config file > {detail}"
            ))
        })?
        .unwrap_or_default();
    config.routing.ok_or_else(|| {
        super::cli::Failure::fatal(
            "failed to add routing rule: config did not have \"routing\" field",
        )
    })
}

pub(super) async fn send(
    client: &mut super::client::Client,
    config: crate::app::router::config_pb::Config,
    append: bool,
    output: &mut super::shared::Output,
) -> Result<(), super::cli::Failure> {
    use super::cli::Failure;
    use prost::Message;
    let request = crate::app::router::command::command_pb::AddRuleRequest {
        config: Some(crate::common::serial::TypedMessage::new(
            "xray.app.router.Config",
            config.encode_to_vec(),
        )),
        should_append: append,
    };
    let data = client
        .unary(
            "xray.app.router.command.RoutingService",
            "AddRule",
            request.encode_to_vec(),
        )
        .await
        .map_err(|error| Failure::fatal(format!("failed to perform AddRule: {error}")))?;
    output.write(
        &super::json::format("xray.app.router.command.AddRuleResponse", &data)
            .map_err(|error| Failure::fatal(format!("error encode json: {error}")))?,
    )
}

pub(super) async fn execute(
    options: &super::cli::Options,
    stream: bool,
) -> Result<String, super::cli::Failure> {
    use super::{
        cli::Failure,
        client::Client,
        shared::{Output, load_arg},
    };
    let mut output = Output::new(stream);
    let args = if options.rest.is_empty() {
        output.write("reading from stdin:\n")?;
        vec!["stdin:".to_owned()]
    } else {
        options.rest.clone()
    };
    // Go establishes a single shared deadline before loading any input.
    let mut client = Client::dial(&options.server, options.seconds)
        .await
        .map_err(Failure::fatal)?;
    let mut configs = Vec::new();
    for arg in args {
        let data = load_arg(&arg)
            .await
            .map_err(|error| Failure::fatal(format!("failed to load {arg}: {error}")))?;
        let config = decode(&data).map_err(|error| error.with_decode_source(&arg))?;
        configs.push(config);
    }
    let mut append = options.boolean("append");
    for config in configs {
        let config = config
            .build()
            .map_err(|error| Failure::fatal(format!("failed to build conf: {error}")))?;
        send(&mut client, config, append, &mut output).await?;
        append = true;
    }
    Ok(output.finish())
}
