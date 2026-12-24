use super::lua::lua::Failure;
use crate::common::base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use crate::main::commands::base::command::Command;
use ed25519_dalek::SigningKey;
use rand::TryRng;
use std::ffi::OsString;
use std::io::Write;

pub(super) const ED25519_USAGE: &str = "xray ed25519 [-i \"private key seed (Base64URL)\"]";
pub(super) const ED25519_LONG: &str = "Generate an Ed25519 key pair, or restore it from a 32-byte private key seed\nwith -i. PrivateKey (seed) and PublicKey use unpadded Base64URL.\n";

/// `cmdEd25519` in upstream `main/commands/all/ed25519.go`.
///
/// NOTE: upstream does not register this command in the root list while Lua
/// privileged signature authorization is disabled, and neither do we.
pub fn cmd_ed25519() -> Command {
    Command::new("ed25519", ED25519_USAGE, "Generate an Ed25519 key pair")
        .with_long(ED25519_LONG)
        .with_run(|args| {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            execute_ed25519(&args, &mut std::io::stdout().lock())
                .map_err(|error| crate::common::errors::Error::Message(error.message))?;
            Ok(String::new())
        })
}

fn usage(prefix: &str) -> Failure {
    Failure {
        code: 2,
        message: format!("{prefix}usage: {ED25519_USAGE}\nRun 'xray help ed25519' for details.\n"),
    }
}

pub(super) fn execute_ed25519(
    mut args: &[OsString],
    output: &mut dyn Write,
) -> Result<(), Failure> {
    // Go flag package semantics, as in the lua sign command.
    let mut input = String::new();
    while let Some(arg) = args.first() {
        let text = arg.to_string_lossy();
        if text.len() < 2 || !text.starts_with('-') {
            break;
        }
        args = &args[1..];
        if text == "--" {
            break;
        }
        let name = text.strip_prefix("--").unwrap_or(&text[1..]);
        if name.is_empty() || name.starts_with(['-', '=']) {
            return Err(usage(&format!("bad flag syntax: {text}\n")));
        }
        let (name, value) = name
            .split_once('=')
            .map_or((name, None), |(key, value)| (key, Some(value.to_string())));
        if name == "h" || name == "help" {
            return Err(usage(""));
        }
        if name != "i" {
            return Err(usage(&format!("flag provided but not defined: -{name}\n")));
        }
        input = match value {
            Some(value) => value,
            None => {
                let Some(next) = args.first() else {
                    return Err(usage("flag needs an argument: -i\n"));
                };
                args = &args[1..];
                next.to_string_lossy().into_owned()
            }
        };
    }
    if !args.is_empty() {
        return Err(usage(""));
    }
    let seed: [u8; 32] = if input.is_empty() {
        let mut seed = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut seed)
            .expect("unexpected failure from SysRng");
        seed
    } else {
        let decoded = URL_SAFE_NO_PAD.decode(&input).unwrap_or_default();
        if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != input {
            return Err(Failure::fatal(
                "invalid Ed25519 private key seed: expected 32 bytes in unpadded Base64URL".into(),
            ));
        }
        decoded.try_into().expect("decoded length checked")
    };
    let signing_key = SigningKey::from_bytes(&seed);
    write!(
        output,
        "PrivateKey: {}\nPublicKey: {}\n",
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes())
    )
    .map_err(|error| Failure::fatal(format!("failed to write Ed25519 keys: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn restore_key_pair_from_seed() {
        // RFC 8032 test vector, same fixture as the privileged Lua tests.
        let mut output = Vec::new();
        execute_ed25519(
            &args(&["-i", "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"]),
            &mut output,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "PrivateKey: nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\n\
             PublicKey: 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\n"
        );
    }

    #[test]
    fn generate_and_reject() {
        let mut output = Vec::new();
        execute_ed25519(&args(&[]), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        let mut lines = text.lines();
        let private = lines.next().unwrap().strip_prefix("PrivateKey: ").unwrap();
        let public = lines.next().unwrap().strip_prefix("PublicKey: ").unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(private).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(public).unwrap().len(), 32);
        // Restoring the generated seed reproduces the same pair.
        let mut restored = Vec::new();
        execute_ed25519(&args(&["-i", private]), &mut restored).unwrap();
        assert_eq!(String::from_utf8(restored).unwrap(), text);

        let error = execute_ed25519(&args(&["-i", "%"]), &mut Vec::new()).unwrap_err();
        assert_eq!(error.code, 1);
        assert_eq!(
            error.message,
            "invalid Ed25519 private key seed: expected 32 bytes in unpadded Base64URL"
        );
        for argv in [vec!["extra"], vec!["-h"], vec!["-unknown"], vec!["-i"]] {
            let error = execute_ed25519(&args(&argv), &mut Vec::new()).unwrap_err();
            assert_eq!(error.code, 2, "{argv:?}");
        }
    }
}
