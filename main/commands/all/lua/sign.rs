use super::lua::Failure;
use crate::common::lua::privileged::sign_privileged_script;
use crate::main::commands::base::command::Command;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) const SIGN_USAGE: &str = "xray lua sign [-key seed] [-o output-file] <input-file>";
pub(super) const SIGN_LONG: &str = "Sign a local Lua file using a 32-byte Ed25519 private key seed in unpadded\nBase64URL. Use xray ed25519 to generate a key pair.\nWrite back to the input file, or use -o to write another file (- for stdout).\n";
pub(super) const SIGN_HELP: &str = "usage: xray lua sign [-key seed] [-o output-file] <input-file>\n\nSign a local Lua file using a 32-byte Ed25519 private key seed in unpadded\nBase64URL. Use xray ed25519 to generate a key pair.\nWrite back to the input file, or use -o to write another file (- for stdout).\n";

pub fn cmd_sign() -> Command {
    Command::new(
        "sign",
        SIGN_USAGE,
        "Sign a local Lua script for privileged execution",
    )
    .with_long(SIGN_LONG)
    .with_run(|args| {
        let args = args.iter().map(OsString::from).collect::<Vec<_>>();
        execute_sign(&args, &mut std::io::stdout().lock())
            .map_err(|error| crate::common::errors::Error::Message(error.message))?;
        Ok(String::new())
    })
}

struct SignFlags {
    key: String,
    output: String,
}

/// Parse flags with Go `flag` package semantics: parsing stops at the first
/// non-flag argument, `-flag value`, `-flag=value` and `--flag` are accepted,
/// and `-h`/`-help` print usage with exit status 2.
fn parse_flags(mut args: &[OsString]) -> Result<(SignFlags, &[OsString]), Failure> {
    let mut flags = SignFlags {
        key: String::new(),
        output: String::new(),
    };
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
            return Err(Failure::usage(&format!("bad flag syntax: {text}\n")));
        }
        let (name, value) = name
            .split_once('=')
            .map_or((name, None), |(key, value)| (key, Some(value.to_string())));
        if name == "h" || name == "help" {
            return Err(Failure::usage(""));
        }
        if name != "key" && name != "o" {
            return Err(Failure::usage(&format!(
                "flag provided but not defined: -{name}\n"
            )));
        }
        let value = match value {
            Some(value) => value,
            None => {
                let Some(next) = args.first() else {
                    return Err(Failure::usage(&format!(
                        "flag needs an argument: -{name}\n"
                    )));
                };
                args = &args[1..];
                next.to_string_lossy().into_owned()
            }
        };
        if name == "key" {
            flags.key = value;
        } else {
            flags.output = value;
        }
    }
    Ok((flags, args))
}

fn go_os_error(operation: &str, path: &Path, error: &std::io::Error) -> String {
    let message = match error.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::IsADirectory => "is a directory".into(),
        std::io::ErrorKind::NotADirectory => "not a directory".into(),
        _ => error.to_string(),
    };
    format!("{operation} {}: {message}", path.display())
}

pub(super) fn execute_sign(args: &[OsString], output: &mut dyn Write) -> Result<(), Failure> {
    let (flags, args) = parse_flags(args)?;
    if args.len() != 1 {
        return Err(Failure::usage(""));
    }
    let input = PathBuf::from(&args[0]);
    let extension_ok = input
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lua"));
    if !extension_ok {
        return Err(Failure::fatal("Lua file extension must be .lua".into()));
    }
    let info = std::fs::metadata(&input).map_err(|error| {
        Failure::fatal(format!(
            "failed to inspect Lua file: {}",
            go_os_error("stat", &input, &error)
        ))
    })?;
    let code = std::fs::read(&input).map_err(|error| {
        Failure::fatal(format!(
            "failed to read Lua file: {}",
            go_os_error("open", &input, &error)
        ))
    })?;
    let signed = sign_privileged_script(&code, &flags.key)
        .map_err(|error| Failure::fatal(format!("failed to sign Lua file: {error}")))?;
    if flags.output == "-" {
        return output
            .write_all(&signed)
            .map_err(|error| Failure::fatal(format!("failed to write signed Lua file: {error}")));
    }
    let destination = if flags.output.is_empty() {
        input.clone()
    } else {
        PathBuf::from(&flags.output)
    };
    write_signed_file(&destination, &signed, file_mode(&info))
        .map_err(|error| Failure::fatal(format!("failed to write signed Lua file: {error}")))
}

#[cfg(unix)]
fn file_mode(info: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    info.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn file_mode(_info: &std::fs::Metadata) -> u32 {
    0o644
}

/// Write via a temporary file in the same directory and rename, preserving
/// the existing file mode, mirroring upstream `writeSignedFile`.
fn write_signed_file(path: &Path, code: &[u8], mut mode: u32) -> std::io::Result<()> {
    match std::fs::metadata(path) {
        Ok(info) => mode = file_mode(&info),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let directory = directory.unwrap_or_else(|| Path::new("."));
    let mut temp_path = None;
    let mut temp_file = None;
    for attempt in 0..100u32 {
        let candidate = directory.join(format!(".xray-lua-sign-{}-{attempt}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temp_path = Some(candidate);
                temp_file = Some(file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    let (temp_path, mut temp_file) = match (temp_path, temp_file) {
        (Some(path), Some(file)) => (path, file),
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not create temporary file",
            ));
        }
    };
    let result = (|| {
        temp_file.write_all(code)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp_file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        temp_file.flush()?;
        drop(temp_file);
        std::fs::rename(&temp_path, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::super::lua::execute;
    use super::*;
    use std::ffi::OsString;

    const SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    const BODY: &str = "-- Ordinary comments participate in the signed digest.\nvalue = 1\n\nfunction HasPrivilegedLibraries()\n    return io ~= nil and os ~= nil and debug ~= nil and channel ~= nil\nend";
    const SIGNATURE: &str =
        "rFbZtaaphe_69UEgSvfYwZcLZYHTXLFxdcukfEuLq6pzvmj8qtw6r60fD-7L5dwqSvnE7F1oAV0G_vHP3rLVBA";

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn temp_script(name: &str, contents: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xray-lua-sign-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("script.lua");
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn sign_to_stdout_and_in_place() {
        let path = temp_script("stdout", BODY);
        let mut output = Vec::new();
        execute(
            &args(&["sign", "-key", SEED, "-o", "-", path.to_str().unwrap()]),
            &mut output,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("-- @xray:privileged-signature={SIGNATURE}\n{BODY}")
        );
        // Input untouched with -o -; in-place signing then resigning is stable.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BODY);
        let mut output = Vec::new();
        execute(
            &args(&["sign", &format!("-key={SEED}"), path.to_str().unwrap()]),
            &mut output,
        )
        .unwrap();
        let signed = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            signed,
            format!("-- @xray:privileged-signature={SIGNATURE}\n{BODY}")
        );
        execute(
            &args(&["sign", "--key", SEED, path.to_str().unwrap()]),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), signed);
    }

    #[test]
    fn sign_rejections_match_go() {
        let path = temp_script("reject", BODY);
        let path = path.to_str().unwrap();
        // Wrong extension, missing file, bad seed: fatal, exit 1.
        for (argv, message) in [
            (
                vec!["sign", "-key", SEED, "script.txt"],
                "Lua file extension must be .lua",
            ),
            (
                vec!["sign", "-key", SEED, "/nonexistent/script.lua"],
                "failed to inspect Lua file: stat /nonexistent/script.lua: no such file or directory",
            ),
            (
                vec!["sign", path],
                "failed to sign Lua file: common/lua: invalid Ed25519 private key seed > common/lua: expected an unpadded Base64URL encoding of 32 bytes",
            ),
        ] {
            let error = execute(&args(&argv), &mut Vec::new()).unwrap_err();
            assert_eq!(error.code, 1, "{argv:?}");
            assert_eq!(error.message, message, "{argv:?}");
        }
        // Usage errors: exit 2 with Go usage text.
        for argv in [
            vec!["sign"],
            vec!["sign", "-h"],
            vec!["sign", "-unknown", path],
            vec!["sign", "-key"],
            vec!["sign", path, path],
            vec!["bogus"],
            vec![],
        ] {
            let error = execute(&args(&argv), &mut Vec::new()).unwrap_err();
            assert_eq!(error.code, 2, "{argv:?}: {}", error.message);
        }
        let error = execute(&args(&["sign", "-unknown", path]), &mut Vec::new()).unwrap_err();
        assert!(
            error
                .message
                .starts_with("flag provided but not defined: -unknown\nusage: xray lua sign")
        );
    }

    #[test]
    fn help_texts() {
        let mut output = Vec::new();
        execute(&args(&["help"]), &mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            super::super::lua::GROUP_HELP
        );
        let mut output = Vec::new();
        execute(&args(&["help", "sign"]), &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), SIGN_HELP);
        let error = execute(&args(&["help", "bogus"]), &mut Vec::new()).unwrap_err();
        assert_eq!(error.code, 2);
        assert_eq!(
            error.message,
            "xray help lua bogus: unknown help topic. Run 'xray help lua'.\n"
        );
    }
    #[test]
    #[ignore = "requires Go driver from testing/interop/lua (XRAY_LUA_SIGN_GO)"]
    fn independent_go_lua_sign() {
        let driver = std::env::var("XRAY_LUA_SIGN_GO").expect("XRAY_LUA_SIGN_GO");
        for (name, body) in [
            ("plain", BODY.to_string()),
            ("crlf", BODY.replace('\n', "\r\n")),
            (
                "indented-header",
                format!(" \t\r\n\n \t--\t @xray:privileged-signature=% \t\r\n{BODY}"),
            ),
            ("empty", String::new()),
        ] {
            let path = temp_script(&format!("interop-{name}"), &body);
            let go = std::process::Command::new(&driver)
                .args([SEED, path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                go.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&go.stderr)
            );
            let mut rust = Vec::new();
            execute(
                &args(&["sign", "-key", SEED, "-o", "-", path.to_str().unwrap()]),
                &mut rust,
            )
            .unwrap();
            assert_eq!(rust, go.stdout, "{name}");
        }
        // Invalid seed: both reject; Go driver prints the same error text.
        let path = temp_script("interop-bad-seed", BODY);
        let go = std::process::Command::new(&driver)
            .args(["%", path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!go.status.success());
        let error = execute(
            &args(&["sign", "-key", "%", "-o", "-", path.to_str().unwrap()]),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(
            error.message,
            format!(
                "failed to sign Lua file: {}",
                String::from_utf8_lossy(&go.stderr).trim()
            )
        );
    }
}
