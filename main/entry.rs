type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
use std::ffi::OsString;
use std::io::Write;

pub const ROOT_HELP: &str = "Xray is a platform for building proxies.\n\nUsage:\n\n\txray <command> [arguments]\n\nThe commands are:\n\n\trun          Run Xray with config, the default command\n\tversion      Show current version of Xray\n\tapi          Call an API in an Xray process\n\tbase64       Encode and decode Base64\n\tconvert      Convert configs\n\ttls          TLS tools\n\tuuid         Generate UUIDv4 or UUIDv5 (VLESS)\n\tx25519       Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)\n\twg           Generate key pair for X25519 key exchange (WireGuard)\n\tmldsa65      Generate key pair for ML-DSA-65 post-quantum signature (REALITY)\n\tmlkem768     Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)\n\tvlessenc     Generate decryption/encryption json pair (VLESS Encryption)\n\tslowdns      Generate key pair for SlowDNS (Noise_NK_25519)\n\nUse \"xray help <command>\" for more information about a command.\n";

pub const VERSION_HELP: &str =
    "usage: xray version\n\nVersion prints the build information for Xray executables.\n";

pub const WG_HELP: &str = "usage: xray wg [-i \"private key (base64.StdEncoding)\"]\n\nGenerate key pair for X25519 key exchange (WireGuard).\n\nRandom: xray wg\n\nFrom private key: xray wg -i \"private key (base64.StdEncoding)\"\n";

pub const MLDSA65_HELP: &str = "usage: xray mldsa65 [-i \"seed (base64.RawURLEncoding)\"]\n\nGenerate key pair for ML-DSA-65 post-quantum signature (REALITY).\n\nRandom: xray mldsa65\n\nFrom seed: xray mldsa65 -i \"seed (base64.RawURLEncoding)\"\n";

pub const UUID_HELP: &str = "usage: xray uuid [-i \"example\"]\n\nGenerate UUIDv4 or UUIDv5 (VLESS).\n\nUUIDv4 (random): xray uuid\n\nUUIDv5 (from input): xray uuid -i \"example\"\n";

pub const X25519_HELP: &str = "usage: xray x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]\n\nGenerate key pair for X25519 key exchange (REALITY, VLESS Encryption).\n\nRandom: xray x25519\n\nFrom private key: xray x25519 -i \"private key (base64.RawURLEncoding)\"\nFor Std Encoding: xray x25519 --std-encoding\n";

pub const MLKEM768_HELP: &str = "usage: xray mlkem768 [-i \"seed (base64.RawURLEncoding)\"]\n\nGenerate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption).\n\nRandom: xray mlkem768\n\nFrom seed: xray mlkem768 -i \"seed (base64.RawURLEncoding)\"\n";

pub const VLESSENC_HELP: &str =
    "usage: xray vlessenc\n\nGenerate decryption/encryption json pair (VLESS Encryption).\n";

pub const SLOWDNS_HELP: &str = "usage: xray slowdns gen-key [-privkey-file path] [-pubkey-file path]\n\nGenerate key pair for SlowDNS.\n\nThe privkey goes in the server slowdnsSettings.privateKey\n(or the file named by privateKeyFile), the pubkey in the\nclient slowdnsSettings.publicKey. Both are 64 lowercase\nhex characters.\n\nRandom: xray slowdns gen-key\n\nTo files: xray slowdns gen-key -privkey-file server.key -pubkey-file server.pub\n";

pub const TLS_HELP: &str = "xray tls provides tools for TLS.\n\nUsage:\n\n\txray tls <command> [arguments]\n\nThe commands are:\n\n\tcert         Generate TLS certificates\n\tping         Ping the domain with TLS handshake\n\thash         Calculate TLS certificate hash.\n\tech          Generate TLS-ECH certificates\n\nUse \"xray help tls <command>\" for more information about a command.\n";

pub const TLS_CERT_HELP: &str = "usage: xray tls cert [--ca] [--domain=example.com] [--expire=240h]\n\nGenerate TLS certificates.\n\nArguments:\n\n\t-domain=domain_name \n\t\tThe domain name for the certificate.\n\n\t-name=common_name \n\t\tThe common name for the certificate.\n\n\t-org=organization \n\t\tThe organization name for the certificate.\n\n\t-ca \n\t\tWhether this certificate is a CA\n\n\t-json \n\t\tThe output of certificate to JSON\n\n\t-file \n\t\tThe certificate path to save.\n\n\t-expire \n\t\tExpire time of the certificate. Default value 3 months.\n";

pub const TLS_ECH_HELP: &str = "usage: xray tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]\n\nGenerate TLS-ECH certificates.\n\nSet serverName to your custom string: xray tls ech --serverName (string)\nGenerate into pem format: xray tls ech --pem\nRestore ECHConfigs from ECHServerKeys: xray tls ech -i \"ECHServerKeys (base64.StdEncoding)\"\n";

pub const TLS_HASH_HELP: &str = "usage: xray tls hash\n\n\txray tls hash --cert <cert.pem>\n\tCalculate TLS certificate hash.\n";

pub const TLS_PING_HELP: &str = "usage: xray tls ping [-ip <ip>] <domain>\n\nPing the domain with TLS handshake.\n\nArguments:\n\n\t-ip\n\t\tThe IP address of the domain.\n";

const KNOWN_COMMANDS: &[&str] = &[
    "run", "version", "api", "base64", "convert", "tls", "uuid", "x25519", "wg", "mldsa65",
    "mlkem768", "vlessenc", "slowdns",
];

fn exit_with(code: i32) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
}

/// Go `flag` package parsing for one command, mirroring the wg/mldsa65
/// validation in `run`: `-flag` and `--flag` are equivalent, parsing
/// stops at the first non-flag argument or `--`, bool flags do not
/// consume the next argument, and `-h`/`-help`, unknown flags, missing
/// values and bad syntax print usage to stderr and exit 2. Returns the
/// flags seen (bool values normalized to "true"/"false") and the
/// positional arguments from the first non-flag on.
fn parse_go_flags(
    rest: &[String],
    usage: &str,
    topic: &str,
    string_flags: &[&str],
    bool_flags: &[&str],
) -> (Vec<(String, String)>, Vec<String>) {
    let usage_error = |prefix: &str| -> ! {
        eprint!("{prefix}usage: {usage}\nRun 'xray help {topic}' for details.\n");
        exit_with(2);
    };
    let mut flags = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            return (flags, rest[i + 1..].to_vec());
        }
        if !arg.starts_with('-') || arg == "-" {
            return (flags, rest[i..].to_vec());
        }
        let body = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            usage_error(&format!("bad flag syntax: {arg}\n"));
        }
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        if name == "h" || name == "help" {
            usage_error("");
        } else if bool_flags.contains(&name) {
            let value = match inline {
                None => "true",
                Some("1" | "t" | "T" | "true" | "TRUE" | "True") => "true",
                Some("0" | "f" | "F" | "false" | "FALSE" | "False") => "false",
                Some(value) => usage_error(&format!(
                    "invalid boolean value \"{value}\" for -{name}: parse error\n"
                )),
            };
            flags.push((name.to_string(), value.to_string()));
        } else if string_flags.contains(&name) {
            let value = match inline {
                Some(value) => value.to_string(),
                None => {
                    if i + 1 >= rest.len() {
                        usage_error(&format!("flag needs an argument: -{name}\n"));
                    }
                    i += 1;
                    rest[i].clone()
                }
            };
            flags.push((name.to_string(), value));
        } else {
            usage_error(&format!("flag provided but not defined: -{name}\n"));
        }
        i += 1;
    }
    (flags, Vec::new())
}

/// Go `getArgsV4Compatible`: no args or leading flags mean `run`,
/// except `-h`/`-help` (help) and `-version` (version).
enum V4Action {
    Run,
    Help,
    Version,
}

fn v4_compatible(args: &[OsString]) -> V4Action {
    let mut version = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        let body = arg.trim_start_matches('-');
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            break;
        }
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        match name {
            "h" | "help" if inline.is_none() => return V4Action::Help,
            "version" => {
                version = match inline {
                    None => true,
                    Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
                    Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                    Some(_) => break,
                };
            }
            _ => break,
        }
        i += 1;
    }
    if version {
        V4Action::Version
    } else {
        V4Action::Run
    }
}

pub async fn run() -> Result<()> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // Upstream keeps `xray lua`/`xray ed25519` unregistered while Lua
    // privileged signature authorization is disabled; mirror its
    // unknown-command rejection exactly.
    if let Some(code) = crate::main::commands::all::lua::disabled_command_exit(&args) {
        exit_with(code);
    }
    if let Some(code) = crate::main::commands::all::api::dispatch_stdio(&args).await {
        if code != 0 {
            exit_with(code);
        }
        return Ok(());
    }
    if let Some(code) = crate::main::commands::all::base64::dispatch_stdio(&args) {
        if code != 0 {
            exit_with(code);
        }
        return Ok(());
    }
    if let Some(code) = crate::main::commands::all::convert::dispatch_stdio(&args) {
        if code != 0 {
            exit_with(code);
        }
        return Ok(());
    }

    let first = args
        .first()
        .map(|arg| arg.to_string_lossy().into_owned())
        .unwrap_or_default();
    if args.is_empty() {
        exit_with(super::run::execute_run(&[]).await);
    }
    if first.starts_with('-') {
        match v4_compatible(&args) {
            V4Action::Help => {
                print!("{ROOT_HELP}");
                return Ok(());
            }
            V4Action::Version => {
                super::version::print_version_lines();
                return Ok(());
            }
            V4Action::Run => exit_with(super::run::execute_run(&args).await),
        }
    }
    match first.as_str() {
        "run" => exit_with(super::run::execute_run(&args[1..]).await),
        "version" => {
            // Go flag parsing with no defined flags.
            for arg in &args[1..] {
                let arg = arg.to_string_lossy();
                if arg == "--" || !arg.starts_with('-') || arg == "-" {
                    break;
                }
                let body = arg.trim_start_matches('-');
                let name = body.split('=').next().unwrap_or_default();
                if name == "h" || name == "help" {
                    eprint!("usage: xray version\nRun 'xray help version' for details.\n");
                } else {
                    eprint!(
                        "flag provided but not defined: -{name}\nusage: xray version\nRun 'xray help version' for details.\n"
                    );
                }
                exit_with(2);
            }
            super::version::print_version_lines();
            return Ok(());
        }
        "help" => {
            let topic = args
                .get(1)
                .map(|arg| arg.to_string_lossy().into_owned())
                .unwrap_or_default();
            // api/base64/convert help is handled by their dispatch
            // above; the remaining topics are served here, mirroring
            // Go base.Help: a known topic with extra words or an
            // unknown subtopic exits 2 pointing at the longest known
            // help prefix.
            let rest = args[1..]
                .iter()
                .map(|value| value.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            match topic.as_str() {
                "" if args.len() == 1 => {
                    print!("{ROOT_HELP}");
                    return Ok(());
                }
                "run" if args.len() == 2 => {
                    print!("{}", super::run::RUN_HELP);
                    return Ok(());
                }
                "version" if args.len() == 2 => {
                    print!("{VERSION_HELP}");
                    return Ok(());
                }
                "wg" if args.len() == 2 => {
                    print!("{WG_HELP}");
                    return Ok(());
                }
                "mldsa65" if args.len() == 2 => {
                    print!("{MLDSA65_HELP}");
                    return Ok(());
                }
                "uuid" if args.len() == 2 => {
                    print!("{UUID_HELP}");
                    return Ok(());
                }
                "x25519" if args.len() == 2 => {
                    print!("{X25519_HELP}");
                    return Ok(());
                }
                "mlkem768" if args.len() == 2 => {
                    print!("{MLKEM768_HELP}");
                    return Ok(());
                }
                "vlessenc" if args.len() == 2 => {
                    print!("{VLESSENC_HELP}");
                    return Ok(());
                }
                "slowdns" if args.len() == 2 => {
                    print!("{SLOWDNS_HELP}");
                    return Ok(());
                }
                "tls" if args.len() == 2 => {
                    print!("{TLS_HELP}");
                    return Ok(());
                }
                "tls" if args.len() == 3 => {
                    let sub = args[2].to_string_lossy();
                    match sub.as_ref() {
                        "cert" => print!("{TLS_CERT_HELP}"),
                        "ech" => print!("{TLS_ECH_HELP}"),
                        "hash" => print!("{TLS_HASH_HELP}"),
                        "ping" => print!("{TLS_PING_HELP}"),
                        _ => {
                            eprintln!("xray help {rest}: unknown help topic. Run 'xray help tls'.");
                            exit_with(2);
                        }
                    }
                    return Ok(());
                }
                "tls" => {
                    let sub = args[2].to_string_lossy();
                    let known = if matches!(sub.as_ref(), "cert" | "ech" | "hash" | "ping") {
                        format!("tls {sub}")
                    } else {
                        "tls".to_string()
                    };
                    eprintln!("xray help {rest}: unknown help topic. Run 'xray help {known}'.");
                    exit_with(2);
                }
                _ if KNOWN_COMMANDS.contains(&topic.as_str()) => {
                    eprintln!("xray help {rest}: unknown help topic. Run 'xray help {topic}'.");
                    exit_with(2);
                }
                _ => {
                    eprintln!("xray help {rest}: unknown help topic. Run 'xray help'.");
                    exit_with(2);
                }
            }
        }
        "vlessenc" | "mlkem768" | "slowdns" | "wg" | "mldsa65" => {
            // Go cmdVLESSEnc / cmdMLKEM768 / cmdWG / cmdMLDSA65;
            // slowdns gen-key follows rust_proxy (extension, no
            // upstream counterpart).
            let rest: Vec<String> = args[1..]
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            let rest_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
            if matches!(first.as_str(), "wg" | "mldsa65") {
                // Go flag package: parsing stops at the first
                // non-flag argument; -h/-help and unknown flags
                // print usage to stderr and exit 2.
                let usage = if first == "wg" {
                    "usage: xray wg [-i \"private key (base64.StdEncoding)\"]"
                } else {
                    "usage: xray mldsa65 [-i \"seed (base64.RawURLEncoding)\"]"
                };
                let mut i = 0;
                while i < rest.len() {
                    let arg = rest[i].as_str();
                    if arg == "--" || !arg.starts_with('-') || arg == "-" {
                        break;
                    }
                    let body = arg.trim_start_matches('-');
                    let (name, inline) = match body.split_once('=') {
                        Some((name, value)) => (name, Some(value)),
                        None => (body, None),
                    };
                    match name {
                        "i" => {
                            if inline.is_none() {
                                if i + 1 >= rest.len() {
                                    eprint!(
                                        "flag needs an argument: -i\n{usage}\nRun 'xray help {first}' for details.\n"
                                    );
                                    exit_with(2);
                                }
                                i += 1;
                            }
                        }
                        "h" | "help" if inline.is_none() => {
                            eprint!("{usage}\nRun 'xray help {first}' for details.\n");
                            exit_with(2);
                        }
                        _ => {
                            eprint!(
                                "flag provided but not defined: -{name}\n{usage}\nRun 'xray help {first}' for details.\n"
                            );
                            exit_with(2);
                        }
                    }
                    i += 1;
                }
            }
            let command = match first.as_str() {
                "vlessenc" => crate::main::commands::all::vlessenc::cmd_vlessenc(),
                "mlkem768" => crate::main::commands::all::mlkem768::cmd_mlkem768(),
                "wg" => crate::main::commands::all::wg::cmd_wg(),
                "mldsa65" => crate::main::commands::all::mldsa65::cmd_mldsa65(),
                _ => crate::main::commands::all::slowdns::cmd_slowdns(),
            };
            match command.execute(&rest_refs) {
                Ok(output) => {
                    println!("{output}");
                    return Ok(());
                }
                Err(error) => {
                    eprintln!("{error}");
                    exit_with(1);
                }
            }
        }
        "uuid" | "x25519" => {
            // Go cmdUUID / cmdX25519 via the proper Command execute,
            // whose output format (PrivateKey/Password/Hash32) is the
            // Go one, unlike the old inline block in this file.
            let rest: Vec<String> = args[1..]
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            let (usage, bool_flags): (&str, &[&str]) = if first == "uuid" {
                ("xray uuid [-i \"example\"]", &[])
            } else {
                (
                    "xray x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]",
                    &["std-encoding"],
                )
            };
            let (flags, _positional) = parse_go_flags(&rest, usage, &first, &["i"], bool_flags);
            let (command, exec_args) = if first == "uuid" {
                (crate::main::commands::all::uuid::cmd_uuid(), rest)
            } else {
                // Canonicalize flag spelling/order for cmd_x25519,
                // which only recognizes `--std-encoding` before `-i`;
                // Go applies the final flag values regardless of
                // spelling or order, and an empty -i means random.
                let mut exec_args = Vec::new();
                if flags
                    .iter()
                    .rev()
                    .find(|(name, _)| name == "std-encoding")
                    .is_some_and(|(_, value)| value == "true")
                {
                    exec_args.push("--std-encoding".to_string());
                }
                if let Some((_, value)) = flags.iter().rev().find(|(name, _)| name == "i")
                    && !value.is_empty()
                {
                    exec_args.push("-i".to_string());
                    exec_args.push(value.clone());
                }
                (crate::main::commands::all::x25519::cmd_x25519(), exec_args)
            };
            let exec_refs: Vec<&str> = exec_args.iter().map(String::as_str).collect();
            match command.execute(&exec_refs) {
                Ok(output) => {
                    println!("{output}");
                    return Ok(());
                }
                Err(error) => {
                    eprintln!("{error}");
                    exit_with(1);
                }
            }
        }
        "tls" => {
            // Go CmdTLS: a group command, so bare `xray tls` prints
            // usage to stderr and exits 2, `xray tls help [sub]` is
            // `xray help tls [sub]`, and an unknown subcommand exits 2.
            let rest: Vec<String> = args[1..]
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            let Some(sub) = rest.first().map(String::as_str) else {
                eprint!("{TLS_HELP}");
                exit_with(2);
            };
            if sub == "help" {
                match rest.len() {
                    1 => {
                        print!("{TLS_HELP}");
                        return Ok(());
                    }
                    2 => {
                        match rest[1].as_str() {
                            "cert" => print!("{TLS_CERT_HELP}"),
                            "ech" => print!("{TLS_ECH_HELP}"),
                            "hash" => print!("{TLS_HASH_HELP}"),
                            "ping" => print!("{TLS_PING_HELP}"),
                            _ => {
                                eprintln!(
                                    "xray help tls {}: unknown help topic. Run 'xray help tls'.",
                                    rest[1]
                                );
                                exit_with(2);
                            }
                        }
                        return Ok(());
                    }
                    _ => {
                        let known = if matches!(rest[1].as_str(), "cert" | "ech" | "hash" | "ping")
                        {
                            format!("tls {}", rest[1])
                        } else {
                            "tls".to_string()
                        };
                        eprintln!(
                            "xray help tls {}: unknown help topic. Run 'xray help {known}'.",
                            rest[1..].join(" ")
                        );
                        exit_with(2);
                    }
                }
            }
            let (usage, string_flags, bool_flags): (&str, &[&str], &[&str]) = match sub {
                "cert" => (
                    "xray tls cert [--ca] [--domain=example.com] [--expire=240h]",
                    &["domain", "name", "org", "file", "expire"],
                    &["ca", "json"],
                ),
                "ech" => (
                    "xray tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]",
                    &["i", "serverName"],
                    &["pem"],
                ),
                "hash" => ("xray tls hash", &["cert"], &[]),
                "ping" => ("xray tls ping [-ip <ip>] <domain>", &["ip"], &[]),
                _ => {
                    eprint!("xray tls {sub}: unknown command\nRun 'xray help tls' for usage.\n");
                    exit_with(2);
                }
            };
            let topic = format!("tls {sub}");
            let (flags, positional) =
                parse_go_flags(&rest[1..], usage, &topic, string_flags, bool_flags);
            // cmd_tls subcommands take the domain/host positionally;
            // translate the Go flag forms they would otherwise
            // mistake for it. Other validated flags pass through
            // untouched for ech/hash.
            let exec_args: Vec<String> = match sub {
                "cert" => match flags.iter().find(|(name, _)| name == "domain") {
                    // Go certDomainNames is a stringList whose Set
                    // fatals on an empty value.
                    Some((_, domain)) if domain.is_empty() => {
                        eprintln!("empty value");
                        exit_with(1);
                    }
                    Some((_, domain)) => vec!["cert".to_string(), domain.clone()],
                    None => vec!["cert".to_string()],
                },
                "ping" => match positional.first() {
                    Some(domain) => vec!["ping".to_string(), domain.clone()],
                    None => {
                        // Go executePing: base.Fatalf, stderr + exit 1.
                        eprintln!("domain not specified");
                        exit_with(1);
                    }
                },
                _ => rest.clone(),
            };
            let exec_refs: Vec<&str> = exec_args.iter().map(String::as_str).collect();
            match crate::main::commands::all::tls::cmd_tls().execute(&exec_refs) {
                Ok(output) => {
                    println!("{output}");
                    return Ok(());
                }
                Err(error) => {
                    eprintln!("{error}");
                    exit_with(1);
                }
            }
        }
        _ => {
            eprint!("xray {first}: unknown command\nRun 'xray help' for usage.\n");
            exit_with(2);
        }
    }
}
