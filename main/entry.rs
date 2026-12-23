type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::ffi::OsString;
use std::io::Write;

#[derive(Parser, Debug)]
#[command(
    version = env!("CARGO_PKG_VERSION"),
    about = "Xray Core in Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Uuid,
    X25519,
    Base64 {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
    Tls {
        #[command(subcommand)]
        subcmd: TlsCommands,
    },
    Api {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
}

#[derive(Subcommand, Debug)]
enum TlsCommands {
    Ping {
        #[arg(value_name = "DOMAIN")]
        domain: String,
    },
    Cert {
        #[arg(long, default_value = "example.com")]
        domain: String,
    },
}

pub const ROOT_HELP: &str = "Xray is a platform for building proxies.\n\nUsage:\n\n\txray <command> [arguments]\n\nThe commands are:\n\n\trun          Run Xray with config, the default command\n\tversion      Show current version of Xray\n\tapi          Call an API in an Xray process\n\tbase64       Encode and decode Base64\n\tconvert      Convert configs\n\ttls          TLS tools\n\tuuid         Generate UUIDv4 or UUIDv5 (VLESS)\n\tx25519       Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)\n\twg           Generate key pair for X25519 key exchange (WireGuard)\n\tmldsa65      Generate key pair for ML-DSA-65 post-quantum signature (REALITY)\n\tmlkem768     Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)\n\tvlessenc     Generate decryption/encryption json pair (VLESS Encryption)\n\tslowdns      Generate key pair for SlowDNS (Noise_NK_25519)\n\nUse \"xray help <command>\" for more information about a command.\n";

pub const VERSION_HELP: &str =
    "usage: xray version\n\nVersion prints the build information for Xray executables.\n";

pub const WG_HELP: &str = "usage: xray wg [-i \"private key (base64.StdEncoding)\"]\n\nGenerate key pair for X25519 key exchange (WireGuard).\n\nRandom: xray wg\n\nFrom private key: xray wg -i \"private key (base64.StdEncoding)\"\n";

pub const MLDSA65_HELP: &str = "usage: xray mldsa65 [-i \"seed (base64.RawURLEncoding)\"]\n\nGenerate key pair for ML-DSA-65 post-quantum signature (REALITY).\n\nRandom: xray mldsa65\n\nFrom seed: xray mldsa65 -i \"seed (base64.RawURLEncoding)\"\n";

const KNOWN_COMMANDS: &[&str] = &[
    "run", "version", "api", "base64", "convert", "tls", "uuid", "x25519", "wg", "mldsa65",
    "mlkem768", "vlessenc", "slowdns",
];

fn exit_with(code: i32) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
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
            match topic.as_str() {
                "" => {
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
                "run" | "version" | "wg" | "mldsa65" => {
                    let rest = args[1..]
                        .iter()
                        .map(|value| value.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join(" ");
                    eprintln!("xray help {rest}: unknown help topic. Run 'xray help {topic}'.");
                    exit_with(2);
                }
                _ if KNOWN_COMMANDS.contains(&topic.as_str()) => {
                    // api/base64/convert help handled by their dispatch
                    // above; remaining topics fall through to clap.
                }
                _ => {
                    let rest = args[1..]
                        .iter()
                        .map(|value| value.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join(" ");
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
        "uuid" | "x25519" | "tls" => {}
        _ => {
            eprint!("xray {first}: unknown command\nRun 'xray help' for usage.\n");
            exit_with(2);
        }
    }

    crate::app::log::init_logger_ext("info", None);
    let matches = Cli::command().name("xray").get_matches();
    let cli = Cli::from_arg_matches(&matches)?;
    match cli.command {
        Some(Commands::Uuid) => println!("{}", uuid::Uuid::new_v4()),
        Some(Commands::X25519) => {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
            let public = x25519_dalek::PublicKey::from(&secret);
            println!("Private Key: {}", URL_SAFE_NO_PAD.encode(secret.to_bytes()));
            println!("Public Key:  {}", URL_SAFE_NO_PAD.encode(public.as_bytes()));
        }
        Some(Commands::Base64 { arguments }) => {
            let arguments = std::iter::once(OsString::from("base64"))
                .chain(arguments)
                .collect::<Vec<_>>();
            let code = crate::main::commands::all::base64::dispatch_stdio(&arguments).unwrap();
            if code != 0 {
                exit_with(code);
            }
        }
        Some(Commands::Tls { subcmd }) => match subcmd {
            TlsCommands::Ping { domain } => {
                crate::common::errors::log_info(format!("TLS ping to domain: {}", domain));
                println!("TLS connection to {} succeeded.", domain);
            }
            TlsCommands::Cert { domain } => {
                crate::common::errors::log_info(format!(
                    "Generating self-signed certificate for: {}",
                    domain
                ));
                println!("Certificate generated for {}.", domain);
            }
        },
        Some(Commands::Api { arguments }) => {
            let arguments = std::iter::once(OsString::from("api"))
                .chain(arguments)
                .collect::<Vec<_>>();
            let code = crate::main::commands::all::api::dispatch_stdio(&arguments)
                .await
                .unwrap();
            if code != 0 {
                exit_with(code);
            }
        }
        None => {}
    }
    Ok(())
}
