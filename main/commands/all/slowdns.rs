use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use crate::common::errors::{Error, Result};
use crate::main::commands::base::command::Command;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generate the X25519 static key pair SlowDNS uses
/// (Noise_NK_25519_ChaChaPoly_BLAKE2s, as in rust_proxy
/// `slowdns::generate_keypair` / Go DNSTT `generateKeypair`).
/// Keys are 64 lowercase hex characters: `privkey` goes in the
/// server `slowdnsSettings.privateKey` (or `privateKeyFile`), and
/// `pubkey` in the client `slowdnsSettings.publicKey`.
pub fn gen_slowdns_keypair() -> (String, String) {
    let secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let public = PublicKey::from(&secret);
    (
        hex_string(&secret.to_bytes()),
        hex_string(public.as_bytes()),
    )
}

struct CreatedKeys(Vec<PathBuf>);

impl Drop for CreatedKeys {
    fn drop(&mut self) {
        for path in self.0.iter().rev() {
            eprintln!("deleting partially written file {}", path.display());
            if let Err(error) = std::fs::remove_file(path) {
                eprintln!("cannot remove {}: {error}", path.display());
            }
        }
    }
}

fn write_key(path: &Path, key_hex: &str, mode: u32, created: &mut CreatedKeys) -> Result<()> {
    let mut options = OpenOptions::new();
    // Reserve each destination exclusively: never overwrite an
    // existing key, including when both paths name the same file.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .map_err(|error| Error::Config(format!("cannot create {}: {error}", path.display())))?;
    created.0.push(path.to_path_buf());
    writeln!(file, "{key_hex}")?;
    file.sync_all()?;
    Ok(())
}

/// rust_proxy `generate_keypair`: unspecified paths print the key
/// with Go DNSTT labels, specified paths write one hex line.
pub fn generate_keypair(private_path: Option<&Path>, public_path: Option<&Path>) -> Result<String> {
    let (private_hex, public_hex) = gen_slowdns_keypair();
    let private_path = private_path.filter(|path| !path.as_os_str().is_empty());
    let public_path = public_path.filter(|path| !path.as_os_str().is_empty());
    let mut created = CreatedKeys(Vec::new());
    if let Some(path) = private_path {
        write_key(path, &private_hex, 0o400, &mut created)?;
    }
    if let Some(path) = public_path {
        write_key(path, &public_hex, 0o666, &mut created)?;
    }
    // Both files are complete; keep them.
    created.0.clear();
    let mut output = String::new();
    if let Some(path) = private_path {
        output.push_str(&format!("privkey written to {}\n", path.display()));
    } else {
        output.push_str(&format!("privkey {private_hex}\n"));
    }
    if let Some(path) = public_path {
        output.push_str(&format!("pubkey  written to {}", path.display()));
    } else {
        output.push_str(&format!("pubkey  {public_hex}"));
    }
    Ok(output)
}

pub fn cmd_slowdns() -> Command {
    Command::new(
        "slowdns",
        "xray slowdns gen-key [-privkey-file path] [-pubkey-file path]",
        "Generate key pair for SlowDNS (Noise_NK_25519)",
    )
    .with_long(
        "\nGenerate key pair for SlowDNS.\n\n\
         The privkey goes in the server slowdnsSettings.privateKey\n\
         (or the file named by privateKeyFile), the pubkey in the\n\
         client slowdnsSettings.publicKey. Both are 64 lowercase\n\
         hex characters.\n\n\
         Random: xray slowdns gen-key\n\n\
         To files: xray slowdns gen-key -privkey-file server.key -pubkey-file server.pub\n",
    )
    .with_run(|args| {
        if matches!(args.first(), Some(&"-h" | &"--help" | &"help")) {
            return Ok(
                "usage: xray slowdns gen-key [-privkey-file path] [-pubkey-file path]\n\n\
                 Generate key pair for SlowDNS.\n\n\
                 The privkey goes in the server slowdnsSettings.privateKey\n\
                 (or the file named by privateKeyFile), the pubkey in the\n\
                 client slowdnsSettings.publicKey. Both are 64 lowercase\n\
                 hex characters.\n\n\
                 Random: xray slowdns gen-key\n\n\
                 To files: xray slowdns gen-key -privkey-file server.key -pubkey-file server.pub"
                    .to_string(),
            );
        }
        let mut args: &[&str] = args;
        if args.first() == Some(&"gen-key") {
            args = &args[1..];
        }
        let (mut private_path, mut public_path) = (None, None);
        let mut i = 0;
        while i < args.len() {
            let arg = args[i];
            let (name, inline_value) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (arg, None),
            };
            let slot = match name {
                "-privkey-file" | "--privkey-file" => &mut private_path,
                "-pubkey-file" | "--pubkey-file" => &mut public_path,
                other => {
                    return Err(Error::Config(format!(
                        "unknown slowdns gen-key argument: {other}"
                    )));
                }
            };
            let value = match inline_value {
                Some(value) => value,
                None => {
                    i += 1;
                    args.get(i)
                        .copied()
                        .ok_or_else(|| Error::Config(format!("flag needs an argument: {name}")))?
                }
            };
            *slot = Some(PathBuf::from(value));
            i += 1;
        }
        generate_keypair(private_path.as_deref(), public_path.as_deref())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len(), 64);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        (0..32)
            .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_slowdns_gen_key_stdout_pair_matches_x25519() {
        let out = cmd_slowdns().execute(&["gen-key"]).unwrap();
        let mut lines = out.lines();
        let private = decode_hex(lines.next().unwrap().strip_prefix("privkey ").unwrap());
        let public = decode_hex(lines.next().unwrap().strip_prefix("pubkey  ").unwrap());
        assert!(lines.next().is_none());
        let secret = StaticSecret::from(<[u8; 32]>::try_from(private.as_slice()).unwrap());
        assert_eq!(PublicKey::from(&secret).as_bytes().as_slice(), public);
        // Bare `xray slowdns` also generates.
        assert!(cmd_slowdns().execute(&[]).unwrap().contains("privkey "));
        assert!(cmd_slowdns().execute(&["bogus"]).is_err());
    }

    #[test]
    fn test_slowdns_gen_key_files_and_no_overwrite() {
        let dir = std::env::temp_dir().join(format!("xray-slowdns-gen-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let private = dir.join("server.key");
        let public = dir.join("server.pub");
        let out = cmd_slowdns()
            .execute(&[
                "gen-key",
                "-privkey-file",
                private.to_str().unwrap(),
                "--pubkey-file",
                public.to_str().unwrap(),
            ])
            .unwrap();
        assert!(out.contains("privkey written to"));
        assert!(out.contains("pubkey  written to"));
        let private_hex = std::fs::read_to_string(&private).unwrap();
        let public_hex = std::fs::read_to_string(&public).unwrap();
        let secret = StaticSecret::from(
            <[u8; 32]>::try_from(decode_hex(private_hex.trim()).as_slice()).unwrap(),
        );
        assert_eq!(
            PublicKey::from(&secret).as_bytes().as_slice(),
            decode_hex(public_hex.trim())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&private).unwrap().permissions().mode() & 0o377,
                0
            );
        }
        // Existing keys are preserved, and a partial failure cleans up.
        assert!(generate_keypair(Some(&private), None).is_err());
        let private2 = dir.join("server2.key");
        assert!(generate_keypair(Some(&private2), Some(&public)).is_err());
        assert!(!private2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
