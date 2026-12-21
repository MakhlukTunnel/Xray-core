use super::curve25519::gen_curve25519;
use crate::main::commands::base::command::Command;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

pub fn cmd_wg() -> Command {
    Command::new(
        "wg",
        "xray wg [-i \"private key (base64.StdEncoding)\"]",
        "Generate key pair for X25519 key exchange (WireGuard)",
    )
    .with_run(|args| {
        // Go Curve25519Genkey(true, ...): StdEncoding, and a
        // non-empty -i that does not decode to exactly 32 bytes
        // (including undecodable input) is rejected, never
        // silently replaced with a random key.
        let mut input_key = None;
        let mut i = 0;
        while i < args.len() {
            let value = if matches!(args[i], "-i" | "--i") && i + 1 < args.len() {
                i += 1;
                Some(args[i])
            } else if let Some(v) = args[i]
                .strip_prefix("-i=")
                .or_else(|| args[i].strip_prefix("--i="))
            {
                Some(v)
            } else {
                None
            };
            if let Some(value) = value
                && !value.is_empty()
            {
                match STANDARD.decode(value) {
                    Ok(key) if key.len() == 32 => input_key = Some(key),
                    _ => return Ok("Invalid length of X25519 private key.".into()),
                }
            }
            i += 1;
        }
        let (priv_k, pub_k, hash) = gen_curve25519(input_key.as_deref())?;
        Ok(format!(
            "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}",
            STANDARD.encode(priv_k),
            STANDARD.encode(pub_k),
            STANDARD.encode(hash)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_wg_command() {
        let cmd = cmd_wg();
        let res = cmd.execute(&[]).unwrap();
        assert!(res.contains("PrivateKey:"));
        assert!(res.contains("Password (PublicKey):"));
    }

    #[test]
    fn test_wg_from_private_key_matches_go() {
        // Vector from the official Go binary (Xray 26.11.9):
        // `xray wg -i AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`
        let cmd = cmd_wg();
        let res = cmd
            .execute(&["-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="])
            .unwrap();
        assert_eq!(
            res,
            "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=\n\
             Password (PublicKey): L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q=\n\
             Hash32: 6nB1sbaVXtdUHujY77u5oLQyfgaYwZjur4N+Wog1ifk="
        );
        for bad in ["bogus", "AAEC"] {
            assert_eq!(
                cmd.execute(&["-i", bad]).unwrap(),
                "Invalid length of X25519 private key."
            );
        }
    }
}
