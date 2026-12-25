use crate::common::base64::Engine;
use crate::common::base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use crate::common::errors::Result;
use crate::main::commands::base::command::Command;
use rand::Rng;

pub fn gen_curve25519(input_key: Option<&[u8]>) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    let mut priv_bytes = [0u8; 32];
    match input_key {
        Some(input) if input.len() == 32 => priv_bytes.copy_from_slice(input),
        Some(_) => {
            return Err(crate::common::errors::Error::Config(
                "Invalid length of X25519 private key".into(),
            ));
        }
        None => rand::rng().fill_bytes(&mut priv_bytes),
    }
    priv_bytes[0] &= 248;
    priv_bytes[31] = (priv_bytes[31] & 127) | 64;
    let pub_bytes = *PublicKey::from(&StaticSecret::from(priv_bytes)).as_bytes();
    let hash = crate::common::crypto::blake3::sum256(&pub_bytes);
    Ok((priv_bytes, pub_bytes, hash))
}

pub fn cmd_curve25519() -> Command {
    Command::new(
        "curve25519",
        "xray curve25519 [-i key] [-std]",
        "Generate Curve25519 keypair and hash",
    )
    .with_run(|args| {
        let (priv_k, pub_k, hash) = gen_curve25519(None)?;
        let enc = |b: &[u8]| {
            if args.contains(&"-std") {
                STANDARD.encode(b)
            } else {
                URL_SAFE_NO_PAD.encode(b)
            }
        };
        Ok(format!(
            "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}",
            enc(&priv_k),
            enc(&pub_k),
            enc(&hash)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_gen_curve25519() {
        let (priv_k, pub_k, hash) = gen_curve25519(None).unwrap();
        assert_eq!(priv_k.len(), 32);
        assert_eq!(pub_k.len(), 32);
        assert_eq!(hash.len(), 32);
        assert_eq!(priv_k[0] & 7, 0);
        assert_eq!(priv_k[31] & 128, 0);
        assert_ne!(priv_k[31] & 64, 0);
        let (p2, pub2, h2) = gen_curve25519(Some(&priv_k)).unwrap();
        assert_eq!(priv_k, p2);
        assert_eq!(pub_k, pub2);
        assert_eq!(hash, h2);
        let cmd = cmd_curve25519();
        let out = cmd.execute(&[]).unwrap();
        assert!(out.contains("PrivateKey:"));
        assert!(out.contains("Password (PublicKey):"));
    }
}
