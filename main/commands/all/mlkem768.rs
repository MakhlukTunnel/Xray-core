use crate::common::base64::Engine;
use crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crate::main::commands::base::command::Command;
use ml_kem::{DecapsulationKey768, KeyExport, Seed};
use rand::Rng;

pub fn gen_mlkem768(input_seed: Option<&[u8]>) -> ([u8; 64], Vec<u8>, [u8; 32]) {
    let mut seed = [0u8; 64];
    match input_seed {
        Some(s) if s.len() == 64 => seed.copy_from_slice(s),
        Some(_) => {}
        None => rand::rng().fill_bytes(&mut seed),
    }
    // Go genMLKEM768: decapsulation key from the 64-byte seed, the
    // client key is its 1184-byte encapsulation key.
    let key = DecapsulationKey768::from_seed(Seed::from(seed));
    let client = key.encapsulation_key().to_bytes().to_vec();
    let hash32 = crate::common::crypto::blake3::sum256(&client);
    (seed, client, hash32)
}

pub fn cmd_mlkem768() -> Command {
    Command::new(
        "mlkem768",
        "xray mlkem768 [-i seed]",
        "Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)",
    )
    .with_run(|args| {
        let (mut input_seed, mut i) = (None, 0);
        while i < args.len() {
            if args[i] == "-i" && i + 1 < args.len() {
                if let Ok(s) = URL_SAFE_NO_PAD.decode(args[i + 1]) {
                    input_seed = Some(s);
                }
                i += 1;
            }
            i += 1;
        }
        if let Some(seed) = &input_seed
            && seed.len() != 64
        {
            return Ok("Invalid length of ML-KEM-768 seed.".into());
        }
        let (seed, client, hash32) = gen_mlkem768(input_seed.as_deref());
        Ok(format!(
            "Seed: {}\nClient: {}\nHash32: {}",
            URL_SAFE_NO_PAD.encode(seed),
            URL_SAFE_NO_PAD.encode(&client),
            URL_SAFE_NO_PAD.encode(hash32)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_mlkem768_command() {
        let cmd = cmd_mlkem768();
        let res = cmd.execute(&[]).unwrap();
        assert!(res.contains("Seed:"));
        assert!(res.contains("Client:"));
        assert!(res.contains("Hash32:"));
    }
}
