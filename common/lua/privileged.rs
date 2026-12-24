//! Privileged Lua script signing and verification, mirroring
//! `common/lua/privileged.go` in the official Xray-core baseline.
//!
//! NOTE: exactly like upstream, authorization is currently disabled:
//! `Program::compile` does not call [`verify_privileged_signature`], the
//! `--lua-privileged-pubkey` run flag is not registered, and the
//! `xray lua sign` / `xray ed25519` commands are not registered in the root
//! command list. The code below is complete so those entries can be restored
//! together when upstream re-enables privileged signature authorization.

use crate::common::base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use crate::common::errors::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

static PRIVILEGED_PUBLIC_KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();

/// Configure the trusted Ed25519 public key once at startup, before compiling
/// scripts. An empty value disables authorization. Nonempty values must be
/// unpadded Base64URL encodings of exactly 32 bytes. Later calls are ignored,
/// matching the upstream `sync.Once`.
#[allow(dead_code)] // Restored with the run flag; see module note.
pub fn set_privileged_public_key(value: &str) -> Result<()> {
    let public_key = if value.is_empty() {
        None
    } else {
        Some(
            decode_privileged_value(value, 32)
                .map_err(|error| {
                    Error::Message(format!(
                        "common/lua: invalid Lua privileged public key > {error}"
                    ))
                })?
                .try_into()
                .expect("decoded length checked"),
        )
    };
    let _ = PRIVILEGED_PUBLIC_KEY.set(public_key);
    Ok(())
}

pub(crate) fn decode_privileged_value(value: &str, size: usize) -> Result<Vec<u8>> {
    // Go: base64.RawURLEncoding.Strict() with an exact encoded-length check
    // and a re-encode comparison, which also rejects nonzero unused bits.
    let expected_len = URL_SAFE_NO_PAD.encode(vec![0u8; size]).len();
    let invalid = || {
        Error::Message(format!(
            "common/lua: expected an unpadded Base64URL encoding of {size} bytes"
        ))
    };
    if value.len() != expected_len {
        return Err(invalid());
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|_| invalid())?;
    if decoded.len() != size || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(invalid());
    }
    Ok(decoded)
}

/// Verify the privileged signature header, if present. Returns whether the
/// script is privileged. Mirrors upstream `verifyPrivilegedSignature`.
#[allow(dead_code)] // Restored together with the CLI entries; see module note.
pub(crate) fn verify_privileged_signature(code: &[u8]) -> Result<bool> {
    let Some((_, end, value)) = privileged_signature_line(code) else {
        return Ok(false);
    };
    let Some(public_key) = PRIVILEGED_PUBLIC_KEY.get().copied().flatten() else {
        return Err(Error::Message(
            "common/lua: Lua privileged signature requires --lua-privileged-pubkey".into(),
        ));
    };
    let signature =
        decode_privileged_value(std::str::from_utf8(trim_ascii(value)).unwrap_or(""), 64).map_err(
            |error| {
                Error::Message(format!(
                    "common/lua: invalid Lua privileged signature > {error}"
                ))
            },
        )?;
    let digest = Sha256::digest(trim_ascii(&code[end..]));
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        Error::Message("common/lua: Lua privileged signature verification failed".into())
    })?;
    let signature = Signature::from_slice(&signature).map_err(|_| {
        Error::Message("common/lua: Lua privileged signature verification failed".into())
    })?;
    verifying_key.verify(&digest, &signature).map_err(|_| {
        Error::Message("common/lua: Lua privileged signature verification failed".into())
    })?;
    Ok(true)
}

/// Sign the script body, then prepend or replace the signature line.
/// Mirrors upstream `SignPrivilegedScript`.
pub fn sign_privileged_script(code: &[u8], seed: &str) -> Result<Vec<u8>> {
    let decoded = decode_privileged_value(seed, 32).map_err(|error| {
        Error::Message(format!(
            "common/lua: invalid Ed25519 private key seed > {error}"
        ))
    })?;
    let seed_bytes: [u8; 32] = decoded.try_into().expect("decoded length checked");
    let found = privileged_signature_line(code);
    let body = match found {
        Some((_, end, _)) => &code[end..],
        None => code,
    };
    let digest = Sha256::digest(trim_ascii(body));
    let signature = SigningKey::from_bytes(&seed_bytes).sign(&digest);
    let mut header = format!(
        "-- @xray:privileged-signature={}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
    .into_bytes();
    match found {
        None => {
            if let Some(newline) = code.iter().position(|byte| *byte == b'\n')
                && newline > 0
                && code[newline - 1] == b'\r'
            {
                header.push(b'\r');
            }
            header.push(b'\n');
            header.extend_from_slice(code);
            Ok(header)
        }
        Some((start, end, _)) => {
            let mut signed = Vec::with_capacity(start + header.len() + code.len() - end);
            signed.extend_from_slice(&code[..start]);
            signed.extend_from_slice(&header);
            signed.extend_from_slice(&code[end..]);
            Ok(signed)
        }
    }
}

/// Locate the signature line: the first non-blank line, if it is a comment
/// carrying the marker. Returns (line start, line end excluding newline,
/// signature value). Mirrors upstream `privilegedSignatureLine`.
fn privileged_signature_line(code: &[u8]) -> Option<(usize, usize, &[u8])> {
    let mut rest = code;
    while !rest.is_empty() {
        let start = code.len() - rest.len();
        let (mut line, next) = match rest.iter().position(|byte| *byte == b'\n') {
            Some(index) => (&rest[..index], &rest[index + 1..]),
            None => (rest, &[][..]),
        };
        rest = next;
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if trim_ascii(line).is_empty() {
            continue;
        }
        let end = start + line.len();
        let comment = trim_start_space_tab(line).strip_prefix(b"--")?;
        let value = trim_start_space_tab(comment).strip_prefix(b"@xray:privileged-signature=")?;
        return Some((start, end, value));
    }
    None
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    // Go bytes.TrimSpace trims Unicode whitespace (unicode.IsSpace). Decode
    // UTF-8 at both ends; invalid sequences are not whitespace, as in Go.
    let mut start = 0;
    while start < bytes.len() {
        match std::str::from_utf8(&bytes[start..(start + 4).min(bytes.len())])
            .ok()
            .and_then(|text| text.chars().next())
        {
            Some(ch) if ch.is_whitespace() => start += ch.len_utf8(),
            _ => break,
        }
    }
    let mut end = bytes.len();
    while end > start {
        // Find the last UTF-8 character, if the tail is valid UTF-8.
        let last = (end.saturating_sub(4).max(start)..end).find_map(|offset| {
            let text = std::str::from_utf8(&bytes[offset..end]).ok()?;
            let mut chars = text.chars();
            match (chars.next(), chars.next()) {
                (Some(ch), None) => Some(ch),
                _ => None,
            }
        });
        match last {
            Some(ch) if ch.is_whitespace() => end -= ch.len_utf8(),
            _ => break,
        }
    }
    &bytes[start..end]
}

fn trim_start_space_tab(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(bytes.len());
    &bytes[start..]
}
