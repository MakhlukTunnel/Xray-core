//! Port of the (currently commented-out) upstream
//! `common/lua/privileged_sign_test.go` cases, plus direct verification
//! checks. Upstream disables these because `Compile` does not yet call the
//! verifier; here they exercise the signing/verification functions directly,
//! which does not change runtime authorization behavior.

use super::privileged::{decode_privileged_value, sign_privileged_script};
use crate::common::base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

// RFC 8032 test-vector key; fixture signature independently computed upstream.
const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC_KEY: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const FIXTURE_SIGNATURE: &str =
    "rFbZtaaphe_69UEgSvfYwZcLZYHTXLFxdcukfEuLq6pzvmj8qtw6r60fD-7L5dwqSvnE7F1oAV0G_vHP3rLVBA";
const HEADER: &str = "-- @xray:privileged-signature=";
const BODY: &str = "-- Ordinary comments participate in the signed digest.\nvalue = 1\n\nfunction HasPrivilegedLibraries()\n    return io ~= nil and os ~= nil and debug ~= nil and channel ~= nil\nend";

fn seed() -> String {
    URL_SAFE_NO_PAD.encode(crate::common::hex::decode(SEED_HEX).unwrap())
}

fn signature_for(body: &str) -> String {
    // Independently recompute with ed25519-dalek over the trimmed digest,
    // mirroring the upstream test helper.
    use ed25519_dalek::{Signer, SigningKey};
    let seed_bytes: [u8; 32] = crate::common::hex::decode(SEED_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let digest = Sha256::digest(body.trim());
    URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&seed_bytes).sign(&digest).to_bytes())
}

#[test]
fn sign_privileged_script_preserves_source() {
    let cases: Vec<(&str, String, String, String, &str)> = vec![
        // (name, prefix, header, body, newline)
        ("unsigned", "".into(), "".into(), BODY.into(), "\n"),
        (
            "unsigned boundary whitespace",
            "".into(),
            "".into(),
            format!(" \t\n\n{BODY} \t\n"),
            "\n",
        ),
        (
            "unsigned CRLF",
            "".into(),
            "".into(),
            BODY.replace('\n', "\r\n"),
            "\r\n",
        ),
        (
            "replace invalid header",
            "".into(),
            format!("{HEADER}%"),
            format!("\n{BODY}"),
            "\n",
        ),
        (
            "replace indented header",
            " \t\r\n\n".into(),
            " \t--\t @xray:privileged-signature=% \t".into(),
            format!("\r\n \t\r\n{}\r\n", BODY.replace('\n', "\r\n")),
            "\r\n",
        ),
        (
            "replace valid header",
            "".into(),
            format!("{HEADER}{FIXTURE_SIGNATURE}"),
            format!("\n{BODY}"),
            "\n",
        ),
        ("empty script", "".into(), "".into(), "".into(), "\n"),
        (
            "header without newline",
            "".into(),
            format!("{HEADER}%"),
            "".into(),
            "\n",
        ),
        (
            "ordinary comment before marker",
            "".into(),
            "".into(),
            format!("-- ordinary comment\n{HEADER}%\nvalue = 1"),
            "\n",
        ),
    ];
    for (name, prefix, header, body, newline) in &cases {
        let code = format!("{prefix}{header}{body}");
        let signed = sign_privileged_script(code.as_bytes(), &seed())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let signed_body = if header.is_empty() {
            body.to_string()
        } else {
            body.strip_prefix(newline).unwrap_or(body).to_string()
        };
        let want_header = format!("{HEADER}{}", signature_for(&signed_body));
        let want = if header.is_empty() {
            format!("{want_header}{newline}{body}")
        } else {
            format!("{prefix}{want_header}{body}")
        };
        assert_eq!(String::from_utf8(signed.clone()).unwrap(), want, "{name}");
        let again = sign_privileged_script(&signed, &seed()).unwrap();
        assert_eq!(again, signed, "{name}: resigning changed the source");
    }
    // The fixture signature from upstream must be reproduced byte for byte.
    let signed = sign_privileged_script(BODY.as_bytes(), &seed()).unwrap();
    assert_eq!(
        String::from_utf8(signed).unwrap(),
        format!("{HEADER}{FIXTURE_SIGNATURE}\n{BODY}")
    );
}

#[test]
fn sign_privileged_script_rejects_invalid_seed() {
    let seed = seed();
    for value in [
        String::new(),
        "%".into(),
        format!("{seed}="),
        URL_SAFE_NO_PAD.encode([0u8; 31]),
        URL_SAFE_NO_PAD.encode([0u8; 64]),
    ] {
        assert!(
            sign_privileged_script(BODY.as_bytes(), &value).is_err(),
            "invalid seed accepted: {value:?}"
        );
    }
}

#[test]
fn decode_privileged_value_is_strict() {
    assert_eq!(decode_privileged_value(PUBLIC_KEY, 32).unwrap().len(), 32);
    for value in [
        "%".to_string(),
        format!("{PUBLIC_KEY}="),
        PUBLIC_KEY.replace('_', "/"),
        URL_SAFE_NO_PAD.encode([0u8; 31]),
        URL_SAFE_NO_PAD.encode([0u8; 33]),
        format!(" {PUBLIC_KEY}"),
        format!("{PUBLIC_KEY}\t"),
        // Nonzero unused bits in the final character.
        format!("{}p", &PUBLIC_KEY[..PUBLIC_KEY.len() - 1]),
    ] {
        assert!(
            decode_privileged_value(&value, 32).is_err(),
            "invalid value accepted: {value:?}"
        );
    }
}
