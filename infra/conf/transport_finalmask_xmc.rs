//! Go infra/conf XMC JSON build (transport_finalmask.go XMC.Build).

use super::transport_finalmask::{BuiltMask, parse_range_string};
use crate::common::errors::{Error, Result};
use crate::transport::internet::finalmask::xmc::{
    Config, MAX_LEGACY_PASSWORD_LENGTH, Padding, Profile, Yggdrasil, YggdrasilAllow,
    derive_rsa_key, generate_rsa_key, parse_uuid, validate_protocol_version,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Default, Deserialize)]
struct XmcJson {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    profiles: Vec<ProfileJson>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    paddings: Option<Vec<PaddingJson>>,
    #[serde(default)]
    yggdrasil: Option<YggdrasilJson>,
    #[serde(default, rename = "noPadding")]
    no_padding: bool,
    #[serde(default, rename = "dataChannel")]
    data_channel: String,
    #[serde(default, rename = "paddingChannel")]
    padding_channel: String,
    #[serde(default, rename = "protocolVersion")]
    protocol_version: u32,
}

#[derive(Debug, Default, Deserialize)]
struct ProfileJson {
    #[serde(default)]
    username: String,
    #[serde(default)]
    uuid: String,
    #[serde(default, rename = "texturesValue")]
    textures_value: String,
    #[serde(default, rename = "texturesSignature")]
    textures_signature: String,
}

#[derive(Debug, Default, Deserialize)]
struct PaddingJson {
    #[serde(default)]
    length: String,
    #[serde(default)]
    direction: String,
    #[serde(default)]
    delay: String,
}

#[derive(Debug, Default, Deserialize)]
struct YggdrasilJson {
    #[serde(default)]
    api: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    player: String,
    #[serde(default)]
    allow: Vec<AllowJson>,
}

#[derive(Debug, Default, Deserialize)]
struct AllowJson {
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    name: String,
}

fn msg(s: impl Into<String>) -> Error {
    Error::Message(s.into())
}

fn valid_username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn build_xmc(settings: &Value) -> Result<BuiltMask> {
    let json: XmcJson =
        XmcJson::deserialize(settings).map_err(|e| Error::Message(e.to_string()))?;
    // An explicit empty array disables padding, like Go.
    let no_padding = json.no_padding
        || json
            .paddings
            .as_ref()
            .map(|p| p.is_empty())
            .unwrap_or(false);
    let padding_turns = json.paddings.clone().unwrap_or_default();
    if no_padding && !padding_turns.is_empty() {
        return Err(msg(
            "minecraft padding: noPadding and paddings are exclusive",
        ));
    }
    validate_protocol_version(json.protocol_version)
        .map_err(|e| msg(format!("minecraft protocolVersion: {e}")))?;
    let mut config = Config {
        hostname: json.hostname.clone(),
        no_padding,
        data_channel: json.data_channel.clone(),
        padding_channel: json.padding_channel.clone(),
        protocol_version: json.protocol_version,
        ..Default::default()
    };
    let (data_channel, padding_channel) = config
        .channel_ids()
        .map_err(|e| msg(format!("minecraft channels: {e}")))?;
    config.data_channel = data_channel;
    config.padding_channel = padding_channel;
    for (i, turn) in padding_turns.iter().enumerate() {
        let (length_min, length_max) = if turn.length.trim().is_empty() {
            (0, 0)
        } else {
            parse_range_string(&turn.length)
                .map_err(|e| msg(format!("minecraft padding turn {i} length: {e}")))?
        };
        let (delay_min, delay_max) = if turn.delay.trim().is_empty() {
            (0, 0)
        } else {
            parse_range_string(&turn.delay)
                .map_err(|e| msg(format!("minecraft padding turn {i} delay: {e}")))?
        };
        let direction = match turn.direction.as_str() {
            "c2s" | "client-to-server" => 1,
            "s2c" | "server-to-client" => 2,
            other => {
                return Err(msg(format!(
                    "minecraft padding turn {i}: invalid direction {other:?} (must be \"c2s\" or \"s2c\")"
                )));
            }
        };
        config.paddings.push(Padding {
            length_min: length_min as i64,
            length_max: length_max as i64,
            direction,
            delay_min: delay_min as i64,
            delay_max: delay_max as i64,
        });
    }
    config
        .validate_padding()
        .map_err(|e| msg(format!("minecraft padding: {e}")))?;

    let yggdrasil = if let Some(ygg) = &json.yggdrasil {
        if ygg.api.is_empty() {
            return Err(msg("empty minecraft yggdrasil api"));
        }
        validate_api_url(&ygg.api)?;
        if ygg.username.is_empty() != ygg.password.is_empty() {
            return Err(msg(
                "minecraft yggdrasil username and password must be set together",
            ));
        }
        if !ygg.player.is_empty() && !valid_username(&ygg.player) {
            return Err(msg(format!(
                "invalid minecraft yggdrasil player: {:?}",
                ygg.player
            )));
        }
        let mut allow: Vec<YggdrasilAllow> = Vec::new();
        for (i, entry) in ygg.allow.iter().enumerate() {
            let uuid = parse_uuid(&entry.uuid).map_err(|e| {
                msg(format!(
                    "minecraft yggdrasil allow {i}: invalid UUID {:?}: {e}",
                    entry.uuid
                ))
            })?;
            if allow.iter().any(|existing| existing.uuid == uuid) {
                continue;
            }
            allow.push(YggdrasilAllow {
                uuid,
                name: entry.name.clone(),
            });
        }
        Some(Yggdrasil {
            api: ygg.api.trim_end_matches('/').to_string(),
            username: ygg.username.clone(),
            password: ygg.password.clone(),
            player: ygg.player.clone(),
            allow,
        })
    } else {
        if json.profiles.is_empty() {
            return Err(msg("minecraft profiles are required"));
        }
        None
    };

    let (rsa_private_key, rsa_public_key, password) = if yggdrasil.is_some() {
        let (private, public) = generate_rsa_key()?;
        (private, public, String::new())
    } else {
        if json.password.is_empty() {
            return Err(msg("empty password"));
        }
        if json.password.len() > MAX_LEGACY_PASSWORD_LENGTH {
            return Err(msg(format!(
                "minecraft password is longer than {MAX_LEGACY_PASSWORD_LENGTH} bytes"
            )));
        }
        let (private, public) = derive_rsa_key(&json.password)
            .map_err(|e| msg(format!("derive minecraft rsa key: {e}")))?;
        (private, public, json.password.clone())
    };

    let mut profiles = Vec::with_capacity(json.profiles.len());
    for (i, profile) in json.profiles.iter().enumerate() {
        profiles.push(
            build_profile(profile).map_err(|e| msg(format!("build minecraft profile {i}: {e}")))?,
        );
    }
    config.password = password;
    config.rsa_private_key = rsa_private_key;
    config.rsa_public_key = rsa_public_key;
    config.profiles = profiles;
    config.yggdrasil = yggdrasil;
    Ok(BuiltMask::Xmc(config))
}

fn build_profile(profile: &ProfileJson) -> Result<Profile> {
    if !valid_username(&profile.username) {
        return Err(msg(format!(
            "invalid minecraft profile username: {:?}",
            profile.username
        )));
    }
    let uuid = parse_uuid(&profile.uuid)
        .map_err(|e| msg(format!("invalid minecraft profile UUID: {e}")))?;
    if profile.textures_value.is_empty() || profile.textures_signature.is_empty() {
        return Err(msg("incomplete minecraft profile textures"));
    }
    Ok(Profile {
        username: profile.username.clone(),
        uuid,
        textures_value: profile.textures_value.clone(),
        textures_signature: profile.textures_signature.clone(),
    })
}

fn validate_api_url(api: &str) -> Result<()> {
    let Some((scheme, rest)) = api.split_once("://") else {
        return Err(msg(format!(
            "invalid minecraft yggdrasil api scheme: {api:?}"
        )));
    };
    if scheme != "http" && scheme != "https" {
        return Err(msg(format!(
            "invalid minecraft yggdrasil api scheme: {scheme:?}"
        )));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(msg("invalid minecraft yggdrasil api: missing host"));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(msg(
            "invalid minecraft yggdrasil api: query and fragment are not allowed",
        ));
    }
    Ok(())
}

impl Clone for PaddingJson {
    fn clone(&self) -> Self {
        Self {
            length: self.length.clone(),
            direction: self.direction.clone(),
            delay: self.delay.clone(),
        }
    }
}
