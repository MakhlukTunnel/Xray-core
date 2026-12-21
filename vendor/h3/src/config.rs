use std::convert::TryFrom;

use crate::proto::{frame, varint::VarInt};

/// Configures the HTTP/3 connection
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Config {
    /// Just like in HTTP/2, HTTP/3 also uses the concept of "grease"
    /// to prevent potential interoperability issues in the future.
    /// In HTTP/3, the concept of grease is used to ensure that the protocol can evolve
    /// and accommodate future changes without breaking existing implementations.
    pub(crate) send_grease: bool,

    #[cfg(test)]
    pub(crate) send_settings: bool,

    /// HTTP/3 Settings
    pub settings: Settings,

    /// Maximum number of extension streams buffered awaiting a consumer.
    pub(crate) max_buffered_extension_streams: usize,
}

/// HTTP/3 Settings
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// The MAX_FIELD_SECTION_SIZE in HTTP/3 refers to the maximum size of the dynamic table used in HPACK compression.
    /// HPACK is the compression algorithm used in HTTP/3 to reduce the size of the header fields in HTTP requests and responses.

    /// In HTTP/3, the MAX_FIELD_SECTION_SIZE is set to 12.
    /// This means that the dynamic table used for HPACK compression can have a maximum size of 2^12 bytes, which is 4KB.
    pub(crate) max_field_section_size: u64,

    /// https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-3.1
    /// Sets `SETTINGS_ENABLE_WEBTRANSPORT` if enabled
    pub(crate) enable_webtransport: bool,
    /// https://www.rfc-editor.org/info/rfc8441 defines an extended CONNECT method in Section 4,
    /// enabled by the SETTINGS_ENABLE_CONNECT_PROTOCOL parameter.
    /// That parameter is only defined for HTTP/2.
    /// for extended CONNECT in HTTP/3; instead, the SETTINGS_ENABLE_WEBTRANSPORT setting implies that an endpoint supports extended CONNECT.
    pub(crate) enable_extended_connect: bool,
    /// Enable HTTP Datagrams, see https://datatracker.ietf.org/doc/rfc9297/ for details
    pub(crate) enable_datagram: bool,
    /// The maximum number of concurrent streams that can be opened by the peer.
    pub(crate) max_webtransport_sessions: u64,
    /// xray-rs patch: extension settings without a dedicated field
    /// (for example the MASQUE datagram-draft-00 setting 0x276),
    /// mirroring quic-go's `Settings.AdditionalSettings`/`Other`.
    pub(crate) additional_settings: [(u64, u64); MAX_ADDITIONAL_SETTINGS],
    pub(crate) additional_settings_len: usize,
}

/// Maximum number of extension settings retained/sent.
pub(crate) const MAX_ADDITIONAL_SETTINGS: usize = 8;

impl From<&frame::Settings> for Settings {
    fn from(settings: &frame::Settings) -> Self {
        let defaults: Self = Default::default();
        let mut additional_settings = [(0, 0); MAX_ADDITIONAL_SETTINGS];
        let mut additional_settings_len = 0;
        for (id, value) in settings.entries() {
            if !id.is_supported() && additional_settings_len < MAX_ADDITIONAL_SETTINGS {
                additional_settings[additional_settings_len] = (id.0, *value);
                additional_settings_len += 1;
            }
        }
        Self {
            additional_settings,
            additional_settings_len,
            max_field_section_size: settings
                .get(frame::SettingId::MAX_HEADER_LIST_SIZE)
                .unwrap_or(defaults.max_field_section_size),
            enable_webtransport: settings
                .get(frame::SettingId::ENABLE_WEBTRANSPORT)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_webtransport),
            max_webtransport_sessions: settings
                .get(frame::SettingId::WEBTRANSPORT_MAX_SESSIONS)
                .unwrap_or(defaults.max_webtransport_sessions),
            enable_datagram: settings
                .get(frame::SettingId::H3_DATAGRAM)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_datagram),
            enable_extended_connect: settings
                .get(frame::SettingId::ENABLE_CONNECT_PROTOCOL)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_extended_connect),
        }
    }
}

impl TryFrom<Config> for frame::Settings {
    type Error = frame::SettingsError;
    fn try_from(value: Config) -> Result<Self, Self::Error> {
        let mut settings = frame::Settings::default();

        let Config {
            send_grease,
            max_buffered_extension_streams: _,
            #[cfg(test)]
                send_settings: _,
            settings:
                Settings {
                    max_field_section_size,
                    enable_webtransport,
                    enable_extended_connect,
                    enable_datagram,
                    max_webtransport_sessions,
                    additional_settings,
                    additional_settings_len,
                },
        } = value;

        if send_grease {
            //  Grease Settings (https://www.rfc-editor.org/rfc/rfc9114.html#name-defined-settings-parameters)
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
            //# Setting identifiers of the format 0x1f * N + 0x21 for non-negative
            //# integer values of N are reserved to exercise the requirement that
            //# unknown identifiers be ignored.  Such settings have no defined
            //# meaning.  Endpoints SHOULD include at least one such setting in their
            //# SETTINGS frame.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
            //# Setting identifiers that were defined in [HTTP/2] where there is no
            //# corresponding HTTP/3 setting have also been reserved
            //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
            //# their receipt MUST be treated as a connection error of type
            //# H3_SETTINGS_ERROR.
            match settings.insert(frame::SettingId::grease(), 0) {
                Ok(_) => (),
                Err(_err) => {
                    #[cfg(feature = "tracing")]
                    tracing::warn!("Error when adding the grease Setting. Reason {}", _err);
                }
            }
        }

        settings.insert(
            frame::SettingId::MAX_HEADER_LIST_SIZE,
            max_field_section_size,
        )?;
        settings.insert(
            frame::SettingId::ENABLE_CONNECT_PROTOCOL,
            enable_extended_connect as u64,
        )?;
        settings.insert(
            frame::SettingId::ENABLE_WEBTRANSPORT,
            enable_webtransport as u64,
        )?;
        settings.insert(frame::SettingId::H3_DATAGRAM, enable_datagram as u64)?;
        settings.insert(
            frame::SettingId::WEBTRANSPORT_MAX_SESSIONS,
            max_webtransport_sessions,
        )?;
        for (id, value) in &additional_settings[..additional_settings_len] {
            settings.insert(frame::SettingId(*id), *value)?;
        }

        Ok(settings)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_field_section_size: VarInt::MAX.0,
            enable_webtransport: false,
            enable_extended_connect: false,
            enable_datagram: false,
            max_webtransport_sessions: 0,
            additional_settings: [(0, 0); MAX_ADDITIONAL_SETTINGS],
            additional_settings_len: 0,
        }
    }
}

impl Settings {
    /// https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-3.1
    /// Sets `SETTINGS_ENABLE_WEBTRANSPORT` if enabled
    pub fn enable_webtransport(&self) -> bool {
        self.enable_webtransport
    }

    /// Enable HTTP Datagrams, see https://datatracker.ietf.org/doc/rfc9297/ for details
    pub fn enable_datagram(&self) -> bool {
        self.enable_datagram
    }

    /// https://www.rfc-editor.org/info/rfc8441 defines an extended CONNECT method in Section 4,
    /// enabled by the SETTINGS_ENABLE_CONNECT_PROTOCOL parameter.
    /// That parameter is only defined for HTTP/2.
    /// for extended CONNECT in HTTP/3; instead, the SETTINGS_ENABLE_WEBTRANSPORT setting implies that an endpoint supports extended CONNECT.
    pub fn enable_extended_connect(&self) -> bool {
        self.enable_extended_connect
    }

    /// Value of an extension setting without a dedicated field, if the
    /// peer sent one (xray-rs patch; quic-go `Settings.Other`).
    pub fn additional_setting(&self, id: u64) -> Option<u64> {
        self.additional_settings[..self.additional_settings_len]
            .iter()
            .find(|(entry_id, _)| *entry_id == id)
            .map(|(_, value)| *value)
    }

    /// Record an extension setting to send to the peer. At most
    /// `MAX_ADDITIONAL_SETTINGS` are kept; extras are ignored.
    pub(crate) fn add_additional_setting(&mut self, id: u64, value: u64) {
        if self.additional_settings_len < MAX_ADDITIONAL_SETTINGS {
            self.additional_settings[self.additional_settings_len] = (id, value);
            self.additional_settings_len += 1;
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            send_grease: true,
            max_buffered_extension_streams: usize::MAX,
            #[cfg(test)]
            send_settings: true,
            settings: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn additional_settings_round_trip_through_frame() {
        let mut config = Config::default();
        config.settings.enable_extended_connect = true;
        config.settings.enable_datagram = true;
        config.settings.add_additional_setting(0x276, 1);
        let frame = frame::Settings::try_from(config).unwrap();
        let settings = Settings::from(&frame);
        assert!(settings.enable_extended_connect());
        assert!(settings.enable_datagram());
        assert_eq!(settings.additional_setting(0x276), Some(1));
        assert_eq!(settings.additional_setting(0x277), None);
    }

    #[test]
    fn unknown_peer_settings_are_retained() {
        // SETTINGS frame payload: 0x276 = 1, grease 0x21 = 0.
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x42, 0x76, 0x01, 0x21, 0x00]);
        let frame = frame::Settings::decode(&mut buf).unwrap();
        let settings = Settings::from(&frame);
        assert_eq!(settings.additional_setting(0x276), Some(1));
        assert_eq!(settings.additional_setting(0x21), Some(0));
    }
}
