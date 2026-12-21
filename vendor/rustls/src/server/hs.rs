use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::DnsName;

use super::server_conn::ServerConnectionData;
#[cfg(feature = "tls12")]
use super::tls12;
use crate::common_state::{KxState, Protocol, State};
use crate::conn::ConnectionRandoms;
use crate::crypto::SupportedKxGroup;
use crate::enums::{
    AlertDescription, CertificateType, CipherSuite, HandshakeType, ProtocolVersion,
    SignatureAlgorithm, SignatureScheme,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::{HandshakeHash, HandshakeHashBuffer};
use crate::log::{debug, trace};
use crate::msgs::enums::{Compression, ExtensionType, NamedGroup};
#[cfg(feature = "tls12")]
use crate::msgs::handshake::SessionId;
use crate::crypto::hpke::{EncapsulatedSecret, HpkeOpener, HpkePrivateKey};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigPayload, EncryptedClientHello, HandshakePayload,
    KeyExchangeAlgorithm, ProtocolName, Random, ServerExtensions, ServerExtensionsInput,
    ServerNamePayload, SingleProtocolName, TransportParameters,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::server::common::ActiveCertifiedKey;
use crate::server::{ClientHello, ServerConfig, tls13};
use crate::sync::Arc;
use crate::{SupportedCipherSuite, suites};

pub(super) type NextState<'a> = Box<dyn State<ServerConnectionData> + 'a>;
pub(super) type NextStateOrError<'a> = Result<NextState<'a>, Error>;
pub(super) type ServerContext<'a> = crate::common_state::Context<'a, ServerConnectionData>;

pub(super) fn can_resume(
    suite: SupportedCipherSuite,
    sni: &Option<DnsName<'_>>,
    using_ems: bool,
    resumedata: &persist::ServerSessionValue,
) -> bool {
    // The RFCs underspecify what happens if we try to resume to
    // an unoffered/varying suite.  We merely don't resume in weird cases.
    //
    // RFC 6066 says "A server that implements this extension MUST NOT accept
    // the request to resume the session if the server_name extension contains
    // a different name. Instead, it proceeds with a full handshake to
    // establish a new session."
    //
    // RFC 8446: "The server MUST ensure that it selects
    // a compatible PSK (if any) and cipher suite."
    resumedata.cipher_suite == suite.suite()
        && (resumedata.extended_ms == using_ems || (resumedata.extended_ms && !using_ems))
        && &resumedata.sni == sni
}

#[derive(Default)]
pub(super) struct ExtensionProcessing {
    // extensions to reply with
    pub(super) extensions: Box<ServerExtensions<'static>>,
    #[cfg(feature = "tls12")]
    pub(super) send_ticket: bool,
}

impl ExtensionProcessing {
    pub(super) fn new(extra_exts: ServerExtensionsInput<'static>) -> Self {
        let ServerExtensionsInput {
            transport_parameters,
        } = extra_exts;

        let mut extensions = Box::new(ServerExtensions::default());
        match transport_parameters {
            Some(TransportParameters::Quic(v)) => extensions.transport_parameters = Some(v),
            Some(TransportParameters::QuicDraft(v)) => {
                extensions.transport_parameters_draft = Some(v)
            }
            None => {}
        }

        Self {
            extensions,
            #[cfg(feature = "tls12")]
            send_ticket: false,
        }
    }

    pub(super) fn process_common(
        &mut self,
        config: &ServerConfig,
        cx: &mut ServerContext<'_>,
        ocsp_response: &mut Option<&[u8]>,
        hello: &ClientHelloPayload,
        resumedata: Option<&persist::ServerSessionValue>,
    ) -> Result<(), Error> {
        // ALPN
        let our_protocols = &config.alpn_protocols;
        if let Some(their_protocols) = &hello.protocols {
            cx.common.alpn_protocol = our_protocols
                .iter()
                .find(|ours| {
                    their_protocols
                        .iter()
                        .any(|theirs| theirs.as_ref() == ours.as_slice())
                })
                .map(|bytes| ProtocolName::from(bytes.clone()));
            if let Some(selected_protocol) = &cx.common.alpn_protocol {
                debug!("Chosen ALPN protocol {selected_protocol:?}");

                self.extensions.selected_protocol =
                    Some(SingleProtocolName::new(selected_protocol.clone()));
            } else if !our_protocols.is_empty() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::NoApplicationProtocol,
                    Error::NoApplicationProtocol,
                ));
            }
        }

        if cx.common.is_quic() {
            // QUIC has strict ALPN, unlike TLS's more backwards-compatible behavior. RFC 9001
            // says: "The server MUST treat the inability to select a compatible application
            // protocol as a connection error of type 0x0178". We judge that ALPN was desired
            // (rather than some out-of-band protocol negotiation mechanism) if and only if any ALPN
            // protocols were configured locally or offered by the client. This helps prevent
            // successful establishment of connections between peers that can't understand
            // each other.
            if cx.common.alpn_protocol.is_none()
                && (!our_protocols.is_empty() || hello.protocols.is_some())
            {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::NoApplicationProtocol,
                    Error::NoApplicationProtocol,
                ));
            }

            let transport_params = hello
                .transport_parameters
                .as_ref()
                .or(hello
                    .transport_parameters_draft
                    .as_ref());
            match transport_params {
                Some(params) => cx.common.quic.params = Some(params.to_owned().into_vec()),
                None => {
                    return Err(cx
                        .common
                        .missing_extension(PeerMisbehaved::MissingQuicTransportParameters));
                }
            }
        }

        let for_resume = resumedata.is_some();
        // SNI
        // Go's REALITY server (forked crypto/tls) acks SNI in
        // EncryptedExtensions exactly like upstream and, with
        // NextProtos nil, selects no ALPN there; the xray-rs
        // REALITY server config mirrors both so the natural
        // EE record length matches Go's for flight mimicry.
        if let (false, Some(ServerNamePayload::SingleDnsName(_))) = (for_resume, &hello.server_name)
        {
            self.extensions.server_name_ack = Some(());
        }

        // Send status_request response if we have one.  This is not allowed
        // if we're resuming, and is only triggered if we have an OCSP response
        // to send.
        if !for_resume
            && hello
                .certificate_status_request
                .is_some()
        {
            if ocsp_response.is_some() && !cx.common.is_tls13() {
                // Only TLS1.2 sends confirmation in ServerHello
                self.extensions
                    .certificate_status_request_ack = Some(());
            }
        } else {
            // Throw away any OCSP response so we don't try to send it later.
            ocsp_response.take();
        }

        self.validate_server_cert_type_extension(hello, config, cx)?;
        self.validate_client_cert_type_extension(hello, config, cx)?;

        Ok(())
    }

    #[cfg(feature = "tls12")]
    pub(super) fn process_tls12(
        &mut self,
        config: &ServerConfig,
        hello: &ClientHelloPayload,
        using_ems: bool,
    ) {
        // Renegotiation.
        // (We don't do reneg at all, but would support the secure version if we did.)

        use crate::msgs::base::PayloadU8;
        let secure_reneg_offered = hello.renegotiation_info.is_some()
            || hello
                .cipher_suites
                .contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);

        if secure_reneg_offered {
            self.extensions.renegotiation_info = Some(PayloadU8::new(Vec::new()));
        }

        // Tickets:
        // If we get any SessionTicket extension and have tickets enabled,
        // we send an ack.
        if hello.session_ticket.is_some() && config.ticketer.enabled() {
            self.send_ticket = true;
            self.extensions.session_ticket_ack = Some(());
        }

        // Confirm use of EMS if offered.
        if using_ems {
            self.extensions
                .extended_master_secret_ack = Some(());
        }
    }

    fn validate_server_cert_type_extension(
        &mut self,
        hello: &ClientHelloPayload,
        config: &ServerConfig,
        cx: &mut ServerContext<'_>,
    ) -> Result<(), Error> {
        let client_supports = hello
            .server_certificate_types
            .as_deref()
            .unwrap_or_default();

        self.process_cert_type_extension(
            client_supports,
            config
                .cert_resolver
                .only_raw_public_keys(),
            ExtensionType::ServerCertificateType,
            cx,
        )
    }

    fn validate_client_cert_type_extension(
        &mut self,
        hello: &ClientHelloPayload,
        config: &ServerConfig,
        cx: &mut ServerContext<'_>,
    ) -> Result<(), Error> {
        let client_supports = hello
            .client_certificate_types
            .as_deref()
            .unwrap_or_default();

        self.process_cert_type_extension(
            client_supports,
            config
                .verifier
                .requires_raw_public_keys(),
            ExtensionType::ClientCertificateType,
            cx,
        )
    }

    fn process_cert_type_extension(
        &mut self,
        client_supports: &[CertificateType],
        requires_raw_keys: bool,
        extension_type: ExtensionType,
        cx: &mut ServerContext<'_>,
    ) -> Result<(), Error> {
        debug_assert!(
            extension_type == ExtensionType::ClientCertificateType
                || extension_type == ExtensionType::ServerCertificateType
        );
        let raw_key_negotation_result = match (
            requires_raw_keys,
            client_supports.contains(&CertificateType::RawPublicKey),
            client_supports.contains(&CertificateType::X509),
        ) {
            (true, true, _) => Ok((extension_type, CertificateType::RawPublicKey)),
            (false, _, true) => Ok((extension_type, CertificateType::X509)),
            (false, true, false) => Err(Error::PeerIncompatible(
                PeerIncompatible::IncorrectCertificateTypeExtension,
            )),
            (true, false, _) => Err(Error::PeerIncompatible(
                PeerIncompatible::IncorrectCertificateTypeExtension,
            )),
            (false, false, false) => return Ok(()),
        };

        match raw_key_negotation_result {
            Ok((ExtensionType::ClientCertificateType, cert_type)) => {
                self.extensions.client_certificate_type = Some(cert_type);
            }
            Ok((ExtensionType::ServerCertificateType, cert_type)) => {
                self.extensions.server_certificate_type = Some(cert_type);
            }
            Err(err) => {
                return Err(cx
                    .common
                    .send_fatal_alert(AlertDescription::HandshakeFailure, err));
            }
            Ok((_, _)) => unreachable!(),
        }
        Ok(())
    }
}

pub(super) struct ExpectClientHello {
    pub(super) config: Arc<ServerConfig>,
    pub(super) extra_exts: ServerExtensionsInput<'static>,
    pub(super) transcript: HandshakeHashOrBuffer,
    #[cfg(feature = "tls12")]
    pub(super) session_id: SessionId,
    #[cfg(feature = "tls12")]
    pub(super) using_ems: bool,
    pub(super) previous_hello: Option<PreviousClientHello>,
    pub(super) send_tickets: usize,
    // xray-rs local patch: server-side ECH state carried across
    // HelloRetryRequest (HPKE opener for the second hello).
    pub(super) ech_state: Option<ServerEchState>,
}

/// xray-rs local patch: server-side ECH termination state
/// (upstream rustls has none). Mirrors Go's `echServerContext`:
/// on acceptance the inner random drives the ServerHello/HRR
/// confirmation and the HPKE opener is kept for the retry hello;
/// on rejection the configured ECHConfigs are sent as retry
/// configs in EncryptedExtensions.
pub(super) struct ServerEchState {
    pub(super) inner_random: Option<[u8; 32]>,
    pub(super) retry_configs: Option<Vec<EchConfigPayload>>,
    opener: Option<Box<dyn HpkeOpener>>,
    config_id: u8,
    kdf_id: u16,
    aead_id: u16,
    /// The first hello carried the inner ECH extension marker;
    /// no decryption or retry configs (Go `echContext.inner`).
    inner: bool,
}

impl ExpectClientHello {
    pub(super) fn new(
        config: Arc<ServerConfig>,
        extra_exts: ServerExtensionsInput<'static>,
    ) -> Self {
        let mut transcript_buffer = HandshakeHashBuffer::new();

        if config.verifier.offer_client_auth() {
            transcript_buffer.set_client_auth_enabled();
        }

        Self {
            config,
            extra_exts,
            transcript: HandshakeHashOrBuffer::Buffer(transcript_buffer),
            #[cfg(feature = "tls12")]
            session_id: SessionId::empty(),
            #[cfg(feature = "tls12")]
            using_ems: false,
            previous_hello: None,
            send_tickets: 0,
            ech_state: None,
        }
    }

    /// Continues handling of a `ClientHello` message once config and certificate are available.
    pub(super) fn with_certified_key(
        self,
        mut sig_schemes: Vec<SignatureScheme>,
        client_hello: &ClientHelloPayload,
        m: &Message<'_>,
        cx: &mut ServerContext<'_>,
    ) -> NextStateOrError<'static> {
        let tls13_enabled = self
            .config
            .supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol);
        let tls12_enabled = self
            .config
            .supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol)
            && !self.previous_hello.is_some();

        // Are we doing TLS1.3?
        let version = if let Some(versions) = &client_hello.supported_versions {
            if versions.tls13 && tls13_enabled {
                ProtocolVersion::TLSv1_3
            } else if !versions.tls12 || !tls12_enabled {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::ProtocolVersion,
                    PeerIncompatible::Tls12NotOfferedOrEnabled,
                ));
            } else if cx.common.is_quic() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::ProtocolVersion,
                    PeerIncompatible::Tls13RequiredForQuic,
                ));
            } else {
                ProtocolVersion::TLSv1_2
            }
        } else if u16::from(client_hello.client_version) < u16::from(ProtocolVersion::TLSv1_2) {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::ProtocolVersion,
                PeerIncompatible::Tls12NotOffered,
            ));
        } else if cx.common.is_quic() {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::ProtocolVersion,
                PeerIncompatible::Tls13RequiredForQuic,
            ));
        } else if !tls12_enabled && tls13_enabled {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::ProtocolVersion,
                PeerIncompatible::SupportedVersionsExtensionRequired,
            ));
        } else {
            ProtocolVersion::TLSv1_2
        };

        cx.common.negotiated_version = Some(version);

        // We communicate to the upper layer what kind of key they should choose
        // via the sigschemes value.  Clients tend to treat this extension
        // orthogonally to offered ciphersuites (even though, in TLS1.2 it is not).
        // So: reduce the offered sigschemes to those compatible with the
        // intersection of ciphersuites.
        let client_suites = self
            .config
            .provider
            .cipher_suites
            .iter()
            .copied()
            .filter(|scs| {
                client_hello
                    .cipher_suites
                    .contains(&scs.suite())
            })
            .collect::<Vec<_>>();

        sig_schemes
            .retain(|scheme| suites::compatible_sigscheme_for_suites(*scheme, &client_suites));

        // We adhere to the TLS 1.2 RFC by not exposing this to the cert resolver if TLS version is 1.2
        let certificate_authorities = match version {
            ProtocolVersion::TLSv1_2 => None,
            _ => client_hello
                .certificate_authority_names
                .as_deref(),
        };
        // Choose a certificate.
        let certkey = {
            let client_hello = ClientHello {
                server_name: &cx.data.sni,
                signature_schemes: &sig_schemes,
                alpn: client_hello.protocols.as_ref(),
                client_cert_types: client_hello
                    .client_certificate_types
                    .as_deref(),
                server_cert_types: client_hello
                    .server_certificate_types
                    .as_deref(),
                cipher_suites: &client_hello.cipher_suites,
                certificate_authorities,
                named_groups: client_hello.named_groups.as_deref(),
            };
            trace!("Resolving server certificate: {client_hello:#?}");

            let certkey = self
                .config
                .cert_resolver
                .resolve(client_hello);

            certkey.ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::AccessDenied,
                    Error::General("no server certificate chain resolved".to_owned()),
                )
            })?
        };
        let certkey = ActiveCertifiedKey::from_certified_key(&certkey);

        let (suite, skxg) = self
            .choose_suite_and_kx_group(
                version,
                certkey.get_key().algorithm(),
                cx.common.protocol,
                client_hello
                    .named_groups
                    .as_deref()
                    .unwrap_or_default(),
                &client_hello.cipher_suites,
            )
            .map_err(|incompat| {
                cx.common
                    .send_fatal_alert(AlertDescription::HandshakeFailure, incompat)
            })?;

        // RFC 9846 section 4.2.4: the server must negotiate the same cipher suite it
        // named in its HelloRetryRequest
        if let Some(PreviousClientHello {
            suite: before_retry,
            ..
        }) = self.previous_hello
        {
            if before_retry != suite.suite() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::CipherSuiteDifferedOnRetry,
                ));
            }
        }

        debug!("decided upon suite {suite:?}");
        cx.common.suite = Some(suite);
        cx.common.kx_state = KxState::Start(skxg);

        // Start handshake hash.
        let starting_hash = suite.hash_provider();
        let transcript = match self.transcript {
            HandshakeHashOrBuffer::Buffer(inner) => inner.start_hash(starting_hash),
            HandshakeHashOrBuffer::Hash(inner)
                if inner.algorithm() == starting_hash.algorithm() =>
            {
                inner
            }
            _ => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::HandshakeHashVariedAfterRetry,
                ));
            }
        };

        // Save their Random.
        let randoms = ConnectionRandoms::new(
            client_hello.random,
            Random::new(self.config.provider.secure_random)?,
        );
        match suite {
            SupportedCipherSuite::Tls13(suite) => tls13::CompleteClientHelloHandling {
                config: self.config,
                transcript,
                suite,
                randoms,
                previous_hello: self.previous_hello,
                send_tickets: self.send_tickets,
                extra_exts: self.extra_exts,
                ech_state: self.ech_state,
            }
            .handle_client_hello(cx, certkey, m, client_hello, skxg, sig_schemes),
            #[cfg(feature = "tls12")]
            SupportedCipherSuite::Tls12(suite) => tls12::CompleteClientHelloHandling {
                config: self.config,
                transcript,
                session_id: self.session_id,
                suite,
                using_ems: self.using_ems,
                randoms,
                send_ticket: self.send_tickets > 0,
                extra_exts: self.extra_exts,
            }
            .handle_client_hello(
                cx,
                certkey,
                m,
                client_hello,
                skxg,
                sig_schemes,
                tls13_enabled,
            ),
        }
    }

    fn choose_suite_and_kx_group(
        &self,
        selected_version: ProtocolVersion,
        sig_key_algorithm: SignatureAlgorithm,
        protocol: Protocol,
        client_groups: &[NamedGroup],
        client_suites: &[CipherSuite],
    ) -> Result<(SupportedCipherSuite, &'static dyn SupportedKxGroup), PeerIncompatible> {
        // Determine which `KeyExchangeAlgorithm`s are theoretically possible, based
        // on the offered and supported groups.
        let mut ecdhe_possible = false;
        let mut ffdhe_possible = false;
        let mut ffdhe_offered = false;
        let mut supported_groups = Vec::with_capacity(client_groups.len());

        for offered_group in client_groups {
            let supported = self
                .config
                .provider
                .kx_groups
                .iter()
                .find(|skxg| {
                    skxg.usable_for_version(selected_version) && skxg.name() == *offered_group
                });

            match offered_group.key_exchange_algorithm() {
                KeyExchangeAlgorithm::DHE => {
                    ffdhe_possible |= supported.is_some();
                    ffdhe_offered = true;
                }
                KeyExchangeAlgorithm::ECDHE => {
                    ecdhe_possible |= supported.is_some();
                }
            }

            supported_groups.push(supported);
        }

        let first_supported_dhe_kxg = if selected_version == ProtocolVersion::TLSv1_2 {
            // https://datatracker.ietf.org/doc/html/rfc7919#section-4 (paragraph 2)
            let first_supported_dhe_kxg = self
                .config
                .provider
                .kx_groups
                .iter()
                .find(|skxg| skxg.name().key_exchange_algorithm() == KeyExchangeAlgorithm::DHE);
            ffdhe_possible |= !ffdhe_offered && first_supported_dhe_kxg.is_some();
            first_supported_dhe_kxg
        } else {
            // In TLS1.3, the server may only directly negotiate a group.
            None
        };

        if !ecdhe_possible && !ffdhe_possible {
            return Err(PeerIncompatible::NoKxGroupsInCommon);
        }

        let mut suitable_suites_iter = self
            .config
            .provider
            .cipher_suites
            .iter()
            .filter(|suite| {
                // Reduce our supported ciphersuites by the certified key's algorithm.
                suite.usable_for_signature_algorithm(sig_key_algorithm)
                // And version
                && suite.version().version == selected_version
                // And protocol
                && suite.usable_for_protocol(protocol)
                // And support one of key exchange groups
                && (ecdhe_possible && suite.usable_for_kx_algorithm(KeyExchangeAlgorithm::ECDHE)
                || ffdhe_possible && suite.usable_for_kx_algorithm(KeyExchangeAlgorithm::DHE))
            });

        // RFC 7919 (https://datatracker.ietf.org/doc/html/rfc7919#section-4) requires us to send
        // the InsufficientSecurity alert in case we don't recognize client's FFDHE groups (i.e.,
        // `suitable_suites` becomes empty). But that does not make a lot of sense (e.g., client
        // proposes FFDHE4096 and we only support FFDHE2048), so we ignore that requirement here,
        // and continue to send HandshakeFailure.

        let suite = if self.config.ignore_client_order {
            suitable_suites_iter.find(|suite| client_suites.contains(&suite.suite()))
        } else {
            let suitable_suites = suitable_suites_iter.collect::<Vec<_>>();
            client_suites
                .iter()
                .find_map(|client_suite| {
                    suitable_suites
                        .iter()
                        .find(|x| *client_suite == x.suite())
                })
                .copied()
        }
        .ok_or(PeerIncompatible::NoCipherSuitesInCommon)?;

        // Finally, choose a key exchange group that is compatible with the selected cipher
        // suite.
        let maybe_skxg = supported_groups
            .iter()
            .find_map(|maybe_skxg| match maybe_skxg {
                Some(skxg) => suite
                    .usable_for_kx_algorithm(skxg.name().key_exchange_algorithm())
                    .then_some(*skxg),
                None => None,
            });

        if selected_version == ProtocolVersion::TLSv1_3 {
            // This unwrap is structurally guaranteed by the early return for `!ffdhe_possible && !ecdhe_possible`
            return Ok((*suite, *maybe_skxg.unwrap()));
        }

        // For TLS1.2, the server can unilaterally choose a DHE group if it has one and
        // there was no better option.
        match maybe_skxg {
            Some(skxg) => Ok((*suite, *skxg)),
            None if suite.usable_for_kx_algorithm(KeyExchangeAlgorithm::DHE) => {
                // If kx for the selected cipher suite is DHE and no DHE groups are specified in the extension,
                // the server is free to choose DHE params, we choose the first DHE kx group of the provider.
                if let Some(server_selected_ffdhe_skxg) = first_supported_dhe_kxg {
                    Ok((*suite, *server_selected_ffdhe_skxg))
                } else {
                    Err(PeerIncompatible::NoKxGroupsInCommon)
                }
            }
            None => Err(PeerIncompatible::NoKxGroupsInCommon),
        }
    }
}

pub(super) struct PreviousClientHello {
    pub(super) offered_psk: bool,
    pub(super) suite: CipherSuite,
}


impl ExpectClientHello {
    /// xray-rs local patch: Go `processECHClientHello` plus the
    /// retry-hello path of `handshake_server_tls13`. Returns the
    /// reconstructed inner hello message when ECH is accepted.
    fn process_ech(
        &mut self,
        m: &Message<'_>,
        cx: &mut ServerContext<'_>,
    ) -> Result<Option<Message<'static>>, Error> {
        let (parsed, encoded) = match &m.payload {
            MessagePayload::Handshake { parsed, encoded } => (parsed, encoded.bytes()),
            _ => return Ok(None),
        };
        let outer = match &parsed.0 {
            HandshakePayload::ClientHello(hello) => hello,
            _ => return Ok(None),
        };
        let ech_ext = match &outer.encrypted_client_hello {
            Some(ext) => ext,
            None => {
                // Go: a retry hello after an accepted outer hello
                // must still carry the ECH extension.
                if self
                    .ech_state
                    .as_ref()
                    .is_some_and(|state| state.opener.is_some())
                {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("tls: invalid encrypted_client_hello extension".into()),
                    ));
                }
                return Ok(None);
            }
        };

        let outer_ext = match ech_ext {
            EncryptedClientHello::Inner => {
                if self.ech_state.is_some() {
                    // Inner marker after an outer first hello.
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("tls: invalid encrypted_client_hello extension".into()),
                    ));
                }
                self.ech_state = Some(ServerEchState {
                    inner_random: None,
                    retry_configs: None,
                    opener: None,
                    config_id: 0,
                    kdf_id: 0,
                    aead_id: 0,
                    inner: true,
                });
                return Ok(None);
            }
            EncryptedClientHello::Outer(outer_ext) => outer_ext,
        };

        if self
            .ech_state
            .as_ref()
            .is_some_and(|state| state.inner)
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                Error::General("tls: invalid encrypted_client_hello extension".into()),
            ));
        }

        let kdf_id = u16::from(outer_ext.cipher_suite.kdf_id);
        let aead_id = u16::from(outer_ext.cipher_suite.aead_id);
        let payload = outer_ext.payload.0.as_slice();
        // AAD: outer hello body with the payload zeroed (Go
        // decryptECHPayload replaces the first occurrence).
        let aad = {
            let body = &encoded[4..];
            let mut aad = body.to_vec();
            if let Some(pos) = body
                .windows(payload.len())
                .position(|window| window == payload)
            {
                aad[pos..pos + payload.len()].fill(0);
            }
            aad
        };

        // Retry hello: reuse the opener from the first hello; the
        // enc must be empty and suite/config_id must match (Go).
        if let Some(state) = self.ech_state.as_mut() {
            if state.opener.is_some() {
                if kdf_id != state.kdf_id
                    || aead_id != state.aead_id
                    || outer_ext.config_id != state.config_id
                    || !outer_ext.enc.0.is_empty()
                {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("tls: invalid encrypted_client_hello extension".into()),
                    ));
                }
                let opener = state.opener.as_mut().unwrap();
                let encoded_inner = opener.open(&aad, payload).map_err(|_| {
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("tls: invalid encrypted_client_hello extension".into()),
                    )
                })?;
                let inner = decode_inner_client_hello(encoded, &encoded_inner).ok_or_else(|| {
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("tls: invalid encrypted_client_hello extension".into()),
                    )
                })?;
                state.inner_random = Some(inner_random_of(&inner));
                return Ok(Some(inner_message(m.version, inner)));
            }
        }

        if self.config.ech_keys.is_empty() {
            return Ok(None);
        }

        // Trial decryption with each configured key whose suite
        // matches, like Go (info = "tls ech\0" || config).
        let mut tried: Vec<(&[u8], &[u8])> = Vec::new();
        for key in &self.config.ech_keys {
            let suite = key.hpke.suite();
            if u16::from(suite.sym.kdf_id) != kdf_id || u16::from(suite.sym.aead_id) != aead_id {
                continue;
            }
            if tried.contains(&(key.config.as_slice(), key.private_key.as_slice())) {
                continue;
            }
            tried.push((key.config.as_slice(), key.private_key.as_slice()));
            let mut info = b"tls ech\0".to_vec();
            info.extend_from_slice(&key.config);
            let mut opener = match key.hpke.setup_opener(
                &EncapsulatedSecret(outer_ext.enc.0.clone()),
                &info,
                &HpkePrivateKey::from(key.private_key.clone()),
            ) {
                Ok(opener) => opener,
                Err(_) => continue,
            };
            let encoded_inner = match opener.open(&aad, payload) {
                Ok(encoded_inner) => encoded_inner,
                Err(_) => continue,
            };
            // Decrypted but malformed inner hello is fatal, like Go.
            let inner = decode_inner_client_hello(encoded, &encoded_inner).ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    Error::General("tls: invalid encrypted_client_hello extension".into()),
                )
            })?;
            self.ech_state = Some(ServerEchState {
                inner_random: Some(inner_random_of(&inner)),
                retry_configs: None,
                opener: Some(opener),
                config_id: outer_ext.config_id,
                kdf_id,
                aead_id,
                inner: false,
            });
            return Ok(Some(inner_message(m.version, inner)));
        }

        // Rejection: outer hello proceeds, retry configs are sent
        // in EncryptedExtensions (Go buildRetryConfigList).
        let mut retry_configs = Vec::new();
        for key in &self.config.ech_keys {
            if let Ok(config) = EchConfigPayload::read(&mut Reader::init(&key.config)) {
                if !retry_configs.contains(&config) {
                    retry_configs.push(config);
                }
            }
        }
        self.ech_state = Some(ServerEchState {
            inner_random: None,
            retry_configs: Some(retry_configs),
            opener: None,
            config_id: outer_ext.config_id,
            kdf_id,
            aead_id,
            inner: false,
        });
        Ok(None)
    }
}

fn inner_message(version: ProtocolVersion, inner: Vec<u8>) -> Message<'static> {
    let payload = MessagePayload::new(crate::enums::ContentType::Handshake, version, &inner)
        .expect("reconstructed inner hello parses")
        .into_owned();
    Message { version, payload }
}

fn inner_random_of(inner: &[u8]) -> [u8; 32] {
    // header(4) + legacy_version(2) + random(32)
    let mut random = [0u8; 32];
    random.copy_from_slice(&inner[6..38]);
    random
}

/// xray-rs local patch: Go `decodeInnerClientHello`. Rebuilds the
/// full inner ClientHello handshake message from the decrypted
/// encoded form and the outer hello's raw extensions.
fn decode_inner_client_hello(outer_encoded: &[u8], encoded: &[u8]) -> Option<Vec<u8>> {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = input.split_at_checked(n)?;
        *input = rest;
        Some(head)
    }
    fn take_u8_prefixed<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
        let len = *take(input, 1)?.first()? as usize;
        take(input, len)
    }
    fn take_u16_prefixed<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
        let len_bytes = take(input, 2)?;
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        take(input, len)
    }

    let mut input = encoded;
    let version_and_random = take(&mut input, 2 + 32)?;
    let session_id = take_u8_prefixed(&mut input)?;
    if !session_id.is_empty() {
        return None;
    }
    let cipher_suites = take_u16_prefixed(&mut input)?;
    let compression_methods = take_u8_prefixed(&mut input)?;
    let mut extensions = take_u16_prefixed(&mut input)?;
    // Trailing padding must be all zeros.
    if input.iter().any(|byte| *byte != 0) {
        return None;
    }

    // Outer session id + raw extensions.
    let mut outer_input = &outer_encoded[4..];
    take(&mut outer_input, 2 + 32)?;
    let outer_session_id = take_u8_prefixed(&mut outer_input)?;
    take_u16_prefixed(&mut outer_input)?;
    take_u8_prefixed(&mut outer_input)?;
    let mut outer_extensions = take_u16_prefixed(&mut outer_input)?;
    let mut raw_outer_exts: Vec<(u16, &[u8])> = Vec::new();
    while !outer_extensions.is_empty() {
        let typ = take(&mut outer_extensions, 2)?;
        let typ = u16::from_be_bytes([typ[0], typ[1]]);
        let data = take_u16_prefixed(&mut outer_extensions)?;
        raw_outer_exts.push((typ, data));
    }

    let mut body = Vec::new();
    body.extend_from_slice(version_and_random);
    body.push(outer_session_id.len() as u8);
    body.extend_from_slice(outer_session_id);
    body.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    body.extend_from_slice(cipher_suites);
    body.push(compression_methods.len() as u8);
    body.extend_from_slice(compression_methods);

    let mut ext_body = Vec::new();
    let mut outer_extensions_seen = false;
    let mut inner_ech_ok = false;
    let mut supported_versions: Option<&[u8]> = None;
    while !extensions.is_empty() {
        let typ = take(&mut extensions, 2)?;
        let typ = u16::from_be_bytes([typ[0], typ[1]]);
        let data = take_u16_prefixed(&mut extensions)?;
        if typ == 0xfd00 {
            // encrypted_client_hello_outer_extensions
            if outer_extensions_seen {
                return None;
            }
            outer_extensions_seen = true;
            let mut marker = data;
            let mut types = take_u8_prefixed(&mut marker)?;
            if !marker.is_empty() || types.is_empty() {
                return None;
            }
            // Monotonic scan of the outer extensions, never rewinds.
            let mut i = 0usize;
            while !types.is_empty() {
                let ext_type = take(&mut types, 2)?;
                let ext_type = u16::from_be_bytes([ext_type[0], ext_type[1]]);
                if ext_type == 0xfe0d || ext_type == 0xfd00 {
                    return None;
                }
                loop {
                    if i >= raw_outer_exts.len() {
                        return None;
                    }
                    if raw_outer_exts[i].0 == ext_type {
                        break;
                    }
                    i += 1;
                }
                ext_body.extend_from_slice(&ext_type.to_be_bytes());
                ext_body.extend_from_slice(&(raw_outer_exts[i].1.len() as u16).to_be_bytes());
                ext_body.extend_from_slice(raw_outer_exts[i].1);
                if ext_type == 0x002b {
                    supported_versions = Some(raw_outer_exts[i].1);
                }
                i += 1;
            }
        } else {
            if typ == 0xfe0d {
                // Inner ECH extension must be exactly [1].
                if data != [1] {
                    return None;
                }
                inner_ech_ok = true;
            }
            if typ == 0x002b {
                supported_versions = Some(data);
            }
            ext_body.extend_from_slice(&typ.to_be_bytes());
            ext_body.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext_body.extend_from_slice(data);
        }
    }
    if !inner_ech_ok {
        return None;
    }

    // supported_versions must offer TLS 1.3 and nothing below
    // (GREASE skipped), like Go.
    let versions = supported_versions?;
    let mut versions_input = versions;
    let mut list = take_u8_prefixed(&mut versions_input)?;
    if !versions_input.is_empty() {
        return None;
    }
    let mut has_tls13 = false;
    while !list.is_empty() {
        let v = take(&mut list, 2)?;
        let v = u16::from_be_bytes([v[0], v[1]]);
        if v & 0x0f0f == 0x0a0a && (v & 0xff) == (v >> 8) {
            continue;
        }
        if v == 0x0304 {
            has_tls13 = true;
        } else if v < 0x0304 {
            return None;
        }
    }
    if !has_tls13 {
        return None;
    }

    body.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_body);
    let mut message = vec![1u8];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    // The reconstructed hello must parse as a ClientHello.
    MessagePayload::new(
        crate::enums::ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &message,
    )
    .ok()?;
    Some(message)
}

impl State<ServerConnectionData> for ExpectClientHello {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        // xray-rs local patch: ECH termination happens before any
        // other negotiation, like Go's readClientHello: an accepted
        // outer hello is swapped for the reconstructed inner hello.
        let mut this = self;
        let owned;
        let m = match this.process_ech(&m, cx)? {
            Some(inner) => {
                owned = inner;
                &owned
            }
            None => &m,
        };
        let (client_hello, sig_schemes) =
            process_client_hello(m, this.previous_hello.is_some(), cx)?;
        this.with_certified_key(sig_schemes, client_hello, m, cx)
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

/// Configuration-independent validation of a `ClientHello` message.
///
/// This represents the first part of the `ClientHello` handling, where we do all validation that
/// doesn't depend on a `ServerConfig` being available and extract everything needed to build a
/// [`ClientHello`] value for a [`ResolvesServerCert`].
///
/// Note that this will modify `data.sni` even if config or certificate resolution fail.
///
/// [`ResolvesServerCert`]: crate::server::ResolvesServerCert
pub(super) fn process_client_hello<'m>(
    m: &'m Message<'m>,
    done_retry: bool,
    cx: &mut ServerContext<'_>,
) -> Result<(&'m ClientHelloPayload, Vec<SignatureScheme>), Error> {
    let client_hello =
        require_handshake_msg!(m, HandshakeType::ClientHello, HandshakePayload::ClientHello)?;
    trace!("we got a clienthello {client_hello:?}");

    if !client_hello
        .compression_methods
        .contains(&Compression::Null)
    {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerIncompatible::NullCompressionRequired,
        ));
    }

    // No handshake messages should follow this one in this flight.
    cx.common.check_aligned_handshake()?;

    // Extract and validate the SNI DNS name, if any, before giving it to
    // the cert resolver. In particular, if it is invalid then we should
    // send an Illegal Parameter alert instead of the Internal Error alert
    // (or whatever) that we'd send if this were checked later or in a
    // different way.
    //
    // [RFC6066][] specifies that literal IP addresses are illegal in
    // `ServerName`s with a `name_type` of `host_name`.
    //
    // Some clients incorrectly send such extensions: we choose to
    // successfully parse these (into `ServerNamePayload::IpAddress`)
    // but then act like the client sent no `server_name` extension.
    //
    // [RFC6066]: https://datatracker.ietf.org/doc/html/rfc6066#section-3
    let sni = match &client_hello.server_name {
        Some(ServerNamePayload::SingleDnsName(dns_name)) => Some(dns_name.to_lowercase_owned()),
        Some(ServerNamePayload::IpAddress) => None,
        Some(ServerNamePayload::Invalid) => {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::ServerNameMustContainOneHostName,
            ));
        }
        None => None,
    };

    // save only the first SNI
    if let (Some(sni), false) = (&sni, done_retry) {
        // Save the SNI into the session.
        // The SNI hostname is immutable once set.
        assert!(cx.data.sni.is_none());
        cx.data.sni = Some(sni.clone());
    } else if cx.data.sni != sni {
        return Err(PeerMisbehaved::ServerNameDifferedOnRetry.into());
    }

    let sig_schemes = client_hello
        .signature_schemes
        .as_ref()
        .ok_or_else(|| {
            cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerIncompatible::SignatureAlgorithmsExtensionRequired,
            )
        })?;

    Ok((client_hello, sig_schemes.to_owned()))
}

pub(crate) enum HandshakeHashOrBuffer {
    Buffer(HandshakeHashBuffer),
    Hash(HandshakeHash),
}
