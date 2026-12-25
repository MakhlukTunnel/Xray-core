use super::pin::{PeerPolicy, PeerVerifier};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use std::sync::Arc;
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Go `InsecureSkipVerify`: the certificate chain is not
/// verified, but the handshake signature (CertificateVerify in
/// TLS 1.3, ServerKeyExchange in TLS 1.2) still is — Go checks
/// it against the presented leaf regardless of
/// InsecureSkipVerify.
#[derive(Debug)]
pub struct NoCertificateVerification {
    pub algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl NoCertificateVerification {
    pub fn new() -> Self {
        Self {
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl Default for NoCertificateVerification {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Certificate-inspection verifier: accepts the presented
/// chain (like Go `InsecureSkipVerify`, handshake signature
/// still verified) and records the leaf SHA-256 for the host
/// pin UI. Inspection never installs trust.
#[derive(Debug)]
struct LeafCaptureVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    leaf_sha256: std::sync::Mutex<Option<[u8; 32]>>,
}

impl ServerCertVerifier for LeafCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        *self.leaf_sha256.lock().unwrap() =
            Some(super::pin::generate_cert_hash(end_entity.as_ref()));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// One TLS handshake over `stream` that only reads the leaf
/// certificate fingerprint (Android FFI certificate
/// inspection); no application data is sent.
pub async fn inspect_leaf_sha256(server_name: &str, stream: BoxStream) -> Result<[u8; 32]> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(LeafCaptureVerifier {
        algorithms: provider.signature_verification_algorithms,
        leaf_sha256: std::sync::Mutex::new(None),
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Protocol(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Config("invalid certificate inspection SNI".into()))?;
    let connector = TlsConnector::from(Arc::new(config));
    let _tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| Error::Protocol(format!("certificate inspection handshake: {e}")))?;
    verifier
        .leaf_sha256
        .lock()
        .unwrap()
        .ok_or_else(|| Error::Protocol("peer sent no certificate".into()))
}

/// Go `curvePreferenceOrder`: the order of the configured
/// `curvePreferences` list is ignored; key exchanges are
/// chosen in this internal order (crypto/tls defaults.go).
pub(crate) const GO_CURVE_ORDER: [u16; 7] = [
    0x11ec, // X25519MLKEM768
    0x11eb, // SecP256r1MLKEM768
    0x11ed, // SecP384r1MLKEM1024
    0x0018, // CurveP384
    0x0019, // CurveP521
    0x001d, // X25519
    0x0017, // CurveP256
];

/// Go `ParseCurveName`: case-insensitive names, an unsupported
/// name is logged as a warning and dropped (never an error).
/// The result is in Go's internal preference order, deduplicated
/// like Go's `curvePreferences` filtering.
pub(crate) fn parse_curve_preferences(names: &[String]) -> Vec<u16> {
    let mut parsed = Vec::new();
    for name in names {
        let id = match name.to_ascii_lowercase().as_str() {
            "curvep256" => 0x0017,
            "curvep384" => 0x0018,
            "curvep521" => 0x0019,
            "x25519" => 0x001d,
            "x25519mlkem768" => 0x11ec,
            "secp256r1mlkem768" => 0x11eb,
            "secp384r1mlkem1024" => 0x11ed,
            _ => {
                crate::common::errors::log_warning_fmt(format_args!(
                    "unsupported curve name: {name}"
                ));
                continue;
            }
        };
        if !parsed.contains(&id) {
            parsed.push(id);
        }
    }
    GO_CURVE_ORDER
        .iter()
        .copied()
        .filter(|id| parsed.contains(id))
        .collect()
}

/// Classical EC kx group (secp256r1/secp384r1/secp521r1) on
/// the RustCrypto curves; ring has no P-521, which Go offers.
#[derive(Debug)]
struct EcGroup(u16);

struct EcActive {
    group: u16,
    scalar: Vec<u8>,
    public: Vec<u8>,
}

fn ec_generate(group: u16) -> Option<(Vec<u8>, Vec<u8>)> {
    use rand::Rng;
    let len = match group {
        0x0017 => 32,
        0x0018 => 48,
        _ => 66,
    };
    for _ in 0..64 {
        let mut scalar = vec![0u8; len];
        rand::rng().fill_bytes(&mut scalar);
        if group == 0x0019 {
            scalar[0] &= 0x01;
        }
        if let Some(public) = ec_public(group, &scalar) {
            return Some((scalar, public));
        }
    }
    None
}

fn ec_public(group: u16, scalar: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    match group {
        0x0017 => Some(
            p256::SecretKey::from_slice(scalar)
                .ok()?
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        ),
        0x0018 => Some(
            p384::SecretKey::from_slice(scalar)
                .ok()?
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        ),
        _ => Some(
            p521::SecretKey::from_slice(scalar)
                .ok()?
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        ),
    }
}

fn ec_dh(group: u16, scalar: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
    match group {
        0x0017 => {
            let secret = p256::SecretKey::from_slice(scalar).ok()?;
            let peer = p256::PublicKey::from_sec1_bytes(peer).ok()?;
            Some(
                p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec(),
            )
        }
        0x0018 => {
            let secret = p384::SecretKey::from_slice(scalar).ok()?;
            let peer = p384::PublicKey::from_sec1_bytes(peer).ok()?;
            Some(
                p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec(),
            )
        }
        _ => {
            let secret = p521::SecretKey::from_slice(scalar).ok()?;
            let peer = p521::PublicKey::from_sec1_bytes(peer).ok()?;
            Some(
                p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec(),
            )
        }
    }
}

fn invalid_share() -> RustlsError {
    RustlsError::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
}

impl rustls::crypto::SupportedKxGroup for EcGroup {
    fn start(
        &self,
    ) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, RustlsError> {
        let (scalar, public) = ec_generate(self.0).ok_or(RustlsError::FailedToGetRandomBytes)?;
        Ok(Box::new(EcActive {
            group: self.0,
            scalar,
            public,
        }))
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.0)
    }
    fn usable_for_version(&self, _version: rustls::ProtocolVersion) -> bool {
        true
    }
}

impl rustls::crypto::ActiveKeyExchange for EcActive {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, RustlsError> {
        let shared = ec_dh(self.group, &self.scalar, peer_pub_key).ok_or_else(invalid_share)?;
        Ok(rustls::crypto::SharedSecret::from(shared.as_slice()))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.group)
    }
}

/// SecP256r1MLKEM768 / SecP384r1MLKEM1024 hybrid kx group,
/// Go crypto/tls layout (draft-ietf-tls-ecdhe-mlkem): the
/// ECDH share comes first, then the ML-KEM encapsulation key
/// (client) or ciphertext (server); the shared secret is
/// ECDH || ML-KEM. Unlike X25519MLKEM768, where ML-KEM is
/// first in both.
#[derive(Debug)]
struct SecpMlKemGroup(u16);

enum MlKemDk {
    K768(ml_kem::DecapsulationKey<ml_kem::MlKem768>),
    K1024(ml_kem::DecapsulationKey<ml_kem::MlKem1024>),
}

struct SecpMlKemActive {
    group: u16,
    scalar: Vec<u8>,
    dk: MlKemDk,
    public: Vec<u8>,
    ec_public: Vec<u8>,
}

impl SecpMlKemGroup {
    fn ec_group(&self) -> u16 {
        if self.0 == 0x11eb { 0x0017 } else { 0x0018 }
    }
    fn ec_len(&self) -> usize {
        if self.0 == 0x11eb { 65 } else { 97 }
    }
    fn ek_len(&self) -> usize {
        if self.0 == 0x11eb { 1184 } else { 1568 }
    }
    fn ct_len(&self) -> usize {
        if self.0 == 0x11eb { 1088 } else { 1568 }
    }
}

impl rustls::crypto::SupportedKxGroup for SecpMlKemGroup {
    fn start(
        &self,
    ) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, RustlsError> {
        use ml_kem::{Kem, KeyExport};
        let (scalar, ec_public) =
            ec_generate(self.ec_group()).ok_or(RustlsError::FailedToGetRandomBytes)?;
        let (dk, ek_bytes) = if self.0 == 0x11eb {
            let (dk, ek) = ml_kem::MlKem768::generate_keypair();
            (MlKemDk::K768(dk), ek.to_bytes().to_vec())
        } else {
            let (dk, ek) = ml_kem::MlKem1024::generate_keypair();
            (MlKemDk::K1024(dk), ek.to_bytes().to_vec())
        };
        let mut public = ec_public.clone();
        public.extend_from_slice(&ek_bytes);
        Ok(Box::new(SecpMlKemActive {
            group: self.0,
            scalar,
            dk,
            public,
            ec_public,
        }))
    }
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::CompletedKeyExchange, RustlsError> {
        use ml_kem::Encapsulate;
        if peer_pub_key.len() != self.ec_len() + self.ek_len() {
            return Err(invalid_share());
        }
        let (scalar, ec_public) =
            ec_generate(self.ec_group()).ok_or(RustlsError::FailedToGetRandomBytes)?;
        let ec_shared = ec_dh(self.ec_group(), &scalar, &peer_pub_key[..self.ec_len()])
            .ok_or_else(invalid_share)?;
        let (ct, mlkem_shared) = if self.0 == 0x11eb {
            let ek = ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new(
                peer_pub_key[self.ec_len()..]
                    .try_into()
                    .map_err(|_| invalid_share())?,
            )
            .map_err(|_| invalid_share())?;
            let (ct, shared) = ek.encapsulate();
            (ct.to_vec(), shared.to_vec())
        } else {
            let ek = ml_kem::EncapsulationKey::<ml_kem::MlKem1024>::new(
                peer_pub_key[self.ec_len()..]
                    .try_into()
                    .map_err(|_| invalid_share())?,
            )
            .map_err(|_| invalid_share())?;
            let (ct, shared) = ek.encapsulate();
            (ct.to_vec(), shared.to_vec())
        };
        let mut pub_key = ec_public;
        pub_key.extend_from_slice(&ct);
        let mut secret = ec_shared;
        secret.extend_from_slice(&mlkem_shared);
        Ok(rustls::crypto::CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: rustls::crypto::SharedSecret::from(secret.as_slice()),
        })
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.0)
    }
    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

impl rustls::crypto::ActiveKeyExchange for SecpMlKemActive {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, RustlsError> {
        use ml_kem::Decapsulate;
        let group = SecpMlKemGroup(self.group);
        if peer_pub_key.len() != group.ec_len() + group.ct_len() {
            return Err(invalid_share());
        }
        let ec_shared = ec_dh(
            group.ec_group(),
            &self.scalar,
            &peer_pub_key[..group.ec_len()],
        )
        .ok_or_else(invalid_share)?;
        let mlkem_shared = match &self.dk {
            MlKemDk::K768(dk) => dk
                .decapsulate_slice(&peer_pub_key[group.ec_len()..])
                .map_err(|_| invalid_share())?
                .to_vec(),
            MlKemDk::K1024(dk) => dk
                .decapsulate_slice(&peer_pub_key[group.ec_len()..])
                .map_err(|_| invalid_share())?
                .to_vec(),
        };
        let mut secret = ec_shared;
        secret.extend_from_slice(&mlkem_shared);
        Ok(rustls::crypto::SharedSecret::from(secret.as_slice()))
    }
    fn hybrid_component(&self) -> Option<(rustls::NamedGroup, &[u8])> {
        Some((
            rustls::NamedGroup::from(SecpMlKemGroup(self.group).ec_group()),
            &self.ec_public,
        ))
    }
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<rustls::crypto::SharedSecret, RustlsError> {
        let shared = ec_dh(
            SecpMlKemGroup(self.group).ec_group(),
            &self.scalar,
            peer_pub_key,
        )
        .ok_or_else(invalid_share)?;
        Ok(rustls::crypto::SharedSecret::from(shared.as_slice()))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.group)
    }
}

/// The kx group for one Go curve id, as a `'static`.
pub(crate) fn kx_group(id: u16) -> &'static dyn rustls::crypto::SupportedKxGroup {
    use crate::transport::internet::reality::{recording_x25519, recording_x25519_mlkem768};
    static P256: EcGroup = EcGroup(0x0017);
    static P384: EcGroup = EcGroup(0x0018);
    static P521: EcGroup = EcGroup(0x0019);
    static SECP256_MLKEM: SecpMlKemGroup = SecpMlKemGroup(0x11eb);
    static SECP384_MLKEM: SecpMlKemGroup = SecpMlKemGroup(0x11ed);
    match id {
        0x0017 => &P256,
        0x0018 => &P384,
        0x0019 => &P521,
        0x11eb => &SECP256_MLKEM,
        0x11ed => &SECP384_MLKEM,
        0x11ec => recording_x25519_mlkem768(),
        _ => recording_x25519(),
    }
}

/// Provider kx groups for a parsed `curvePreferences` list;
/// empty means Go's default set in Go preference order.
pub(crate) fn curve_kx_groups(
    preferences: &[u16],
) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    let ids: &[u16] = if preferences.is_empty() {
        &GO_CURVE_ORDER
    } else {
        preferences
    };
    ids.iter().map(|id| kx_group(*id)).collect()
}

/// Key-share groups every fingerprint profile may need: all
/// Go curve groups (a HelloRetryRequest can ask for any group
/// in the profile's supported_groups, e.g. secp256r1mlkem768
/// or curvep521 for the native profile), recording
/// X25519MLKEM768 + X25519 (REALITY auth reads the X25519
/// ephemeral), plus the Kyber draft group of the Chrome
/// 115/120 PQ profiles.
fn apply_profile_kx_groups(provider: &mut rustls::crypto::CryptoProvider) {
    let mut groups = curve_kx_groups(&[]);
    groups.push(crate::transport::internet::reality::kyber_draft_group());
    provider.kx_groups = groups;
}

/// Certificate decompression (RFC 8879) for the algorithms a
/// fingerprint profile advertises: zlib (Safari/Firefox),
/// brotli (Chrome/Firefox), zstd (Firefox).
#[derive(Debug)]
struct ZlibCertDecompressor;
#[derive(Debug)]
struct BrotliCertDecompressor;
#[derive(Debug)]
struct ZstdCertDecompressor;

fn check_decompressed(
    decompressed: Vec<u8>,
    output: &mut [u8],
) -> std::result::Result<(), rustls::compress::DecompressionFailed> {
    if decompressed.len() != output.len() {
        return Err(rustls::compress::DecompressionFailed);
    }
    output.copy_from_slice(&decompressed);
    Ok(())
}

impl rustls::compress::CertDecompressor for ZlibCertDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), rustls::compress::DecompressionFailed> {
        use std::io::Read;
        let mut decompressed = Vec::with_capacity(output.len());
        flate2::read::ZlibDecoder::new(input)
            .read_to_end(&mut decompressed)
            .map_err(|_| rustls::compress::DecompressionFailed)?;
        check_decompressed(decompressed, output)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zlib
    }
}

impl rustls::compress::CertDecompressor for BrotliCertDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), rustls::compress::DecompressionFailed> {
        use std::io::Read;
        let mut decompressed = Vec::with_capacity(output.len());
        brotli::Decompressor::new(input, 4096)
            .read_to_end(&mut decompressed)
            .map_err(|_| rustls::compress::DecompressionFailed)?;
        check_decompressed(decompressed, output)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Brotli
    }
}

impl rustls::compress::CertDecompressor for ZstdCertDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> std::result::Result<(), rustls::compress::DecompressionFailed> {
        let decompressed = zstd::bulk::decompress(input, output.len())
            .map_err(|_| rustls::compress::DecompressionFailed)?;
        check_decompressed(decompressed, output)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zstd
    }
}

static ZLIB_DECOMPRESSOR: ZlibCertDecompressor = ZlibCertDecompressor;
static BROTLI_DECOMPRESSOR: BrotliCertDecompressor = BrotliCertDecompressor;
static ZSTD_DECOMPRESSOR: ZstdCertDecompressor = ZstdCertDecompressor;

/// Go `globalSessionCache`: one process-wide LRU client session
/// cache (128 entries) shared by every native TLS client.
/// Cloning the `Resumption` shares the underlying store.
fn global_session_cache() -> rustls::client::Resumption {
    static CACHE: std::sync::OnceLock<rustls::client::Resumption> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| rustls::client::Resumption::in_memory_sessions(128))
        .clone()
}

/// Install a resolved fingerprint profile on the client config.
/// Resumption starts disabled for every fingerprint: Go
/// `GetTLSConfig` sets `SessionTicketsDisabled:
/// !EnableSessionResumption`, and `copyConfig` drops the session
/// cache for uTLS clients (every fingerprint except the native
/// `unsafe`, including `hellogolang`), so only `unsafe` with
/// `enableSessionResumption` ever resumes on TCP. See
/// `TlsClient::with_session_resumption`.
fn apply_profile(
    config: &mut ClientConfig,
    profile: &super::fingerprint::FingerprintProfile,
    _fingerprint: &str,
) {
    config.utls_hello = Some(Arc::new(profile.hello.clone()));
    config.cert_decompressors = profile
        .cert_compression
        .iter()
        .filter_map(|alg| {
            let decompressor: &'static dyn rustls::compress::CertDecompressor = match alg {
                1 => &ZLIB_DECOMPRESSOR,
                2 => &BROTLI_DECOMPRESSOR,
                3 => &ZSTD_DECOMPRESSOR,
                _ => return None,
            };
            Some(decompressor)
        })
        .collect();
    config.resumption = rustls::client::Resumption::disabled();
}

/// The connect-time error Go produces for this fingerprint, if
/// any: the empty-PSK Chrome beta specs fail BuildHandshakeState
/// because copyConfig drops the session cache.
fn fingerprint_connect_error(fingerprint: &str) -> Option<String> {
    let name = fingerprint.trim().to_ascii_lowercase();
    if super::fingerprint::is_empty_psk(&name) {
        Some(
            "tls: empty psk detected; remove the psk extension for this connection or set OmitEmptyPsk to true to conceal it in utls"
                .to_string(),
        )
    } else {
        None
    }
}

pub(crate) type Versions = &'static [&'static rustls::SupportedProtocolVersion];

// Xray's TCP, WS, HTTPUpgrade and SplitHTTP dialers use UClient even for
// the empty fingerprint (Chrome). tls.copyConfig omits both version bounds
// on that path. The native client selected by "unsafe" retains them.
pub(crate) fn client_versions(fingerprint: &str, min: &str, max: &str) -> Result<Versions> {
    if fingerprint.eq_ignore_ascii_case("unsafe") {
        versions(min, max)
    } else {
        Ok(rustls::DEFAULT_VERSIONS)
    }
}

pub(crate) fn versions(min: &str, max: &str) -> Result<Versions> {
    static ONLY_12: Versions = &[&rustls::version::TLS12];
    static ONLY_13: Versions = &[&rustls::version::TLS13];
    // Go ignores unrecognised bounds. rustls supports 1.2 and 1.3 only.
    match (min, max) {
        ("1.0" | "1.1", _) | (_, "1.0" | "1.1") => Err(Error::Unsupported("TLS 1.0/1.1".into())),
        ("1.3", "1.2") => Err(Error::Config("TLS minVersion exceeds maxVersion".into())),
        ("1.3", _) => Ok(ONLY_13),
        (_, "1.2") => Ok(ONLY_12),
        _ => Ok(rustls::DEFAULT_VERSIONS),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustRoots {
    Bundled,
    System,
    ExplicitOnly,
    // DoH uses the default X.509 verifier directly, without Xray's CA fallback.
    Dns,
}

pub(super) fn system_roots() -> &'static std::io::Result<Arc<rustls::RootCertStore>> {
    #[cfg(not(windows))]
    use super::config_other::native_roots;
    #[cfg(windows)]
    use super::config_windows::native_roots;
    static ROOTS: std::sync::OnceLock<std::io::Result<Arc<rustls::RootCertStore>>> =
        std::sync::OnceLock::new();
    ROOTS.get_or_init(native_roots)
}

impl TrustRoots {
    pub(crate) fn configured(disable_system_root: bool, use_system_ca: bool) -> Self {
        if disable_system_root {
            Self::ExplicitOnly
        } else if use_system_ca {
            Self::System
        } else {
            Self::Bundled
        }
    }
    pub(crate) fn store(self) -> Result<Arc<rustls::RootCertStore>> {
        if self == Self::ExplicitOnly {
            return Ok(Arc::new(rustls::RootCertStore::empty()));
        }
        if matches!(self, Self::System | Self::Dns) {
            match system_roots() {
                Ok(roots) => return Ok(roots.clone()),
                Err(error) if self == Self::Dns => {
                    return Err(Error::Protocol(format!(
                        "Failed to load DNS trust roots: {error}"
                    )));
                }
                Err(error) => {
                    crate::common::errors::log_error_inner(
                        error,
                        "failed to load system root certificate",
                    );
                }
            }
        }
        static BUNDLE: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
        Ok(BUNDLE
            .get_or_init(|| {
                Arc::new(rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
            })
            .clone())
    }
}

pub struct TlsClient {
    connector: TlsConnector,
    session_verifier: Option<Arc<PeerVerifier>>,
    insecure: bool,
    reality: Option<Arc<crate::transport::internet::reality::RealityClient>>,
    /// Go dial-time fingerprint failure (empty-PSK specs,
    /// REALITY with a TLS 1.2-only fingerprint), surfaced on
    /// connect instead of at config build.
    connect_error: Option<String>,
    fingerprint: String,
    config_alpn: Vec<Vec<u8>>,
    /// Real ECH settings (`echConfigList`), resolved per dial
    /// like Go GetTLSConfig/ApplyECH. None for REALITY (Go
    /// ignores ECH there).
    ech: Option<super::ech::EchSettings>,
    /// `enableSessionResumption` from tlsSettings. On TCP only
    /// the native `unsafe` fingerprint resumes (Go copyConfig
    /// drops the cache for uTLS); QUIC dials use the native Go
    /// hello regardless of fingerprint, so there the setting
    /// alone gates resumption.
    session_resumption: bool,
    /// Parsed `curvePreferences` (Go internal preference
    /// order). On TCP only the native `unsafe` client is
    /// shaped by it (Go `copyConfig` drops it for uTLS
    /// fingerprints, hellogolang included); QUIC dials use
    /// the native config, so there it always applies.
    curve_preferences: Vec<u16>,
    /// Go WebsocketHandshakeContext ALPN rewrite was applied
    /// (set_websocket_alpn); per-dial randomized regeneration
    /// must reapply it to the fresh spec.
    websocket_alpn: bool,
}

/// Go `KeyLogWriterFromConfig`: append NSS key-log lines to
/// `masterKeyLog` (created 0600); "none"/empty disables. Open
/// failure is logged and the writer still returned by Go (writes
/// then fail silently); here it degrades to no logging.
#[derive(Debug)]
struct MasterKeyLog(std::sync::Mutex<std::fs::File>);

impl rustls::KeyLog for MasterKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        use std::io::Write;
        if let Ok(mut file) = self.0.lock() {
            let _ = writeln!(
                file,
                "{} {} {}",
                label,
                crate::common::hex::encode(client_random),
                crate::common::hex::encode(secret)
            );
        }
    }
}

fn master_key_log(path: Option<&str>) -> Option<Arc<dyn rustls::KeyLog>> {
    let path = path.filter(|p| !p.is_empty() && *p != "none")?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(file) => Some(Arc::new(MasterKeyLog(std::sync::Mutex::new(file)))),
        Err(error) => {
            crate::common::errors::log_error_inner(
                &error,
                format!("failed to open {path} as master key log"),
            );
            None
        }
    }
}

/// Captures the plaintext ClientHello/ServerHello handshake
/// messages so the REALITY client can verify the temp
/// certificate exactly like Go's VerifyPeerCertificate, which
/// sees `HandshakeState.Hello.Raw`/`ServerHello.Raw` — the
/// *final* hellos after a HelloRetryRequest, not the first
/// ones. A replacement hello is therefore accepted only after
/// an HRR (magic random) was seen, mirroring the state machine
/// Go/uTLS runs; stray plaintext records later in the flight
/// cannot swap the captured hellos.
#[derive(Default)]
struct HelloCapture {
    sent: Vec<u8>,
    received: Vec<u8>,
    client_hello: Option<Vec<u8>>,
    server_hello: Option<Vec<u8>>,
    saw_hrr: bool,
    replaced_client: bool,
    replaced_server: bool,
}

/// RFC 8446 HelloRetryRequest magic random.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

impl HelloCapture {
    fn feed_sent(&mut self, data: &[u8]) {
        let mut buffer = std::mem::take(&mut self.sent);
        self.feed(&mut buffer, data, true);
        self.sent = buffer;
    }

    fn feed_received(&mut self, data: &[u8]) {
        let mut buffer = std::mem::take(&mut self.received);
        self.feed(&mut buffer, data, false);
        self.received = buffer;
    }

    fn is_done(&self) -> bool {
        self.client_hello.is_some()
            && self.server_hello.is_some()
            && (!self.saw_hrr || (self.replaced_client && self.replaced_server))
    }

    fn feed(&mut self, buffer: &mut Vec<u8>, data: &[u8], sent: bool) {
        // Once both final hellos are captured, stop buffering:
        // application data must not grow the capture.
        if self.is_done() {
            buffer.clear();
            return;
        }
        buffer.extend_from_slice(data);
        let mut consumed = 0usize;
        loop {
            let available = &buffer[consumed..];
            if available.len() < 5 {
                break;
            }
            let record_type = available[0];
            let len = u16::from_be_bytes([available[3], available[4]]) as usize;
            if len > 18432 {
                buffer.clear();
                return;
            }
            if available.len() < 5 + len {
                break;
            }
            // Process the record in place; no payload copy/drain.
            let payload_start = consumed + 5;
            let payload_end = payload_start + len;
            consumed = payload_end;
            if record_type != 0x16 {
                continue;
            }
            let payload = &buffer[payload_start..payload_end];
            // Handshake messages inside the record.
            let mut pos = 0;
            while pos + 4 <= payload.len() {
                let msg_len = ((payload[pos + 1] as usize) << 16)
                    | ((payload[pos + 2] as usize) << 8)
                    | payload[pos + 3] as usize;
                if pos + 4 + msg_len > payload.len() {
                    break;
                }
                let msg = &payload[pos..pos + 4 + msg_len];
                match (sent, msg[0]) {
                    (true, 0x01) => {
                        if self.client_hello.is_none() {
                            self.client_hello = Some(msg.to_vec());
                        } else if self.saw_hrr && !self.replaced_client {
                            self.client_hello = Some(msg.to_vec());
                            self.replaced_client = true;
                        }
                    }
                    (false, 0x02) => {
                        let is_hrr = msg.get(6..38) == Some(&HRR_RANDOM[..]);
                        if self.server_hello.is_none() {
                            self.server_hello = Some(msg.to_vec());
                            self.saw_hrr = is_hrr;
                        } else if self.saw_hrr && !self.replaced_server && !is_hrr {
                            self.server_hello = Some(msg.to_vec());
                            self.replaced_server = true;
                        }
                    }
                    _ => {}
                }
                pos += 4 + msg_len;
            }
        }
        if consumed > 0 {
            buffer.copy_within(consumed.., 0);
            buffer.truncate(buffer.len() - consumed);
        }
        if self.is_done() {
            buffer.clear();
            buffer.shrink_to_fit();
        }
    }

    /// Go `HandshakeState.ServerHello.ServerShare.Group ==
    /// X25519MLKEM768` for the `show` line.
    fn server_share_is_mlkem(&self) -> bool {
        let Some(hello) = &self.server_hello else {
            return false;
        };
        // type(1) len(3) version(2) random(32) session_id(len+..)
        // cipher(2) compression(1) extensions(len+..)
        let Some(&sid_len) = hello.get(38) else {
            return false;
        };
        let mut pos = 39 + sid_len as usize + 3;
        let Some(ext_len) = hello
            .get(pos..pos + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
        else {
            return false;
        };
        pos += 2;
        let ext_end = (pos + ext_len).min(hello.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
            pos += 4;
            if ext_type == 0x0033 {
                // key_share: group(2) key_exchange(len+..)
                return hello.get(pos..pos + 2) == Some(&[0x11, 0xec][..]);
            }
            pos += len;
        }
        false
    }
}

/// Per-dial REALITY verification state shared between the
/// capturing stream, the mid-handshake certificate verifier
/// and the dialer, mirroring Go's per-connection `UConn`.
#[derive(Default)]
struct RealityDialState {
    capture: HelloCapture,
    verified: bool,
    real_cert: bool,
    x509_error: Option<String>,
    local_addr: String,
}

type SharedRealityDial = Arc<std::sync::Mutex<RealityDialState>>;

/// Go REALITY `VerifyPeerCertificate`, run by rustls while the
/// Certificate message is processed — before the client
/// Finished is sent, exactly where Go/uTLS runs it. The temp
/// cert HMAC (plus ML-DSA-65) sets Verified; anything else
/// falls through to x509 verification against the system roots
/// for the server name, and an x509 failure aborts the
/// handshake. A real, valid certificate completes the
/// handshake and is refused afterwards (spider crawl), like
/// Go. The CertificateVerify signature is verified for real,
/// as Go does even under InsecureSkipVerify: a copied temp
/// cert presented with a different private key is rejected.
struct RealityVerifier {
    reality: Arc<crate::transport::internet::reality::RealityClient>,
    state: SharedRealityDial,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    fallback_server_name: String,
}

impl std::fmt::Debug for RealityVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RealityVerifier")
    }
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let (client_hello, server_hello, local_addr, mlkem) = {
            let state = self.state.lock().map_err(|_| {
                RustlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                )
            })?;
            (
                state.capture.client_hello.clone(),
                state.capture.server_hello.clone(),
                state.local_addr.clone(),
                state.capture.server_share_is_mlkem(),
            )
        };
        if self.reality.show {
            println!(
                "REALITY localAddr: {local_addr}\tis using X25519MLKEM768 for TLS' communication: {mlkem}"
            );
            println!(
                "REALITY localAddr: {local_addr}\tis using ML-DSA-65 for cert's extra verification: {}",
                self.reality.mldsa65_verify.is_some()
            );
        }
        let verified = match (&client_hello, &server_hello) {
            (Some(client_hello), Some(server_hello)) => {
                self.reality
                    .verify_peer(client_hello, server_hello, end_entity.as_ref())
            }
            _ => false,
        };
        if verified {
            if let Ok(mut state) = self.state.lock() {
                state.verified = true;
            }
            return Ok(ServerCertVerified::assertion());
        }
        let server_name = if self.reality.server_name.is_empty() {
            self.fallback_server_name.clone()
        } else {
            self.reality.server_name.clone()
        };
        let mut certs: Vec<CertificateDer<'static>> = vec![end_entity.clone().into_owned()];
        certs.extend(intermediates.iter().map(|cert| cert.clone().into_owned()));
        match verify_real_certificate(&certs, &server_name) {
            Ok(()) => {
                if let Ok(mut state) = self.state.lock() {
                    state.real_cert = true;
                }
                Ok(ServerCertVerified::assertion())
            }
            Err(reason) => {
                if let Ok(mut state) = self.state.lock() {
                    state.x509_error = Some(reason);
                }
                // Go aborts with a bad_certificate alert when
                // VerifyPeerCertificate returns the x509 error.
                Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Go `c.LocalAddr().String()` for the `show` lines: the
/// underlying TCP local address when the dial stream is a bare
/// TcpStream (the common REALITY dial). Wrapped streams
/// (dialerProxy/finalmask) do not expose it here.
fn stream_local_addr(stream: &BoxStream) -> String {
    let any: &dyn std::any::Any = stream.as_ref().get_ref();
    if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
        return tcp
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_default();
    }
    if let Some(wrapped) = any.downcast_ref::<crate::common::net::LocalAddrStream>() {
        return wrapped
            .local_addr
            .map(|addr| addr.to_string())
            .unwrap_or_default();
    }
    String::new()
}

/// Go `%v` formatting of a byte slice: `[26 11 9 0 ...]`.
fn go_byte_slice(bytes: &[u8]) -> String {
    let parts: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    format!("[{}]", parts.join(" "))
}

struct CapturingStream {
    inner: BoxStream,
    state: SharedRealityDial,
    done: bool,
}

impl tokio::io::AsyncRead for CapturingStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if !self.done
            && let std::task::Poll::Ready(Ok(())) = result
        {
            let done = self.state.lock().is_ok_and(|mut state| {
                state.capture.feed_received(&buf.filled()[before..]);
                state.capture.is_done()
            });
            self.done = done;
        }
        result
    }
}

impl tokio::io::AsyncWrite for CapturingStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if !self.done
            && let std::task::Poll::Ready(Ok(n)) = result
        {
            let done = self.state.lock().is_ok_and(|mut state| {
                state.capture.feed_sent(&buf[..n]);
                state.capture.is_done()
            });
            self.done = done;
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl TlsClient {
    pub(crate) fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.connector.config().alpn_protocols
    }
    /// Go WebsocketHandshakeContext: the websocket/httpupgrade
    /// dialers rewrite the profile ALPN to http/1.1 unless the
    /// configured ALPN is exactly h2+http/1.1.
    pub(crate) fn set_websocket_alpn(&mut self) {
        // Go WebsocketHandshakeContext: with ECH the outer ALPN
        // stays the profile's (h2,http/1.1) and http/1.1 is the
        // inner ALPN.
        if self.ech.is_some() {
            return;
        }
        let Some(mut profile) = super::fingerprint::profile_for(
            &self.fingerprint.trim().to_ascii_lowercase(),
            &self.config_alpn,
        ) else {
            return;
        };
        super::fingerprint::apply_websocket_alpn(&mut profile, &self.config_alpn);
        let mut config = self.connector.config().as_ref().clone();
        config.utls_hello = Some(Arc::new(profile.hello));
        self.connector = TlsConnector::from(Arc::new(config));
        self.websocket_alpn = true;
    }
    /// Go `hellorandomized*` IDs carry no seed, so uTLS
    /// generates a fresh randomized spec on every connection
    /// (unlike the `randomized`/`randomizednoalpn` presets,
    /// whose seed Xray fixes once at init). Regenerate the
    /// profile per dial, reapplying the websocket ALPN
    /// rewrite and the REALITY TLS 1.3 requirement.
    fn randomized_per_dial(&self) -> Option<Self> {
        let name = self.fingerprint.trim().to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "hellorandomized" | "hellorandomizedalpn" | "hellorandomizednoalpn"
        ) {
            return None;
        }
        let mut profile = super::fingerprint::profile_for(&name, &self.config_alpn)?;
        if self.websocket_alpn {
            super::fingerprint::apply_websocket_alpn(&mut profile, &self.config_alpn);
        }
        let mut config = self.connector.config().as_ref().clone();
        config.utls_hello = Some(Arc::new(profile.hello));
        let mut connect_error = self.connect_error.clone();
        if self.reality.is_some() {
            connect_error = if profile.tls13 {
                None
            } else {
                let (client, version) =
                    super::fingerprint::client_version(&name).unwrap_or(("Randomized", "0"));
                Some(format!(
                    "Current fingerprint {client} {version} does not support TLS 1.3, REALITY handshake cannot establish."
                ))
            };
        }
        Some(Self {
            connector: TlsConnector::from(Arc::new(config)),
            session_verifier: self.session_verifier.clone(),
            insecure: self.insecure,
            reality: self.reality.clone(),
            connect_error,
            // Blanked so the ECH recursion does not regenerate
            // a second spec for the same dial.
            fingerprint: String::new(),
            config_alpn: self.config_alpn.clone(),
            ech: self.ech.clone(),
            session_resumption: self.session_resumption,
            curve_preferences: self.curve_preferences.clone(),
            websocket_alpn: self.websocket_alpn,
        })
    }
    /// Apply `enableSessionResumption` from tlsSettings, exactly
    /// like Go: `GetTLSConfig` always installs the process-wide
    /// session cache but sets `SessionTicketsDisabled:
    /// !EnableSessionResumption`, and `copyConfig` drops the
    /// cache for uTLS clients. So on TCP only the native
    /// `unsafe` fingerprint with the setting on offers
    /// session_ticket + psk_key_exchange_modes and resumes
    /// (PSK last, inside the inner hello under ECH); every
    /// other fingerprint, `hellogolang` included, never sends
    /// a PSK. Call before `with_ech` so the ECH native profile
    /// shaping can drop the outer session_ticket extension.
    pub(crate) fn with_session_resumption(mut self, enabled: bool) -> Self {
        self.session_resumption = enabled;
        if !enabled || !self.fingerprint.trim().eq_ignore_ascii_case("unsafe") {
            return self;
        }
        let mut config = self.connector.config().as_ref().clone();
        config.resumption = global_session_cache();
        if let Some(profile) = &config.utls_hello {
            use rustls::client::UtlsExtension;
            let mut profile = (**profile).clone();
            let exts = &mut profile.extensions;
            if !exts
                .iter()
                .any(|ext| matches!(ext, UtlsExtension::SessionTicket))
            {
                // Go native marshal order: session_ticket right
                // after ec_point_formats.
                let at = exts
                    .iter()
                    .position(|ext| matches!(ext, UtlsExtension::Raw(0x000b, _)))
                    .map(|index| index + 1)
                    .unwrap_or(1)
                    .min(exts.len());
                exts.insert(at, UtlsExtension::SessionTicket);
            }
            let tls13 = exts.iter().any(|ext| {
                matches!(ext, UtlsExtension::Versions(versions) if versions.contains(&0x0304))
            });
            if tls13
                && !exts
                    .iter()
                    .any(|ext| matches!(ext, UtlsExtension::Raw(0x002d, _)))
            {
                // Go native marshal order: psk_key_exchange_modes
                // after key_share (the PSK offer itself stays
                // last, appended by the vendored rustls).
                exts.push(UtlsExtension::Raw(0x002d, vec![1, 1]));
            }
            profile.ech_inner_psk_modes = true;
            config.utls_hello = Some(Arc::new(profile));
        }
        self.connector = TlsConnector::from(Arc::new(config));
        self
    }
    /// Apply `curvePreferences` from tlsSettings, exactly
    /// like Go: `GetTLSConfig` parses the names (unsupported
    /// ones logged and dropped) for every client, but
    /// `copyConfig` does not copy CurvePreferences into the
    /// uTLS config, so on TCP only the native `unsafe`
    /// fingerprint is shaped by it — supported_groups in Go
    /// internal preference order, one key share for the first
    /// group plus the standalone ECDH component share of a
    /// hybrid when that component is also configured (Go
    /// clientKeyShares). Call before `with_ech` so the ECH
    /// native shaping keeps the groups.
    pub(crate) fn with_curve_preferences(mut self, names: &[String]) -> Self {
        if names.is_empty() {
            return self;
        }
        let preferences = parse_curve_preferences(names);
        self.curve_preferences = preferences.clone();
        if preferences.is_empty() || !self.fingerprint.trim().eq_ignore_ascii_case("unsafe") {
            return self;
        }
        let mut config = self.connector.config().as_ref().clone();
        config.set_kx_groups(curve_kx_groups(&preferences));
        if let Some(profile) = &config.utls_hello {
            use rustls::client::UtlsExtension;
            let mut profile = (**profile).clone();
            let tls13 = profile.extensions.iter().any(|ext| {
                matches!(ext, UtlsExtension::Versions(versions) if versions.contains(&0x0304))
            });
            // Go filters TLS 1.3-only groups out of a TLS 1.2
            // hello's supported_groups.
            let groups: Vec<u16> = preferences
                .iter()
                .copied()
                .filter(|id| tls13 || !matches!(id, 0x11eb..=0x11ed))
                .collect();
            for ext in &mut profile.extensions {
                match ext {
                    UtlsExtension::Groups(offered) => *offered = groups.clone(),
                    UtlsExtension::KeyShares(shares) if tls13 => {
                        let first = preferences[0];
                        let mut wanted = vec![first];
                        let component = match first {
                            0x11ec => Some(0x001d),
                            0x11eb => Some(0x0017),
                            0x11ed => Some(0x0018),
                            _ => None,
                        };
                        if let Some(component) = component.filter(|c| preferences.contains(c)) {
                            wanted.push(component);
                        }
                        *shares = wanted;
                    }
                    _ => {}
                }
            }
            config.utls_hello = Some(Arc::new(profile));
        }
        self.connector = TlsConnector::from(Arc::new(config));
        self
    }
    /// Enable real ECH from tlsSettings. `server_keys` is the
    /// decoded `echServerKeys` of the same settings: Go ApplyECH
    /// returns before the client half when the server keys fail
    /// to parse, so ECH stays off (and the error is logged).
    /// `min_version`/`max_version` are the raw tlsSettings
    /// bounds for the native (`unsafe`) client error texts.
    pub(crate) fn with_ech(
        mut self,
        settings: super::ech::EchSettings,
        server_keys: &[u8],
        min_version: &str,
        max_version: &str,
    ) -> Self {
        if !server_keys.is_empty()
            && let Err(err) = super::ech::convert_to_ech_keys(server_keys)
        {
            crate::common::errors::log_error_fmt(format_args!(
                "transport/internet/tls: Failed to unmarshal ECHKeySetList: {err}"
            ));
            return self;
        }
        let name = self.fingerprint.trim().to_ascii_lowercase();
        if name == "unsafe" {
            // Go makeClientHello ECH version-bound errors (the
            // native client keeps the bounds; copyConfig drops
            // them for uTLS fingerprints).
            if matches!(min_version, "1.0" | "1.1" | "1.2") {
                self.connect_error = Some(
                    "tls: MinVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated"
                        .to_string(),
                );
            } else if matches!(max_version, "1.0" | "1.1" | "1.2") {
                self.connect_error = Some(
                    "tls: MaxVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated"
                        .to_string(),
                );
            }
        }
        if matches!(name.as_str(), "unsafe" | "hellogolang") {
            // Native Go hello shape under ECH (TLS 1.3 ciphers,
            // ECH slot after SCT, no TLS 1.2 extensions). Shape
            // the current profile so session-resumption
            // extensions inserted by with_session_resumption
            // survive (apply_ech_native drops the outer
            // session_ticket, keeps psk_key_exchange_modes).
            let mut config = self.connector.config().as_ref().clone();
            if let Some(current) = &config.utls_hello {
                let mut profile = super::fingerprint::FingerprintProfile {
                    hello: (**current).clone(),
                    tls13: true,
                    cert_compression: Vec::new(),
                };
                super::fingerprint::apply_ech_native(&mut profile);
                config.utls_hello = Some(Arc::new(profile.hello));
                self.connector = TlsConnector::from(Arc::new(config));
            }
        }
        self.ech = Some(settings);
        self
    }

    /// The rustls client config, for transports that dial TLS
    /// themselves (QUIC/HTTP3, MASQUE WARP client certificates).
    pub(crate) fn rustls_config(&self) -> Arc<ClientConfig> {
        self.connector.config().clone()
    }
    /// Per-dial client config for transports that dial TLS
    /// themselves (QUIC hysteria/masque/xhttp-H3, masque H2) and
    /// for the TCP ECH connect path. Go applies ECH in
    /// `GetTLSConfig`, so every such transport carries it;
    /// resolve `echConfigList` per dial exactly like the TCP
    /// connect path. The uTLS fingerprint profile does not
    /// apply to QUIC (Go dials QUIC with the native hello),
    /// which the rustls QUIC path already enforces; likewise
    /// QUIC resumption follows `enableSessionResumption` alone
    /// (native config, global cache), while TCP/ECH resumption
    /// stays `unsafe`-only like Go `copyConfig`. Under Go
    /// ChromeParrot (hysteria/xhttp QUIC default) the parrot
    /// hello replaces the native one: curvePreferences is
    /// ignored and no session cache is carried, so neither
    /// resumption nor curve shaping reaches the wire
    /// (increment 234 wire probe against the Go binary).
    pub(crate) async fn dial_client_config(
        &self,
        server_name: &str,
        quic: bool,
        chrome_parrot: bool,
    ) -> Result<ClientConfig> {
        let mut config = self.connector.config().as_ref().clone();
        if let Some(settings) = &self.ech {
            if let Some(error) = &self.connect_error {
                return Err(Error::Protocol(error.clone()));
            }
            let config_list =
                super::ech::resolve_ech_config_list(settings, server_name.trim()).await;
            let ech_config = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(config_list),
                super::ech::HPKE_SUITES,
            )
            .map_err(|err| {
                let text = match err {
                    rustls::Error::InvalidEncryptedClientHello(
                        rustls::EncryptedClientHelloError::NoCompatibleConfig,
                    ) => "tls: EncryptedClientHelloConfigList contains no valid configs",
                    _ => "tls: malformed ECHConfigList",
                };
                Error::Protocol(text.to_string())
            })?;
            config.ech_mode = Some(rustls::client::EchMode::Enable(ech_config));
        }
        if quic && chrome_parrot {
            // Go ChromeParrot (increment 235): the fingerprint
            // config is ignored, resumption/curvePreferences are
            // dropped (234), and the hello is the apernet
            // quic-go Chrome QUIC spec with ALPN h3 (callers set
            // alpn_protocols to h3 after this returns).
            let profile = super::fingerprint::chrome_quic_profile(vec![b"h3".to_vec()]);
            apply_profile(&mut config, &profile, "");
        }
        if quic && !chrome_parrot && self.session_resumption {
            config.resumption = global_session_cache();
        }
        if quic && !chrome_parrot && !self.curve_preferences.is_empty() {
            // Native QUIC (masque, or disableChromeParrot):
            // curvePreferences applies whatever the fingerprint.
            config.set_kx_groups(curve_kx_groups(&self.curve_preferences));
        }
        Ok(config)
    }
    /// Go `tls.Config.AllowInsecure` after policy resolution: the
    /// peer certificate is not verified at all.
    pub(crate) fn allow_insecure(&self) -> bool {
        self.insecure
    }
    pub fn new(server_name: &str, allow_insecure: bool, alpn: Vec<Vec<u8>>) -> Result<Self> {
        Self::new_with_fingerprint(server_name, allow_insecure, alpn, "")
    }
    pub fn new_with_fingerprint(
        _server_name: &str,
        allow_insecure: bool,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
    ) -> Result<Self> {
        Self::new_with_fingerprint_and_roots(allow_insecure, alpn, fingerprint, &[])
    }
    pub fn new_with_fingerprint_and_roots(
        allow_insecure: bool,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
        roots: &[Vec<u8>],
    ) -> Result<Self> {
        Self::new_with_fingerprint_and_roots_and_system_roots(
            allow_insecure,
            alpn,
            fingerprint,
            roots,
            true,
        )
    }
    pub fn new_with_fingerprint_and_roots_and_system_roots(
        allow_insecure: bool,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
        roots: &[Vec<u8>],
        use_system_roots: bool,
    ) -> Result<Self> {
        Self::with_versions(
            PeerPolicy::new(allow_insecure, vec![], vec![])?,
            alpn,
            fingerprint,
            roots,
            TrustRoots::configured(!use_system_roots, false),
            rustls::DEFAULT_VERSIONS,
        )
    }
    /// Go REALITY dest probing client: uTLS hello with the
    /// system root pool (crypto/x509 defaults), unlike the
    /// bundled-roots outbound client.
    pub(crate) fn reality_dest_probe(
        allow_insecure: bool,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
    ) -> Result<Self> {
        Self::with_versions(
            PeerPolicy::new(allow_insecure, vec![], vec![])?,
            alpn,
            fingerprint,
            &[],
            TrustRoots::System,
            rustls::DEFAULT_VERSIONS,
        )
    }
    pub(crate) fn with_versions(
        mut policy: PeerPolicy,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
        roots: &[Vec<u8>],
        trust: TrustRoots,
        versions: Versions,
    ) -> Result<Self> {
        let mut root_store = trust.store()?;
        for pem in roots {
            let certificates = if pem.starts_with(b"-----BEGIN ") {
                use rustls::pki_types::pem::PemObject;
                CertificateDer::pem_slice_iter(pem)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| Error::Config(format!("Invalid TLS trust PEM: {e}")))?
            } else {
                vec![CertificateDer::from(pem.clone())]
            };
            if certificates.is_empty() {
                return Err(Error::Config("Empty TLS trust PEM".into()));
            }
            for certificate in certificates {
                Arc::make_mut(&mut root_store)
                    .add(certificate)
                    .map_err(|e| Error::Config(format!("Invalid TLS trust certificate: {e}")))?;
            }
        }
        let mut provider = rustls::crypto::ring::default_provider();
        apply_profile_kx_groups(&mut provider);
        // OneRing (internal `onering:BUG` fingerprint from the
        // serverName marker): certificate verification is off
        // and ALPN is forced, whatever the caller configured;
        // pins/name constraints are rejected at config build.
        // See super::onering.
        let one_ring = super::onering::one_ring_bug_domain(&fingerprint.to_ascii_lowercase())
            .map(str::to_owned);
        if one_ring.is_some() {
            policy = PeerPolicy::Insecure;
        }
        let config_alpn = if one_ring.is_some() {
            if alpn == [b"h2".to_vec()] {
                vec![b"h2".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            }
        } else if alpn.is_empty() {
            // Go GetTLSConfig default NextProtos.
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            alpn
        };
        let mut profile =
            super::fingerprint::profile_for(&fingerprint.trim().to_ascii_lowercase(), &config_alpn);
        // Only the native `unsafe` client keeps version bounds
        // (copyConfig drops them for uTLS); shape its hello to
        // the bound like Go's makeClientHello.
        if fingerprint.eq_ignore_ascii_case("unsafe")
            && versions.len() == 1
            && let Some(profile) = &mut profile
        {
            use rustls::client::UtlsExtension;
            if versions[0].version == rustls::ProtocolVersion::TLSv1_2 {
                profile
                    .hello
                    .ciphers
                    .retain(|c| !(0x1301..=0x1303).contains(c));
                profile.hello.extensions.retain(|ext| {
                    !matches!(
                        ext,
                        UtlsExtension::Versions(_) | UtlsExtension::KeyShares(_)
                    ) && !matches!(ext, UtlsExtension::Raw(0x002d, _))
                });
                profile.tls13 = false;
            } else {
                profile
                    .hello
                    .ciphers
                    .retain(|c| (0x1301..=0x1303).contains(c));
                for ext in &mut profile.hello.extensions {
                    if let UtlsExtension::Versions(offered) = ext {
                        *offered = vec![0x0304];
                    }
                }
            }
        }
        // A TLS 1.2-only fingerprint cannot negotiate TLS 1.3
        // even though copyConfig drops the version bounds.
        // `hellorandomized*` specs regenerate per dial (the
        // TLS 1.3 coin flips each time), so their construction
        // profile must not pin the version set; the per-dial
        // hello itself carries no supported_versions/key_share
        // when the coin lands on TLS 1.2.
        static ONLY_12: Versions = &[&rustls::version::TLS12];
        let randomized = matches!(
            fingerprint.trim().to_ascii_lowercase().as_str(),
            "hellorandomized" | "hellorandomizedalpn" | "hellorandomizednoalpn"
        );
        let versions = match &profile {
            Some(profile) if !profile.tls13 && !randomized => ONLY_12,
            _ => versions,
        };
        let algorithms = provider.signature_verification_algorithms;
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .map_err(|e| Error::Protocol(format!("TLS config protocol version error: {}", e)))?;
        let mut session_verifier = None;
        let insecure = matches!(policy, PeerPolicy::Insecure);
        let mut config = match policy {
            PeerPolicy::Insecure => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification {
                    algorithms,
                })),
            PeerPolicy::Constrained { pins, names } => {
                let verifier = Arc::new(PeerVerifier {
                    roots: root_store,
                    algorithms,
                    pins,
                    names: (!names.is_empty()).then_some(names),
                });
                let default = if verifier
                    .names
                    .iter()
                    .flatten()
                    .any(|s| s.eq_ignore_ascii_case("fromMitm"))
                {
                    session_verifier = Some(verifier.clone());
                    Arc::new(verifier.for_session(""))
                } else {
                    verifier
                };
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(default)
            }
            PeerPolicy::Standard => builder.with_root_certificates(root_store),
        }
        .with_no_client_auth();
        // Go SessionTicketsDisabled defaults on; only
        // with_session_resumption(true) on the native `unsafe`
        // client re-enables it (pinned/verify-by-name clients
        // resume too in Go, proven against the Go binary).
        config.resumption = rustls::client::Resumption::disabled();
        if let Some(profile) = &profile {
            apply_profile(&mut config, profile, fingerprint);
        }
        config.alpn_protocols = config_alpn.clone();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            session_verifier,
            insecure,
            reality: None,
            connect_error: fingerprint_connect_error(fingerprint),
            fingerprint: fingerprint.to_string(),
            config_alpn,
            ech: None,
            session_resumption: false,
            curve_preferences: Vec::new(),
            websocket_alpn: false,
        })
    }
    /// REALITY client: TLS 1.3, kx restricted to a recording
    /// X25519 group and the session_id sealed by the
    /// vendored-rustls hook before the ClientHello is emitted,
    /// matching Go reality.UClient. The temp certificate is
    /// verified mid-handshake by a per-dial verifier scoped in
    /// `connect_with_alpn` (HMAC, plus ML-DSA-65 when
    /// `mldsa65Verify` is set, else x509 fallthrough).
    pub fn reality(
        reality: std::sync::Arc<crate::transport::internet::reality::RealityClient>,
        alpn: Vec<Vec<u8>>,
        fingerprint: &str,
    ) -> Result<Self> {
        use crate::transport::internet::reality::{ephemeral_keys, x25519_key_share};
        let keys = ephemeral_keys();
        let mut provider = rustls::crypto::ring::default_provider();
        apply_profile_kx_groups(&mut provider);
        let config_alpn = if alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            alpn
        };
        let name = fingerprint.trim().to_ascii_lowercase();
        // Go reality.UClient: a nil fingerprint (unsafe,
        // hellogolang, unknown) fails to get a fingerprint; a
        // fingerprint without TLS 1.3 key shares cannot
        // establish the REALITY handshake.
        let profile = super::fingerprint::profile_for(&name, &config_alpn);
        let mut connect_error = fingerprint_connect_error(fingerprint);
        if super::onering::one_ring_bug_domain(&name).is_some() {
            // OneRing is a plain TCP TLS shape; it conflicts
            // with REALITY (baseline config contract).
            connect_error = Some("OneRing cannot be combined with REALITY".to_string());
        } else if matches!(name.as_str(), "unsafe" | "hellogolang") || profile.is_none() {
            connect_error = Some("REALITY: failed to get fingerprint".to_string());
        } else if let Some(profile) = &profile
            && !profile.tls13
        {
            let (client, version) =
                super::fingerprint::client_version(&name).unwrap_or(("Randomized", "0"));
            connect_error = Some(format!(
                "Current fingerprint {client} {version} does not support TLS 1.3, REALITY handshake cannot establish."
            ));
        }
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .map_err(|e| Error::Protocol(format!("REALITY TLS config error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        if let Some(profile) = &profile {
            apply_profile(&mut config, profile, fingerprint);
        }
        config.alpn_protocols = config_alpn.clone();
        if let Some(key_log) = master_key_log(reality.master_key_log.as_deref()) {
            config.key_log = key_log;
        }
        let hook_keys = keys;
        let hook_reality = reality.clone();
        config.reality_session_id_hook = Some(rustls::client::RealitySessionIdHook(Arc::new(
            move |random: &[u8; 32], aad: &[u8]| {
                let public = x25519_key_share(aad)?;
                let private = hook_keys.lock().ok()?.remove(&public)?;
                hook_reality
                    .seal_for_hello(&private, random, aad)
                    .map(|(sealed, _, _)| sealed)
            },
        )));
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            session_verifier: None,
            insecure: true,
            reality: Some(reality),
            connect_error,
            fingerprint: fingerprint.to_string(),
            config_alpn,
            ech: None,
            session_resumption: false,
            curve_preferences: Vec::new(),
            websocket_alpn: false,
        })
    }
    pub(crate) async fn connect_raw(
        &self,
        domain: &str,
        stream: BoxStream,
        session: &crate::common::protocol::SessionContext,
    ) -> Result<BoxStream> {
        let host = session.mitm_server_name.as_deref().unwrap_or_default();
        let domain = if domain.eq_ignore_ascii_case("fromMitm") {
            host
        } else {
            domain
        };
        let dynamic_alpn =
            matches!(self.alpn_protocols(), [p] if p.eq_ignore_ascii_case(b"fromMitm"));
        if !dynamic_alpn && self.session_verifier.is_none() {
            return self.connect(domain, stream).await;
        }
        let mut config = self.connector.config().as_ref().clone();
        // A ticket for a different session must never bypass the current
        // verification names. Go disables resumption by default.
        config.resumption = rustls::client::Resumption::disabled();
        if let Some(verifier) = &self.session_verifier {
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(verifier.for_session(host)));
        }
        if dynamic_alpn {
            config.alpn_protocols = if session.mitm_alpn_11 {
                vec![b"http/1.1".to_vec()]
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
        }
        let scoped = Self {
            connector: TlsConnector::from(Arc::new(config)),
            session_verifier: None,
            insecure: self.insecure,
            reality: self.reality.clone(),
            connect_error: self.connect_error.clone(),
            fingerprint: self.fingerprint.clone(),
            config_alpn: self.config_alpn.clone(),
            ech: self.ech.clone(),
            session_resumption: self.session_resumption,
            curve_preferences: self.curve_preferences.clone(),
            websocket_alpn: self.websocket_alpn,
        };
        let (stream, alpn) = scoped.connect_with_alpn(domain, stream).await?;
        if dynamic_alpn && !session.mitm_alpn_11 && alpn.as_deref() != Some(b"h2") {
            return Err(Error::Protocol(
                "expected h2 for fromMitm TLS session".into(),
            ));
        }
        Ok(stream)
    }
    pub async fn connect(&self, domain: &str, stream: BoxStream) -> Result<BoxStream> {
        Ok(self.connect_with_alpn(domain, stream).await?.0)
    }
    pub(crate) fn handshake(
        &self,
        domain: &str,
        stream: BoxStream,
    ) -> Result<tokio_rustls::client::FallibleConnect<BoxStream>> {
        if let Some(error) = &self.connect_error {
            return Err(Error::Protocol(error.clone()));
        }
        let clean = domain.trim();
        let name = ServerName::try_from(clean.to_string())
            .map_err(|e| Error::Protocol(format!("Invalid TLS server name '{clean}': {e}")))?;
        Ok(self.connector.connect(name, stream).into_fallible())
    }
    pub async fn connect_with_alpn(
        &self,
        domain: &str,
        stream: BoxStream,
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        if let Some(scoped) = self.randomized_per_dial() {
            return Box::pin(scoped.connect_with_alpn(domain, stream)).await;
        }
        // Real ECH: resolve the config list per dial (Go
        // GetTLSConfig + ApplyECH, with the DNS cache), then
        // scope a connector carrying the ECH mode. Invalid
        // configs fail the dial before any hello is sent, with
        // Go's error texts.
        if self.ech.is_some() {
            // PSK resumption under ECH only for the native
            // `unsafe` client with enableSessionResumption
            // (Go stdlib puts the PSK offer in the inner
            // hello); uTLS fingerprints never resume because
            // copyConfig drops the session cache.
            let config = self.dial_client_config(domain, false, false).await?;
            let scoped = Self {
                connector: TlsConnector::from(Arc::new(config)),
                session_verifier: self.session_verifier.clone(),
                insecure: self.insecure,
                reality: None,
                connect_error: None,
                fingerprint: self.fingerprint.clone(),
                config_alpn: self.config_alpn.clone(),
                ech: None,
                session_resumption: self.session_resumption,
                curve_preferences: self.curve_preferences.clone(),
                websocket_alpn: self.websocket_alpn,
            };
            return Box::pin(scoped.connect_with_alpn(domain, stream))
                .await
                .map_err(|err| {
                    // Go ECH rejection error text.
                    let text = err.to_string();
                    if text.contains("ECH") && text.contains("rejected") {
                        Error::Protocol(format!(
                            "TLS handshake failed with '{}': tls: server rejected ECH",
                            domain.trim()
                        ))
                    } else {
                        err
                    }
                });
        }
        // REALITY: scope a per-dial config whose verifier runs
        // Go VerifyPeerCertificate mid-handshake (temp cert
        // HMAC + ML-DSA-65, else x509 fallthrough aborting
        // before Finished; a real cert completes and is
        // spider-crawled then refused) and whose session-id
        // hook prints the Go `show` lines with the real
        // localAddr. The CertificateVerify signature is
        // verified for real, like Go under InsecureSkipVerify.
        let reality_state = self.reality.as_ref().map(|_| {
            Arc::new(std::sync::Mutex::new(RealityDialState {
                local_addr: stream_local_addr(&stream),
                ..Default::default()
            }))
        });
        let scoped;
        let client = match (&self.reality, &reality_state) {
            (Some(reality), Some(state)) => {
                use crate::transport::internet::reality::{ephemeral_keys, x25519_key_share};
                let mut config = self.connector.config().as_ref().clone();
                config
                    .dangerous()
                    .set_certificate_verifier(Arc::new(RealityVerifier {
                        reality: reality.clone(),
                        state: state.clone(),
                        algorithms: rustls::crypto::ring::default_provider()
                            .signature_verification_algorithms,
                        fallback_server_name: domain.trim().to_string(),
                    }));
                let hook_keys = ephemeral_keys();
                let hook_reality = reality.clone();
                let hook_state = state.clone();
                config.reality_session_id_hook = Some(rustls::client::RealitySessionIdHook(
                    Arc::new(move |random: &[u8; 32], aad: &[u8]| {
                        let public = x25519_key_share(aad)?;
                        let private = hook_keys.lock().ok()?.remove(&public)?;
                        let (sealed, session_plain, auth_head) =
                            hook_reality.seal_for_hello(&private, random, aad)?;
                        if hook_reality.show {
                            let local_addr = hook_state
                                .lock()
                                .map(|state| state.local_addr.clone())
                                .unwrap_or_default();
                            println!(
                                "REALITY localAddr: {local_addr}\thello.SessionId[:16]: {}",
                                go_byte_slice(&session_plain)
                            );
                            println!(
                                "REALITY localAddr: {local_addr}\tuConn.AuthKey[:16]: {}\tAEAD: *gcm.GCM",
                                go_byte_slice(&auth_head)
                            );
                        }
                        Some(sealed)
                    }),
                ));
                scoped = Self {
                    connector: TlsConnector::from(Arc::new(config)),
                    session_verifier: None,
                    insecure: self.insecure,
                    reality: None,
                    connect_error: self.connect_error.clone(),
                    fingerprint: self.fingerprint.clone(),
                    config_alpn: self.config_alpn.clone(),
                    ech: None,
                    session_resumption: false,
                    curve_preferences: Vec::new(),
                    websocket_alpn: self.websocket_alpn,
                };
                &scoped
            }
            _ => self,
        };
        let stream: BoxStream = match &reality_state {
            Some(state) => Box::pin(CapturingStream {
                inner: stream,
                state: state.clone(),
                done: false,
            }),
            None => stream,
        };
        let stream = match client.handshake(domain, stream)?.await {
            Ok(stream) => stream,
            Err((e, _)) => {
                // Go returns the x509 error from
                // VerifyPeerCertificate verbatim.
                if let Some(reason) = reality_state
                    .as_ref()
                    .and_then(|state| state.lock().ok())
                    .and_then(|state| state.x509_error.clone())
                {
                    return Err(Error::Protocol(format!("x509: {reason}")));
                }
                return Err(Error::Protocol(format!(
                    "TLS handshake failed with '{}': {e}",
                    domain.trim()
                )));
            }
        };
        if let (Some(reality), Some(state)) = (&self.reality, &reality_state) {
            let (verified, real_cert, local_addr) = state
                .lock()
                .map(|state| (state.verified, state.real_cert, state.local_addr.clone()))
                .unwrap_or_default();
            if reality.show {
                println!("REALITY localAddr: {local_addr}\tuConn.Verified: {verified}");
            }
            if !verified {
                if real_cert {
                    // Real, x509-valid certificate: MITM or
                    // redirection. Spider-crawl over this
                    // connection, sleep SpiderY[8..9], refuse.
                    crate::common::errors::log_error(
                        "REALITY: received real certificate (potential MITM or redirection)",
                    );
                    reality.spawn_spider(Box::pin(stream), local_addr);
                    let wait = crate::transport::internet::reality::rand_between(
                        reality.spider_y[8],
                        reality.spider_y[9],
                    )
                    .max(0) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                    return Err(Error::Protocol(
                        "REALITY: processed invalid connection".into(),
                    ));
                }
                // The verifier neither verified the temp cert
                // nor accepted a real one, yet the handshake
                // completed (no certificate presented): refuse
                // like Go's unverified path without a crawl.
                return Err(Error::Protocol(
                    "REALITY: processed invalid connection".into(),
                ));
            }
        }
        let alpn = stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|value| value.to_vec());
        Ok((Box::pin(stream), alpn))
    }
}

/// Go `x509.Certificate.Verify` with system roots and
/// `DNSName = ServerName`, for the REALITY real-certificate
/// fallthrough.
fn verify_real_certificate(
    certs: &[CertificateDer<'static>],
    server_name: &str,
) -> std::result::Result<(), String> {
    use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
    use rustls::server::ParsedCertificate;
    let Some((leaf, intermediates)) = certs.split_first() else {
        return Err("no certificates presented".into());
    };
    let roots = TrustRoots::System
        .store()
        .map_err(|error| error.to_string())?;
    let parsed = ParsedCertificate::try_from(leaf).map_err(|error| error.to_string())?;
    // Go x509.Verify checks the hostname before building chains,
    // so a name mismatch on an untrusted cert reports the
    // HostnameError, not the unknown authority.
    let name = ServerName::try_from(server_name.to_string()).map_err(|error| error.to_string())?;
    verify_server_name(&parsed, &name)
        .map_err(|_| go_hostname_error(leaf.as_ref(), server_name))?;
    let provider = rustls::crypto::ring::default_provider();
    verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        intermediates,
        UnixTime::now(),
        provider.signature_verification_algorithms.all,
    )
    .map_err(|error| match error {
        RustlsError::InvalidCertificate(rustls::CertificateError::Expired) => {
            "certificate has expired or is not yet valid".to_string()
        }
        RustlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => {
            "certificate signed by unknown authority".to_string()
        }
        other => {
            let text = other.to_string();
            if text.contains("UnknownIssuer") || text.contains("CaUsedAsEndEntity") {
                "certificate signed by unknown authority".to_string()
            } else {
                text
            }
        }
    })?;
    Ok(())
}

/// Go `x509.HostnameError.Error()` without the `x509: ` prefix
/// (the caller adds it), for the REALITY fallthrough error.
fn go_hostname_error(leaf_der: &[u8], host: &str) -> String {
    use super::x509::{Certificate, GeneralName};
    let mut dns_names: Vec<String> = Vec::new();
    let mut ip_names: Vec<String> = Vec::new();
    let mut common_name = String::new();
    let mut has_san = false;
    if let Ok(cert) = Certificate::parse(leaf_der) {
        common_name = cert.common_name.clone().unwrap_or_default();
        if let Ok(Some(general_names)) = cert.subject_alt_names() {
            has_san = true;
            for name in &general_names {
                match name {
                    GeneralName::Dns(dns) => dns_names.push((*dns).to_string()),
                    GeneralName::Ip(bytes) => {
                        let ip = match bytes.len() {
                            4 => std::net::IpAddr::from(<[u8; 4]>::try_from(*bytes).unwrap()),
                            16 => std::net::IpAddr::from(<[u8; 16]>::try_from(*bytes).unwrap()),
                            _ => continue,
                        };
                        ip_names.push(ip.to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    if !has_san && common_name.eq_ignore_ascii_case(host) {
        return "certificate relies on legacy Common Name field, use SANs instead".into();
    }
    const MAX_NAMES: usize = 100;
    if host.parse::<std::net::IpAddr>().is_ok() {
        if ip_names.is_empty() {
            return format!(
                "cannot validate certificate for {host} because it doesn't contain any IP SANs"
            );
        }
        if ip_names.len() >= MAX_NAMES {
            return format!(
                "certificate is valid for {} IP SANs, but none matched {host}",
                ip_names.len()
            );
        }
        return format!(
            "certificate is valid for {}, not {host}",
            ip_names.join(", ")
        );
    }
    if dns_names.len() >= MAX_NAMES {
        return format!(
            "certificate is valid for {} names, but none matched {host}",
            dns_names.len()
        );
    }
    if dns_names.is_empty() {
        return format!("certificate is not valid for any names, but wanted to match {host}");
    }
    format!(
        "certificate is valid for {}, not {host}",
        dns_names.join(", ")
    )
}

/// Ticketer that never produces tickets (Go
/// SessionTicketsDisabled): TLS 1.2 session tickets are neither
/// issued nor accepted.
#[derive(Debug)]
struct NeverProducesTickets;

impl rustls::server::ProducesTickets for NeverProducesTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

pub struct TlsServer {
    acceptor: TlsAcceptor,
}

impl TlsServer {
    pub fn new(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<Self> {
        let certs = vec![CertificateDer::from(cert_der)];
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(key_der),
        );
        Self::from_der_with_alpn(certs, key, Vec::new())
    }
    pub fn from_der_with_alpn(
        certs: Vec<CertificateDer<'static>>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self> {
        Self::from_der_with_versions(certs, key, alpn, rustls::DEFAULT_VERSIONS)
    }
    /// REALITY temp-certificate server: Ed25519 cert whose
    /// signature is the REALITY HMAC; forces the Ed25519
    /// CertificateVerify scheme like Go's REALITY server.
    pub fn reality(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        alpn: Vec<Vec<u8>>,
        master_key_log_path: Option<&str>,
        cert_hook: Option<Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Option<Vec<u8>> + Send + Sync>>,
        flight_record_lens: Option<[usize; 7]>,
    ) -> Result<Self> {
        Self::reality_with_provider(
            rustls::crypto::ring::default_provider(),
            cert_der,
            key_der,
            alpn,
            master_key_log_path,
            cert_hook,
            flight_record_lens,
        )
    }
    pub(crate) fn reality_with_provider(
        provider: rustls::crypto::CryptoProvider,
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        alpn: Vec<Vec<u8>>,
        master_key_log_path: Option<&str>,
        cert_hook: Option<Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Option<Vec<u8>> + Send + Sync>>,
        flight_record_lens: Option<[usize; 7]>,
    ) -> Result<Self> {
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::Protocol(format!("REALITY TLS server error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    key_der,
                )),
            )
            .map_err(|e| Error::Protocol(format!("REALITY TLS server cert error: {e}")))?;
        config.alpn_protocols = alpn;
        config.reality_force_ed25519 = true;
        // Go REALITY MaxUselessRecords default (maxUselessRecords).
        config.reality_max_useless_records = 32;
        config.reality_cert_hook = cert_hook.map(rustls::server::RealityCertHook);
        // Go REALITY flight mimicry: pad/coalesce the server
        // flight to the dest flight record lengths.
        config.reality_flight_record_lens = flight_record_lens;
        if let Some(key_log) = master_key_log(master_key_log_path) {
            config.key_log = key_log;
        }
        config.send_tls13_tickets = 0;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }
    /// Test fake server: present `cert_der` while signing with
    /// a mismatched `key_der`, bypassing the rustls key
    /// consistency check (Go tls.Config allows this; it is how
    /// a copied REALITY temp cert is replayed).
    #[cfg(test)]
    pub(crate) fn from_der_unchecked(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        alpn: Vec<Vec<u8>>,
        reality_force_ed25519: bool,
    ) -> Result<Self> {
        let provider = rustls::crypto::ring::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(key_der),
            ))
            .map_err(|e| Error::Protocol(format!("TLS server key error: {e}")))?;
        let certified =
            rustls::sign::CertifiedKey::new(vec![CertificateDer::from(cert_der)], signing_key);
        static ONLY13: Versions = &[&rustls::version::TLS13];
        let versions: Versions = if reality_force_ed25519 {
            ONLY13
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .map_err(|e| Error::Protocol(format!("TLS server protocol error: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.alpn_protocols = alpn;
        config.reality_force_ed25519 = reality_force_ed25519;
        config.send_tls13_tickets = 0;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }
    fn from_der_with_versions(
        certs: Vec<CertificateDer<'static>>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
        versions: Versions,
    ) -> Result<Self> {
        // Go server default key exchanges in Go preference
        // order (X25519MLKEM768 first), selected the Go way.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = curve_kx_groups(&[]);
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .map_err(|e| Error::Protocol(format!("TLS server protocol error: {}", e)))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| Error::Protocol(format!("TLS server single cert error: {}", e)))?;
        if !alpn.is_empty() {
            config.alpn_protocols = alpn;
        }
        // Go SessionTicketsDisabled defaults on
        // (!EnableSessionResumption): no NewSessionTicket, no
        // PSK/session-id acceptance, until
        // set_session_resumption(true).
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.go_curve_selection = true;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }
    /// Apply `curvePreferences` from tlsSettings, exactly
    /// like Go `GetTLSConfig`: unsupported names are logged
    /// and dropped; an empty result keeps the Go default set.
    /// The server then selects in Go internal preference
    /// order, sending HelloRetryRequest when the client did
    /// not share the selected group.
    pub(crate) fn set_curve_preferences(&mut self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let preferences = parse_curve_preferences(names);
        if preferences.is_empty() {
            return;
        }
        let mut config = self.acceptor.config().as_ref().clone();
        config.set_kx_groups(curve_kx_groups(&preferences));
        self.acceptor = TlsAcceptor::from(Arc::new(config));
    }
    /// Apply `enableSessionResumption` from tlsSettings, exactly
    /// like Go `SessionTicketsDisabled: !EnableSessionResumption`
    /// on the server config: enabled issues one TLS 1.3
    /// NewSessionTicket per connection (Go sends exactly one)
    /// and accepts PSK resumption, including inside ECH, plus
    /// TLS 1.2 session-ticket/session-id resumption through a
    /// stateless ticketer like Go's encrypted tickets; disabled
    /// issues nothing and accepts no resumption.
    pub(crate) fn set_session_resumption(&mut self, enabled: bool) {
        let mut config = self.acceptor.config().as_ref().clone();
        if enabled {
            config.send_tls13_tickets = 1;
            config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
            if let Ok(ticketer) = rustls::crypto::ring::Ticketer::new() {
                config.ticketer = ticketer;
            }
        } else {
            config.send_tls13_tickets = 0;
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.ticketer = Arc::new(NeverProducesTickets);
        }
        self.acceptor = TlsAcceptor::from(Arc::new(config));
    }
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8], alpn: Vec<Vec<u8>>) -> Result<Self> {
        Self::from_pem_with_versions(cert_pem, key_pem, alpn, rustls::DEFAULT_VERSIONS)
    }
    pub(crate) fn from_pem_with_versions(
        cert_pem: &[u8],
        key_pem: &[u8],
        alpn: Vec<Vec<u8>>,
        versions: Versions,
    ) -> Result<Self> {
        use rustls_pki_types::pem::PemObject;
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Config(format!("Failed to parse TLS certificate PEM: {}", e)))?;
        if certs.is_empty() {
            return Err(Error::Config(
                "No valid certificates found in TLS certificate PEM".into(),
            ));
        }
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| Error::Config(format!("Failed to parse TLS private key PEM: {}", e)))?;
        Self::from_der_with_versions(certs, key, alpn, versions)
    }
    pub fn from_pem_files(cert_path: &str, key_path: &str, alpn: Vec<Vec<u8>>) -> Result<Self> {
        let cert_pem = std::fs::read(cert_path).map_err(|e| {
            Error::Config(format!(
                "Failed to read TLS certificateFile '{}': {}",
                cert_path, e
            ))
        })?;
        let key_pem = std::fs::read(key_path).map_err(|e| {
            Error::Config(format!("Failed to read TLS keyFile '{}': {}", key_path, e))
        })?;
        Self::from_pem(&cert_pem, &key_pem, alpn)
    }
    /// The rustls server config, for transports that terminate TLS
    /// themselves (QUIC/HTTP3).
    pub(crate) fn rustls_config(&self) -> Arc<ServerConfig> {
        self.acceptor.config().clone()
    }
    /// Enable ECH termination from decoded `echServerKeys`
    /// bytes. Go ApplyECH logs a parse failure and serves
    /// without ECH keys.
    pub(crate) fn set_ech_keys(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match super::ech::server_ech_keys(data) {
            Ok(keys) => {
                let mut config = self.acceptor.config().as_ref().clone();
                config.ech_keys = keys;
                self.acceptor = TlsAcceptor::from(Arc::new(config));
            }
            Err(err) => {
                crate::common::errors::log_error_fmt(format_args!("transport/internet/tls: {err}"));
            }
        }
    }
    pub async fn accept(&self, stream: BoxStream) -> Result<BoxStream> {
        Ok(self.accept_with_alpn(stream).await?.0)
    }
    pub(crate) async fn accept_with_alpn(
        &self,
        stream: BoxStream,
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        let tls_stream = self
            .acceptor
            .accept(stream)
            .await
            .map_err(|e| Error::Protocol(format!("TLS accept failed: {}", e)))?;
        let alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|value| value.to_vec());
        Ok((Box::pin(tls_stream), alpn))
    }
    /// Go REALITY server post-handshake mimicry: after the
    /// client Finished, send empty application-data records
    /// padded to the dest flight record lengths recorded by
    /// startup probing (DetectPostHandshakeRecordsLens).
    pub(crate) async fn accept_reality_post_handshake(
        &self,
        stream: BoxStream,
        record_lens: impl std::future::Future<Output = Vec<usize>>,
    ) -> Result<BoxStream> {
        use tokio::io::AsyncWriteExt;
        let mut tls_stream = self
            .acceptor
            .accept(stream)
            .await
            .map_err(|e| Error::Protocol(format!("TLS accept failed: {}", e)))?;
        // Go waits for the probing result only after the client
        // Finished (readClientFinished), then sends the records.
        let record_lens = record_lens.await;
        if !record_lens.is_empty() {
            let (io, conn) = tls_stream.get_mut();
            for &len in &record_lens {
                conn.reality_queue_post_handshake_record(len);
            }
            let mut out = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut out)
                    .map_err(|e| Error::Protocol(format!("TLS write failed: {}", e)))?;
            }
            io.write_all(&out).await?;
            io.flush().await?;
        }
        Ok(Box::pin(tls_stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_fingerprint_profiles_chrome_vs_firefox() {
        let chrome = super::super::fingerprint::profile_for("chrome", &[]).unwrap();
        let firefox = super::super::fingerprint::profile_for("firefox", &[]).unwrap();
        let pos = |ciphers: &[u16], suite: u16| ciphers.iter().position(|c| *c == suite).unwrap();
        assert!(pos(&chrome.hello.ciphers, 0x1302) < pos(&chrome.hello.ciphers, 0x1303));
        assert!(pos(&firefox.hello.ciphers, 0x1303) < pos(&firefox.hello.ciphers, 0x1302));
        // Every Go fingerprint name resolves or is empty-PSK.
        for name in [
            "",
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "unsafe",
            "hellogolang",
            "hellorandomized",
            "hellorandomizedalpn",
            "hellorandomizednoalpn",
            "hellofirefox_55",
            "hellochrome_58",
            "helloios_11_1",
            "helloandroid_11_okhttp",
            "helloedge_85",
            "hellosafari_16_0",
            "hello360_7_5",
            "helloqq_11_1",
            "hellochrome_115_pq",
            "hellochrome_120_pq",
            "hellofirefox_148",
            "hellochrome_131",
            "hellosafari_26_3",
        ] {
            assert!(super::super::fingerprint::is_known(name), "{name}");
            assert!(
                super::super::fingerprint::profile_for(name, &[]).is_some(),
                "{name}"
            );
        }
        assert!(super::super::fingerprint::is_empty_psk(
            "hellochrome_100_psk"
        ));
        assert!(!super::super::fingerprint::is_known("netscape"));
    }
    #[test]
    fn test_tls_client_creation_with_fingerprints() {
        for fp in &[
            "chrome",
            "firefox",
            "safari",
            "edge",
            "android",
            "360",
            "qq",
            "ios",
            "random",
            "randomized",
            "unsafe",
            "hellogolang",
            "hellofirefox_55",
            "",
        ] {
            let client =
                TlsClient::new_with_fingerprint("example.com", true, vec![b"h2".to_vec()], fp);
            assert!(
                client.is_ok(),
                "failed to create client with fingerprint '{}'",
                fp
            );
        }
    }
}

#[cfg(test)]
mod capture_test {
    use super::{HRR_RANDOM, HelloCapture};

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x16, 0x03, 0x01];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn hello(msg_type: u8, random: &[u8; 32], marker: u8) -> Vec<u8> {
        // type(1) len(3) version(2) random(32) session_id(1+32)
        // marker byte stands in for the rest of the body.
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(random);
        body.push(32);
        body.extend_from_slice(&[marker; 32]);
        body.push(marker);
        let mut msg = vec![msg_type];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn capture_keeps_final_hellos_after_hrr() {
        let random = [7u8; 32];
        let ch1 = hello(0x01, &random, 1);
        let hrr = hello(0x02, &HRR_RANDOM, 2);
        let ch2 = hello(0x01, &random, 3);
        let sh2 = hello(0x02, &[9u8; 32], 4);
        let mut capture = HelloCapture::default();
        // Fragmented feeds, coalesced records, CCS in between.
        capture.feed_sent(&record(&ch1)[..7]);
        capture.feed_sent(&record(&ch1)[7..]);
        capture.feed_received(&record(&hrr));
        capture.feed_sent(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        capture.feed_sent(&record(&ch2));
        capture.feed_received(&record(&sh2));
        assert_eq!(capture.client_hello.as_deref(), Some(&ch2[..]));
        assert_eq!(capture.server_hello.as_deref(), Some(&sh2[..]));
        // Stray plaintext hellos after the final ones must not
        // swap the capture (Go uses HandshakeState hellos).
        capture.feed_sent(&record(&hello(0x01, &random, 5)));
        capture.feed_received(&record(&hello(0x02, &[8u8; 32], 6)));
        assert_eq!(capture.client_hello.as_deref(), Some(&ch2[..]));
        assert_eq!(capture.server_hello.as_deref(), Some(&sh2[..]));
    }

    #[test]
    fn curve_preferences_go_order_and_groups() {
        use super::{TlsClient, kx_group, parse_curve_preferences};
        use rustls::client::UtlsExtension;
        // Go ParseCurveName: case-insensitive, unsupported
        // dropped, config order ignored for internal order.
        let names: Vec<String> = [
            "CurveP256",
            "bogus",
            "x25519",
            "curvep521",
            "secp384r1mlkem1024",
            "x25519mlkem768",
            "secp256r1mlkem768",
            "curvep384",
            "curvep256",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            parse_curve_preferences(&names),
            vec![0x11ec, 0x11eb, 0x11ed, 0x0018, 0x0019, 0x001d, 0x0017]
        );
        assert!(parse_curve_preferences(&["nope".into()]).is_empty());
        // Every Go curve group completes client+server side
        // with the same shared secret and Go share lengths.
        for (id, client_len, server_len) in [
            (0x11ec, 1184 + 32, 1088 + 32),
            (0x11eb, 65 + 1184, 65 + 1088),
            (0x11ed, 97 + 1568, 97 + 1568),
            (0x0018, 97, 97),
            (0x0019, 133, 133),
            (0x001d, 32, 32),
            (0x0017, 65, 65),
        ] {
            let group = kx_group(id);
            let client = group.start().unwrap();
            assert_eq!(client.pub_key().len(), client_len, "{id:#x}");
            let server = group.start_and_complete(client.pub_key()).unwrap();
            assert_eq!(server.pub_key.len(), server_len, "{id:#x}");
            let client_secret = client.complete(&server.pub_key).unwrap();
            assert_eq!(
                client_secret.secret_bytes(),
                server.secret.secret_bytes(),
                "{id:#x}"
            );
        }
        // Only the native unsafe client is shaped (Go
        // copyConfig drops curvePreferences for uTLS).
        let groups_shares = |client: &TlsClient| {
            let profile = client.connector.config().utls_hello.clone().unwrap();
            let mut out = (Vec::new(), Vec::new());
            for ext in &profile.extensions {
                match ext {
                    UtlsExtension::Groups(groups) => out.0 = groups.clone(),
                    UtlsExtension::KeyShares(shares) => out.1 = shares.clone(),
                    _ => {}
                }
            }
            out
        };
        let client = TlsClient::new_with_fingerprint("example.com", true, vec![], "unsafe")
            .unwrap()
            .with_curve_preferences(&["curvep256".into()]);
        assert_eq!(groups_shares(&client), (vec![0x0017], vec![0x0017]));
        let client = TlsClient::new_with_fingerprint("example.com", true, vec![], "unsafe")
            .unwrap()
            .with_curve_preferences(&["curvep256".into(), "secp256r1mlkem768".into()]);
        assert_eq!(
            groups_shares(&client),
            (vec![0x11eb, 0x0017], vec![0x11eb, 0x0017])
        );
        let chrome = TlsClient::new_with_fingerprint("example.com", true, vec![], "chrome")
            .unwrap()
            .with_curve_preferences(&["curvep256".into()]);
        let (groups, shares) = groups_shares(&chrome);
        assert!(groups.contains(&0x11ec) && shares.contains(&0x11ec));
    }

    #[test]
    fn session_resumption_only_unsafe_native() {
        use super::TlsClient;
        use rustls::client::UtlsExtension;
        let ext_types = |client: &TlsClient| -> Vec<u16> {
            client
                .connector
                .config()
                .utls_hello
                .as_ref()
                .map(|profile| {
                    profile
                        .extensions
                        .iter()
                        .map(|ext| match ext {
                            UtlsExtension::SessionTicket => 0x0023,
                            UtlsExtension::Raw(typ, _) => *typ,
                            UtlsExtension::ServerName => 0x0000,
                            UtlsExtension::Alpn => 0x0010,
                            UtlsExtension::Groups(_) => 0x000a,
                            UtlsExtension::SigAlgs(_) => 0x000d,
                            UtlsExtension::Versions(_) => 0x002b,
                            UtlsExtension::KeyShares(_) => 0x0033,
                            UtlsExtension::EchGrease(_, _) => 0xfe0d,
                            UtlsExtension::Padding => 0x0015,
                            UtlsExtension::QuicTransportParameters => 0x0039,
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        // Default (Go SessionTicketsDisabled): no ticket/psk_modes.
        let client =
            TlsClient::new_with_fingerprint("example.com", true, vec![], "unsafe").unwrap();
        assert!(!ext_types(&client).contains(&0x0023));
        assert!(!ext_types(&client).contains(&0x002d));
        // Enabled unsafe: Go native marshal order, ticket after
        // ec_point_formats, psk_modes last.
        let client = client.with_session_resumption(true);
        let types = ext_types(&client);
        let ticket = types.iter().position(|t| *t == 0x0023).unwrap();
        assert_eq!(types[ticket - 1], 0x000b);
        assert_eq!(types.last(), Some(&0x002d));
        // uTLS fingerprints never gain resumption extensions
        // beyond their profile (hellogolang has neither).
        let client = TlsClient::new_with_fingerprint("example.com", true, vec![], "hellogolang")
            .unwrap()
            .with_session_resumption(true);
        assert!(!ext_types(&client).contains(&0x0023));
        assert!(!ext_types(&client).contains(&0x002d));
    }

    #[test]
    fn randomized_spec_distribution_matches_utls() {
        use rustls::client::UtlsExtension;
        // Go generateRandomizedSpec invariants over many specs:
        // TLS 1.3 forced for the preset, padding always
        // present, sigalgs only from the uTLS pool (never the
        // rsa_pss_pss_* schemes), MLKEM share prepended on its
        // own 0.5 coin independent of the groups coin, no ECH
        // slot ever.
        let (mut mlkem_share, mut mlkem_group, mut both, mut tls13_specs) = (0, 0, 0, 0);
        let n = 400;
        for _ in 0..n {
            let profile = super::super::fingerprint::profile_for("hellorandomizedalpn", &[])
                .expect("randomized profile");
            let mut share = false;
            let mut group = false;
            for ext in &profile.hello.extensions {
                match ext {
                    UtlsExtension::SigAlgs(schemes) => {
                        for scheme in schemes {
                            assert!(
                                matches!(
                                    scheme,
                                    0x0403
                                        | 0x0401
                                        | 0x0503
                                        | 0x0501
                                        | 0x0201
                                        | 0x0601
                                        | 0x0203
                                        | 0x0603
                                        | 0x0804
                                        | 0x0805
                                        | 0x0806
                                ),
                                "sigalg {scheme:#06x} outside uTLS randomized pool"
                            );
                        }
                        if profile.tls13 {
                            assert!(schemes.contains(&0x0804));
                        }
                    }
                    UtlsExtension::KeyShares(shares) => {
                        assert!(profile.tls13);
                        share = shares.first() == Some(&0x11ec);
                        assert!(shares.contains(&0x001d));
                    }
                    UtlsExtension::Groups(groups) => {
                        group = groups.contains(&0x11ec);
                        if group {
                            assert!(profile.tls13);
                            assert_eq!(groups.first(), Some(&0x11ec));
                        }
                    }
                    UtlsExtension::EchGrease(_, _) => panic!("randomized spec has no ECH slot"),
                    UtlsExtension::Versions(versions) => {
                        assert!(profile.tls13);
                        assert!(
                            versions == &[0x0304, 0x0303]
                                || versions == &[0x0304, 0x0303, 0x0302, 0x0301]
                        );
                    }
                    _ => {}
                }
            }
            if profile.tls13 {
                assert!(
                    profile
                        .hello
                        .extensions
                        .iter()
                        .any(|ext| matches!(ext, UtlsExtension::Padding)),
                    "TLS 1.3 randomized spec always carries padding"
                );
                tls13_specs += 1;
                mlkem_share += share as usize;
                mlkem_group += group as usize;
                both += (share && group) as usize;
            }
        }
        // Loose frequency bounds (tls13 coin 0.4 of 400 specs;
        // share 0.5, group 0.71, independent => both ~0.355).
        assert!(tls13_specs > 80, "expected ~160 TLS 1.3 specs");
        let share_freq = mlkem_share as f64 / tls13_specs as f64;
        assert!((0.3..0.7).contains(&share_freq), "share freq {share_freq}");
        let group_freq = mlkem_group as f64 / tls13_specs as f64;
        assert!((0.5..0.9).contains(&group_freq), "group freq {group_freq}");
        assert!(both < mlkem_share, "share coin independent of group coin");
    }

    #[test]
    fn capture_without_hrr_keeps_first_hellos() {
        let random = [7u8; 32];
        let ch = hello(0x01, &random, 1);
        let sh = hello(0x02, &[9u8; 32], 2);
        let mut capture = HelloCapture::default();
        capture.feed_sent(&record(&ch));
        capture.feed_received(&record(&sh));
        capture.feed_sent(&record(&hello(0x01, &random, 3)));
        capture.feed_received(&record(&hello(0x02, &[8u8; 32], 4)));
        assert_eq!(capture.client_hello.as_deref(), Some(&ch[..]));
        assert_eq!(capture.server_hello.as_deref(), Some(&sh[..]));
    }
}
