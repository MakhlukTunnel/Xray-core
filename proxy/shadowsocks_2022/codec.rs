//! Shadowsocks 2022 (SIP022) wire codec, ported from Go
//! `proxy/shadowsocks_2022/{cipher,kdf,stream,packet,replay}.go`
//! at v26.12.22: TCP request/response headers with EIH multi-key,
//! chunked AEAD stream, UDP session packets (AES header block +
//! body AEAD, or XChaCha20-Poly1305), sliding-window replay check.

use crate::common::{
    crypto::blake3,
    errors::{Error, Result},
    net::{Address, BoxStream, Destination, Network},
};
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::aead::{Aead, Payload};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const HEADER_CLIENT: u8 = 0;
pub const HEADER_SERVER: u8 = 1;
pub const MAX_PADDING: usize = 900;
pub const MAX_CHUNK: usize = 65535;
const TAG: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}
impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
    pub fn is_2022(name: &str) -> bool {
        Self::parse(name).is_some()
    }
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            _ => 32,
        }
    }
    pub fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }
}

/// Go `ParseKey`: base64 (std) or raw, exact length required.
pub fn parse_key(key: &str, len: usize) -> Result<Vec<u8>> {
    let raw =
        crate::common::base64::decode(key.as_bytes()).unwrap_or_else(|_| key.as_bytes().to_vec());
    if raw.len() != len {
        return Err(Error::Config("bad key".into()));
    }
    Ok(raw)
}
pub fn parse_psk_list(password: &str, len: usize) -> Result<Vec<Vec<u8>>> {
    password.split(':').map(|p| parse_key(p, len)).collect()
}

fn derive(ctx: &[u8], psk: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let mut out = vec![0u8; len];
    blake3::derive_key_out(ctx, &material, &mut out);
    out
}
pub fn session_subkey(method: Method, psk: &[u8], salt: &[u8]) -> Vec<u8> {
    derive(
        b"shadowsocks 2022 session subkey",
        psk,
        salt,
        method.key_len(),
    )
}
pub fn identity_subkey(method: Method, psk: &[u8], salt: &[u8]) -> Vec<u8> {
    derive(
        b"shadowsocks 2022 identity subkey",
        psk,
        salt,
        method.key_len(),
    )
}
pub fn user_psk_hash(psk: &[u8]) -> [u8; 16] {
    let h = blake3::sum512(psk);
    h[..16].try_into().unwrap()
}

/// AEAD seal/open for the method with a 12-byte nonce; XChaCha UDP
/// uses `xchacha_seal`/`xchacha_open` with a 24-byte nonce.
pub fn aead_seal(method: Method, key: &[u8], nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let payload = Payload {
        msg: plain,
        aad: &[],
    };
    let out = match method {
        Method::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .map_err(crypto_err)?
            .encrypt(
                &aes_gcm::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
        Method::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(crypto_err)?
            .encrypt(
                &aes_gcm::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
        Method::ChaCha20Poly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .map_err(crypto_err)?
            .encrypt(
                &chacha20poly1305::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
    };
    out.map_err(crypto_err)
}
pub fn aead_open(method: Method, key: &[u8], nonce: &[u8], cipher: &[u8]) -> Result<Vec<u8>> {
    let payload = Payload {
        msg: cipher,
        aad: &[],
    };
    let out = match method {
        Method::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .map_err(crypto_err)?
            .decrypt(
                &aes_gcm::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
        Method::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(crypto_err)?
            .decrypt(
                &aes_gcm::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
        Method::ChaCha20Poly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .map_err(crypto_err)?
            .decrypt(
                &chacha20poly1305::Nonce::try_from(&nonce[..12]).expect("12-byte nonce"),
                payload,
            ),
    };
    out.map_err(crypto_err)
}
fn xchacha_seal(key: &[u8], nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(crypto_err)?
        .encrypt(
            &chacha20poly1305::XNonce::try_from(&nonce[..24]).expect("24-byte nonce"),
            Payload {
                msg: plain,
                aad: &[],
            },
        )
        .map_err(crypto_err)
}
fn xchacha_open(key: &[u8], nonce: &[u8], cipher: &[u8]) -> Result<Vec<u8>> {
    chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(crypto_err)?
        .decrypt(
            &chacha20poly1305::XNonce::try_from(&nonce[..24]).expect("24-byte nonce"),
            Payload {
                msg: cipher,
                aad: &[],
            },
        )
        .map_err(crypto_err)
}
fn crypto_err(e: impl std::fmt::Display) -> Error {
    Error::Crypto(format!("shadowsocks-2022: {e}"))
}

/// AES single-block encrypt/decrypt (header/EIH), key 16 or 32.
pub fn aes_block_encrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut b = aes::Block::try_from(&block[..]).expect("16-byte block");
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .unwrap()
            .encrypt_block(&mut b),
        _ => aes::Aes256::new_from_slice(key)
            .unwrap()
            .encrypt_block(&mut b),
    }
    b.into()
}
pub fn aes_block_decrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut b = aes::Block::try_from(&block[..]).expect("16-byte block");
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .unwrap()
            .decrypt_block(&mut b),
        _ => aes::Aes256::new_from_slice(key)
            .unwrap()
            .decrypt_block(&mut b),
    }
    b.into()
}

pub fn write_address_port(dest: &Destination, out: &mut Vec<u8>) {
    match &dest.address {
        Address::Ipv4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Address::Ipv6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Address::Domain(domain) => {
            out.push(3);
            out.push(domain.len().min(255) as u8);
            out.extend_from_slice(&domain.as_bytes()[..domain.len().min(255)]);
        }
    }
    out.extend_from_slice(&dest.port.to_be_bytes());
}
pub fn parse_address_port(data: &[u8]) -> Result<(Destination, usize)> {
    let short = || Error::Protocol("shadowsocks-2022: packet too short".into());
    match *data.first().ok_or_else(short)? {
        1 => {
            if data.len() < 7 {
                return Err(short());
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((Destination::udp(Address::ip(ip.into()), port), 7))
        }
        4 => {
            if data.len() < 19 {
                return Err(short());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((
                Destination::udp(Address::ip(Ipv6Addr::from(octets).into()), port),
                19,
            ))
        }
        3 => {
            if data.len() < 2 {
                return Err(short());
            }
            let len = data[1] as usize;
            if data.len() < 2 + len + 2 {
                return Err(short());
            }
            let domain = String::from_utf8_lossy(&data[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([data[2 + len], data[3 + len]]);
            Ok((Destination::udp(Address::Domain(domain), port), 2 + len + 2))
        }
        _ => Err(Error::Protocol(
            "shadowsocks-2022: unknown address type".into(),
        )),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn check_timestamp(epoch: u64) -> Result<()> {
    if now_unix().abs_diff(epoch) > 30 {
        return Err(Error::Protocol("shadowsocks-2022: bad timestamp".into()));
    }
    Ok(())
}
pub fn random_bytes(out: &mut [u8]) {
    rand::Rng::fill_bytes(&mut rand::rng(), out);
}
fn increase_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

// ---- TCP stream ----

struct ChunkWriter {
    method: Method,
    key: Vec<u8>,
    nonce: [u8; 12],
}
impl ChunkWriter {
    fn seal_chunk(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        for part in payload.chunks(MAX_CHUNK) {
            let len = (part.len() as u16).to_be_bytes();
            out.extend(aead_seal(self.method, &self.key, &self.nonce, &len)?);
            increase_nonce(&mut self.nonce);
            out.extend(aead_seal(self.method, &self.key, &self.nonce, part)?);
            increase_nonce(&mut self.nonce);
        }
        Ok(())
    }
}

/// Client: write the SIP022 request header (salt, EIH chain, fixed +
/// variable chunks; payload empty, random padding), then relay
/// plaintext through chunked AEAD in both directions. The server
/// response header is verified by the reader task.
pub async fn client_stream(
    mut stream: BoxStream,
    method: Method,
    psk_list: Vec<Vec<u8>>,
    dest: Destination,
) -> Result<BoxStream> {
    if method.is_chacha() && psk_list.len() > 1 {
        return Err(Error::Config(
            "multi-key is not supported for chacha20-poly1305".into(),
        ));
    }
    let final_psk = psk_list.last().cloned().unwrap_or_default();
    let mut salt = vec![0u8; method.key_len()];
    random_bytes(&mut salt);
    let key = session_subkey(method, &final_psk, &salt);
    let mut writer = ChunkWriter {
        method,
        key,
        nonce: [0; 12],
    };
    let mut handshake = salt.clone();
    for (i, curr) in psk_list[..psk_list.len().saturating_sub(1)]
        .iter()
        .enumerate()
    {
        let identity = identity_subkey(method, curr, &salt);
        let hash = user_psk_hash(&psk_list[i + 1]);
        handshake.extend(aes_block_encrypt(&identity, &hash));
    }
    let padding_len = {
        use rand::RngExt;
        rand::rng().random_range(0..MAX_PADDING) + 1
    };
    let mut var = Vec::new();
    write_address_port(&dest, &mut var);
    var.extend((padding_len as u16).to_be_bytes());
    var.resize(var.len() + padding_len, 0);
    let mut fixed = vec![HEADER_CLIENT];
    fixed.extend(now_unix().to_be_bytes());
    fixed.extend((var.len() as u16).to_be_bytes());
    handshake.extend(aead_seal(method, &writer.key, &writer.nonce, &fixed)?);
    increase_nonce(&mut writer.nonce);
    handshake.extend(aead_seal(method, &writer.key, &writer.nonce, &var)?);
    increase_nonce(&mut writer.nonce);
    stream.write_all(&handshake).await?;
    stream.flush().await?;
    Ok(relay_stream(stream, writer, method, final_psk, salt, true))
}

/// Server side after the request header was parsed: `psk` is the
/// resolved user PSK, `client_salt` echoes in the response header.
/// The response header is sent lazily with the first payload (or on
/// close), per SIP022.
pub fn server_stream(
    stream: BoxStream,
    method: Method,
    psk: Vec<u8>,
    client_salt: Vec<u8>,
    read_key: Vec<u8>,
    read_nonce: [u8; 12],
    early: Vec<u8>,
) -> BoxStream {
    let (plain, plain_peer) = tokio::io::duplex(64 * 1024);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    // Reader: chunked AEAD -> plaintext (early data first).
    tokio::spawn(async move {
        let (mut plain_read, mut plain_write) = tokio::io::split(plain_peer);
        let mut nonce = read_nonce;
        let reader = async {
            if !early.is_empty() {
                plain_write.write_all(&early).await?;
            }
            loop {
                let Some(payload) =
                    read_chunk(&mut read_half, method, &read_key, &mut nonce).await?
                else {
                    break;
                };
                plain_write.write_all(&payload).await?;
            }
            plain_write.shutdown().await?;
            Ok::<(), Error>(())
        };
        // Writer: plaintext -> lazy response header + chunks.
        let writer = async {
            let mut server_salt = vec![0u8; method.key_len()];
            random_bytes(&mut server_salt);
            let resp_key = session_subkey(method, &psk, &server_salt);
            let mut chunk_writer = ChunkWriter {
                method,
                key: resp_key,
                nonce: [0; 12],
            };
            let mut buf = vec![0u8; 32 * 1024];
            let mut header_sent = false;
            loop {
                let n = plain_read.read(&mut buf).await?;
                if !header_sent {
                    let first = &buf[..n.min(MAX_CHUNK)];
                    let mut out = server_salt.clone();
                    let mut fixed = vec![HEADER_SERVER];
                    fixed.extend(now_unix().to_be_bytes());
                    fixed.extend_from_slice(&client_salt);
                    fixed.extend((first.len() as u16).to_be_bytes());
                    out.extend(aead_seal(
                        method,
                        &chunk_writer.key,
                        &chunk_writer.nonce,
                        &fixed,
                    )?);
                    increase_nonce(&mut chunk_writer.nonce);
                    if !first.is_empty() {
                        out.extend(aead_seal(
                            method,
                            &chunk_writer.key,
                            &chunk_writer.nonce,
                            first,
                        )?);
                        increase_nonce(&mut chunk_writer.nonce);
                    }
                    write_half.write_all(&out).await?;
                    header_sent = true;
                    if n > first.len() {
                        let mut rest = Vec::new();
                        chunk_writer.seal_chunk(&buf[first.len()..n], &mut rest)?;
                        write_half.write_all(&rest).await?;
                    }
                    if n == 0 {
                        break;
                    }
                    continue;
                }
                if n == 0 {
                    break;
                }
                let mut out = Vec::new();
                chunk_writer.seal_chunk(&buf[..n], &mut out)?;
                write_half.write_all(&out).await?;
            }
            write_half.shutdown().await?;
            Ok::<(), Error>(())
        };
        tokio::select! {
            _ = reader => {}
            _ = writer => {}
        }
    });
    Box::pin(plain)
}

fn relay_stream(
    stream: BoxStream,
    mut writer: ChunkWriter,
    method: Method,
    final_psk: Vec<u8>,
    client_salt: Vec<u8>,
    _is_client: bool,
) -> BoxStream {
    let (plain, plain_peer) = tokio::io::duplex(64 * 1024);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    tokio::spawn(async move {
        let (mut plain_read, mut plain_write) = tokio::io::split(plain_peer);
        let reader = async {
            // Response header: server salt + fixed chunk + initial payload.
            let fixed_plain_len = 1 + 8 + method.key_len() + 2;
            let header_len = method.key_len() + fixed_plain_len + TAG;
            let mut header = vec![0u8; header_len];
            read_half.read_exact(&mut header).await?;
            let server_salt = &header[..method.key_len()];
            let key = session_subkey(method, &final_psk, server_salt);
            let mut nonce = [0u8; 12];
            let fixed = aead_open(method, &key, &nonce, &header[method.key_len()..])?;
            increase_nonce(&mut nonce);
            if fixed.first() != Some(&HEADER_SERVER) {
                return Err(Error::Protocol("shadowsocks-2022: bad header type".into()));
            }
            check_timestamp(u64::from_be_bytes(fixed[1..9].try_into().unwrap()))?;
            if fixed[9..9 + method.key_len()] != client_salt[..] {
                return Err(Error::Protocol("shadowsocks-2022: bad request salt".into()));
            }
            let initial_len = u16::from_be_bytes(
                fixed[9 + method.key_len()..11 + method.key_len()]
                    .try_into()
                    .unwrap(),
            ) as usize;
            if initial_len > 0 {
                let mut chunk = vec![0u8; initial_len + TAG];
                read_half.read_exact(&mut chunk).await?;
                let payload = aead_open(method, &key, &nonce, &chunk)?;
                increase_nonce(&mut nonce);
                plain_write.write_all(&payload).await?;
            }
            loop {
                let Some(payload) = read_chunk(&mut read_half, method, &key, &mut nonce).await?
                else {
                    break;
                };
                plain_write.write_all(&payload).await?;
            }
            plain_write.shutdown().await?;
            Ok::<(), Error>(())
        };
        let writer_task = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = plain_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut out = Vec::new();
                writer.seal_chunk(&buf[..n], &mut out)?;
                write_half.write_all(&out).await?;
            }
            write_half.shutdown().await?;
            Ok::<(), Error>(())
        };
        tokio::select! {
            _ = reader => {}
            _ = writer_task => {}
        }
    });
    Box::pin(plain)
}

async fn read_chunk(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    method: Method,
    key: &[u8],
    nonce: &mut [u8; 12],
) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2 + TAG];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len_plain = aead_open(method, key, nonce, &len_buf)
        .map_err(|_| Error::Protocol("shadowsocks-2022: failed to decrypt chunk length".into()))?;
    increase_nonce(nonce);
    let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if payload_len == 0 {
        return Err(Error::Protocol("shadowsocks-2022: invalid request".into()));
    }
    let mut chunk = vec![0u8; payload_len + TAG];
    reader.read_exact(&mut chunk).await?;
    let payload = aead_open(method, key, nonce, &chunk)
        .map_err(|_| Error::Protocol("shadowsocks-2022: failed to decrypt chunk payload".into()))?;
    increase_nonce(nonce);
    Ok(Some(payload))
}

/// Parsed client request header (server side).
pub struct RequestHeader {
    pub destination: Destination,
    pub early_data: Vec<u8>,
    pub client_salt: Vec<u8>,
    pub read_key: Vec<u8>,
    pub read_nonce: [u8; 12],
}

/// Read salt (+ optional EIH block resolved by `resolve`, which maps
/// the decrypted user-PSK hash to (psk, tag)) and the fixed/variable
/// header chunks. Returns the header, resolved PSK and user tag.
/// `salt_filter` rejects replayed salts (Go antireplay 60s map).
pub async fn read_request_header(
    stream: &mut BoxStream,
    method: Method,
    resolve: &(dyn Fn(Option<[u8; 16]>, &[u8]) -> Result<(Vec<u8>, String)> + Sync),
    with_eih: bool,
    salt_filter: &Mutex<HashMap<[u8; 32], i64>>,
) -> Result<(RequestHeader, Vec<u8>, String)> {
    let header_len = method.key_len() + if with_eih { 16 } else { 0 } + 11 + TAG;
    let mut header = vec![0u8; header_len];
    stream.read_exact(&mut header).await.map_err(|_| {
        Error::Protocol("shadowsocks-2022: failed to read complete handshake header".into())
    })?;
    let salt = header[..method.key_len()].to_vec();
    let (fixed_offset, eih) = if with_eih {
        let eih: [u8; 16] = header[method.key_len()..method.key_len() + 16]
            .try_into()
            .unwrap();
        (method.key_len() + 16, Some(eih))
    } else {
        (method.key_len(), None)
    };
    // For EIH the resolver decrypts with the master/relay PSK; for a
    // single user it just returns that PSK.
    let (psk, tag) = resolve(eih, &salt)?;
    let key = session_subkey(method, &psk, &salt);
    let mut nonce = [0u8; 12];
    let fixed = aead_open(method, &key, &nonce, &header[fixed_offset..]).map_err(|_| {
        Error::Protocol("shadowsocks-2022: failed to decrypt client request header".into())
    })?;
    increase_nonce(&mut nonce);
    if fixed.first() != Some(&HEADER_CLIENT) {
        return Err(Error::Protocol("shadowsocks-2022: bad header type".into()));
    }
    check_timestamp(u64::from_be_bytes(fixed[1..9].try_into().unwrap()))?;
    let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
    if var_len == 0 {
        return Err(Error::Protocol("shadowsocks-2022: invalid request".into()));
    }
    let mut var_chunk = vec![0u8; var_len + TAG];
    stream.read_exact(&mut var_chunk).await?;
    let var = aead_open(method, &key, &nonce, &var_chunk).map_err(|_| {
        Error::Protocol("shadowsocks-2022: failed to decrypt variable request header".into())
    })?;
    increase_nonce(&mut nonce);
    let (mut dest, addr_len) = parse_address_port(&var)?;
    dest.network = Network::Tcp;
    if var.len() < addr_len + 2 {
        return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
    }
    let padding_len = u16::from_be_bytes([var[addr_len], var[addr_len + 1]]) as usize;
    let offset = addr_len + 2 + padding_len;
    if var.len() < offset {
        return Err(Error::Protocol(
            "shadowsocks-2022: bad request: missing payload or padding".into(),
        ));
    }
    let early = var[offset..].to_vec();
    if padding_len == 0 && early.is_empty() {
        return Err(Error::Protocol(
            "shadowsocks-2022: request without payload and padding is not allowed".into(),
        ));
    }
    // Salt replay filter (checked after header validation, as Go).
    {
        let mut filter = salt_filter.lock().unwrap();
        let now = now_unix() as i64;
        filter.retain(|_, seen| now - *seen < 60);
        let mut salt_key = [0u8; 32];
        salt_key[..salt.len()].copy_from_slice(&salt);
        if filter.insert(salt_key, now).is_some() {
            return Err(Error::Protocol("shadowsocks-2022: salt not unique".into()));
        }
    }
    Ok((
        RequestHeader {
            destination: dest,
            early_data: early,
            client_salt: salt,
            read_key: key,
            read_nonce: nonce,
        },
        psk,
        tag,
    ))
}

/// Decrypt an EIH block with the master/relay PSK (TCP form).
pub fn decrypt_eih(method: Method, master_psk: &[u8], salt: &[u8], eih: &[u8; 16]) -> [u8; 16] {
    let identity = identity_subkey(method, master_psk, salt);
    aes_block_decrypt(&identity, eih)
}

// ---- UDP ----

/// Go `SlidingWindow` replay check (8128 packet IDs).
pub struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
}
impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0; 128],
        }
    }
}
impl SlidingWindow {
    pub fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > 8128 {
            return false;
        }
        let block = ((counter >> 6) & 127) as usize;
        (self.ring[block] >> (counter & 63)) & 1 == 0
    }
    pub fn check_and_add(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        if counter > self.last {
            let mut last_block = self.last >> 6;
            let diff = ((counter >> 6) - last_block).min(128);
            for _ in 0..diff {
                last_block = (last_block + 1) & 127;
                self.ring[last_block as usize] = 0;
            }
            self.last = counter;
        }
        self.ring[((counter >> 6) & 127) as usize] |= 1 << (counter & 63);
        true
    }
}

pub struct DecodedPacket {
    pub session_id: u64,
    pub destination: Destination,
    pub payload: Vec<u8>,
}

fn parse_plain_packet(
    session_id: u64,
    body: &[u8],
    want_type: u8,
) -> Result<(u64, Destination, Vec<u8>)> {
    if body.len() < 11 {
        return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
    }
    if body[0] != want_type {
        return Err(Error::Protocol("shadowsocks-2022: bad header type".into()));
    }
    check_timestamp(u64::from_be_bytes(body[1..9].try_into().unwrap()))?;
    let mut offset = 9;
    let mut client_session_id = 0u64;
    if want_type == HEADER_SERVER {
        if body.len() < offset + 8 + 2 {
            return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
        }
        client_session_id = u64::from_be_bytes(body[offset..offset + 8].try_into().unwrap());
        offset += 8;
    }
    let padding_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2 + padding_len;
    if body.len() < offset {
        return Err(Error::Protocol(
            "shadowsocks-2022: bad request: missing payload or padding".into(),
        ));
    }
    let (dest, addr_len) = parse_address_port(&body[offset..])?;
    let _ = session_id;
    Ok((client_session_id, dest, body[offset + addr_len..].to_vec()))
}

fn plain_client_body(dest: &Destination, payload: &[u8], padding_len: usize) -> Vec<u8> {
    let mut body = vec![HEADER_CLIENT];
    body.extend(now_unix().to_be_bytes());
    body.extend((padding_len as u16).to_be_bytes());
    body.resize(body.len() + padding_len, 0);
    write_address_port(dest, &mut body);
    body.extend_from_slice(payload);
    body
}
fn plain_server_body(client_session_id: u64, dest: &Destination, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![HEADER_SERVER];
    body.extend(now_unix().to_be_bytes());
    body.extend(client_session_id.to_be_bytes());
    body.extend(0u16.to_be_bytes());
    write_address_port(dest, &mut body);
    body.extend_from_slice(payload);
    body
}

/// Client UDP session (one per outbound packet connection).
pub struct ClientUdpSession {
    method: Method,
    psk_list: Vec<Vec<u8>>,
    session_id: u64,
    next_packet_id: u64,
    server_sessions: HashMap<u64, (SlidingWindow, i64, bool)>, // id -> (window,last_seen,is_current)
}
impl ClientUdpSession {
    pub fn new(method: Method, psk_list: Vec<Vec<u8>>) -> Result<Self> {
        if method.is_chacha() && psk_list.len() > 1 {
            return Err(Error::Config(
                "multi-key is not supported for chacha20-poly1305".into(),
            ));
        }
        let mut id = [0u8; 8];
        random_bytes(&mut id);
        Ok(Self {
            method,
            psk_list,
            session_id: u64::from_be_bytes(id),
            next_packet_id: 0,
            server_sessions: HashMap::new(),
        })
    }
    fn final_psk(&self) -> &[u8] {
        self.psk_list.last().unwrap()
    }
    pub fn encode(&mut self, dest: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
        let packet_id = self.next_packet_id;
        self.next_packet_id += 1;
        let padding_len = if dest.port == 53 && payload.len() < MAX_PADDING {
            {
                use rand::RngExt;
                rand::rng().random_range(0..(MAX_PADDING - payload.len())) + 1
            }
        } else {
            0
        };
        let body = plain_client_body(dest, payload, padding_len);
        if self.method.is_chacha() {
            let mut nonce = [0u8; 24];
            random_bytes(&mut nonce);
            let mut plain = Vec::new();
            plain.extend(self.session_id.to_be_bytes());
            plain.extend(packet_id.to_be_bytes());
            plain.extend(body);
            let mut out = nonce.to_vec();
            out.extend(xchacha_seal(self.final_psk(), &nonce, &plain)?);
            return Ok(out);
        }
        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&self.session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut out = aes_block_encrypt(&self.psk_list[0], &raw_header).to_vec();
        for i in 0..self.psk_list.len().saturating_sub(1) {
            let hash = user_psk_hash(&self.psk_list[i + 1]);
            let mut eih_plain = [0u8; 16];
            for k in 0..16 {
                eih_plain[k] = hash[k] ^ raw_header[k];
            }
            out.extend(aes_block_encrypt(&self.psk_list[i], &eih_plain));
        }
        let body_key = session_subkey(
            self.method,
            self.final_psk(),
            &self.session_id.to_be_bytes(),
        );
        out.extend(aead_seal(
            self.method,
            &body_key,
            &raw_header[4..16],
            &body,
        )?);
        Ok(out)
    }
    pub fn decode(&mut self, data: &[u8]) -> Result<DecodedPacket> {
        if data.len() < 30 {
            return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
        }
        let (session_id, packet_id, body) = if self.method.is_chacha() {
            let plain = xchacha_open(self.final_psk(), &data[..24], &data[24..]).map_err(|_| {
                Error::Protocol("shadowsocks-2022: failed to decrypt chacha udp packet".into())
            })?;
            if plain.len() < 27 {
                return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
            }
            (
                u64::from_be_bytes(plain[..8].try_into().unwrap()),
                u64::from_be_bytes(plain[8..16].try_into().unwrap()),
                plain[16..].to_vec(),
            )
        } else {
            let header: [u8; 16] = data[..16].try_into().unwrap();
            let raw = aes_block_decrypt(self.final_psk(), &header);
            let session_id = u64::from_be_bytes(raw[..8].try_into().unwrap());
            let packet_id = u64::from_be_bytes(raw[8..].try_into().unwrap());
            let body_key = session_subkey(self.method, self.final_psk(), &raw[..8]);
            let body =
                aead_open(self.method, &body_key, &raw[4..16], &data[16..]).map_err(|_| {
                    Error::Protocol("shadowsocks-2022: failed to decrypt aes udp body".into())
                })?;
            (session_id, packet_id, body)
        };
        let (client_session_id, dest, payload) =
            parse_plain_packet(session_id, &body, HEADER_SERVER)?;
        if client_session_id != self.session_id {
            return Err(Error::Protocol(
                "shadowsocks-2022: client session ID mismatch".into(),
            ));
        }
        // Server-session transition rules (SIP022 §3.2.4), simplified
        // to current/old tracking like Go.
        let now = now_unix() as i64;
        if !self.server_sessions.contains_key(&session_id) {
            if let Some((_, last_seen, _)) = self
                .server_sessions
                .values()
                .find(|(_, _, current)| !*current)
                && now - last_seen < 60
            {
                return Err(Error::Protocol(
                    "shadowsocks-2022: newer server session rejected".into(),
                ));
            }
            for entry in self.server_sessions.values_mut() {
                entry.2 = false;
            }
            self.server_sessions
                .insert(session_id, (SlidingWindow::default(), now, true));
        }
        let entry = self.server_sessions.get_mut(&session_id).unwrap();
        if !entry.2 && now - entry.1 > 60 {
            return Err(Error::Protocol(
                "shadowsocks-2022: old server session expired".into(),
            ));
        }
        if !entry.0.check_and_add(packet_id) {
            return Err(Error::Protocol(
                "shadowsocks-2022: packet id not unique".into(),
            ));
        }
        entry.1 = now;
        Ok(DecodedPacket {
            session_id,
            destination: dest,
            payload,
        })
    }
}

/// Server UDP codec state: per client-session replay window + reply
/// session. `resolve` maps an EIH hash (multi/relay) or None
/// (single-user) to (psk, user tag); for AES multi-user the packet
/// carries the EIH block, for single-user it does not.
pub struct ServerUdpCodec {
    pub method: Method,
    pub master_psk: Vec<u8>,
    pub with_eih: bool,
    sessions: Mutex<HashMap<u64, ServerSession>>,
}
struct ServerSession {
    window: SlidingWindow,
    psk: Vec<u8>,
    tag: String,
    server_session_id: u64,
    server_packet_id: u64,
    last_active: i64,
}
impl ServerUdpCodec {
    pub fn new(method: Method, master_psk: Vec<u8>, with_eih: bool) -> Self {
        Self {
            method,
            master_psk,
            with_eih,
            sessions: Mutex::new(HashMap::new()),
        }
    }
    /// Decode one client packet. Returns (client session id, user
    /// tag, destination, payload).
    pub fn decode(
        &self,
        data: &[u8],
        resolve: &dyn Fn(Option<[u8; 16]>) -> Result<(Vec<u8>, String)>,
    ) -> Result<(u64, String, Destination, Vec<u8>)> {
        if data.len() < 30 {
            return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
        }
        let (session_id, packet_id, psk, tag, body) = if self.method.is_chacha() {
            let plain = xchacha_open(&self.master_psk, &data[..24], &data[24..]).map_err(|_| {
                Error::Protocol("shadowsocks-2022: failed to decrypt chacha udp packet".into())
            })?;
            if plain.len() < 27 {
                return Err(Error::Protocol("shadowsocks-2022: packet too short".into()));
            }
            let (psk, tag) = resolve(None)?;
            (
                u64::from_be_bytes(plain[..8].try_into().unwrap()),
                u64::from_be_bytes(plain[8..16].try_into().unwrap()),
                psk,
                tag,
                plain[16..].to_vec(),
            )
        } else {
            let header: [u8; 16] = data[..16].try_into().unwrap();
            let raw = aes_block_decrypt(&self.master_psk, &header);
            let session_id = u64::from_be_bytes(raw[..8].try_into().unwrap());
            let packet_id = u64::from_be_bytes(raw[8..].try_into().unwrap());
            // Known session: reuse its user; else resolve via EIH.
            let known = {
                let sessions = self.sessions.lock().unwrap();
                sessions
                    .get(&session_id)
                    .map(|s| (s.psk.clone(), s.tag.clone()))
            };
            let (psk, tag, body_offset) = match known {
                Some((psk, tag)) => (psk, tag, if self.with_eih { 32 } else { 16 }),
                None => {
                    if self.with_eih {
                        if data.len() < 32 + TAG + 11 {
                            return Err(Error::Protocol(
                                "shadowsocks-2022: packet too short".into(),
                            ));
                        }
                        let eih: [u8; 16] = data[16..32].try_into().unwrap();
                        let decrypted = aes_block_decrypt(&self.master_psk, &eih);
                        let mut hash = [0u8; 16];
                        for k in 0..16 {
                            hash[k] = decrypted[k] ^ raw[k];
                        }
                        let (psk, tag) = resolve(Some(hash))?;
                        (psk, tag, 32)
                    } else {
                        let (psk, tag) = resolve(None)?;
                        (psk, tag, 16)
                    }
                }
            };
            let body_key = session_subkey(self.method, &psk, &raw[..8]);
            let body = aead_open(self.method, &body_key, &raw[4..16], &data[body_offset..])
                .map_err(|_| {
                    Error::Protocol("shadowsocks-2022: failed to decrypt aes udp body".into())
                })?;
            (session_id, packet_id, psk, tag, body)
        };
        let (_, dest, payload) = parse_plain_packet(session_id, &body, HEADER_CLIENT)?;
        let mut sessions = self.sessions.lock().unwrap();
        let now = now_unix() as i64;
        sessions.retain(|_, s| now - s.last_active < 500);
        let session = sessions.entry(session_id).or_insert_with(|| {
            let mut id = [0u8; 8];
            loop {
                random_bytes(&mut id);
                if id != [0; 8] {
                    break;
                }
            }
            ServerSession {
                window: SlidingWindow::default(),
                psk: psk.clone(),
                tag: tag.clone(),
                server_session_id: u64::from_be_bytes(id),
                server_packet_id: 0,
                last_active: now,
            }
        });
        if session.tag != tag {
            return Err(Error::Protocol(
                "shadowsocks-2022: packet id not unique".into(),
            ));
        }
        if !session.window.check_and_add(packet_id) {
            return Err(Error::Protocol(
                "shadowsocks-2022: packet id not unique".into(),
            ));
        }
        session.last_active = now;
        Ok((session_id, tag, dest, payload))
    }
    /// Encode a reply for a known client session.
    pub fn encode_reply(
        &self,
        client_session_id: u64,
        dest: &Destination,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let (psk, server_session_id, packet_id) = {
            let mut sessions = self.sessions.lock().unwrap();
            let session = sessions.get_mut(&client_session_id).ok_or_else(|| {
                Error::Protocol("shadowsocks-2022: client connection closed".into())
            })?;
            let packet_id = session.server_packet_id;
            session.server_packet_id += 1;
            session.last_active = now_unix() as i64;
            (session.psk.clone(), session.server_session_id, packet_id)
        };
        let body = plain_server_body(client_session_id, dest, payload);
        if self.method.is_chacha() {
            let mut nonce = [0u8; 24];
            random_bytes(&mut nonce);
            let mut plain = Vec::new();
            plain.extend(server_session_id.to_be_bytes());
            plain.extend(packet_id.to_be_bytes());
            plain.extend(body);
            let mut out = nonce.to_vec();
            out.extend(xchacha_seal(&psk, &nonce, &plain)?);
            return Ok(out);
        }
        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&server_session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut out = aes_block_encrypt(&psk, &raw_header).to_vec();
        let body_key = session_subkey(self.method, &psk, &raw_header[..8]);
        out.extend(aead_seal(
            self.method,
            &body_key,
            &raw_header[4..16],
            &body,
        )?);
        Ok(out)
    }
}

pub type SharedSaltFilter = Arc<Mutex<HashMap<[u8; 32], i64>>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn dest() -> Destination {
        Destination::udp(Address::Domain("example.com".into()), 53)
    }

    #[test]
    fn tcp_roundtrip_all_methods() {
        for method in [
            Method::Aes128Gcm,
            Method::Aes256Gcm,
            Method::ChaCha20Poly1305,
        ] {
            let psk = vec![7u8; method.key_len()];
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let (client_side, server_side) = tokio::io::duplex(64 * 1024);
                let filter: SharedSaltFilter = Default::default();
                let psk2 = psk.clone();
                let server = tokio::spawn(async move {
                    let mut stream: BoxStream = Box::pin(server_side);
                    let resolve = |_: Option<[u8; 16]>, _: &[u8]| {
                        Ok::<_, Error>((psk2.clone(), String::new()))
                    };
                    let (header, user_psk, _) =
                        read_request_header(&mut stream, method, &resolve, false, &filter)
                            .await
                            .unwrap();
                    assert_eq!(header.destination.port, 53);
                    let mut plain = server_stream(
                        stream,
                        method,
                        user_psk,
                        header.client_salt.clone(),
                        header.read_key.clone(),
                        header.read_nonce,
                        header.early_data.clone(),
                    );
                    let mut buf = [0u8; 5];
                    plain.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello");
                    plain.write_all(b"world!").await.unwrap();
                    plain.flush().await.unwrap();
                });
                let mut client = client_stream(
                    Box::pin(client_side),
                    method,
                    vec![psk],
                    Destination::tcp(Address::Domain("example.com".into()), 53),
                )
                .await
                .unwrap();
                client.write_all(b"hello").await.unwrap();
                client.flush().await.unwrap();
                let mut buf = [0u8; 6];
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"world!");
                server.await.unwrap();
            });
        }
    }

    #[test]
    fn udp_roundtrip_and_replay() {
        for method in [
            Method::Aes128Gcm,
            Method::Aes256Gcm,
            Method::ChaCha20Poly1305,
        ] {
            let psk = vec![9u8; method.key_len()];
            let mut client = ClientUdpSession::new(method, vec![psk.clone()]).unwrap();
            let server = ServerUdpCodec::new(method, psk.clone(), false);
            let resolve = |_: Option<[u8; 16]>| Ok::<_, Error>((psk.clone(), "u".into()));
            let packet = client.encode(&dest(), b"query").unwrap();
            let (session_id, tag, got_dest, payload) = server.decode(&packet, &resolve).unwrap();
            assert_eq!(tag, "u");
            assert_eq!(got_dest.port, 53);
            assert_eq!(payload, b"query");
            // Replay rejected.
            assert!(server.decode(&packet, &resolve).is_err());
            let reply = server.encode_reply(session_id, &dest(), b"answer").unwrap();
            let decoded = client.decode(&reply).unwrap();
            assert_eq!(decoded.payload, b"answer");
            assert!(client.decode(&reply).is_err());
        }
    }

    #[test]
    fn udp_multi_user_eih() {
        let method = Method::Aes256Gcm;
        let master = vec![1u8; 32];
        let user = vec![2u8; 32];
        let mut client = ClientUdpSession::new(method, vec![master.clone(), user.clone()]).unwrap();
        let server = ServerUdpCodec::new(method, master, true);
        let want_hash = user_psk_hash(&user);
        let user2 = user.clone();
        let resolve = move |hash: Option<[u8; 16]>| {
            if hash == Some(want_hash) {
                Ok::<_, Error>((user2.clone(), "alice".into()))
            } else {
                Err(Error::AuthFailed("user not found".into()))
            }
        };
        let packet = client.encode(&dest(), b"q").unwrap();
        let (session_id, tag, _, payload) = server.decode(&packet, &resolve).unwrap();
        assert_eq!(tag, "alice");
        assert_eq!(payload, b"q");
        let reply = server.encode_reply(session_id, &dest(), b"a").unwrap();
        assert_eq!(client.decode(&reply).unwrap().payload, b"a");
    }
}
