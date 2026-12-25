use super::common::{
    AeadConn, CommonConn, MAX_NONCE, create_padding, decode_length, encode_length,
    has_aes_gcm_hardware_support, parse_padding,
};
use super::xor::{CtrStream, XorState, new_ctr};
use crate::common::crypto::blake3;
use crate::common::crypto::x25519::{PublicKey, StaticSecret};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768};
use rand::Rng;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum NfsPKey {
    X25519([u8; 32]),
    MlKem768(Box<EncapsulationKey768>),
}

/// Go `encryption.ClientInstance`: NFS (non-forward-secret)
/// authentication keys plus the 0-RTT ticket state shared by every
/// connection of one outbound.
pub struct ClientInstance {
    nfs_p_keys: Vec<NfsPKey>,
    nfs_p_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    state: RwLock<ClientState>,
}

#[derive(Default)]
struct ClientState {
    expire: Option<SystemTime>, // wall clock: monotonic stops while device sleeps (Go #7692)
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
}

impl ClientInstance {
    /// Go `ClientInstance.Init`.
    pub fn init(
        nfs_p_keys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> Result<Self> {
        let l = nfs_p_keys_bytes.len();
        if l == 0 {
            return Err(Error::Config("empty nfsPKeysBytes".into()));
        }
        let mut nfs_p_keys = Vec::with_capacity(l);
        let mut hash32s = Vec::with_capacity(l);
        let mut relays_length = 0usize;
        for k in &nfs_p_keys_bytes {
            if k.len() == 32 {
                nfs_p_keys.push(NfsPKey::X25519(k[..32].try_into().unwrap()));
                relays_length += 32 + 32;
            } else {
                let key: &ml_kem::Key<EncapsulationKey768> = k
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Config("invalid ML-KEM-768 encapsulation key".into()))?;
                let ek = EncapsulationKey768::new(key)
                    .map_err(|_| Error::Config("invalid ML-KEM-768 encapsulation key".into()))?;
                nfs_p_keys.push(NfsPKey::MlKem768(Box::new(ek)));
                relays_length += 1088 + 32;
            }
            hash32s.push(blake3::sum256(k));
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(padding)?;
        Ok(Self {
            nfs_p_keys,
            nfs_p_keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            state: RwLock::new(ClientState::default()),
        })
    }

    /// Go `CommonConn.Read` 0-RTT expiry: the server answered with
    /// noise instead of a record header, so the ticket is dead.
    pub fn expire_if_current(&self, united_key: &[u8]) {
        let mut state = self.state.write().unwrap();
        if united_key.starts_with(&state.pfs_key) {
            state.expire = Some(SystemTime::now());
        }
    }

    /// Go `ClientInstance.Handshake`.
    pub async fn handshake(self: &Arc<Self>, mut conn: BoxStream) -> Result<BoxStream> {
        let use_aes = has_aes_gcm_hardware_support();
        let mut c = CommonConn::new(
            // Placeholder, replaced once the hello is written: the
            // handshake itself reads/writes the raw conn like Go.
            Box::pin(tokio::io::empty()),
            use_aes,
        );

        let iv_and_relays_length = 16 + self.relays_length;
        let pfs_key_exchange_length = 18 + 1184 + 32 + 16;
        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut client_hello =
            vec![0u8; iv_and_relays_length + pfs_key_exchange_length + padding_length];

        let iv: [u8; 16] = {
            let mut iv = [0u8; 16];
            rand::rng().fill_bytes(&mut iv);
            client_hello[..16].copy_from_slice(&iv);
            iv
        };
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<CtrStream> = None;
        let mut offset = 16usize;
        for (j, k) in self.nfs_p_keys.iter().enumerate() {
            let mut index = 32usize;
            match k {
                NfsPKey::X25519(peer) => {
                    let private_key = StaticSecret::from(rand::random::<[u8; 32]>());
                    client_hello[offset..offset + 32]
                        .copy_from_slice(PublicKey::from(&private_key).as_bytes());
                    let shared = private_key.diffie_hellman(&PublicKey::from(*peer));
                    if !shared.was_contributory() {
                        return Err(Error::Crypto(
                            "crypto/ecdh: bad X25519 remote ECDH input: low order point".into(),
                        ));
                    }
                    nfs_key = shared.as_bytes().to_vec();
                }
                NfsPKey::MlKem768(ek) => {
                    let (ciphertext, shared) = ek.encapsulate();
                    client_hello[offset..offset + 1088].copy_from_slice(&ciphertext);
                    nfs_key = shared.to_vec();
                    index = 1088;
                }
            }
            if self.xor_mode > 0 {
                // This xor can (others can't) be recovered by the
                // client's config, revealing an X25519 public key /
                // ML-KEM-768 ciphertext, that's why "native" values.
                new_ctr(&self.nfs_p_keys_bytes[j], &iv)
                    .xor_key_stream(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = &mut last_ctr {
                ctr.xor_key_stream(&mut client_hello[offset..offset + 32]);
            }
            if j == self.nfs_p_keys.len() - 1 {
                break;
            }
            let mut ctr = new_ctr(&nfs_key, &iv);
            let mut hash = self.hash32s[j + 1];
            ctr.xor_key_stream(&mut hash);
            client_hello[offset + index..offset + index + 32].copy_from_slice(&hash);
            last_ctr = Some(ctr);
            offset += index + 32;
        }
        let mut nfs_aead = AeadConn::new(&iv, &nfs_key, use_aes);

        if self.seconds > 0 {
            let state = self.state.read().unwrap();
            if state
                .expire
                .is_some_and(|expire| SystemTime::now() < expire)
            {
                c.client = Some(self.clone());
                c.united_key = [state.pfs_key.clone(), nfs_key.clone()].concat();
                let sealed = nfs_aead.seal(None, &encode_length(32), &[]);
                client_hello[iv_and_relays_length..iv_and_relays_length + 18]
                    .copy_from_slice(&sealed);
                let sealed = nfs_aead.seal(None, &state.ticket, &[]);
                client_hello[iv_and_relays_length + 18..iv_and_relays_length + 18 + 32]
                    .copy_from_slice(&sealed);
                drop(state);
                c.pre_write = Some(client_hello[..iv_and_relays_length + 18 + 32].to_vec());
                c.aead = AeadConn::new(
                    &client_hello[iv_and_relays_length + 18..iv_and_relays_length + 18 + 32],
                    &c.united_key,
                    use_aes,
                );
                if self.xor_mode == 2 {
                    let out_skip = c.pre_write.as_ref().unwrap().len();
                    c.xor = Some(XorState::new(
                        new_ctr(&c.united_key, &iv),
                        None,
                        out_skip,
                        16,
                    ));
                }
                c.inner = conn;
                c.begin_read();
                return Ok(Box::pin(c));
            }
        }

        let pfs_start = iv_and_relays_length;
        let sealed = nfs_aead.seal(None, &encode_length(pfs_key_exchange_length - 18), &[]);
        client_hello[pfs_start..pfs_start + 18].copy_from_slice(&sealed);
        let (mlkem768_d_key, mlkem768_e_key) = MlKem768::generate_keypair();
        let x25519_s_key = StaticSecret::from(rand::random::<[u8; 32]>());
        let mut pfs_public_key = mlkem768_e_key.to_bytes().to_vec();
        pfs_public_key.extend_from_slice(PublicKey::from(&x25519_s_key).as_bytes());
        let sealed = nfs_aead.seal(None, &pfs_public_key, &[]);
        client_hello[pfs_start + 18..pfs_start + pfs_key_exchange_length].copy_from_slice(&sealed);

        let padding_start = iv_and_relays_length + pfs_key_exchange_length;
        let sealed = nfs_aead.seal(None, &encode_length(padding_length - 18), &[]);
        client_hello[padding_start..padding_start + 18].copy_from_slice(&sealed);
        let padding_plain =
            client_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = nfs_aead.seal(None, &padding_plain, &[]);
        client_hello[padding_start + 18..padding_start + padding_length].copy_from_slice(&sealed);

        padding_lens[0] += iv_and_relays_length + pfs_key_exchange_length;
        // Sends padding in a fragmented way, to create a variable
        // traffic pattern, before the inner VLESS flow takes control.
        let mut rest: &[u8] = &client_hello;
        for (i, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&rest[..*l]).await?;
                rest = &rest[*l..];
            }
            if padding_gaps.len() > i && !padding_gaps[i].is_zero() {
                tokio::time::sleep(padding_gaps[i]).await;
            }
        }

        let mut encrypted_pfs_public_key = vec![0u8; 1088 + 32 + 16];
        conn.read_exact(&mut encrypted_pfs_public_key).await?;
        // Go ignores this Open error and decapsulates whatever came
        // back; a wrong key then fails the ticket Open below.
        let pfs_public_key_peer = nfs_aead
            .open(Some(MAX_NONCE), &encrypted_pfs_public_key, &[])
            .unwrap_or_else(|_| encrypted_pfs_public_key[..1088 + 32].to_vec());
        let mlkem768_key = mlkem768_d_key
            .decapsulate_slice(&pfs_public_key_peer[..1088])
            .map_err(|_| Error::Crypto("mlkem: invalid ciphertext length".into()))?;
        let peer_x25519: [u8; 32] = pfs_public_key_peer[1088..1088 + 32].try_into().unwrap();
        let x25519_key = x25519_s_key.diffie_hellman(&PublicKey::from(peer_x25519));
        if !x25519_key.was_contributory() {
            return Err(Error::Crypto(
                "crypto/ecdh: bad X25519 remote ECDH input: low order point".into(),
            ));
        }
        let mut pfs_key = mlkem768_key.to_vec();
        pfs_key.extend_from_slice(x25519_key.as_bytes());
        c.united_key = [pfs_key.clone(), nfs_key.clone()].concat();
        c.aead = AeadConn::new(&pfs_public_key, &c.united_key, use_aes);
        c.peer_aead = Some(AeadConn::new(
            &pfs_public_key_peer[..1088 + 32],
            &c.united_key,
            use_aes,
        ));

        let mut encrypted_ticket = vec![0u8; 32];
        conn.read_exact(&mut encrypted_ticket).await?;
        let ticket = c
            .peer_aead
            .as_mut()
            .unwrap()
            .open(None, &encrypted_ticket, &[])?;
        let seconds = decode_length(&ticket);

        if self.seconds > 0 && seconds > 0 {
            let mut state = self.state.write().unwrap();
            state.expire = Some(SystemTime::now() + Duration::from_secs(seconds as u64));
            state.pfs_key = pfs_key;
            state.ticket = ticket[..16].to_vec();
        }

        let mut encrypted_length = vec![0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        let length_plain = c
            .peer_aead
            .as_mut()
            .unwrap()
            .open(None, &encrypted_length, &[])?;
        let length = decode_length(&length_plain);
        // Important: allows the server to send padding slowly,
        // eliminating the 1-RTT traffic pattern.
        c.peer_padding = Some(length);

        if self.xor_mode == 2 {
            c.xor = Some(XorState::new(
                new_ctr(&c.united_key, &iv),
                Some(new_ctr(&c.united_key, &ticket[..16])),
                0,
                length,
            ));
        }
        c.inner = conn;
        c.begin_read();
        Ok(Box::pin(c))
    }
}
