use super::common::{
    AeadConn, CommonConn, MAX_NONCE, create_padding, decode_header, decode_length, encode_length,
    parse_padding,
};
use super::xor::{CtrStream, XorState, new_ctr};
use crate::common::crypto::{blake3, rand_between};
use crate::common::errors::{Error, Result};
use crate::common::net::BoxStream;
use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport, Seed};
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

enum NfsSKey {
    X25519(StaticSecret),
    MlKem768(Box<DecapsulationKey768>),
}

struct ServerSession {
    pfs_key: Vec<u8>,
    nfs_keys: Mutex<HashSet<[u8; 32]>>,
}

#[derive(Default)]
struct TicketState {
    closed: bool,
    lasts: HashMap<i64, [u8; 16]>,
    tickets: Vec<[u8; 16]>,
    sessions: HashMap<[u8; 16], Arc<ServerSession>>,
}

/// Go `encryption.ServerInstance`: NFS authentication keys plus the
/// 0-RTT ticket sessions shared by every connection of one inbound.
pub struct ServerInstance {
    nfs_s_keys: Vec<NfsSKey>,
    nfs_p_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    tickets: Option<Arc<Mutex<TicketState>>>,
}

impl ServerInstance {
    /// Go `ServerInstance.Init`.
    pub fn init(
        nfs_s_keys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> Result<Self> {
        let l = nfs_s_keys_bytes.len();
        if l == 0 {
            return Err(Error::Config("empty nfsSKeysBytes".into()));
        }
        let mut nfs_s_keys = Vec::with_capacity(l);
        let mut nfs_p_keys_bytes = Vec::with_capacity(l);
        let mut hash32s = Vec::with_capacity(l);
        let mut relays_length = 0usize;
        for k in &nfs_s_keys_bytes {
            if k.len() == 32 {
                let secret = StaticSecret::from(<[u8; 32]>::try_from(&k[..32]).unwrap());
                nfs_p_keys_bytes.push(PublicKey::from(&secret).as_bytes().to_vec());
                nfs_s_keys.push(NfsSKey::X25519(secret));
                relays_length += 32 + 32;
            } else {
                let seed: Seed = k
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Config("invalid ML-KEM-768 seed".into()))?;
                let dk = DecapsulationKey768::from_seed(seed);
                nfs_p_keys_bytes.push(dk.encapsulation_key().to_bytes().to_vec());
                nfs_s_keys.push(NfsSKey::MlKem768(Box::new(dk)));
                relays_length += 1088 + 32;
            }
            hash32s.push(blake3::sum256(nfs_p_keys_bytes.last().unwrap()));
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(padding)?;
        let tickets = if seconds_from > 0 || seconds_to > 0 {
            let state = Arc::new(Mutex::new(TicketState::default()));
            // Go ticket cleanup goroutine: every minute, drop the
            // sessions whose ticket was issued before `last`.
            if tokio::runtime::Handle::try_current().is_ok() {
                let state = state.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        let mut state = state.lock().unwrap();
                        if state.closed {
                            return;
                        }
                        let minute = unix_now() / 60;
                        let last = state.lasts.remove(&minute);
                        state.lasts.remove(&(minute - 1)); // for insurance
                        if let Some(last) = last
                            && last != [0u8; 16]
                        {
                            let mut keep_from = None;
                            for j in 0..state.tickets.len() {
                                let ticket = state.tickets[j];
                                state.sessions.remove(&ticket);
                                if ticket == last {
                                    keep_from = Some(j + 1);
                                    break;
                                }
                            }
                            if let Some(keep_from) = keep_from {
                                state.tickets.drain(..keep_from);
                            }
                        }
                    }
                });
            }
            Some(state)
        } else {
            None
        };
        Ok(Self {
            nfs_s_keys,
            nfs_p_keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            tickets,
        })
    }

    /// Go `ServerInstance.Close`.
    pub fn close(&self) {
        if let Some(tickets) = &self.tickets {
            tickets.lock().unwrap().closed = true;
        }
    }

    /// Go `ServerInstance.Handshake`. `fallback`, when given,
    /// collects the bytes read before authentication succeeds so the
    /// caller can replay them to a fallback dest (Go clears it once
    /// the length decrypts).
    pub async fn handshake(
        &self,
        mut conn: BoxStream,
        mut fallback: Option<&mut Vec<u8>>,
    ) -> Result<BoxStream> {
        let mut c = CommonConn::new(Box::pin(tokio::io::empty()), true);

        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        if let Some(fallback) = fallback.as_deref_mut() {
            fallback.extend_from_slice(&iv_and_relays);
        }
        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<CtrStream> = None;
        let mut offset = 16usize;
        for (j, k) in self.nfs_s_keys.iter().enumerate() {
            if let Some(ctr) = &mut last_ctr {
                ctr.xor_key_stream(&mut iv_and_relays[offset..offset + 32]);
            }
            let index = match k {
                NfsSKey::MlKem768(_) => 1088,
                NfsSKey::X25519(_) => 32,
            };
            if self.xor_mode > 0 {
                // We don't use buggy elligator2, because we have PSK :)
                new_ctr(&self.nfs_p_keys_bytes[j], &iv)
                    .xor_key_stream(&mut iv_and_relays[offset..offset + index]);
            }
            match k {
                NfsSKey::X25519(secret) => {
                    let peer: [u8; 32] = iv_and_relays[offset..offset + 32].try_into().unwrap();
                    if peer[31] > 127 {
                        // We just don't want the observer to change
                        // even one bit without breaking the connection,
                        // though it has nothing to do with security.
                        return Err(Error::Protocol(
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0"
                                .into(),
                        ));
                    }
                    let shared = secret.diffie_hellman(&PublicKey::from(peer));
                    if !shared.was_contributory() {
                        return Err(Error::Crypto(
                            "crypto/ecdh: bad X25519 remote ECDH input: low order point".into(),
                        ));
                    }
                    nfs_key = shared.as_bytes().to_vec();
                }
                NfsSKey::MlKem768(dk) => {
                    let shared = dk
                        .decapsulate_slice(&iv_and_relays[offset..offset + index])
                        .map_err(|_| Error::Crypto("mlkem: invalid ciphertext length".into()))?;
                    nfs_key = shared.to_vec();
                }
            }
            if j == self.nfs_s_keys.len() - 1 {
                break;
            }
            offset += index;
            let mut ctr = new_ctr(&nfs_key, &iv);
            ctr.xor_key_stream(&mut iv_and_relays[offset..offset + 32]);
            if iv_and_relays[offset..offset + 32] != self.hash32s[j + 1] {
                return Err(Error::Protocol(format!(
                    "unexpected hash32: [{}]",
                    iv_and_relays[offset..offset + 32]
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                )));
            }
            last_ctr = Some(ctr);
            offset += 32;
        }
        let mut nfs_aead = AeadConn::new(&iv, &nfs_key, c.use_aes);

        let mut encrypted_length = vec![0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        if let Some(fallback) = fallback.as_deref_mut() {
            fallback.extend_from_slice(&encrypted_length);
        }
        let decrypted_length = match nfs_aead.open(None, &encrypted_length, &[]) {
            Ok(plain) => plain,
            Err(_) => {
                c.use_aes = !c.use_aes;
                nfs_aead = AeadConn::new(&iv, &nfs_key, c.use_aes);
                nfs_aead.open(None, &encrypted_length, &[])?
            }
        };
        if let Some(fallback) = fallback.as_deref_mut() {
            fallback.clear();
        }
        let length = decode_length(&decrypted_length);

        if length == 32 {
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(Error::Protocol("0-RTT is not allowed".into()));
            }
            let mut encrypted_ticket = vec![0u8; 32];
            conn.read_exact(&mut encrypted_ticket).await?;
            let ticket = nfs_aead.open(None, &encrypted_ticket, &[])?;
            let ticket_key: [u8; 16] = ticket[..16].try_into().unwrap();
            let session = self
                .tickets
                .as_ref()
                .and_then(|tickets| tickets.lock().unwrap().sessions.get(&ticket_key).cloned());
            let Some(session) = session else {
                // Matches 1-RTT's server hello length for "random",
                // though it is not important, just for example.
                let mut noises = vec![0u8; rand_between(1279, 2279) as usize];
                loop {
                    rand::thread_rng().fill_bytes(&mut noises);
                    if decode_header(&noises).is_err() {
                        break;
                    }
                }
                let _ = conn.write_all(&noises).await;
                return Err(Error::Protocol("expired ticket".into()));
            };
            {
                let mut nfs_keys = session.nfs_keys.lock().unwrap();
                let nfs_key_id: [u8; 32] = nfs_key[..32].try_into().unwrap();
                if !nfs_keys.insert(nfs_key_id) {
                    // Prevents bad client also.
                    return Err(Error::Protocol("replay detected".into()));
                }
            }
            // The same nfsKey links the upload & download (prevents
            // server -> client's another request).
            c.united_key = [session.pfs_key.clone(), nfs_key.clone()].concat();
            let mut pre_write = vec![0u8; 16];
            // Always trust yourself, not the client (also prevents
            // being parsed as TLS thus causing false interruption
            // for "native" and "xorpub").
            rand::thread_rng().fill_bytes(&mut pre_write);
            c.aead = AeadConn::new(&pre_write, &c.united_key, c.use_aes);
            // Unchangeable ctx (prevents server -> server), and
            // different ctx length for upload / download (prevents
            // client -> client).
            c.peer_aead = Some(AeadConn::new(&encrypted_ticket, &c.united_key, c.use_aes));
            c.pre_write = Some(pre_write.clone());
            if self.xor_mode == 2 {
                // It doesn't matter if the attacker sends the
                // client's iv back to the client.
                c.xor = Some(XorState::new(
                    new_ctr(&c.united_key, &pre_write),
                    Some(new_ctr(&c.united_key, &iv)),
                    16,
                    0,
                ));
            }
            c.inner = conn;
            c.begin_read();
            return Ok(Box::pin(c));
        }

        if length < 1184 + 32 + 16 {
            // Client may send more public keys in a future version.
            return Err(Error::Protocol("too short length".into()));
        }
        let mut encrypted_pfs_public_key = vec![0u8; length];
        conn.read_exact(&mut encrypted_pfs_public_key).await?;
        let pfs_public_key_peer = nfs_aead.open(None, &encrypted_pfs_public_key, &[])?;
        let ek_key: &ml_kem::Key<EncapsulationKey768> = pfs_public_key_peer[..1184]
            .try_into()
            .map_err(|_| Error::Crypto("mlkem: invalid encapsulation key length".into()))?;
        let mlkem768_e_key = EncapsulationKey768::new(ek_key)
            .map_err(|_| Error::Crypto("mlkem: invalid encapsulation key".into()))?;
        let (encapsulated_pfs_key, mlkem768_key) = mlkem768_e_key.encapsulate();
        let peer_x25519: [u8; 32] = pfs_public_key_peer[1184..1184 + 32].try_into().unwrap();
        let x25519_s_key = StaticSecret::random_from_rng(rand::thread_rng());
        let x25519_key = x25519_s_key.diffie_hellman(&PublicKey::from(peer_x25519));
        if !x25519_key.was_contributory() {
            return Err(Error::Crypto(
                "crypto/ecdh: bad X25519 remote ECDH input: low order point".into(),
            ));
        }
        let mut pfs_key = mlkem768_key.to_vec();
        pfs_key.extend_from_slice(x25519_key.as_bytes());
        let mut pfs_public_key = encapsulated_pfs_key.to_vec();
        pfs_public_key.extend_from_slice(PublicKey::from(&x25519_s_key).as_bytes());
        c.united_key = [pfs_key.clone(), nfs_key.clone()].concat();
        c.aead = AeadConn::new(&pfs_public_key, &c.united_key, c.use_aes);
        c.peer_aead = Some(AeadConn::new(
            &pfs_public_key_peer[..1184 + 32],
            &c.united_key,
            c.use_aes,
        ));

        let mut ticket = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut ticket);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_length(seconds.max(0) as usize));
        if seconds > 0
            && let Some(tickets) = &self.tickets
        {
            let mut state = tickets.lock().unwrap();
            state.lasts.insert(
                (unix_now() + self.seconds_from.max(self.seconds_to)) / 60 + 2,
                ticket,
            );
            state.tickets.push(ticket);
            state.sessions.insert(
                ticket,
                Arc::new(ServerSession {
                    pfs_key: pfs_key.clone(),
                    nfs_keys: Mutex::new(HashSet::new()),
                }),
            );
        }

        let pfs_key_exchange_length = 1088 + 32 + 16;
        let encrypted_ticket_length = 32;
        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut server_hello =
            vec![0u8; pfs_key_exchange_length + encrypted_ticket_length + padding_length];
        let sealed = nfs_aead.seal(Some(MAX_NONCE), &pfs_public_key, &[]);
        server_hello[..pfs_key_exchange_length].copy_from_slice(&sealed);
        let sealed = c.aead.seal(None, &ticket, &[]);
        server_hello[pfs_key_exchange_length..pfs_key_exchange_length + encrypted_ticket_length]
            .copy_from_slice(&sealed);
        let padding_start = pfs_key_exchange_length + encrypted_ticket_length;
        let sealed = c.aead.seal(None, &encode_length(padding_length - 18), &[]);
        server_hello[padding_start..padding_start + 18].copy_from_slice(&sealed);
        let padding_plain =
            server_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = c.aead.seal(None, &padding_plain, &[]);
        server_hello[padding_start + 18..padding_start + padding_length].copy_from_slice(&sealed);

        padding_lens[0] = pfs_key_exchange_length + encrypted_ticket_length + padding_lens[0];
        // Sends padding in a fragmented way, to create a variable
        // traffic pattern, before the inner VLESS flow takes control.
        let mut rest: &[u8] = &server_hello;
        for (i, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&rest[..*l]).await?;
                rest = &rest[*l..];
            }
            if padding_gaps.len() > i && !padding_gaps[i].is_zero() {
                tokio::time::sleep(padding_gaps[i]).await;
            }
        }

        // Important: allows the client to send padding slowly,
        // eliminating the 1-RTT traffic pattern.
        let mut encrypted_length = vec![0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        let length_plain = nfs_aead.open(None, &encrypted_length, &[])?;
        let mut encrypted_padding = vec![0u8; decode_length(&length_plain)];
        conn.read_exact(&mut encrypted_padding).await?;
        nfs_aead.open(None, &encrypted_padding, &[])?;

        if self.xor_mode == 2 {
            c.xor = Some(XorState::new(
                new_ctr(&c.united_key, &ticket),
                Some(new_ctr(&c.united_key, &iv)),
                0,
                0,
            ));
        }
        c.inner = conn;
        c.begin_read();
        Ok(Box::pin(c))
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
