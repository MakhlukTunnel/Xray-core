use crate::common::crypto::blake3;
use aes::cipher::{BlockEncrypt, KeyInit};

use super::common::decode_header_len;

/// AES-256-CTR stream, Go `encryption.NewCTR`: key is
/// `blake3.DeriveKey("VLESS", key)`, counter is the 128-bit
/// big-endian IV incremented per block (Go `cipher.NewCTR`).
pub struct CtrStream {
    cipher: aes::Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    offset: usize,
}

pub fn new_ctr(key: &[u8], iv: &[u8]) -> CtrStream {
    let k = blake3::derive_key(b"VLESS", key);
    let mut counter = [0u8; 16];
    counter.copy_from_slice(&iv[..16]);
    CtrStream {
        cipher: aes::Aes256::new_from_slice(&k).unwrap(),
        counter,
        keystream: [0; 16],
        offset: 16,
    }
}

impl CtrStream {
    pub fn xor_key_stream(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.offset == 16 {
                let mut block =
                    aes::cipher::generic_array::GenericArray::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                // Go cipher.NewCTR: big-endian 128-bit increment.
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.offset = 0;
            }
            *byte ^= self.keystream[self.offset];
            self.offset += 1;
        }
    }
}

/// Go `encryption.XorConn` header-xor state, applied to the raw byte
/// stream below `CommonConn` (xorMode "random" = 2): only the 5-byte
/// record headers are xored, payloads are skipped by length.
pub struct XorState {
    pub ctr: CtrStream,
    pub peer_ctr: Option<CtrStream>,
    out_skip: usize,
    out_header: Vec<u8>,
    in_skip: usize,
    in_header: Vec<u8>,
}

impl XorState {
    pub fn new(
        ctr: CtrStream,
        peer_ctr: Option<CtrStream>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            ctr,
            peer_ctr,
            out_skip,
            out_header: Vec::with_capacity(5),
            in_skip,
            in_header: Vec::with_capacity(5),
        }
    }

    /// Go `XorConn.Write` transform, in place, once per write call.
    pub fn write_transform(&mut self, b: &mut [u8]) {
        let mut p = 0usize;
        loop {
            if b.len() - p <= self.out_skip {
                self.out_skip -= b.len() - p;
                break;
            }
            p += self.out_skip;
            self.out_skip = 0;
            let need = 5 - self.out_header.len();
            if b.len() - p < need {
                self.out_header.extend_from_slice(&b[p..]);
                self.ctr.xor_key_stream(&mut b[p..]);
                break;
            }
            let mut header = self.out_header.clone();
            header.extend_from_slice(&b[p..p + need]);
            self.out_skip = decode_header_len(&header);
            self.out_header.clear();
            self.ctr.xor_key_stream(&mut b[p..p + need]);
            p += need;
        }
    }

    /// Go `XorConn.Read` transform, in place, once per read call.
    /// Note Go stores the already-xored partial header in `InHeader`,
    /// so a header split across reads decodes as length 0; that
    /// behavior is preserved here.
    pub fn read_transform(&mut self, b: &mut [u8]) {
        // Go XorConn.Read decrements InSkip before touching PeerCTR,
        // which is still nil while the client 0-RTT server random
        // (inSkip = 16) is being skipped.
        let mut p = 0usize;
        loop {
            if b.len() - p <= self.in_skip {
                self.in_skip -= b.len() - p;
                break;
            }
            p += self.in_skip;
            self.in_skip = 0;
            let need = 5 - self.in_header.len();
            if b.len() - p < need {
                if let Some(peer_ctr) = &mut self.peer_ctr {
                    peer_ctr.xor_key_stream(&mut b[p..]);
                }
                self.in_header.extend_from_slice(&b[p..]);
                break;
            }
            if let Some(peer_ctr) = &mut self.peer_ctr {
                peer_ctr.xor_key_stream(&mut b[p..p + need]);
            }
            let mut header = self.in_header.clone();
            header.extend_from_slice(&b[p..p + need]);
            self.in_skip = decode_header_len(&header);
            self.in_header.clear();
            p += need;
        }
    }
}
