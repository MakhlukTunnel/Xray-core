//! BLAKE3 (hash + key derivation) following the BLAKE3 specification.
//!
//! Go Xray uses `lukechampine.com/blake3` `Sum256` and
//! `DeriveKey(out, string(ctx), key)` where `ctx` is arbitrary bytes
//! (an IV, a public key, ...), so the context cannot go through the
//! `blake3` crate's `&str` context API. This is a direct port of the
//! reference algorithm: chunk chaining values, parent nodes and the
//! derive-key context/material flags.

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let old = *m;
    for i in 0..16 {
        m[i] = old[MSG_PERMUTATION[i]];
    }
}

fn compress(
    cv: &[u32; 8],
    block: &[u8; BLOCK_LEN],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    round(&mut state, &m);
    for _ in 0..6 {
        permute(&mut m);
        round(&mut state, &m);
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

struct Output {
    input_cv: [u32; 8],
    block: [u8; BLOCK_LEN],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        let words = compress(
            &self.input_cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags,
        );
        words[..8].try_into().unwrap()
    }

    fn root_bytes(&self, out: &mut [u8]) {
        let mut offset = 0usize;
        let mut counter = 0u64;
        while offset < out.len() {
            let words = compress(
                &self.input_cv,
                &self.block,
                counter,
                self.block_len,
                self.flags | ROOT,
            );
            for word in words {
                for byte in word.to_le_bytes() {
                    if offset >= out.len() {
                        return;
                    }
                    out[offset] = byte;
                    offset += 1;
                }
            }
            counter += 1;
        }
    }
}

struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key,
            chunk_counter,
            buf: [0; BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * self.blocks_compressed as usize + self.buf_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == BLOCK_LEN {
                let words = compress(
                    &self.cv,
                    &self.buf,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                );
                self.cv = words[..8].try_into().unwrap();
                self.blocks_compressed += 1;
                self.buf = [0; BLOCK_LEN];
                self.buf_len = 0;
            }
            let want = BLOCK_LEN - self.buf_len;
            let take = want.min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block: self.buf,
            counter: self.chunk_counter,
            block_len: self.buf_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left: [u32; 8], right: [u32; 8], key: [u32; 8], flags: u32) -> Output {
    let mut block = [0u8; BLOCK_LEN];
    for (i, word) in left.iter().chain(right.iter()).enumerate() {
        block[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    Output {
        input_cv: key,
        block,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: flags | PARENT,
    }
}

fn parent_cv(left: [u32; 8], right: [u32; 8], key: [u32; 8], flags: u32) -> [u32; 8] {
    parent_output(left, right, key, flags).chaining_value()
}

struct Hasher {
    chunk: ChunkState,
    key: [u32; 8],
    cv_stack: Vec<[u32; 8]>,
    flags: u32,
}

impl Hasher {
    fn new(key: [u32; 8], flags: u32) -> Self {
        Self {
            chunk: ChunkState::new(key, 0, flags),
            key,
            cv_stack: Vec::new(),
            flags,
        }
    }

    fn push_stack(&mut self, mut cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            cv = parent_cv(self.cv_stack.pop().unwrap(), cv, self.key, self.flags);
            total_chunks >>= 1;
        }
        self.cv_stack.push(cv);
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk.len() == CHUNK_LEN {
                let cv = self.chunk.output().chaining_value();
                let total_chunks = self.chunk.chunk_counter + 1;
                self.push_stack(cv, total_chunks);
                self.chunk = ChunkState::new(self.key, total_chunks, self.flags);
            }
            let want = CHUNK_LEN - self.chunk.len();
            let take = want.min(input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
        }
    }

    fn finalize(&self, out: &mut [u8]) {
        let mut output = self.chunk.output();
        let mut parent_nodes_remaining = self.cv_stack.len();
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key,
                self.flags,
            );
        }
        output.root_bytes(out);
    }
}

fn hash_with(key: [u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new(key, flags);
    hasher.update(input);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// Go `blake3.Sum256`.
pub fn sum256(input: &[u8]) -> [u8; 32] {
    hash_with(IV, 0, input)
}

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for i in 0..8 {
        words[i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    words
}

/// Go `blake3.New(len(out), key)` keyed hash (XUDP GlobalID uses an
/// 8-byte output). The key words replace the IV as the initial chaining
/// value and every node carries the KEYED_HASH flag.
pub fn keyed_hash(key: &[u8; 32], input: &[u8], out: &mut [u8]) {
    let mut hasher = Hasher::new(key_words(key), KEYED_HASH);
    hasher.update(input);
    hasher.finalize(out);
}

/// Go `blake3.DeriveKey(out, string(context), key_material)` with a
/// 32-byte output. `context` is arbitrary bytes, not necessarily UTF-8.
pub fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    derive_key_out(context, key_material, &mut out);
    out
}

/// Go `blake3.DeriveKey(out, string(context), key_material)` for any
/// output length (SS2022 derives 16-byte subkeys for AES-128).
pub fn derive_key_out(context: &[u8], key_material: &[u8], out: &mut [u8]) {
    let context_key = hash_with(IV, DERIVE_KEY_CONTEXT, context);
    let mut hasher = Hasher::new(key_words(&context_key), DERIVE_KEY_MATERIAL);
    hasher.update(key_material);
    hasher.finalize(out);
}

/// Go `blake3.Sum512`.
pub fn sum512(input: &[u8]) -> [u8; 64] {
    let mut hasher = Hasher::new(IV, 0);
    hasher.update(input);
    let mut out = [0u8; 64];
    hasher.finalize(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sum256_vectors() {
        // Vectors produced by Go lukechampine.com/blake3 (the library
        // Xray-core uses), input[i] = i % 251.
        for (n, want) in [
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                3073,
                "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
            ),
            (
                8192,
                "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
            ),
        ] {
            let input: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&sum256(&input)), want, "len {n}");
        }
    }

    #[test]
    fn keyed_hash_vectors() {
        // Go lukechampine.com/blake3 New(n, key), key[i] = i, produced
        // via a test overlay on the read-only baseline (increment 215).
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        for (input, want8, want32) in [
            (
                &b"udp:127.0.0.1:12345"[..],
                "ed28a933cde4e09f",
                "ed28a933cde4e09f1b2207456ef20a3648352fed367d426d93894c3aa87b819b",
            ),
            (
                &b"udp:[::1]:53"[..],
                "9da01fdf44a5623d",
                "9da01fdf44a5623d4f78c9a69764d651fbb07207ffff1175eb699cd202e9adcd",
            ),
            (
                &b""[..],
                "73492b19995d71cd",
                "73492b19995d71cdb1e9d74decc09809eb732f1b00bc95c27cb15f9dd4d6478f",
            ),
        ] {
            let mut out8 = [0u8; 8];
            keyed_hash(&key, input, &mut out8);
            assert_eq!(hex(&out8), want8);
            let mut out32 = [0u8; 32];
            keyed_hash(&key, input, &mut out32);
            assert_eq!(hex(&out32), want32);
        }
        let mut out8 = [0u8; 8];
        keyed_hash(&[0x42u8; 32], b"udp:127.0.0.1:12345", &mut out8);
        assert_eq!(hex(&out8), "74b348be9596bc7d");
        // Multi-chunk input exercises parent nodes under KEYED_HASH.
        let long: Vec<u8> = (0..3073).map(|i| (i % 251) as u8).collect();
        let mut out32 = [0u8; 32];
        keyed_hash(&key, &long, &mut out32);
        assert_eq!(
            hex(&out32),
            "66eabf3a0a1a262221ee9eed633621a5065e4e73d098277c7de4162559edb9b4"
        );
    }

    #[test]
    fn derive_key_vectors() {
        // Same Go source; contexts are raw bytes as in VLESS encryption.
        assert_eq!(
            hex(&derive_key(b"VLESS", &[0u8; 32])),
            "cba070aba4a5351abaec59ddd8aab4f9808f6bd1a304b9f0a27031e3694fcf28"
        );
        assert_eq!(
            hex(&derive_key(&[0, 1, 2, 3], b"key material")),
            "7040f73e60f74a7a27e461902e699db7cf575c016803b131b432fb9cdd114e73"
        );
        assert_eq!(
            hex(&derive_key(&[0u8; 16], &[0u8; 96])),
            "bab6cd70121448b90b5e9c640648d9f87af1c160dc0fbd8d3829d3b602132801"
        );
        assert_eq!(
            hex(&derive_key(&[0u8; 1216], &[0u8; 64])),
            "f3626024891ea026752df7086a8b94032667d9235afa067d421f43d20fa6c54a"
        );
    }
}
