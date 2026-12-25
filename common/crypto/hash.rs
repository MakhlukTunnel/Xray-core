//! Direct hash/KDF implementations replacing the `sha1`, `sha3`,
//! `blake2` and `hkdf` crates: SHA-1 (FIPS 180-1, protocol-mandated
//! only), BLAKE2s-256 (RFC 7693), SHAKE128 (FIPS 202) and
//! HMAC/HKDF (RFC 2104/5869) over SHA-1/SHA-2. SHA-2 itself still
//! comes from the `sha2` crate. Wire bytes are pinned by the
//! known-answer tests at the bottom plus the protocol test suites
//! (VMess Shake128 masking, WireGuard/Noise BLAKE2s, Shadowsocks
//! HKDF-SHA1 subkey, REALITY HKDF-SHA256, HPKE HKDF).

use sha2::Digest as _;

// ---------------------------------------------------------------- SHA-1

#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 5], block: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let mut data = data.as_ref();
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffer_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total_len again: feed
        // the final block manually.
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 20] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

// ------------------------------------------------------------- BLAKE2s

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }
    for round in &BLAKE2S_SIGMA {
        g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
        g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
        g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
        g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
        g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
        g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
        g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
        g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Keyed BLAKE2s with `out_len` digest bytes (WireGuard mac1/mac2).
pub fn blake2s_keyed(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    debug_assert!(key.len() <= 32 && (1..=32).contains(&out_len));
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out_len as u32;
    let mut input = Vec::with_capacity(data.len() + 64);
    if !key.is_empty() {
        let mut key_block = [0u8; 64];
        key_block[..key.len()].copy_from_slice(key);
        input.extend_from_slice(&key_block);
    }
    input.extend_from_slice(data);
    let total = input.len() as u64;
    let mut offset = 0usize;
    while input.len() - offset > 64 {
        let block: [u8; 64] = input[offset..offset + 64].try_into().unwrap();
        blake2s_compress(&mut h, &block, (offset + 64) as u64, false);
        offset += 64;
    }
    let mut last_block = [0u8; 64];
    let remaining = &input[offset..];
    last_block[..remaining.len()].copy_from_slice(remaining);
    blake2s_compress(&mut h, &last_block, total, true);
    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

/// Incremental unkeyed BLAKE2s-256 (Noise hash, WireGuard labels).
#[derive(Clone)]
pub struct Blake2s256 {
    h: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Default for Blake2s256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2s256 {
    pub fn new() -> Self {
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 ^ 32;
        Self {
            h,
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let mut data = data.as_ref();
        // Keep the final (possibly full) block buffered until
        // finalize so the last-block flag and byte counter are exact.
        while !data.is_empty() {
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.total_len += 64;
                blake2s_compress(&mut self.h, &block, self.total_len, false);
                self.buffer_len = 0;
            }
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.total_len += self.buffer_len as u64;
        let mut block = [0u8; 64];
        block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
        blake2s_compress(&mut self.h, &block, self.total_len, true);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

// ------------------------------------------------------------ SHAKE128

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
// Rotation offsets indexed by lane x + 5*y.
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                // Pi: lane (x, y) moves to (y, 2x + 3y mod 5).
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    state[x + 5 * y].rotate_left(KECCAK_RHO[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

const SHAKE128_RATE: usize = 168;

/// SHAKE128 XOF reader (VMess size/padding masking).
pub struct Shake128 {
    state: [u64; 25],
    buffer: [u8; SHAKE128_RATE],
    buffer_len: usize,
    squeezing: bool,
    out_pos: usize,
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake128 {
    pub fn new() -> Self {
        Self {
            state: [0; 25],
            buffer: [0; SHAKE128_RATE],
            buffer_len: 0,
            squeezing: false,
            out_pos: SHAKE128_RATE,
        }
    }

    fn absorb_block(&mut self) {
        for i in 0..SHAKE128_RATE / 8 {
            self.state[i] ^= u64::from_le_bytes(self.buffer[i * 8..i * 8 + 8].try_into().unwrap());
        }
        keccak_f1600(&mut self.state);
    }

    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let mut data = data.as_ref();
        debug_assert!(!self.squeezing);
        while !data.is_empty() {
            let take = (SHAKE128_RATE - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == SHAKE128_RATE {
                self.absorb_block();
                self.buffer = [0; SHAKE128_RATE];
                self.buffer_len = 0;
            }
        }
    }

    fn start_squeeze(&mut self) {
        if self.squeezing {
            return;
        }
        // pad10*1 with the SHAKE suffix 1111 (0x1F in the first
        // padding byte, top bit of the final rate byte).
        self.buffer[self.buffer_len] ^= 0x1F;
        self.buffer[SHAKE128_RATE - 1] ^= 0x80;
        self.absorb_block();
        self.squeezing = true;
        self.out_pos = 0;
    }

    pub fn read(&mut self, out: &mut [u8]) {
        self.start_squeeze();
        for byte in out.iter_mut() {
            if self.out_pos == SHAKE128_RATE {
                keccak_f1600(&mut self.state);
                self.out_pos = 0;
            }
            *byte = (self.state[self.out_pos / 8] >> (8 * (self.out_pos % 8))) as u8;
            self.out_pos += 1;
        }
    }
}

// ----------------------------------------------------------- HMAC/HKDF

trait HashFn {
    const BLOCK_LEN: usize;
    const OUT_LEN: usize;
    fn digest_parts(parts: &[&[u8]]) -> Vec<u8>;
}

struct Sha1Fn;
impl HashFn for Sha1Fn {
    const BLOCK_LEN: usize = 64;
    const OUT_LEN: usize = 20;
    fn digest_parts(parts: &[&[u8]]) -> Vec<u8> {
        let mut hasher = Sha1::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().to_vec()
    }
}

macro_rules! sha2_fn {
    ($name:ident, $ty:ty, $block:expr, $out:expr) => {
        struct $name;
        impl HashFn for $name {
            const BLOCK_LEN: usize = $block;
            const OUT_LEN: usize = $out;
            fn digest_parts(parts: &[&[u8]]) -> Vec<u8> {
                let mut hasher = <$ty>::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
        }
    };
}
sha2_fn!(Sha256Fn, sha2::Sha256, 64, 32);
sha2_fn!(Sha384Fn, sha2::Sha384, 128, 48);
sha2_fn!(Sha512Fn, sha2::Sha512, 128, 64);

fn hmac<H: HashFn>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut block = vec![0u8; H::BLOCK_LEN];
    if key.len() > H::BLOCK_LEN {
        let hashed = H::digest_parts(&[key]);
        block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner_parts: Vec<&[u8]> = vec![&inner_pad];
    inner_parts.extend_from_slice(parts);
    let inner = H::digest_parts(&inner_parts);
    H::digest_parts(&[&outer_pad, &inner])
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac::<Sha256Fn>(key, &[data]).try_into().unwrap()
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    hmac::<Sha512Fn>(key, &[data]).try_into().unwrap()
}

fn hkdf_extract<H: HashFn>(salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
    let zeros = vec![0u8; H::OUT_LEN];
    hmac::<H>(salt.unwrap_or(&zeros), &[ikm])
}

fn hkdf_expand<H: HashFn>(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    if prk.len() < H::OUT_LEN {
        return Err("HKDF PRK shorter than hash output");
    }
    if out.len() > 255 * H::OUT_LEN {
        return Err("HKDF output too long");
    }
    let mut previous: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < out.len() {
        previous = hmac::<H>(prk, &[&previous, info, &[counter]]);
        let take = previous.len().min(out.len() - offset);
        out[offset..offset + take].copy_from_slice(&previous[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

fn hkdf<H: HashFn>(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    let prk = hkdf_extract::<H>(salt, ikm);
    hkdf_expand::<H>(&prk, info, out)
}

pub fn hkdf_sha1(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    hkdf::<Sha1Fn>(salt, ikm, info, out)
}

pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    hkdf::<Sha256Fn>(salt, ikm, info, out)
}

/// HPKE KDF ids: 1 = HKDF-SHA256, 2 = HKDF-SHA384, 3 = HKDF-SHA512.
pub fn hpke_hkdf_extract(kdf: u16, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    match kdf {
        1 => hkdf_extract::<Sha256Fn>(salt, ikm),
        2 => hkdf_extract::<Sha384Fn>(salt, ikm),
        _ => hkdf_extract::<Sha512Fn>(salt, ikm),
    }
}

pub fn hpke_hkdf_expand(kdf: u16, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let result = match kdf {
        1 => hkdf_expand::<Sha256Fn>(prk, info, &mut out),
        2 => hkdf_expand::<Sha384Fn>(prk, info, &mut out),
        _ => hkdf_expand::<Sha512Fn>(prk, info, &mut out),
    };
    result.expect("HPKE HKDF expand within limits");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha1_known_answers() {
        assert_eq!(
            hex(&Sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&Sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // Streaming across block boundaries (FIPS 180-1 example 2).
        let mut hasher = Sha1::new();
        for _ in 0..10 {
            hasher.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "ff77fe444feb4d40e1afb5f64c6d2e57b1134dc7"
        );
    }

    #[test]
    fn blake2s_known_answers() {
        assert_eq!(
            hex(&Blake2s256::digest(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        // Streaming in odd chunks equals one-shot, incl. >64 bytes.
        let data: Vec<u8> = (0..200u8).collect();
        let mut hasher = Blake2s256::new();
        hasher.update(&data[..63]);
        hasher.update(&data[63..64]);
        hasher.update(&data[64..129]);
        hasher.update(&data[129..]);
        assert_eq!(hasher.finalize(), Blake2s256::digest(&data));
        assert_eq!(
            hex(&blake2s_keyed(&[], b"abc", 32)),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn shake128_known_answers() {
        let mut shake = Shake128::new();
        let mut out = [0u8; 32];
        shake.read(&mut out);
        assert_eq!(
            hex(&out),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        // Long output crossing the rate boundary, read in pieces.
        let mut shake = Shake128::new();
        shake.update(b"abc");
        let mut first = [0u8; 100];
        shake.read(&mut first);
        let mut rest = [0u8; 100];
        shake.read(&mut rest);
        let mut shake = Shake128::new();
        shake.update(b"abc");
        let mut whole = [0u8; 200];
        shake.read(&mut whole);
        assert_eq!(&whole[..100], &first);
        assert_eq!(&whole[100..], &rest);
        assert_eq!(hex(&whole[..16]), "5881092dd818bf5cf8a3ddb793fbcba7");
    }

    #[test]
    fn hmac_hkdf_known_answers() {
        // RFC 4231 test case 1.
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 5869 test case 1 (HKDF-SHA256).
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf_sha256(Some(&salt), &ikm, &info, &mut okm).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        // HKDF-SHA1 with no salt (RFC 5869 test case 4 shape).
        let mut okm = [0u8; 20];
        hkdf_sha1(None, &ikm, &info, &mut okm).unwrap();
        assert_eq!(hex(&okm), "b489b9a3f6a8d39a5fb13175824f109481e2bdaa");
    }
}
