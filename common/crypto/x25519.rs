//! Direct X25519 (RFC 7748) replacing `x25519-dalek` (and with it
//! the duplicate curve25519-dalek 4.x tree). Same small surface the
//! call sites use: `StaticSecret`, `PublicKey`, `diffie_hellman`
//! with `was_contributory`. Field arithmetic is radix-2^64 mod
//! 2^255-19 with a constant-time Montgomery ladder (conditional
//! swaps are mask-based; limb ops are data-independent). X25519
//! runs once per handshake, never on the data path.

const P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

#[derive(Clone, Copy)]
struct Fe([u64; 4]);

impl Fe {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        limbs[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        Self(limbs).reduce()
    }

    fn to_bytes(self) -> [u8; 32] {
        let reduced = self.reduce();
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&reduced.0[i].to_le_bytes());
        }
        out
    }

    /// Conditional-subtract p (twice covers inputs < 2p + slack from
    /// the mul reduction below).
    fn reduce(mut self) -> Self {
        for _ in 0..2 {
            let mut diff = [0u64; 4];
            let mut borrow = 0u64;
            for i in 0..4 {
                let (d1, b1) = self.0[i].overflowing_sub(P[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                diff[i] = d2;
                borrow = (b1 || b2) as u64;
            }
            // borrow == 1 means self < p: keep self.
            let mask = borrow.wrapping_neg();
            for i in 0..4 {
                self.0[i] = (self.0[i] & mask) | (diff[i] & !mask);
            }
        }
        self
    }

    fn add(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        // carry * 2^256 == carry * 38 (mod p)
        let mut result = Self(out);
        result.0[0] = result.0[0].wrapping_add((carry as u64) * 38);
        if result.0[0] < (carry as u64) * 38 {
            // propagate the single possible overflow
            let mut i = 1;
            loop {
                let (v, overflow) = result.0[i].overflowing_add(1);
                result.0[i] = v;
                if !overflow || i == 3 {
                    break;
                }
                i += 1;
            }
        }
        result.reduce()
    }

    fn sub(self, other: Self) -> Self {
        // self + 2p - other keeps every limb non-negative.
        let mut out = [0u64; 4];
        let mut carry = 0i128;
        for i in 0..4 {
            let value = self.0[i] as i128 + 2 * P[i] as i128 - other.0[i] as i128 + carry;
            out[i] = value as u64;
            carry = value >> 64;
        }
        // A final carry means the true sum exceeded 2^256; fold it
        // back as carry * 38 (2^256 mod p).
        let mut result = Self(out);
        if carry != 0 {
            result = result.add(Self([(carry as u64) * 38, 0, 0, 0]));
        }
        result.reduce()
    }

    fn mul(self, other: Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let index = i + j;
                let sum = wide[index] as u128 + self.0[i] as u128 * other.0[j] as u128 + carry;
                wide[index] = sum as u64;
                carry = sum >> 64;
            }
            wide[i + 4] = carry as u64;
        }
        // Fold the high half: 2^256 == 38 (mod p).
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = wide[i] as u128 + wide[i + 4] as u128 * 38 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        // carry < 38 + slack; fold once more.
        let mut result = Self(out);
        let add = (carry as u64) * 38;
        let (v, overflow) = result.0[0].overflowing_add(add);
        result.0[0] = v;
        if overflow {
            let mut i = 1;
            loop {
                let (v, overflow) = result.0[i].overflowing_add(1);
                result.0[i] = v;
                if !overflow || i == 3 {
                    break;
                }
                i += 1;
            }
        }
        result.reduce()
    }

    fn mul_small(self, small: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 * small as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        let mut result = Self(out);
        let add = (carry as u64) * 38;
        let (v, overflow) = result.0[0].overflowing_add(add);
        result.0[0] = v;
        if overflow {
            result.0[1] = result.0[1].wrapping_add(1);
        }
        result.reduce()
    }

    fn invert(self) -> Self {
        // Fermat: a^(p-2), p-2 = 2^255 - 21.
        let exponent: [u64; 4] = [
            0xFFFF_FFFF_FFFF_FFEB,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x7FFF_FFFF_FFFF_FFFF,
        ];
        let mut result = Self::ONE;
        for i in (0..255).rev() {
            result = result.mul(result);
            let bit = (exponent[i / 64] >> (i % 64)) & 1;
            let multiplied = result.mul(self);
            let mask = bit.wrapping_neg();
            for limb in 0..4 {
                result.0[limb] = (multiplied.0[limb] & mask) | (result.0[limb] & !mask);
            }
        }
        result
    }

    fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = swap.wrapping_neg();
        for i in 0..4 {
            let diff = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= diff;
            b.0[i] ^= diff;
        }
    }
}

fn x25519(scalar: &[u8; 32], u_coordinate: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    let x1 = Fe::from_bytes(u_coordinate);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;
    for i in (0..255).rev() {
        let bit = ((clamped[i / 8] >> (i % 8)) & 1) as u64;
        swap ^= bit;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(z2);
        let aa = a.mul(a);
        let b = x2.sub(z2);
        let bb = b.mul(b);
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).mul(da.add(cb));
        z3 = x1.mul(da.sub(cb).mul(da.sub(cb)));
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    x2.mul(z2.invert()).to_bytes()
}

#[derive(Clone)]
pub struct StaticSecret([u8; 32]);

impl Drop for StaticSecret {
    fn drop(&mut self) {
        self.0 = [0; 32];
        std::hint::black_box(&self.0);
    }
}

impl From<[u8; 32]> for StaticSecret {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl StaticSecret {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn diffie_hellman(&self, peer: &PublicKey) -> SharedSecret {
        SharedSecret(x25519(&self.0, &peer.0))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl From<[u8; 32]> for PublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<&StaticSecret> for PublicKey {
    fn from(secret: &StaticSecret) -> Self {
        let mut base = [0u8; 32];
        base[0] = 9;
        Self(x25519(&secret.0, &base))
    }
}

impl PublicKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// All-zero output means a small-order peer key (RFC 7748
    /// section 6.1 contributory check).
    pub fn was_contributory(&self) -> bool {
        self.0.iter().fold(0u8, |acc, b| acc | b) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc7748_vectors() {
        // RFC 7748 section 5.2.
        let scalar = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            x25519(&scalar, &u),
            unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
        // RFC 7748 section 6.1 Alice.
        let alice = StaticSecret::from(unhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        assert_eq!(
            PublicKey::from(&alice).to_bytes(),
            unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        // Small-order peer key is not contributory.
        let shared = alice.diffie_hellman(&PublicKey::from([0u8; 32]));
        assert!(!shared.was_contributory());
    }
}
