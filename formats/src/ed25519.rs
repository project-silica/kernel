//! Ed25519 signatures (RFC 8032): the classical half of the boot
//! signature. Verification is strict: a signature whose `S` is not below
//! the group's order, or a key or `R` that is not the one encoding of a
//! point, is refused, so each signature has one form.
//!
//! No allocation. Verification works on public data. Signing (feature
//! `sign`, for the tool that signs an image where it is built) walks the
//! scalar with a selection that does not branch on its bits.
#![allow(clippy::needless_range_loop)]

use crate::sha512::Sha512;

/// A public key.
pub const PUBLIC_KEY: usize = 32;
/// A signature: `R`, then `S`.
pub const SIGNATURE: usize = 64;

// ---------------------------------------------------------------------------
// Field arithmetic mod p = 2^255 - 19 (5 x 51-bit limbs)
// ---------------------------------------------------------------------------

const MASK51: u64 = (1 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);
/// d = -121665 / 121666 mod p.
const FE_D: Fe = Fe([929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575]);
/// 2 * d mod p.
const FE_2D: Fe = Fe([1859910466990425, 932731440258426, 1072319116312658, 1815898335770999, 633789495995903]);
/// sqrt(-1) = 2^((p-1)/4) mod p.
const FE_SQRT_M1: Fe = Fe([1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133]);

impl Fe {
    fn reduce(mut l: [u64; 5]) -> Self {
        let mut c = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c;
        c = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c;
        c = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c;
        c = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c;
        c = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += c * 19;
        c = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c;
        Fe(l)
    }

    fn add(self, o: Self) -> Self {
        Self::reduce([self.0[0] + o.0[0], self.0[1] + o.0[1], self.0[2] + o.0[2], self.0[3] + o.0[3], self.0[4] + o.0[4]])
    }

    fn sub(self, o: Self) -> Self {
        // Add 2*p so every limb subtraction stays non-negative (inputs < 2^52).
        Self::reduce([
            self.0[0] + 0xFFFFFFFFFFFDA - o.0[0],
            self.0[1] + 0xFFFFFFFFFFFFE - o.0[1],
            self.0[2] + 0xFFFFFFFFFFFFE - o.0[2],
            self.0[3] + 0xFFFFFFFFFFFFE - o.0[3],
            self.0[4] + 0xFFFFFFFFFFFFE - o.0[4],
        ])
    }

    fn neg(self) -> Self {
        FE_ZERO.sub(self)
    }

    fn mul(self, o: Self) -> Self {
        let a = self.0;
        let b = o.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;
        let t0 = a[0] as u128 * b[0] as u128 + a[1] as u128 * b4_19 + a[2] as u128 * b3_19 + a[3] as u128 * b2_19 + a[4] as u128 * b1_19;
        let t1 =
            a[0] as u128 * b[1] as u128 + a[1] as u128 * b[0] as u128 + a[2] as u128 * b4_19 + a[3] as u128 * b3_19 + a[4] as u128 * b2_19;
        let t2 = a[0] as u128 * b[2] as u128
            + a[1] as u128 * b[1] as u128
            + a[2] as u128 * b[0] as u128
            + a[3] as u128 * b4_19
            + a[4] as u128 * b3_19;
        let t3 = a[0] as u128 * b[3] as u128
            + a[1] as u128 * b[2] as u128
            + a[2] as u128 * b[1] as u128
            + a[3] as u128 * b[0] as u128
            + a[4] as u128 * b4_19;
        let t4 = a[0] as u128 * b[4] as u128
            + a[1] as u128 * b[3] as u128
            + a[2] as u128 * b[2] as u128
            + a[3] as u128 * b[1] as u128
            + a[4] as u128 * b[0] as u128;

        let r0 = (t0 as u64) & MASK51;
        let t1 = t1 + (t0 >> 51);
        let r1 = (t1 as u64) & MASK51;
        let t2 = t2 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = t3 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = t4 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;
        let carry = (t4 >> 51) as u64;
        Self::reduce([r0 + carry * 19, r1, r2, r3, r4])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow_sq(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Compute `self^((p-5)/8)` = `self^(2^252 - 3)`.
    fn pow22523(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.pow_sq(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let t6 = t5.pow_sq(5).mul(t5);
        let t7 = t6.pow_sq(10).mul(t6);
        let t8 = t7.pow_sq(20).mul(t7);
        let t9 = t8.pow_sq(10).mul(t6);
        let t10 = t9.pow_sq(50).mul(t9);
        let t11 = t10.pow_sq(100).mul(t10);
        let t12 = t11.pow_sq(50).mul(t9);
        t12.pow_sq(2).mul(self)
    }

    /// Multiplicative inverse `self^(p-2) mod p`.
    fn inv(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.pow_sq(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let t6 = t5.pow_sq(5).mul(t5);
        let t7 = t6.pow_sq(10).mul(t6);
        let t8 = t7.pow_sq(20).mul(t7);
        let t9 = t8.pow_sq(10).mul(t6);
        let t10 = t9.pow_sq(50).mul(t9);
        let t11 = t10.pow_sq(100).mul(t10);
        let t12 = t11.pow_sq(50).mul(t9);
        t12.pow_sq(5).mul(t3)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut l = Self::reduce(self.0).0;
        // Conditionally subtract p = [2^51 - 19, 2^51 - 1, ..., 2^51 - 1].
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;
        l[0] += 19 * q;
        let mut c = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c;
        c = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c;
        c = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c;
        c = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c;
        l[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = l[0] | (l[1] << 51);
        let w1 = (l[1] >> 13) | (l[2] << 38);
        let w2 = (l[2] >> 26) | (l[3] << 25);
        let w3 = (l[3] >> 39) | (l[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Decode a 255-bit little-endian field element, rejecting values >= p.
    fn from_bytes_strict(b: &[u8; 32]) -> Option<Self> {
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31] & 0x7f]);
        let l = [
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ];
        // Reject non-canonical y >= 2^255 - 19.
        if l[1] == MASK51 && l[2] == MASK51 && l[3] == MASK51 && l[4] == MASK51 && l[0] >= MASK51 - 18 {
            return None;
        }
        Some(Fe(l))
    }

    fn is_zero(self) -> bool {
        self.to_bytes() == [0u8; 32]
    }
}

// ---------------------------------------------------------------------------
// Extended twisted Edwards curve points (a = -1)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

const IDENTITY: Point = Point { x: FE_ZERO, y: FE_ONE, z: FE_ONE, t: FE_ZERO };

/// RFC 8032 §5.1 encoded basepoint B (y = 4/5 mod p, x positive/even).
const BASE_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

impl Point {
    /// Complete unified addition (works for doubling and identity too).
    fn add(self, o: Self) -> Self {
        let a = self.y.sub(self.x).mul(o.y.sub(o.x));
        let b = self.y.add(self.x).mul(o.y.add(o.x));
        let c = self.t.mul(o.t).mul(FE_2D);
        let d = self.z.mul(o.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Point { x: e.mul(f), y: g.mul(h), t: e.mul(h), z: f.mul(g) }
    }

    fn scalar_mul(self, s: &[u8; 32]) -> Self {
        let mut r = IDENTITY;
        let mut base = self;
        for byte in s {
            for bit in 0..8 {
                let take = ((byte >> bit) & 1) as u64;
                let sum = r.add(base);
                r = Self::select(r, sum, take);
                base = base.add(base);
            }
        }
        r
    }

    fn select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice);
        let sel_fe = |u: Fe, v: Fe| {
            Fe([
                u.0[0] ^ (mask & (u.0[0] ^ v.0[0])),
                u.0[1] ^ (mask & (u.0[1] ^ v.0[1])),
                u.0[2] ^ (mask & (u.0[2] ^ v.0[2])),
                u.0[3] ^ (mask & (u.0[3] ^ v.0[3])),
                u.0[4] ^ (mask & (u.0[4] ^ v.0[4])),
            ])
        };
        Point { x: sel_fe(a.x, b.x), y: sel_fe(a.y, b.y), z: sel_fe(a.z, b.z), t: sel_fe(a.t, b.t) }
    }

    fn to_bytes(self) -> [u8; 32] {
        let zi = self.z.inv();
        let x = self.x.mul(zi).to_bytes();
        let mut y = self.y.mul(zi).to_bytes();
        y[31] |= (x[0] & 1) << 7;
        y
    }

    fn from_bytes(b: &[u8; 32]) -> Option<Self> {
        let sign = (b[31] >> 7) & 1;
        let y = Fe::from_bytes_strict(b)?;
        let y2 = y.sq();
        let u = y2.sub(FE_ONE);
        let v = FE_D.mul(y2).add(FE_ONE);
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());
        let vx2 = v.mul(x.sq());
        if !vx2.sub(u).is_zero() {
            if vx2.add(u).is_zero() {
                x = x.mul(FE_SQRT_M1);
            } else {
                return None;
            }
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.to_bytes()[0] & 1) != sign {
            x = x.neg();
        }
        Some(Point { x, y, z: FE_ONE, t: x.mul(y) })
    }

    fn basepoint() -> Self {
        Self::from_bytes(&BASE_BYTES).unwrap_or(IDENTITY)
    }
}

// ---------------------------------------------------------------------------
// Scalar arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
// ---------------------------------------------------------------------------

/// L in 4 little-endian 64-bit limbs.
const L: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0x0000_0000_0000_0000, 0x1000_0000_0000_0000];

fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    let v = [
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
        u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]),
        u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]),
    ];
    for i in (0..4).rev() {
        if v[i] < L[i] {
            return true;
        }
        if v[i] > L[i] {
            return false;
        }
    }
    false
}

/// Reduce a little-endian byte slice (up to 64 bytes) modulo L.
fn reduce_mod_l(bytes: &[u8]) -> [u8; 32] {
    let mut r = [0u64; 5];
    for &byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            let mut carry = ((byte >> bit) & 1) as u64;
            for limb in &mut r {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            // Branchless conditional subtract L if r >= L.
            let mut diff = [0u64; 5];
            let mut borrow = 0u128;
            for i in 0..4 {
                let d = (r[i] as u128).wrapping_sub(L[i] as u128).wrapping_sub(borrow);
                diff[i] = d as u64;
                borrow = (d >> 127) & 1;
            }
            let d4 = (r[4] as u128).wrapping_sub(borrow);
            diff[4] = d4 as u64;
            let no_borrow = 1u64.wrapping_sub(((d4 >> 127) & 1) as u64);
            let mask = 0u64.wrapping_sub(no_borrow);
            for i in 0..5 {
                r[i] ^= mask & (r[i] ^ diff[i]);
            }
        }
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

/// Compute `(a * b + c) mod L` where `a`, `b`, `c` are 32-byte little-endian scalars.
#[cfg(any(test, feature = "sign"))]
fn mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let to_limbs = |x: &[u8; 32]| -> [u64; 4] {
        [
            u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]),
            u64::from_le_bytes([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]),
            u64::from_le_bytes([x[16], x[17], x[18], x[19], x[20], x[21], x[22], x[23]]),
            u64::from_le_bytes([x[24], x[25], x[26], x[27], x[28], x[29], x[30], x[31]]),
        ]
    };
    let al = to_limbs(a);
    let bl = to_limbs(b);
    let cl = to_limbs(c);
    let mut prod = [0u64; 9];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = prod[i + j] as u128 + (al[i] as u128) * (bl[j] as u128) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
    }
    let mut carry = 0u128;
    for i in 0..4 {
        let v = prod[i] as u128 + cl[i] as u128 + carry;
        prod[i] = v as u64;
        carry = v >> 64;
    }
    for i in 4..9 {
        let v = prod[i] as u128 + carry;
        prod[i] = v as u64;
        carry = v >> 64;
    }
    let mut bytes = [0u8; 72];
    for i in 0..9 {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&prod[i].to_le_bytes());
    }
    reduce_mod_l(&bytes)
}

/// Whether `signature` is `key`'s over the message whose parts are
/// `message`, in order.
pub fn verify(key: &[u8; PUBLIC_KEY], message: &[&[u8]], signature: &[u8; SIGNATURE]) -> bool {
    let (r_bytes, s_bytes) = signature.split_at(32);
    let r_bytes: &[u8; 32] = r_bytes.try_into().expect("32 bytes were split off");
    let s_bytes: &[u8; 32] = s_bytes.try_into().expect("32 bytes are left");
    if !is_canonical_scalar(s_bytes) {
        return false;
    }
    let (Some(a), Some(r)) = (Point::from_bytes(key), Point::from_bytes(r_bytes)) else { return false };
    let mut h = Sha512::new();
    h.update(r_bytes).update(key);
    for part in message {
        h.update(part);
    }
    let k = reduce_mod_l(&h.finish());
    // S*B = R + k*A, compared as encodings.
    Point::basepoint().scalar_mul(s_bytes).to_bytes() == r.add(a.scalar_mul(&k)).to_bytes()
}

/// Making keys and signatures: for the tool that signs an image on the
/// machine that builds it, never for the loader.
#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;

    /// What a key is made from: 32 secret bytes.
    pub const SEED: usize = 32;

    fn clamp(h: &[u8]) -> [u8; 32] {
        let mut a: [u8; 32] = h[..32].try_into().expect("a hash has 64 bytes");
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        a
    }

    /// The public key of the key made from `seed`.
    pub fn public_key(seed: &[u8; SEED]) -> [u8; PUBLIC_KEY] {
        Point::basepoint().scalar_mul(&clamp(&crate::sha512::hash(&[seed]))).to_bytes()
    }

    /// The signature of the key made from `seed` over the message whose
    /// parts are `message`, in order.
    pub fn sign(seed: &[u8; SEED], message: &[&[u8]]) -> [u8; SIGNATURE] {
        let digest = crate::sha512::hash(&[seed]);
        let a = clamp(&digest);
        let key = Point::basepoint().scalar_mul(&a).to_bytes();
        let mut h = Sha512::new();
        h.update(&digest[32..]);
        for part in message {
            h.update(part);
        }
        let r = reduce_mod_l(&h.finish());
        let r_point = Point::basepoint().scalar_mul(&r).to_bytes();
        let mut h = Sha512::new();
        h.update(&r_point).update(&key);
        for part in message {
            h.update(part);
        }
        let k = reduce_mod_l(&h.finish());
        let mut signature = [0u8; SIGNATURE];
        signature[..32].copy_from_slice(&r_point);
        signature[32..].copy_from_slice(&mul_add_mod_l(&k, &a, &r));
        signature
    }
}
