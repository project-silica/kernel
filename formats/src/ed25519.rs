//! Clean-room RFC 8032 Ed25519 signatures (SHA-512 + Edwards25519).
//!
//! `no_std`, zero allocation, zero `unsafe`, zero external crates. Used by
//! `boot-uefi` for verified boot, `pkgstore` / `updated` for bundle and slot
//! signatures, and host image builders.
#![allow(clippy::needless_range_loop)]

// ---------------------------------------------------------------------------
// SHA-512 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

struct Sha512 {
    h: [u64; 8],
    buf: [u8; 128],
    len: usize,
    total: u128,
}

impl Sha512 {
    fn new() -> Self {
        Self { h: SHA512_IV, buf: [0; 128], len: 0, total: 0 }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u128);
        if self.len > 0 {
            let take = (128 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 128 {
                let blk = self.buf;
                self.compress(&blk);
                self.len = 0;
            }
        }
        while data.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[..128]);
            self.compress(&blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 64] {
        let bits = self.total.wrapping_mul(8);
        self.buf[self.len] = 0x80;
        self.len += 1;
        if self.len > 112 {
            self.buf[self.len..].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.len = 0;
        }
        self.buf[self.len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut out = [0u8; 64];
        for i in 0..8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }

    fn compress(&mut self, blk: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                blk[i * 8],
                blk[i * 8 + 1],
                blk[i * 8 + 2],
                blk[i * 8 + 3],
                blk[i * 8 + 4],
                blk[i * 8 + 5],
                blk[i * 8 + 6],
                blk[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let next = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            self.h[i] = self.h[i].wrapping_add(next[i]);
        }
    }
}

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

fn clamp_scalar(mut h: [u8; 32]) -> [u8; 32] {
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    h
}

// ---------------------------------------------------------------------------
// Public Ed25519 API (RFC 8032 §5.1)
// ---------------------------------------------------------------------------

/// Derive the 32-byte Ed25519 public key from a 32-byte secret seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let digest = hasher.finish();
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    let scalar = clamp_scalar(scalar);
    Point::basepoint().scalar_mul(&scalar).to_bytes()
}

/// Sign `msg` with a 32-byte Ed25519 secret seed (RFC 8032 §5.1.6).
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(seed);
    let digest = h.finish();
    let mut a = [0u8; 32];
    a.copy_from_slice(&digest[..32]);
    let a = clamp_scalar(a);
    let prefix = &digest[32..64];
    let pk = Point::basepoint().scalar_mul(&a).to_bytes();

    let mut rh = Sha512::new();
    rh.update(prefix);
    rh.update(msg);
    let r = reduce_mod_l(&rh.finish());
    let r_enc = Point::basepoint().scalar_mul(&r).to_bytes();

    let mut kh = Sha512::new();
    kh.update(&r_enc);
    kh.update(&pk);
    kh.update(msg);
    let k = reduce_mod_l(&kh.finish());

    let s = mul_add_mod_l(&k, &a, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..64].copy_from_slice(&s);
    sig
}

/// Verify an Ed25519 signature (RFC 8032 §5.1.7, strict canonical check).
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..64]);
    if !is_canonical_scalar(&s_bytes) {
        return false;
    }
    let Some(a_pt) = Point::from_bytes(pubkey) else {
        return false;
    };
    let Some(r_pt) = Point::from_bytes(&r_bytes) else {
        return false;
    };
    let mut kh = Sha512::new();
    kh.update(&r_bytes);
    kh.update(pubkey);
    kh.update(msg);
    let k = reduce_mod_l(&kh.finish());

    let lhs = Point::basepoint().scalar_mul(&s_bytes).to_bytes();
    let rhs = r_pt.add(a_pt.scalar_mul(&k)).to_bytes();
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= lhs[i] ^ rhs[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(bytes.len() % 2, 0);
        for &[hi_c, lo_c] in bytes.as_chunks::<2>().0 {
            let hi = (hi_c as char).to_digit(16).unwrap() as u8;
            let lo = (lo_c as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn field_constants_are_exact() {
        let c121665 = Fe([121665, 0, 0, 0, 0]);
        let c121666 = Fe([121666, 0, 0, 0, 0]);
        assert!(FE_D.mul(c121666).add(c121665).is_zero());
        assert!(FE_D.add(FE_D).sub(FE_2D).is_zero());
        assert!(FE_SQRT_M1.sq().add(FE_ONE).is_zero());
        assert_eq!(Point::basepoint().to_bytes(), BASE_BYTES);
    }

    #[test]
    fn rfc8032_test_vectors() {
        let cases: &[(&str, &str, &str, &str)] = &[
            // RFC 8032 §7.1 TEST 1 (empty message)
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            // RFC 8032 §7.1 TEST SHA(abc)
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
                 09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ];
        for (seed_hex, pk_hex, msg_hex, sig_hex) in cases {
            let seed: [u8; 32] = unhex(seed_hex).try_into().unwrap();
            let expected_pk: [u8; 32] = unhex(pk_hex).try_into().unwrap();
            let msg = unhex(msg_hex);
            let expected_sig: [u8; 64] = unhex(sig_hex).try_into().unwrap();

            assert_eq!(public_key(&seed), expected_pk);
            let sig = sign(&seed, &msg);
            assert_eq!(sig, expected_sig);
            assert!(verify(&expected_pk, &msg, &sig));

            // Tamper tests: 1-bit flip in sig, pubkey, and message must fail.
            let mut bad_sig = sig;
            bad_sig[0] ^= 1;
            assert!(!verify(&expected_pk, &msg, &bad_sig));
            let mut bad_sig2 = sig;
            bad_sig2[63] ^= 1;
            assert!(!verify(&expected_pk, &msg, &bad_sig2));
            let mut bad_pk = expected_pk;
            bad_pk[0] ^= 1;
            assert!(!verify(&bad_pk, &msg, &sig));
            let mut bad_msg = msg.clone();
            bad_msg.push(0);
            assert!(!verify(&expected_pk, &bad_msg, &sig));
        }
    }

    #[test]
    fn rejects_non_canonical_s() {
        let seed = [0x42u8; 32];
        let pk = public_key(&seed);
        let mut sig = sign(&seed, b"silica");
        // Set S = L (non-canonical).
        let mut l_bytes = [0u8; 32];
        for i in 0..4 {
            l_bytes[i * 8..i * 8 + 8].copy_from_slice(&L[i].to_le_bytes());
        }
        sig[32..64].copy_from_slice(&l_bytes);
        assert!(!verify(&pk, b"silica", &sig));
    }
}
