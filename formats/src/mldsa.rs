//! ML-DSA-87 signature verification (FIPS 204, the pure variant with a
//! context string): the post-quantum half of the boot signature.
//!
//! Verification only, over public data: nothing here is secret, so
//! nothing here is constant-time, and clarity is preferred to speed (one
//! verification per boot). No allocation; about 12 KiB of stack.
//!
//! Every length is fixed by the type of the key and the signature. A
//! signature that is not exactly the encoding FIPS 204 defines is refused:
//! the hint's indices strictly increasing and zero-padded, `z` within its
//! bound.
use crate::shake::Shake;

/// A public key: `rho` (32 bytes), then `t1` (8 polynomials, 10 bits a
/// coefficient).
pub const PUBLIC_KEY: usize = 32 + K * 320;
/// A signature: the challenge's seed (64 bytes), `z` (7 polynomials, 20
/// bits a coefficient), the hint (75 indices and 8 counts).
pub const SIGNATURE: usize = 64 + L * 640 + OMEGA + K;

const Q: u32 = 8_380_417;
const N: usize = 256;
const K: usize = 8;
const L: usize = 7;
/// Dropped bits of `t`.
const D: u32 = 13;
/// Nonzero coefficients of the challenge.
const TAU: usize = 60;
const GAMMA1: u32 = 1 << 19;
const GAMMA2: u32 = (Q - 1) / 32;
/// `TAU` times eta (2).
const BETA: u32 = 120;
/// The most hints a signature carries.
const OMEGA: usize = 75;

type Poly = [u32; N];

const fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
}

const fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

const fn sub(a: u32, b: u32) -> u32 {
    if a >= b { a - b } else { a + Q - b }
}

/// `zeta^brv(k)` for k in 0..256, zeta = 1753 (a 512th root of unity
/// modulo q), computed here rather than copied.
const ZETAS: [u32; N] = {
    let mut powers = [1u32; N];
    let mut i = 1;
    while i < N {
        powers[i] = mul(powers[i - 1], 1753);
        i += 1;
    }
    let mut z = [0u32; N];
    let mut k = 0;
    while k < N {
        z[k] = powers[(k as u8).reverse_bits() as usize];
        k += 1;
    }
    z
};

/// 256^-1 modulo q.
const INV_N: u32 = 8_347_681;
const _: () = assert!(mul(INV_N, 256) == 1 && ZETAS[1] == 4_808_194);

fn ntt(w: &mut Poly) {
    let (mut m, mut len) = (0, 128);
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inverse_ntt(w: &mut Poly) {
    let (mut m, mut len) = (N, 1);
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = Q - ZETAS[m];
            for j in start..start + len {
                let t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mul(*c, INV_N);
    }
}

/// One polynomial of the matrix, already in the NTT's domain (RejNTTPoly):
/// uniform below q from SHAKE128 of `rho`, the column and the row.
fn matrix_entry(rho: &[u8], row: usize, column: usize) -> Poly {
    let mut x = Shake::shake128();
    x.absorb(rho).absorb(&[column as u8, row as u8]);
    let mut a = [0u32; N];
    let mut n = 0;
    while n < N {
        let mut b = [0u8; 3];
        x.squeeze(&mut b);
        let v = u32::from_le_bytes([b[0], b[1], b[2] & 0x7f, 0]);
        if v < Q {
            a[n] = v;
            n += 1;
        }
    }
    a
}

/// The challenge (SampleInBall): `TAU` coefficients of 1 or -1, the rest 0.
fn challenge(seed: &[u8; 64]) -> Poly {
    let mut x = Shake::shake256();
    x.absorb(seed);
    let mut signs = [0u8; 8];
    x.squeeze(&mut signs);
    let signs = u64::from_le_bytes(signs);
    let mut c = [0u32; N];
    for i in N - TAU..N {
        let j = loop {
            let mut b = [0u8; 1];
            x.squeeze(&mut b);
            if b[0] as usize <= i {
                break b[0] as usize;
            }
        };
        c[i] = c[j];
        c[j] = if signs >> (i + TAU - N) & 1 == 1 { Q - 1 } else { 1 };
    }
    c
}

/// Coefficient `i` of a polynomial packed `bits` to a coefficient.
fn unpack(bytes: &[u8], i: usize, bits: usize) -> u32 {
    let at = i * bits;
    let mut v = 0u64;
    for (k, b) in bytes[at / 8..(at + bits).div_ceil(8)].iter().enumerate() {
        v |= (*b as u64) << (8 * k);
    }
    (v >> (at % 8)) as u32 & ((1 << bits) - 1)
}

/// The high bits of `r` (Decompose), corrected by one hint bit (UseHint).
fn use_hint(hint: bool, r: u32) -> u32 {
    let mut r0 = (r % (2 * GAMMA2)) as i32;
    if r0 > GAMMA2 as i32 {
        r0 -= 2 * GAMMA2 as i32;
    }
    let r1 = if (r as i32 - r0) as u32 == Q - 1 {
        r0 -= 1;
        0
    } else {
        (r as i32 - r0) as u32 / (2 * GAMMA2)
    };
    match (hint, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1) % 16,
        (true, false) => (r1 + 15) % 16,
    }
}

/// The hint of a signature, as one bit per coefficient of each of the
/// `K` polynomials; `None` when it is not the one encoding of a hint.
fn hints(y: &[u8]) -> Option<[[u8; N / 8]; K]> {
    let mut h = [[0u8; N / 8]; K];
    let mut index = 0usize;
    for i in 0..K {
        let end = y[OMEGA + i] as usize;
        if end < index || end > OMEGA {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            h[i][y[index] as usize / 8] |= 1 << (y[index] % 8);
            index += 1;
        }
    }
    y[index..OMEGA].iter().all(|b| *b == 0).then_some(h)
}

/// Whether `signature` is `key`'s over the message whose parts are
/// `message`, in order, signed with the context string `context` (at most
/// 255 bytes; longer is no signature).
pub fn verify(key: &[u8; PUBLIC_KEY], context: &[u8], message: &[&[u8]], signature: &[u8; SIGNATURE]) -> bool {
    if context.len() > 255 {
        return false;
    }
    let (rho, t1) = key.split_at(32);
    let (seed, rest) = signature.split_at(64);
    let (z_bytes, hint) = rest.split_at(L * 640);
    let Some(hint) = hints(hint) else { return false };
    let seed: &[u8; 64] = seed.try_into().expect("64 bytes were split off");

    // z, checked against its bound, then in the NTT's domain.
    let mut z = [[0u32; N]; L];
    for (j, zj) in z.iter_mut().enumerate() {
        let bytes = &z_bytes[j * 640..(j + 1) * 640];
        for (i, c) in zj.iter_mut().enumerate() {
            // GAMMA1 - raw, as a residue; its size is its distance from 0.
            let raw = unpack(bytes, i, 20);
            let (v, size) = if raw <= GAMMA1 { (GAMMA1 - raw, GAMMA1 - raw) } else { (Q - (raw - GAMMA1), raw - GAMMA1) };
            if size >= GAMMA1 - BETA {
                return false;
            }
            *c = v;
        }
        ntt(zj);
    }

    // mu: the key's hash, then the message as it was signed.
    let mut tr = [0u8; 64];
    let mut x = Shake::shake256();
    x.absorb(key);
    x.squeeze(&mut tr);
    let mut mu = [0u8; 64];
    let mut x = Shake::shake256();
    x.absorb(&tr).absorb(&[0, context.len() as u8]).absorb(context);
    for part in message {
        x.absorb(part);
    }
    x.squeeze(&mut mu);

    let mut c = challenge(seed);
    ntt(&mut c);

    // w1 of each row, packed (4 bits a coefficient) into the hash at once.
    let mut again = Shake::shake256();
    again.absorb(&mu);
    for i in 0..K {
        let mut w = [0u32; N];
        for (j, zj) in z.iter().enumerate() {
            let a = matrix_entry(rho, i, j);
            for n in 0..N {
                w[n] = add(w[n], mul(a[n], zj[n]));
            }
        }
        let mut t = [0u32; N];
        for (n, c) in t.iter_mut().enumerate() {
            *c = unpack(&t1[i * 320..(i + 1) * 320], n, 10) << D;
        }
        ntt(&mut t);
        for n in 0..N {
            w[n] = sub(w[n], mul(c[n], t[n]));
        }
        inverse_ntt(&mut w);
        let mut packed = [0u8; N / 2];
        for (n, r) in w.iter().enumerate() {
            let high = use_hint(hint[i][n / 8] >> (n % 8) & 1 == 1, *r);
            packed[n / 2] |= (high as u8) << (4 * (n % 2));
        }
        again.absorb(&packed);
    }
    let mut seed_again = [0u8; 64];
    again.squeeze(&mut seed_again);
    seed_again == *seed
}

/// Making keys and signatures: for the tool that signs an image on the
/// machine that builds it, never for the loader. Deterministic (the
/// variant of FIPS 204 with no fresh randomness), and not constant-time:
/// it is for a machine whose timing no attacker measures.
#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;

    /// What a key is made from: 32 secret bytes (FIPS 204's seed).
    pub const SEED: usize = 32;
    const ETA: u32 = 2;

    struct Secret {
        rho: [u8; 32],
        key: [u8; 32],
        s1: [Poly; L],
        s2: [Poly; K],
        t1: [Poly; K],
        t0: [Poly; K],
    }

    /// A polynomial with coefficients in -2..=2 (RejBoundedPoly).
    fn small(seed: &[u8; 64], index: u16) -> Poly {
        let mut x = Shake::shake256();
        x.absorb(seed).absorb(&index.to_le_bytes());
        let mut a = [0u32; N];
        let mut n = 0;
        while n < N {
            let mut b = [0u8; 1];
            x.squeeze(&mut b);
            for half in [b[0] & 15, b[0] >> 4] {
                if half < 15 && n < N {
                    a[n] = sub(ETA, half as u32 % 5);
                    n += 1;
                }
            }
        }
        a
    }

    /// `A * v` for `v` in the NTT's domain, out of it.
    fn times_matrix(rho: &[u8; 32], v: &[Poly; L]) -> [Poly; K] {
        let mut out = [[0u32; N]; K];
        for (i, w) in out.iter_mut().enumerate() {
            for (j, vj) in v.iter().enumerate() {
                let a = matrix_entry(rho, i, j);
                for n in 0..N {
                    w[n] = add(w[n], mul(a[n], vj[n]));
                }
            }
            inverse_ntt(w);
        }
        out
    }

    fn secret(seed: &[u8; SEED]) -> Secret {
        let mut h = [0u8; 128];
        let mut x = Shake::shake256();
        x.absorb(seed).absorb(&[K as u8, L as u8]);
        x.squeeze(&mut h);
        let rho: [u8; 32] = h[..32].try_into().expect("32 bytes");
        let rho_prime: [u8; 64] = h[32..96].try_into().expect("64 bytes");
        let key: [u8; 32] = h[96..].try_into().expect("32 bytes");
        let s1: [Poly; L] = core::array::from_fn(|r| small(&rho_prime, r as u16));
        let s2: [Poly; K] = core::array::from_fn(|r| small(&rho_prime, (L + r) as u16));
        let mut s1_hat = s1;
        s1_hat.iter_mut().for_each(ntt);
        let mut t = times_matrix(&rho, &s1_hat);
        let (mut t1, mut t0) = ([[0u32; N]; K], [[0u32; N]; K]);
        for i in 0..K {
            for n in 0..N {
                t[i][n] = add(t[i][n], s2[i][n]);
                // Power2Round: the low D bits, centred.
                let r = t[i][n];
                let mut r0 = (r & ((1 << D) - 1)) as i32;
                if r0 > 1 << (D - 1) {
                    r0 -= 1 << D;
                }
                t1[i][n] = ((r as i32 - r0) >> D) as u32;
                t0[i][n] = if r0 < 0 { (Q as i32 + r0) as u32 } else { r0 as u32 };
            }
        }
        Secret { rho, key, s1, s2, t1, t0 }
    }

    fn pack(out: &mut [u8], i: usize, bits: usize, value: u32) {
        let at = i * bits;
        let v = (value as u64) << (at % 8);
        for k in 0..(at % 8 + bits).div_ceil(8) {
            out[at / 8 + k] |= (v >> (8 * k)) as u8;
        }
    }

    fn encode_key(s: &Secret) -> [u8; PUBLIC_KEY] {
        let mut pk = [0u8; PUBLIC_KEY];
        pk[..32].copy_from_slice(&s.rho);
        for i in 0..K {
            for (n, c) in s.t1[i].iter().enumerate() {
                pack(&mut pk[32 + i * 320..32 + (i + 1) * 320], n, 10, *c);
            }
        }
        pk
    }

    /// The public key of the key made from `seed`.
    pub fn public_key(seed: &[u8; SEED]) -> [u8; PUBLIC_KEY] {
        encode_key(&secret(seed))
    }

    /// The distance of a residue from 0.
    fn size(a: u32) -> u32 {
        a.min(Q - a)
    }

    /// (high bits, low bits as a residue) of `r` (Decompose).
    fn decompose(r: u32) -> (u32, u32) {
        let high = use_hint(false, r);
        (high, sub(r, mul(high, 2 * GAMMA2)))
    }

    /// The signature of the key made from `seed` over the message whose
    /// parts are `message`, with the context string `context` (at most 255
    /// bytes, or `None`).
    pub fn sign(seed: &[u8; SEED], context: &[u8], message: &[&[u8]]) -> Option<[u8; SIGNATURE]> {
        if context.len() > 255 {
            return None;
        }
        let s = secret(seed);
        let pk = encode_key(&s);
        let mut tr = [0u8; 64];
        let mut x = Shake::shake256();
        x.absorb(&pk);
        x.squeeze(&mut tr);
        let mut mu = [0u8; 64];
        let mut x = Shake::shake256();
        x.absorb(&tr).absorb(&[0, context.len() as u8]).absorb(context);
        for part in message {
            x.absorb(part);
        }
        x.squeeze(&mut mu);
        let mut mask_seed = [0u8; 64];
        let mut x = Shake::shake256();
        x.absorb(&s.key).absorb(&[0; 32]).absorb(&mu);
        x.squeeze(&mut mask_seed);
        let hat = |p: &Poly| {
            let mut p = *p;
            ntt(&mut p);
            p
        };
        let s1_hat = s.s1.map(|p| hat(&p));
        let s2_hat = s.s2.map(|p| hat(&p));
        let t0_hat = s.t0.map(|p| hat(&p));
        let times = |c: &Poly, v: &Poly| {
            let mut out: Poly = core::array::from_fn(|n| mul(c[n], v[n]));
            inverse_ntt(&mut out);
            out
        };
        let mut kappa = 0u16;
        'again: loop {
            let mut y = [[0u32; N]; L];
            for (r, yr) in y.iter_mut().enumerate() {
                let mut v = [0u8; 640];
                let mut x = Shake::shake256();
                x.absorb(&mask_seed).absorb(&(kappa + r as u16).to_le_bytes());
                x.squeeze(&mut v);
                for (n, c) in yr.iter_mut().enumerate() {
                    *c = sub(GAMMA1, unpack(&v, n, 20));
                }
            }
            kappa += L as u16;
            let y_hat = y.map(|p| hat(&p));
            let w = times_matrix(&s.rho, &y_hat);
            let mut x = Shake::shake256();
            x.absorb(&mu);
            for wi in &w {
                let mut packed = [0u8; N / 2];
                for (n, r) in wi.iter().enumerate() {
                    packed[n / 2] |= (decompose(*r).0 as u8) << (4 * (n % 2));
                }
                x.absorb(&packed);
            }
            let mut sig = [0u8; SIGNATURE];
            let (c_seed, rest) = sig.split_at_mut(64);
            x.squeeze(c_seed);
            let c = hat(&challenge((&*c_seed).try_into().expect("64 bytes")));
            let (z_bytes, hint_bytes) = rest.split_at_mut(L * 640);
            for j in 0..L {
                let cs1 = times(&c, &s1_hat[j]);
                for n in 0..N {
                    let z = add(y[j][n], cs1[n]);
                    if size(z) >= GAMMA1 - BETA {
                        continue 'again;
                    }
                    pack(&mut z_bytes[j * 640..(j + 1) * 640], n, 20, sub(GAMMA1, z));
                }
            }
            let mut hints = 0;
            for i in 0..K {
                let cs2 = times(&c, &s2_hat[i]);
                let ct0 = times(&c, &t0_hat[i]);
                for n in 0..N {
                    let r = sub(w[i][n], cs2[n]);
                    if size(decompose(r).1) >= GAMMA2 - BETA || size(ct0[n]) >= GAMMA2 {
                        continue 'again;
                    }
                    if decompose(add(r, ct0[n])).0 != decompose(r).0 {
                        if hints == OMEGA {
                            continue 'again;
                        }
                        hint_bytes[hints] = n as u8;
                        hints += 1;
                    }
                }
                hint_bytes[OMEGA + i] = hints as u8;
            }
            return Some(sig);
        }
    }
}
