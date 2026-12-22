//! Poly1305's polynomial (RFC 8439 section 2.5) over whole blocks.
//!
//! A number modulo 2^130 - 5 is three limbs of 44, 44 and 42 bits between
//! calls. One block at a time multiplies those with 64-bit multiplications;
//! four at a time use five limbs of 26 bits in the lanes of a vector, whose
//! products are 64 bits wide. No branch or index depends on the key or the
//! message.

use crate::arch::Doubles;

pub const M44: u64 = 0xfff_ffff_ffff;
pub const M42: u64 = 0x3ff_ffff_ffff;
const M26: u64 = 0x3ff_ffff;

/// Blocks from which the powers of `r` cost less than four lanes save.
const WIDE_FROM: usize = 16;

/// `h` = (`h` + each block and its `hibit`) * `r`, in order. `hibit` is 2^128
/// in the top limb for a whole block, 0 for a last one padded with its own.
/// `r` is clamped as the RFC says.
#[inline(never)]
pub fn blocks(h: &mut [u64; 3], r: &[u64; 3], hibit: u64, mut data: &[[u8; 16]]) {
    if hibit == 1 << 40 && data.len() >= WIDE_FROM {
        let (groups, rest) = data.as_chunks::<4>();
        wide(h, r, groups);
        data = rest;
    }
    for m in data {
        let (lo, hi) = halves(m);
        h[0] = h[0].wrapping_add(lo & M44);
        h[1] = h[1].wrapping_add((lo >> 44 | hi << 20) & M44);
        h[2] = h[2].wrapping_add(hi >> 24 | hibit);
        *h = multiply(h, r);
    }
}

#[inline(always)]
fn halves(m: &[u8; 16]) -> (u64, u64) {
    let m = u128::from_le_bytes(*m);
    (m as u64, (m >> 64) as u64)
}

/// No sum here can overflow (limbs are below 2^45 going in, the multipliers
/// below 2^47: each product is below 2^92, three of them below 2^94), so
/// none is checked.
#[inline(always)]
fn multiply(h: &[u64; 3], r: &[u64; 3]) -> [u64; 3] {
    let m = |x: u64, y: u64| u128::from(x).wrapping_mul(u128::from(y));
    let (s1, s2) = (r[1].wrapping_mul(20), r[2].wrapping_mul(20));
    let d0 = m(h[0], r[0]).wrapping_add(m(h[1], s2)).wrapping_add(m(h[2], s1));
    let d1 = m(h[0], r[1]).wrapping_add(m(h[1], r[0])).wrapping_add(m(h[2], s2)).wrapping_add(d0 >> 44);
    let d2 = m(h[0], r[2]).wrapping_add(m(h[1], r[1])).wrapping_add(m(h[2], r[0])).wrapping_add(d1 >> 44);
    let h0 = (d0 as u64 & M44).wrapping_add(((d2 >> 42) as u64).wrapping_mul(5));
    [h0 & M44, (d1 as u64 & M44).wrapping_add(h0 >> 44), d2 as u64 & M42]
}

/// Three limbs to five.
fn split(h: &[u64; 3]) -> [u64; 5] {
    let h1 = h[1] & M44;
    let h2 = h[2].wrapping_add(h[1] >> 44);
    [h[0] & M26, (h[0] >> 26 | h1 << 18) & M26, h1 >> 8 & M26, (h1 >> 34 | h2 << 10) & M26, h2 >> 16]
}

/// Five limbs, each below 2^28, to three.
fn join(n: &[u64; 5]) -> [u64; 3] {
    let t0 = n[0].wrapping_add(n[1] << 26);
    let t1 = (n[2] << 8).wrapping_add(n[3] << 34).wrapping_add(t0 >> 44);
    let t2 = (n[4] << 16).wrapping_add(t1 >> 44);
    let h0 = (t0 & M44).wrapping_add((t2 >> 42).wrapping_mul(5));
    [h0 & M44, (t1 & M44).wrapping_add(h0 >> 44), t2 & M42]
}

type Lanes = [Doubles; 5];

/// Four products, not carried: `a` below 2^28 a limb and `r` 2^26, so a sum
/// is below 2^59. `s` is 5 * `r`.
#[inline(always)]
fn products(a: &Lanes, r: &Lanes, s: &Lanes) -> Lanes {
    let row = |i: usize| {
        // r[i - j] for each limb a[j], and past the end 5 * r[5 + i - j].
        let by = |j: usize| if j <= i { r[i - j] } else { s[5 + i - j] };
        a[0].mul_low(by(0)).add(a[1].mul_low(by(1))).add(a[2].mul_low(by(2))).add(a[3].mul_low(by(3))).add(a[4].mul_low(by(4)))
    };
    [row(0), row(1), row(2), row(3), row(4)]
}

/// Every limb back below 2^26 and a little.
#[inline(always)]
fn carry(mut d: Lanes) -> Lanes {
    #[inline(always)]
    fn pass(d: &mut Lanes, from: usize, to: usize) {
        d[to] = d[to].add(d[from].right::<26>());
        d[from] = d[from].and(Doubles::new([M26; 4]));
    }
    pass(&mut d, 0, 1);
    pass(&mut d, 3, 4);
    pass(&mut d, 1, 2);
    // Past 2^130 it counts five times.
    let over = d[4].right::<26>();
    d[0] = d[0].add(over.add(over.left::<2>()));
    d[4] = d[4].and(Doubles::new([M26; 4]));
    pass(&mut d, 2, 3);
    pass(&mut d, 0, 1);
    pass(&mut d, 3, 4);
    d
}

/// Four blocks, in the lanes 0, 2, 1, 3 ([`Doubles::blocks`]).
#[inline(always)]
fn load(group: &[[u8; 16]; 4]) -> Lanes {
    let (lo, hi) = Doubles::blocks(group);
    let low = Doubles::new([M26; 4]);
    [
        lo.and(low),
        lo.right::<26>().and(low),
        lo.right::<52>().or(hi.left::<12>()).and(low),
        hi.right::<14>().and(low),
        hi.right::<40>().or(Doubles::new([1 << 24; 4])),
    ]
}

/// Whole blocks, four at a time: each lane is multiplied by r^4 a step, and
/// at the end by the power its place is short of.
fn wide(h: &mut [u64; 3], r: &[u64; 3], groups: &[[[u8; 16]; 4]]) {
    let Some((first, groups)) = groups.split_first() else { return };
    let r2 = multiply(r, r);
    let mut powers = [split(&multiply(&r2, &r2)), split(&r2), split(&multiply(&r2, r)), split(r)];
    let five = Doubles::new([5; 4]);
    let mut last: Lanes = core::array::from_fn(|i| Doubles::new([powers[0][i], powers[1][i], powers[2][i], powers[3][i]]));
    let mut last5 = last.map(|l| l.mul_low(five));
    let mut r4: Lanes = powers[0].map(|l| Doubles::new([l; 4]));
    let mut r45 = r4.map(|l| l.mul_low(five));
    let mut a = load(first);
    for (a, h) in a.iter_mut().zip(split(h)) {
        *a = a.add(Doubles::new([h, 0, 0, 0]));
    }
    for group in groups {
        a = carry(products(&a, &r4, &r45));
        for (a, m) in a.iter_mut().zip(load(group)) {
            *a = a.add(m);
        }
    }
    let a = products(&a, &last, &last5);
    // Each sum of four lanes is below 2^61: carried once more as one lane.
    let a = carry(a.map(|l| Doubles::new([l.get().iter().fold(0, |s, l| s.wrapping_add(*l)), 0, 0, 0])));
    *h = join(&a.map(|l| l.get()[0]));
    // Powers of the key.
    powers = [[0; 5]; 4];
    for l in [&mut last, &mut last5, &mut r4, &mut r45] {
        *l = [Doubles::new([0; 4]); 5];
    }
    core::hint::black_box((&mut powers, &mut last, &mut last5, &mut r4, &mut r45));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one value of a number below 2^130 and a little.
    fn reduced(h: &[u64; 3]) -> [u64; 3] {
        let mut h = *h;
        for _ in 0..3 {
            h[1] += h[0] >> 44;
            h[2] += h[1] >> 44;
            h[0] = (h[0] & M44) + (h[2] >> 42) * 5;
            h[1] &= M44;
            h[2] &= M42;
        }
        if h[2] == M42 && h[1] == M44 && h[0] >= M44 - 4 { [h[0] - (M44 - 4), 0, 0] } else { h }
    }

    /// Four at a time is one at a time, for every length, random blocks and
    /// those that make every limb carry.
    #[test]
    fn wide_agrees_with_single() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..2000usize {
            let mut value = || match round % 3 {
                0 => next(),
                1 => !0,
                _ => [0, !0][next() as usize & 1],
            };
            let r = [value() & 0xffc_0fff_ffff, value() & 0xfff_ffc0_ffff, value() & 0x00f_ffff_fc0f];
            let start = [value() & M44, value() & M44, value() & M42];
            let data: Vec<[[u8; 16]; 4]> = (0..round % 40)
                .map(|_| core::array::from_fn(|_| (u128::from(value()) << 64 | u128::from(value())).to_le_bytes()))
                .collect();
            let (mut one, mut four) = (start, start);
            for m in data.as_flattened() {
                blocks(&mut one, &r, 1 << 40, &[*m]);
            }
            wide(&mut four, &r, &data);
            assert_eq!(reduced(&one), reduced(&four), "round {round}");
        }
    }
}
