//! The lanes in pairs of NEON's registers, which every AArch64 processor
//! Silica runs on has.
//!
//! Every `unsafe` block here is sound because the instructions are there (above), and what
//! is read or written is an array of the vectors' size, which needs no
//! alignment.

use core::arch::aarch64::*;

#[derive(Clone, Copy)]
pub struct Words(uint32x4_t, uint32x4_t);

#[derive(Clone, Copy)]
pub struct Doubles(uint64x2_t, uint64x2_t);

impl Words {
    #[inline(always)]
    fn each(self, f: impl Fn(uint32x4_t) -> uint32x4_t) -> Words {
        Words(f(self.0), f(self.1))
    }
    #[inline(always)]
    pub fn new(w: [u32; 8]) -> Words {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Words(vld1q_u32(w.as_ptr()), vld1q_u32(w.as_ptr().add(4))) }
    }
    #[inline(always)]
    pub fn add(self, o: Words) -> Words {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Words(vaddq_u32(self.0, o.0), vaddq_u32(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn xor(self, o: Words) -> Words {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Words(veorq_u32(self.0, o.0), veorq_u32(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn rotate<const LEFT: i32, const RIGHT: i32>(self) -> Words {
        const { assert!(LEFT + RIGHT == 32) };
        // By a half it is one instruction; else shift one way and insert
        // the other.
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        self.each(|x| unsafe {
            if LEFT == 16 {
                vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)))
            } else {
                vsriq_n_u32::<RIGHT>(vshlq_n_u32::<LEFT>(x), x)
            }
        })
    }
    #[inline(always)]
    pub fn transpose(r: [Words; 8]) -> [Words; 8] {
        // Each quarter by itself, the two off the diagonal changing places.
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        let four = |a: uint32x4_t, b: uint32x4_t, c: uint32x4_t, d: uint32x4_t| unsafe {
            let (ab0, ab1) = (vreinterpretq_u64_u32(vtrn1q_u32(a, b)), vreinterpretq_u64_u32(vtrn2q_u32(a, b)));
            let (cd0, cd1) = (vreinterpretq_u64_u32(vtrn1q_u32(c, d)), vreinterpretq_u64_u32(vtrn2q_u32(c, d)));
            [vtrn1q_u64(ab0, cd0), vtrn1q_u64(ab1, cd1), vtrn2q_u64(ab0, cd0), vtrn2q_u64(ab1, cd1)].map(|x| vreinterpretq_u32_u64(x))
        };
        let (a, b) = (four(r[0].0, r[1].0, r[2].0, r[3].0), four(r[4].0, r[5].0, r[6].0, r[7].0));
        let (c, d) = (four(r[0].1, r[1].1, r[2].1, r[3].1), four(r[4].1, r[5].1, r[6].1, r[7].1));
        core::array::from_fn(|i| if i < 4 { Words(a[i], b[i]) } else { Words(c[i - 4], d[i - 4]) })
    }
    #[inline(always)]
    pub fn add_to(self, b: &mut [u8; 32]) {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe {
            let p = b.as_mut_ptr();
            vst1q_u8(p, veorq_u8(vld1q_u8(p), vreinterpretq_u8_u32(self.0)));
            vst1q_u8(p.add(16), veorq_u8(vld1q_u8(p.add(16)), vreinterpretq_u8_u32(self.1)));
        }
    }
}

impl Doubles {
    #[inline(always)]
    pub fn new(w: [u64; 4]) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vld1q_u64(w.as_ptr()), vld1q_u64(w.as_ptr().add(2))) }
    }
    #[inline(always)]
    pub fn get(self) -> [u64; 4] {
        let mut out = [0; 4];
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe {
            vst1q_u64(out.as_mut_ptr(), self.0);
            vst1q_u64(out.as_mut_ptr().add(2), self.1);
        }
        out
    }
    #[inline(always)]
    pub fn add(self, o: Doubles) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vaddq_u64(self.0, o.0), vaddq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn and(self, o: Doubles) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vandq_u64(self.0, o.0), vandq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn or(self, o: Doubles) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vorrq_u64(self.0, o.0), vorrq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn left<const BY: i32>(self) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vshlq_n_u64::<BY>(self.0), vshlq_n_u64::<BY>(self.1)) }
    }
    #[inline(always)]
    pub fn right<const BY: i32>(self) -> Doubles {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe { Doubles(vshrq_n_u64::<BY>(self.0), vshrq_n_u64::<BY>(self.1)) }
    }
    /// The instructions by name: when the compiler loses sight of an operand
    /// fitting 32 bits it takes the lanes apart and multiplies in general
    /// registers.
    #[inline(always)]
    pub fn mul_low(self, o: Doubles) -> Doubles {
        let (lo, hi);
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe {
            // The low halves of all four side by side.
            let low = |x: Doubles| vuzp1q_u32(vreinterpretq_u32_u64(x.0), vreinterpretq_u32_u64(x.1));
            core::arch::asm!("umull {lo:v}.2d, {a:v}.2s, {b:v}.2s", "umull2 {hi:v}.2d, {a:v}.4s, {b:v}.4s",
                a = in(vreg) low(self), b = in(vreg) low(o), lo = out(vreg) lo, hi = lateout(vreg) hi,
                options(pure, nomem, nostack, preserves_flags));
        }
        Doubles(lo, hi)
    }
    #[inline(always)]
    pub fn blocks(b: &[[u8; 16]; 4]) -> (Doubles, Doubles) {
        // SAFETY: NEON is baseline; arrays of the vectors' size.
        unsafe {
            let [a, b, c, d] = [&b[0], &b[1], &b[2], &b[3]].map(|b| vreinterpretq_u64_u8(vld1q_u8(b.as_ptr())));
            // The blocks 0, 2 and 1, 3.
            (Doubles(vtrn1q_u64(a, c), vtrn1q_u64(b, d)), Doubles(vtrn2q_u64(a, c), vtrn2q_u64(b, d)))
        }
    }
}
