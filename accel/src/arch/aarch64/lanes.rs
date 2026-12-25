use core::arch::aarch64::*;

#[derive(Clone, Copy)]
pub struct Bytes(uint8x16_t, uint8x16_t);

pub type Half = uint8x16_t;

#[derive(Clone, Copy)]
pub struct Words(uint32x4_t, uint32x4_t);

#[derive(Clone, Copy)]
pub struct Doubles(uint64x2_t, uint64x2_t);

impl Bytes {
    #[inline(always)]
    fn each(self, o: Bytes, f: impl Fn(uint8x16_t, uint8x16_t) -> uint8x16_t) -> Bytes {
        Bytes(f(self.0, o.0), f(self.1, o.1))
    }
    #[inline(always)]
    pub fn splat(b: u8) -> Bytes {
        let v = unsafe { vdupq_n_u8(b) };
        Bytes(v, v)
    }
    #[inline(always)]
    pub fn half(self) -> Half {
        self.0
    }
    #[inline(always)]
    pub unsafe fn load(p: *const u8) -> Bytes {
        unsafe { Bytes(vld1q_u8(p), vld1q_u8(p.add(16))) }
    }
    #[inline(always)]
    pub unsafe fn load_whole(p: *const u8) -> Bytes {
        let (a, b);
        unsafe {
            core::arch::asm!("ldp {:q}, {:q}, [{}]", out(vreg) a, out(vreg) b, in(reg) p, options(nostack, preserves_flags, readonly));
        }
        Bytes(a, b)
    }
    #[inline(always)]
    pub unsafe fn store(self, p: *mut u8) {
        unsafe {
            vst1q_u8(p, self.0);
            vst1q_u8(p.add(16), self.1);
        }
    }
    #[inline(always)]
    pub fn or(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| unsafe { vorrq_u8(a, b) })
    }
    #[inline(always)]
    pub fn and(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| unsafe { vandq_u8(a, b) })
    }
    #[inline(always)]
    pub fn same(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| unsafe { vceqq_u8(a, b) })
    }
    #[inline(always)]
    pub fn differ(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| unsafe { veorq_u8(a, b) })
    }
    #[inline(always)]
    pub fn any(self) -> bool {
        unsafe { vmaxvq_u32(vreinterpretq_u32_u8(vorrq_u8(self.0, self.1))) != 0 }
    }
    #[inline(always)]
    pub fn first(self) -> usize {
        let lanes = |v| unsafe {
            let halves = vshrn_n_u16::<4>(vreinterpretq_u16_u8(vtstq_u8(v, v)));
            vget_lane_u64::<0>(vreinterpret_u64_u8(halves))
        };
        let (a, b) = (lanes(self.0), lanes(self.1));
        (if a != 0 { a.trailing_zeros() } else { 64 + b.trailing_zeros() }) as usize / 4
    }
}

impl Words {
    #[inline(always)]
    fn each(self, f: impl Fn(uint32x4_t) -> uint32x4_t) -> Words {
        Words(f(self.0), f(self.1))
    }
    #[inline(always)]
    pub fn new(w: [u32; 8]) -> Words {
        unsafe { Words(vld1q_u32(w.as_ptr()), vld1q_u32(w.as_ptr().add(4))) }
    }
    #[inline(always)]
    pub fn add(self, o: Words) -> Words {
        unsafe { Words(vaddq_u32(self.0, o.0), vaddq_u32(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn xor(self, o: Words) -> Words {
        unsafe { Words(veorq_u32(self.0, o.0), veorq_u32(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn rotate<const LEFT: i32, const RIGHT: i32>(self) -> Words {
        const { assert!(LEFT + RIGHT == 32) };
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
        unsafe { Doubles(vld1q_u64(w.as_ptr()), vld1q_u64(w.as_ptr().add(2))) }
    }
    #[inline(always)]
    pub fn get(self) -> [u64; 4] {
        let mut out = [0; 4];
        unsafe {
            vst1q_u64(out.as_mut_ptr(), self.0);
            vst1q_u64(out.as_mut_ptr().add(2), self.1);
        }
        out
    }
    #[inline(always)]
    pub fn add(self, o: Doubles) -> Doubles {
        unsafe { Doubles(vaddq_u64(self.0, o.0), vaddq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn and(self, o: Doubles) -> Doubles {
        unsafe { Doubles(vandq_u64(self.0, o.0), vandq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn or(self, o: Doubles) -> Doubles {
        unsafe { Doubles(vorrq_u64(self.0, o.0), vorrq_u64(self.1, o.1)) }
    }
    #[inline(always)]
    pub fn left<const BY: i32>(self) -> Doubles {
        unsafe { Doubles(vshlq_n_u64::<BY>(self.0), vshlq_n_u64::<BY>(self.1)) }
    }
    #[inline(always)]
    pub fn right<const BY: i32>(self) -> Doubles {
        unsafe { Doubles(vshrq_n_u64::<BY>(self.0), vshrq_n_u64::<BY>(self.1)) }
    }
    #[inline(always)]
    pub fn mul_low(self, o: Doubles) -> Doubles {
        let (lo, hi);
        unsafe {
            let low = |x: Doubles| vuzp1q_u32(vreinterpretq_u32_u64(x.0), vreinterpretq_u32_u64(x.1));
            core::arch::asm!("umull {lo:v}.2d, {a:v}.2s, {b:v}.2s", "umull2 {hi:v}.2d, {a:v}.4s, {b:v}.4s",
                a = in(vreg) low(self), b = in(vreg) low(o), lo = out(vreg) lo, hi = lateout(vreg) hi,
                options(pure, nomem, nostack, preserves_flags));
        }
        Doubles(lo, hi)
    }
    #[inline(always)]
    pub fn blocks(b: &[[u8; 16]; 4]) -> (Doubles, Doubles) {
        unsafe {
            let [a, b, c, d] = [&b[0], &b[1], &b[2], &b[3]].map(|b| vreinterpretq_u64_u8(vld1q_u8(b.as_ptr())));
            (Doubles(vtrn1q_u64(a, c), vtrn1q_u64(b, d)), Doubles(vtrn2q_u64(a, c), vtrn2q_u64(b, d)))
        }
    }
}
