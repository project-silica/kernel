//! The lanes in AVX2's registers. Built only where the whole program is
//! built for AVX2, as every Silica program is.
//!
//! Every `unsafe` block here is sound because the instructions are there (above), and what
//! is read or written is an array of the vector's size, which needs no
//! alignment.

use core::arch::x86_64::*;

#[derive(Clone, Copy)]
pub struct Bytes(__m256i);

pub type Half = __m128i;

#[derive(Clone, Copy)]
pub struct Words(__m256i);

#[derive(Clone, Copy)]
pub struct Doubles(__m256i);

/// `crate::lanes::Bytes` says what each does.
impl Bytes {
    #[inline(always)]
    pub fn splat(b: u8) -> Bytes {
        // SAFETY: built only for AVX2.
        unsafe { Bytes(_mm256_set1_epi8(b as i8)) }
    }
    #[inline(always)]
    pub fn half(self) -> Half {
        // SAFETY: built only for AVX2.
        unsafe { _mm256_castsi256_si128(self.0) }
    }
    /// # Safety
    /// `p` is readable for 32 bytes.
    #[inline(always)]
    pub unsafe fn load(p: *const u8) -> Bytes {
        // SAFETY: the caller's contract; the load needs no alignment.
        unsafe { Bytes(_mm256_loadu_si256(p.cast())) }
    }
    /// # Safety
    /// `p` is a multiple of 32, and one of the bytes can be read.
    #[inline(always)]
    pub unsafe fn load_whole(p: *const u8) -> Bytes {
        let v;
        // SAFETY: the page that holds one of them holds all. In assembly, as
        // the compiler may take a load to be of one object's bytes alone.
        unsafe { core::arch::asm!("vmovdqa {}, [{}]", out(ymm_reg) v, in(reg) p, options(nostack, preserves_flags, readonly)) };
        Bytes(v)
    }
    /// # Safety
    /// `p` is writable for 32 bytes.
    #[inline(always)]
    pub unsafe fn store(self, p: *mut u8) {
        // SAFETY: the caller's contract; the store needs no alignment.
        unsafe { _mm256_storeu_si256(p.cast(), self.0) }
    }
    #[inline(always)]
    pub fn or(self, o: Bytes) -> Bytes {
        // SAFETY: built only for AVX2.
        unsafe { Bytes(_mm256_or_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn and(self, o: Bytes) -> Bytes {
        // SAFETY: built only for AVX2.
        unsafe { Bytes(_mm256_and_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn same(self, o: Bytes) -> Bytes {
        // SAFETY: built only for AVX2.
        unsafe { Bytes(_mm256_cmpeq_epi8(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn differ(self, o: Bytes) -> Bytes {
        // SAFETY: built only for AVX2.
        unsafe { Bytes(_mm256_xor_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn any(self) -> bool {
        // SAFETY: built only for AVX2.
        unsafe { _mm256_testz_si256(self.0, self.0) == 0 }
    }
    #[inline(always)]
    pub fn first(self) -> usize {
        // SAFETY: built only for AVX2.
        let zero = unsafe { _mm256_movemask_epi8(_mm256_cmpeq_epi8(self.0, _mm256_setzero_si256())) };
        zero.trailing_ones() as usize
    }
}

impl Words {
    #[inline(always)]
    pub fn new(w: [u32; 8]) -> Words {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Words(_mm256_loadu_si256(w.as_ptr().cast())) }
    }
    #[inline(always)]
    pub fn add(self, o: Words) -> Words {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Words(_mm256_add_epi32(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn xor(self, o: Words) -> Words {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Words(_mm256_xor_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn rotate<const LEFT: i32, const RIGHT: i32>(self) -> Words {
        const { assert!(LEFT + RIGHT == 32) };
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe {
            // By whole bytes it is one shuffle.
            match LEFT {
                16 => Words(_mm256_shuffle_epi8(self.0, _mm256_set1_epi64x(0x0504_0706_0100_0302).with_high(0x0D0C_0F0E_0908_0B0A))),
                8 => Words(_mm256_shuffle_epi8(self.0, _mm256_set1_epi64x(0x0605_0407_0201_0003).with_high(0x0E0D_0C0F_0A09_080B))),
                _ => Words(_mm256_or_si256(_mm256_slli_epi32::<LEFT>(self.0), _mm256_srli_epi32::<RIGHT>(self.0))),
            }
        }
    }
    #[inline(always)]
    pub fn transpose(r: [Words; 8]) -> [Words; 8] {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe {
            let r = r.map(|r| r.0);
            let pair = |a, b| (_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b));
            let quad = |a, b| (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b));
            let half = |a, b| (Words(_mm256_permute2x128_si256::<0x20>(a, b)), Words(_mm256_permute2x128_si256::<0x31>(a, b)));
            let ((a, b), (c, d)) = (pair(r[0], r[1]), pair(r[2], r[3]));
            let ((e, f), (g, h)) = (pair(r[4], r[5]), pair(r[6], r[7]));
            let ((ac0, ac1), (bd0, bd1)) = (quad(a, c), quad(b, d));
            let ((eg0, eg1), (fh0, fh1)) = (quad(e, g), quad(f, h));
            let ((x0, x4), (x1, x5)) = (half(ac0, eg0), half(ac1, eg1));
            let ((x2, x6), (x3, x7)) = (half(bd0, fh0), half(bd1, fh1));
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
    }
    #[inline(always)]
    pub fn add_to(self, b: &mut [u8; 32]) {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { _mm256_storeu_si256(b.as_mut_ptr().cast(), _mm256_xor_si256(self.0, _mm256_loadu_si256(b.as_ptr().cast()))) }
    }
}

trait WithHigh {
    fn with_high(self, high: i64) -> __m256i;
}

impl WithHigh for __m256i {
    /// The upper half of each 128 bits set to `high`.
    #[inline(always)]
    fn with_high(self, high: i64) -> __m256i {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { _mm256_unpacklo_epi64(self, _mm256_set1_epi64x(high)) }
    }
}

impl Doubles {
    #[inline(always)]
    pub fn new(w: [u64; 4]) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_loadu_si256(w.as_ptr().cast())) }
    }
    #[inline(always)]
    pub fn get(self) -> [u64; 4] {
        let mut out = [0; 4];
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), self.0) }
        out
    }
    #[inline(always)]
    pub fn add(self, o: Doubles) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_add_epi64(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn and(self, o: Doubles) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_and_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn or(self, o: Doubles) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_or_si256(self.0, o.0)) }
    }
    #[inline(always)]
    pub fn left<const BY: i32>(self) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_slli_epi64::<BY>(self.0)) }
    }
    #[inline(always)]
    pub fn right<const BY: i32>(self) -> Doubles {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe { Doubles(_mm256_srli_epi64::<BY>(self.0)) }
    }
    /// The instruction by name: from a multiplication (which
    /// `_mm256_mul_epu32` is too) the compiler makes three when it loses
    /// sight of an operand fitting 32 bits.
    #[inline(always)]
    pub fn mul_low(self, o: Doubles) -> Doubles {
        let out;
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe {
            core::arch::asm!("vpmuludq {}, {}, {}", lateout(ymm_reg) out, in(ymm_reg) self.0, in(ymm_reg) o.0,
                options(pure, nomem, nostack, preserves_flags));
        }
        Doubles(out)
    }
    #[inline(always)]
    pub fn blocks(b: &[[u8; 16]; 4]) -> (Doubles, Doubles) {
        // SAFETY: built only for AVX2; arrays of the vector's size.
        unsafe {
            let p = b.as_ptr().cast::<__m256i>();
            let (a, b) = (_mm256_loadu_si256(p), _mm256_loadu_si256(p.add(1)));
            (Doubles(_mm256_unpacklo_epi64(a, b)), Doubles(_mm256_unpackhi_epi64(a, b)))
        }
    }
}
