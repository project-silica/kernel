//! AMD64: SHA-NI and carry-less multiplication.

use crate::Features;
use core::arch::x86_64::*;

#[cfg(target_feature = "avx2")]
mod lanes;
#[cfg(not(target_feature = "avx2"))]
pub use crate::lanes::{Bytes, Doubles, Half, Words};
#[cfg(target_feature = "avx2")]
pub use lanes::{Bytes, Doubles, Half, Words};

pub const CRC32_NATIVE: bool = true;
pub const SHA256_NATIVE: bool = true;

/// The words are CPUID's: leaf 1 ECX and EDX, then leaf 7 EBX and ECX.
pub const fn features(block: &[u64; 4]) -> Features {
    let [leaf1, leaf7, ..] = *block;
    Features::NONE.with(Features::CRC32, leaf1 & 1 << 1 != 0).with(Features::SHA256, leaf7 & 1 << 29 != 0)
}

#[cfg(test)]
pub fn host_has(f: Features) -> bool {
    Features::NONE
        .with(Features::CRC32, std::is_x86_feature_detected!("pclmulqdq"))
        .with(Features::SHA256, std::is_x86_feature_detected!("sha"))
        .has(f)
}

#[inline]
#[target_feature(enable = "sse2")]
fn load(b: &[u8; 16]) -> __m128i {
    // SAFETY: 16 readable bytes; the load needs no alignment.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "sse2")]
fn load_words(w: &[u32; 4]) -> __m128i {
    // SAFETY: 16 readable bytes; the load needs no alignment.
    unsafe { _mm_loadu_si128(w.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "sse2")]
fn store_words(w: &mut [u32; 4], x: __m128i) {
    // SAFETY: 16 writable bytes; the store needs no alignment.
    unsafe { _mm_storeu_si128(w.as_mut_ptr().cast(), x) }
}

/// Fold `x` over the distance `k` names, on to `next`.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn fold(x: __m128i, k: __m128i, next: __m128i) -> __m128i {
    _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128::<0x00>(x, k), _mm_clmulepi64_si128::<0x11>(x, k)), next)
}

/// Intel's "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ":
/// four vectors fold 64 bytes on, then one, then Barrett's reduction. The
/// constants are powers of x modulo the reflected polynomial.
#[target_feature(enable = "pclmulqdq,sse4.1")]
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    let (vectors, rest) = data.as_chunks::<16>();
    let Some((first, mut vectors)) = vectors.split_first_chunk::<4>() else {
        return crate::crc32::portable(crc, data);
    };
    let mut x = [load(&first[0]), load(&first[1]), load(&first[2]), load(&first[3])];
    x[0] = _mm_xor_si128(x[0], _mm_cvtsi32_si128(crc as i32));
    let by64 = _mm_set_epi64x(0x1_c6e4_1596, 0x1_5444_2bd4);
    while let Some((next, left)) = vectors.split_first_chunk::<4>() {
        for (x, next) in x.iter_mut().zip(next) {
            *x = fold(*x, by64, load(next));
        }
        vectors = left;
    }
    let by16 = _mm_set_epi64x(0x0_ccaa_009e, 0x1_7519_97d0);
    let [mut a, b, c, d] = x;
    for next in [b, c, d] {
        a = fold(a, by16, next);
    }
    for next in vectors {
        a = fold(a, by16, load(next));
    }
    // 128 bits to 64.
    let low = _mm_set_epi32(0, -1, 0, -1);
    a = _mm_xor_si128(_mm_srli_si128::<8>(a), _mm_clmulepi64_si128::<0x10>(a, by16));
    let by4 = _mm_set_epi64x(0, 0x1_63cd_6124);
    a = _mm_xor_si128(_mm_srli_si128::<4>(a), _mm_clmulepi64_si128::<0x00>(_mm_and_si128(a, low), by4));
    // 64 to 32.
    let poly = _mm_set_epi64x(0x1_f701_1641, 0x1_db71_0641);
    let q = _mm_and_si128(_mm_clmulepi64_si128::<0x10>(_mm_and_si128(a, low), poly), low);
    a = _mm_xor_si128(a, _mm_clmulepi64_si128::<0x00>(q, poly));
    crate::crc32::portable(_mm_extract_epi32::<1>(a) as u32, rest)
}

#[target_feature(enable = "sha,sse4.1,ssse3")]
pub fn sha256(h: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (halves, _) = h.as_chunks_mut::<4>();
    // The instructions hold the state as ABEF and CDGH.
    let abcd = _mm_shuffle_epi32::<0xB1>(load_words(&halves[0]));
    let efgh = _mm_shuffle_epi32::<0x1B>(load_words(&halves[1]));
    let mut abef = _mm_alignr_epi8::<8>(abcd, efgh);
    let mut cdgh = _mm_blend_epi16::<0xF0>(efgh, abcd);
    let big_endian = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
    let mut w = [_mm_setzero_si128(); 4];
    for block in blocks {
        let was = (abef, cdgh);
        for (w, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            *w = _mm_shuffle_epi8(load(bytes), big_endian);
        }
        for (i, k) in crate::sha256::K.as_chunks::<4>().0.iter().enumerate() {
            let now = if i < 4 {
                w[i]
            } else {
                let [a, b, c, d] = w;
                let next = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(a, b), _mm_alignr_epi8::<4>(d, c)), d);
                w = [b, c, d, next];
                next
            };
            let wk = _mm_add_epi32(now, load_words(k));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0E>(wk));
        }
        abef = _mm_add_epi32(abef, was.0);
        cdgh = _mm_add_epi32(cdgh, was.1);
    }
    let feba = _mm_shuffle_epi32::<0x1B>(abef);
    let dchg = _mm_shuffle_epi32::<0xB1>(cdgh);
    store_words(&mut halves[0], _mm_blend_epi16::<0xF0>(feba, dchg));
    store_words(&mut halves[1], _mm_alignr_epi8::<8>(dchg, feba));
    // The schedule is the message, which may be a key.
    w = [_mm_setzero_si128(); 4];
    core::hint::black_box(&mut w);
}

/// One block with a row of the state in a vector: with the rotations by
/// bytes as one shuffle it beats general registers.
pub fn chacha20_block(state: &[u32; 16]) -> [u8; 64] {
    #[cfg(target_feature = "ssse3")]
    // SAFETY: the program is built for processors that have it.
    return unsafe { chacha20_rows(state) };
    #[cfg(not(target_feature = "ssse3"))]
    crate::chacha20::block_in_words(state)
}

#[cfg(target_feature = "ssse3")]
#[target_feature(enable = "ssse3")]
fn chacha20_rows(state: &[u32; 16]) -> [u8; 64] {
    let (rows, _) = state.as_chunks::<4>();
    let mut init = [load_words(&rows[0]), load_words(&rows[1]), load_words(&rows[2]), load_words(&rows[3])];
    let [mut a, mut b, mut c, mut d] = init;
    let by16 = _mm_set_epi64x(0x0D0C_0F0E_0908_0B0A, 0x0504_0706_0100_0302);
    let by8 = _mm_set_epi64x(0x0E0D_0C0F_0A09_080B, 0x0605_0407_0201_0003);
    for _ in 0..10 {
        for diagonal in [false, true] {
            a = _mm_add_epi32(a, b);
            d = _mm_shuffle_epi8(_mm_xor_si128(d, a), by16);
            c = _mm_add_epi32(c, d);
            b = _mm_xor_si128(b, c);
            b = _mm_or_si128(_mm_slli_epi32::<12>(b), _mm_srli_epi32::<20>(b));
            a = _mm_add_epi32(a, b);
            d = _mm_shuffle_epi8(_mm_xor_si128(d, a), by8);
            c = _mm_add_epi32(c, d);
            b = _mm_xor_si128(b, c);
            b = _mm_or_si128(_mm_slli_epi32::<7>(b), _mm_srli_epi32::<25>(b));
            // The rows turned to line up the diagonals, then back.
            c = _mm_shuffle_epi32::<0x4E>(c);
            (b, d) = if diagonal {
                (_mm_shuffle_epi32::<0x93>(b), _mm_shuffle_epi32::<0x39>(d))
            } else {
                (_mm_shuffle_epi32::<0x39>(b), _mm_shuffle_epi32::<0x93>(d))
            };
        }
    }
    let mut s = [a, b, c, d];
    let mut out = [0u32; 16];
    for (out, (s, init)) in out.as_chunks_mut::<4>().0.iter_mut().zip(s.iter().zip(&init)) {
        store_words(out, _mm_add_epi32(*s, *init));
    }
    init = [_mm_setzero_si128(); 4];
    s = init;
    core::hint::black_box((&mut init, &mut s));
    let mut bytes = [0; 64];
    for (b, w) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(out) {
        *b = w.to_le_bytes();
    }
    bytes
}

/// BLAKE2s's compression with a row of the state in a vector, as
/// [`chacha20_block`].
pub fn blake2s(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    #[cfg(target_feature = "ssse3")]
    // SAFETY: the program is built for processors that have it.
    unsafe {
        blake2s_rows(h, block, t, last)
    }
    #[cfg(not(target_feature = "ssse3"))]
    <silica_formats::blake2s::Portable as silica_formats::blake2s::Compress>::compress(h, block, t, last)
}

#[cfg(target_feature = "ssse3")]
#[target_feature(enable = "ssse3")]
fn blake2s_rows(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for (w, b) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*b);
    }
    let (was, _) = h.as_chunks_mut::<4>();
    let (iv, _) = silica_formats::blake2s::IV.as_chunks::<4>();
    let end = _mm_setr_epi32(t as i32, (t >> 32) as i32, if last { !0 } else { 0 }, 0);
    let (mut a, mut b) = (load_words(&was[0]), load_words(&was[1]));
    let (mut c, mut d) = (load_words(&iv[0]), _mm_xor_si128(load_words(&iv[1]), end));
    let by16 = _mm_set_epi64x(0x0D0C_0F0E_0908_0B0A, 0x0504_0706_0100_0302);
    let by8 = _mm_set_epi64x(0x0C0F_0E0D_080B_0A09, 0x0407_0605_0003_0201);
    for s in &silica_formats::blake2s::SIGMA {
        for (n, s) in s.as_chunks::<8>().0.iter().enumerate() {
            let s = s.map(|i| m[usize::from(i & 15)] as i32);
            a = _mm_add_epi32(_mm_add_epi32(a, b), _mm_setr_epi32(s[0], s[2], s[4], s[6]));
            d = _mm_shuffle_epi8(_mm_xor_si128(d, a), by16);
            c = _mm_add_epi32(c, d);
            b = _mm_xor_si128(b, c);
            b = _mm_or_si128(_mm_srli_epi32::<12>(b), _mm_slli_epi32::<20>(b));
            a = _mm_add_epi32(_mm_add_epi32(a, b), _mm_setr_epi32(s[1], s[3], s[5], s[7]));
            d = _mm_shuffle_epi8(_mm_xor_si128(d, a), by8);
            c = _mm_add_epi32(c, d);
            b = _mm_xor_si128(b, c);
            b = _mm_or_si128(_mm_srli_epi32::<7>(b), _mm_slli_epi32::<25>(b));
            // The rows turned to line up the diagonals, then back.
            c = _mm_shuffle_epi32::<0x4E>(c);
            (b, d) = if n == 0 {
                (_mm_shuffle_epi32::<0x39>(b), _mm_shuffle_epi32::<0x93>(d))
            } else {
                (_mm_shuffle_epi32::<0x93>(b), _mm_shuffle_epi32::<0x39>(d))
            };
        }
    }
    let new = [_mm_xor_si128(a, c), _mm_xor_si128(b, d)];
    for (was, new) in was.iter_mut().zip(new) {
        let x = _mm_xor_si128(load_words(was), new);
        store_words(was, x);
    }
    // The block may be a key.
    m.fill(0);
    core::hint::black_box(&mut m);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_is_read_as_the_kernel_writes_it() {
        assert_eq!(features(&[1 << 1, 0, 0, 0]), Features::CRC32);
        assert_eq!(features(&[0, 1 << 29, 0, 0]), Features::SHA256);
        assert_eq!(features(&[!(1 << 1), !(1 << 29), !0, !0]), Features::NONE);
    }
}

/// Every AMD64 processor takes square roots. Rounding came with SSE4.1,
/// which Silica's programs are built for.
macro_rules! float {
    ($name:ident, $float:ident, $set:ident, $sqrt:ident, $round:ident, $get:ident) => {
        pub mod $name {
            use core::arch::x86_64::*;
            #[inline]
            pub fn sqrt(x: $float) -> $float {
                // SAFETY: SSE2 is part of the architecture.
                unsafe { $get($sqrt($set(x))) }
            }
            #[cfg(not(target_feature = "sse4.1"))]
            crate::float::rounding!($float);
            #[cfg(target_feature = "sse4.1")]
            float!(@$float, $set, $round, $get, floor _MM_FROUND_TO_NEG_INF ceil _MM_FROUND_TO_POS_INF
                trunc _MM_FROUND_TO_ZERO round_ties_even _MM_FROUND_TO_NEAREST_INT);
        }
    };
    (@$float:ident, $set:ident, $round:ident, $get:ident, $($op:ident $way:ident)*) => {
        $(#[inline]
        pub fn $op(x: $float) -> $float {
            // SAFETY: the program is built for processors with SSE4.1.
            unsafe { $get($round::<{ $way | _MM_FROUND_NO_EXC }>($set(x), $set(x))) }
        })*
    };
}
float!(single, f32, _mm_set_ss, _mm_sqrt_ss, _mm_round_ss, _mm_cvtss_f32);
float!(double, f64, _mm_set_sd, _mm_sqrt_pd, _mm_round_sd, _mm_cvtsd_f64);
