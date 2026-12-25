//! AArch64: the SHA2 and CRC32 extensions.

use crate::Features;
use core::arch::aarch64::*;

mod lanes;
pub use lanes::{Bytes, Doubles, Half, Words};

pub const CRC32_NATIVE: bool = true;
pub const SHA256_NATIVE: bool = true;

/// The words are ID registers, the first ID_AA64ISAR0_EL1: a field of four
/// bits an extension, 0 without it.
pub const fn features(block: &[u64; 4]) -> Features {
    let isar0 = block[0];
    Features::NONE.with(Features::CRC32, isar0 >> 16 & 0xF != 0).with(Features::SHA256, isar0 >> 12 & 0xF != 0)
}

/// General registers: a row in a vector takes twice the latency they do,
/// and these cores run enough of them at once.
pub use crate::chacha20::block_in_words as chacha20_block;

/// The portable compression: these cores run enough general registers at once
/// to beat a row in a vector.
pub fn blake2s(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    <silica_formats::blake2s::Portable as silica_formats::blake2s::Compress>::compress(h, block, t, last)
}

#[cfg(test)]
pub fn host_has(f: Features) -> bool {
    Features::NONE
        .with(Features::CRC32, std::arch::is_aarch64_feature_detected!("crc"))
        .with(Features::SHA256, std::arch::is_aarch64_feature_detected!("sha2"))
        .has(f)
}

#[target_feature(enable = "crc")]
pub fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        crc = __crc32d(crc, u64::from_le_bytes(*w));
    }
    for &b in rest {
        crc = __crc32b(crc, b);
    }
    crc
}

#[target_feature(enable = "sha2,neon")]
pub fn sha256(h: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (halves, _) = h.as_chunks_mut::<4>();
    // SAFETY: 16 readable bytes each.
    let (mut abcd, mut efgh) = unsafe { (vld1q_u32(halves[0].as_ptr()), vld1q_u32(halves[1].as_ptr())) };
    let mut w = [vdupq_n_u32(0); 4];
    for block in blocks {
        let was = (abcd, efgh);
        for (w, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            // SAFETY: 16 readable bytes.
            *w = vreinterpretq_u32_u8(vrev32q_u8(unsafe { vld1q_u8(bytes.as_ptr()) }));
        }
        for (i, k) in crate::sha256::K.as_chunks::<4>().0.iter().enumerate() {
            let now = if i < 4 {
                w[i]
            } else {
                let [a, b, c, d] = w;
                let next = vsha256su1q_u32(vsha256su0q_u32(a, b), c, d);
                w = [b, c, d, next];
                next
            };
            // SAFETY: 16 readable bytes.
            let wk = vaddq_u32(now, unsafe { vld1q_u32(k.as_ptr()) });
            let before = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, before, wk);
        }
        abcd = vaddq_u32(abcd, was.0);
        efgh = vaddq_u32(efgh, was.1);
    }
    // SAFETY: 16 writable bytes each.
    unsafe {
        vst1q_u32(halves[0].as_mut_ptr(), abcd);
        vst1q_u32(halves[1].as_mut_ptr(), efgh);
    }
    // The schedule is the message, which may be a key.
    w = [vdupq_n_u32(0); 4];
    core::hint::black_box(&mut w);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_is_read_as_the_kernel_writes_it() {
        assert_eq!(features(&[1 << 16, 0, 0, 0]), Features::CRC32);
        assert_eq!(features(&[1 << 12, 0, 0, 0]), Features::SHA256);
        assert_eq!(features(&[!0xF_F000, !0, !0, !0]), Features::NONE);
    }
}

/// Every AArch64 processor has an instruction for each.
macro_rules! float {
    ($name:ident, $float:ident, $set:ident, $get:ident, $($op:ident $instruction:ident)*) => {
        pub mod $name {
            use core::arch::aarch64::*;
            $(#[inline]
            pub fn $op(x: $float) -> $float {
                // SAFETY: Advanced SIMD is part of the architecture as Silica has it.
                unsafe { $get::<0>($instruction($set(x))) }
            })*
        }
    };
}
float!(single, f32, vdup_n_f32, vget_lane_f32,
    floor vrndm_f32 ceil vrndp_f32 trunc vrnd_f32 round_ties_even vrndn_f32 sqrt vsqrt_f32);
float!(double, f64, vdup_n_f64, vget_lane_f64,
    floor vrndm_f64 ceil vrndp_f64 trunc vrnd_f64 round_ties_even vrndn_f64 sqrt vsqrt_f64);
