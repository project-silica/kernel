//! BLAKE2s-256 with the architecture's compression function: the hash of
//! `silica_formats::blake2s` in all but that.

use silica_formats::blake2s::{Compress, Hasher};

/// The architecture's compression function.
#[derive(Clone)]
pub struct Accelerated;

impl Compress for Accelerated {
    #[inline(never)]
    fn compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
        crate::arch::blake2s(h, block, t, last);
    }
}

/// BLAKE2s-256 as programs use it.
pub type Blake2s = Hasher<Accelerated>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every length around the block's, keyed and not, in one piece and two.
    #[test]
    fn it_is_the_portable_hash() {
        let data: [u8; 300] = core::array::from_fn(|i| (i * 29 + 7) as u8);
        for key in [0, 1, 16, 32] {
            for len in 0..data.len() {
                let want = silica_formats::blake2s::Blake2s::keyed(&data[..key]).update(&data[..len]).finish();
                assert_eq!(Blake2s::keyed(&data[..key]).update(&data[..len]).finish(), want, "{len} bytes, a key of {key}");
                let (a, b) = data[..len].split_at(len / 3);
                assert_eq!(Blake2s::keyed(&data[..key]).update(a).update(b).finish(), want, "{len} bytes in two, a key of {key}");
            }
        }
    }

    /// Counts and states no short message reaches.
    #[test]
    fn the_compression_functions_agree() {
        let mut h = silica_formats::blake2s::IV;
        for n in 0..500u32 {
            let block: [u8; 64] = core::array::from_fn(|i| (h[i % 8].rotate_left(i as u32) ^ n) as u8);
            let (t, last) = (u64::from(n) << 28 | u64::from(h[0] & 63), n % 3 == 0);
            let mut want = h;
            silica_formats::blake2s::Portable::compress(&mut want, &block, t, last);
            Accelerated::compress(&mut h, &block, t, last);
            assert_eq!(h, want, "block {n}");
        }
    }
}
