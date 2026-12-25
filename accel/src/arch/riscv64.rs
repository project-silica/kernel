use crate::Features;

pub const CRC32_NATIVE: bool = false;
pub const SHA256_NATIVE: bool = false;
pub const AES_NATIVE: bool = false;

pub const fn features(_: &[u64; 4]) -> Features {
    Features::NONE
}

pub use crate::chacha20::block_in_words as chacha20_block;
pub use crate::lanes::{Bytes, Doubles, Half, Words};
pub(crate) use crate::mem::words as memory;

pub fn blake2s(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    <silica_formats::blake2s::Portable as silica_formats::blake2s::Compress>::compress(h, block, t, last)
}

#[cfg(test)]
pub fn host_has(_: Features) -> bool {
    false
}

pub unsafe fn crc32(crc: u32, data: &[u8]) -> u32 {
    crate::crc32::portable(crc, data)
}

pub mod gcm {
    pub unsafe fn expand(key: &[u8; 16]) -> crate::gcm::Key {
        crate::gcm::portable::expand(key)
    }

    pub unsafe fn apply<const SEAL: bool>(key: &crate::gcm::Key, nonce: &[u8; 12], ad: &[u8], text: &mut [u8]) -> [u8; 16] {
        crate::gcm::portable::apply::<SEAL>(key, nonce, ad, text)
    }
}

pub unsafe fn sha256(h: &mut [u32; 8], blocks: &[[u8; 64]]) {
    crate::sha256::portable(h, blocks);
}

macro_rules! float {
    ($name:ident, $float:ident, $sqrt:literal) => {
        pub mod $name {
            crate::float::rounding!($float);
            #[inline]
            pub fn sqrt(x: $float) -> $float {
                let root;
                unsafe { core::arch::asm!($sqrt, out(freg) root, in(freg) x, options(pure, nomem, nostack)) };
                root
            }
        }
    };
}
float!(single, f32, "fsqrt.s {}, {}");
float!(double, f64, "fsqrt.d {}, {}");
