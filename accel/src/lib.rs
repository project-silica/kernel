#![cfg_attr(not(test), no_std)]

mod arch;
pub mod blake2s;
pub mod chacha20;
pub mod crc32;
pub mod float;
pub mod gcm;
#[allow(dead_code, reason = "an architecture may have its own")]
mod lanes;
pub mod mem;
pub mod poly1305;
pub mod sha256;

use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features(u32);

impl Features {
    pub const NONE: Features = Features(0);
    pub const SHA256: Features = Features(1 << 0);
    pub const CRC32: Features = Features(1 << 1);
    pub const AES: Features = Features(1 << 2);

    pub const fn has(self, other: Features) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    #[allow(dead_code, reason = "an architecture may name no feature")]
    const fn with(self, other: Features, present: bool) -> Features {
        if present { Features(self.0 | other.0) } else { self }
    }

    pub const fn from_block(block: &[u64; 4]) -> Features {
        arch::features(block)
    }
}

static FEATURES: AtomicU32 = AtomicU32::new(0);

#[allow(unsafe_code)]
pub unsafe fn init(block: &[u64; 4]) {
    FEATURES.store(Features::from_block(block).0, Ordering::Relaxed);
}

#[inline]
pub fn features() -> Features {
    Features(FEATURES.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operation_has_a_known_choice() {
        let everything = Features::from_block(&[!0; 4]);
        let known =
            [("crc32", Features::CRC32, crc32::NATIVE), ("sha256", Features::SHA256, sha256::NATIVE), ("aes", Features::AES, gcm::NATIVE)];
        for (name, feature, native) in known {
            assert_ne!(feature, Features::NONE, "{name}");
            assert_eq!(native, everything.has(feature), "{name}");
        }
        assert_eq!(known.iter().fold(0, |all, (_, f, _)| all | f.0), 0b111, "a feature no operation uses");
    }

    #[test]
    fn an_empty_block_names_nothing() {
        assert_eq!(Features::from_block(&[0; 4]), Features::NONE);
    }
}
