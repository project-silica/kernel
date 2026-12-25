//! Operations a processor may have instructions for: which ones this
//! machine has, and the code that uses them.
//!
//! The kernel reads what the processors can do and hands every program
//! the features all of them share (`ProcessInfo::cpu_features`). The runtime
//! gives that block to [`init`] before `main`. Each operation here then
//! takes the processor's instructions if they are there and portable code
//! if not, so a caller never names an architecture or a processor model.
//!
//! What every processor of an architecture has needs no such choice: `float`
//! and `mem` take it when the program is built.
//!
//! To add an operation: a portable version here, its versions under
//! `arch/`, and a line in the test `every_operation_has_a_known_choice`.
#![cfg_attr(not(test), no_std)]

mod arch;
pub mod blake2s;
pub mod chacha20;
pub mod crc32;
pub mod float;
#[allow(dead_code, reason = "an architecture may have its own")]
mod lanes;
pub mod mem;
pub mod poly1305;
pub mod sha256;

use core::sync::atomic::{AtomicU32, Ordering};

/// What the processors share, by what it is for and not by its name on any
/// one architecture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features(u32);

impl Features {
    pub const NONE: Features = Features(0);
    /// SHA-256 rounds and message schedule.
    pub const SHA256: Features = Features(1 << 0);
    /// What the CRC-32 of ISO 3309 is made fast with.
    pub const CRC32: Features = Features(1 << 1);

    pub const fn has(self, other: Features) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    #[allow(dead_code, reason = "an architecture may name no feature")]
    const fn with(self, other: Features, present: bool) -> Features {
        if present { Features(self.0 | other.0) } else { self }
    }

    /// Read the kernel's block (`silica_abi::root::RootInfo::cpu_features`),
    /// whose layout is the architecture's own.
    pub const fn from_block(block: &[u64; 4]) -> Features {
        arch::features(block)
    }
}

static FEATURES: AtomicU32 = AtomicU32::new(0);

/// Take the kernel's feature block. Until then every operation is portable.
///
/// # Safety
/// Every processor this program may run on has the features `block` names,
/// and the system keeps the registers they use across a context switch.
#[allow(unsafe_code)]
pub unsafe fn init(block: &[u64; 4]) {
    FEATURES.store(Features::from_block(block).0, Ordering::Relaxed);
}

/// The features in use.
#[inline]
pub fn features() -> Features {
    Features(FEATURES.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line per operation. An architecture says of each whether it has
    /// a version (`arch/` does not build without), and has one exactly when
    /// it can find the feature it is for: no version is left unused, and
    /// none is called for that is not there.
    #[test]
    fn every_operation_has_a_known_choice() {
        let everything = Features::from_block(&[!0; 4]);
        let known = [("crc32", Features::CRC32, crc32::NATIVE), ("sha256", Features::SHA256, sha256::NATIVE)];
        for (name, feature, native) in known {
            assert_ne!(feature, Features::NONE, "{name}");
            assert_eq!(native, everything.has(feature), "{name}");
        }
        assert_eq!(known.iter().fold(0, |all, (_, f, _)| all | f.0), 0b11, "a feature no operation uses");
    }

    #[test]
    fn an_empty_block_names_nothing() {
        assert_eq!(Features::from_block(&[0; 4]), Features::NONE);
    }
}
