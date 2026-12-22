//! CRC-32 (ISO 3309, reflected): PNG chunks and GPT partition tables.

pub use crate::arch::CRC32_NATIVE as NATIVE;

/// The CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    !update(!0, data)
}

/// Continue a CRC-32 from the state `crc` over `data` (start with `!0`,
/// finish with `!`).
pub fn update(crc: u32, data: &[u8]) -> u32 {
    if crate::features().has(crate::Features::CRC32) {
        // SAFETY: `init` was told every processor has the feature.
        #[allow(unsafe_code)]
        unsafe {
            return crate::arch::crc32(crc, data);
        }
    }
    portable(crc, data)
}

/// For a processor without the instructions, and for the few bytes that
/// do not fill a vector: the loader's own.
pub(crate) use silica_formats::gpt::crc32_update as portable;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    }

    /// Every length through several vector folds, at every alignment.
    #[test]
    fn native_agrees_with_portable() {
        if !crate::arch::host_has(crate::Features::CRC32) {
            return;
        }
        let bytes: Vec<u8> = (0..700u32).map(|i| (i.wrapping_mul(0x9E37_79B1) >> 23) as u8).collect();
        for at in 0..16 {
            for len in 0..600 {
                let data = &bytes[at..at + len];
                for start in [0, !0, 0x1234_5678] {
                    // SAFETY: this processor has the feature, checked above.
                    #[allow(unsafe_code)]
                    let native = unsafe { crate::arch::crc32(start, data) };
                    assert_eq!(native, portable(start, data), "{len} bytes at {at}");
                }
            }
        }
    }
}
