//! CRC-32 (ISO 3309, reflected): PNG chunks and GPT partition tables.

pub use crate::arch::CRC32_NATIVE as NATIVE;

/// The CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    !more(!0, data)
}

fn more(crc: u32, data: &[u8]) -> u32 {
    if crate::features().has(crate::Features::CRC32) {
        // SAFETY: `init` was told every processor has the feature.
        #[allow(unsafe_code)]
        unsafe {
            return crate::arch::crc32(crc, data);
        }
    }
    portable(crc, data)
}

/// A bit at a time and no table: what is left for a processor without
/// the instructions, and for the few bytes that do not fill a vector.
pub(crate) fn portable(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    crc
}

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
