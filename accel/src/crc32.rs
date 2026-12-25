pub use crate::arch::CRC32_NATIVE as NATIVE;

pub fn crc32(data: &[u8]) -> u32 {
    !update(!0, data)
}

pub fn update(crc: u32, data: &[u8]) -> u32 {
    if crate::features().has(crate::Features::CRC32) {
        #[allow(unsafe_code)]
        unsafe {
            return crate::arch::crc32(crc, data);
        }
    }
    portable(crc, data)
}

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
                    #[allow(unsafe_code)]
                    let native = unsafe { crate::arch::crc32(start, data) };
                    assert_eq!(native, portable(start, data), "{len} bytes at {at}");
                }
            }
        }
    }
}
