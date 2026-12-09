#[cfg(test)]
mod tests {
    use silica_formats::ramdisk::*;

    #[test]
    fn crc32c_matches_its_check_values() {
        // RFC 3720 appendix B.4 and the standard check value.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let up: std::vec::Vec<u8> = (0..32).collect();
        assert_eq!(crc32c(&up), 0x46DD_794E);
        // In pieces, any split, the same.
        let data: std::vec::Vec<u8> = (0..1000u32).map(|i| (i * 37 % 251) as u8).collect();
        for split in [0, 1, 7, 8, 9, 500, 999, 1000] {
            assert_eq!(!crc32c_update(crc32c_update(!0, &data[..split]), &data[split..]), crc32c(&data));
        }
    }

    /// What [`write`] makes passes [`check`] and reads back as it was
    /// given; what makes no archive is refused with nothing written.
    #[test]
    fn what_is_written_is_an_archive_of_what_was_given() {
        let big: std::vec::Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        for given in [
            &[][..],
            &[("drivers", &b"pci 1af4:1041 virtio-net\n"[..])][..],
            &[("a", &[][..]), ("b.c", &big[..]), ("d-e_f", &[9; 17][..])][..],
        ] {
            let len = archive_len(given).unwrap();
            let mut out = std::vec![0u8; len + 64];
            assert_eq!(write(given, &mut out, crc32c_update), Some(len));
            assert_eq!(check(&out[..len], crc32c_update), Ok(()));
            let read: std::vec::Vec<_> = entries(&out[..len]).collect();
            assert_eq!(read, given.to_vec());
        }
        let mut out = std::vec![0u8; 4096];
        assert_eq!(write(&[("x", &[1][..]), ("x", &[2][..])], &mut out, crc32c_update), None, "a name twice");
        assert_eq!(write(&[("no/slash", &[1][..])], &mut out, crc32c_update), None, "a name the format refuses");
        assert_eq!(write(&[("x", &[1; 5000][..])], &mut out, crc32c_update), None, "too short a buffer");
        assert!(out.iter().all(|&b| b == 0), "nothing was written");
    }
}
