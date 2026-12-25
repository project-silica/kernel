#[cfg(test)]
mod tests {
    use silica_formats::gpt::*;

    const DISK: [u8; 16] = [7; 16];

    fn table(block: usize, blocks: u64) -> (std::vec::Vec<u8>, std::vec::Vec<u8>, [u8; TABLE]) {
        let (first, last) = usable(block, blocks).unwrap();
        let parts = [
            Part { kind: ESP, id: [1; 16], first, last: first + 99, name: "EFI System" },
            Part { kind: [9; 16], id: [2; 16], first: first + 100, last, name: "the rest" },
        ];
        let mut entries = [0u8; TABLE];
        write_entries(&parts, &mut entries);
        let (mut primary, mut backup) = (std::vec![0u8; block], std::vec![0u8; block]);
        write_header(&mut primary, blocks, &DISK, &entries, false);
        write_header(&mut backup, blocks, &DISK, &entries, true);
        (primary, backup, entries)
    }

    #[test]
    fn what_is_written_reads_back_on_both_block_sizes() {
        for block in [512usize, 4096] {
            let blocks = 100_000;
            let (primary, backup, entries) = table(block, blocks);
            let (first, last) = usable(block, blocks).unwrap();
            let h = header_at(&primary, blocks, 1, crc32_update).unwrap().unwrap();
            assert_eq!((h.entries_at, h.count, h.entry_bytes, h.first_usable, h.last_usable), (2, ENTRIES, ENTRY, first, last));
            let b = header_at(&backup, blocks, blocks - 1, crc32_update).unwrap().unwrap();
            assert_eq!(b.entries_at, blocks - 1 - table_blocks(block));
            assert_eq!(b.entries_at, last + 1);
            // Each copy says where it is.
            assert!(header_at(&backup, blocks, 1, crc32_update).is_err());
            let got: std::vec::Vec<_> = entries_of(&h, &entries);
            assert_eq!(got.len(), 2);
            assert_eq!((got[0].0, got[0].1, got[0].2), (ESP, first, Some(100)));
            assert_eq!((got[1].0, got[1].1, got[1].2), ([9; 16], first + 100, Some(last - first - 99)));
            assert_eq!(got[1].3, "the rest");
        }
    }

    fn entries_of(h: &Header, bytes: &[u8]) -> std::vec::Vec<([u8; 16], u64, Option<u64>, std::string::String)> {
        entries(h, bytes, crc32_update)
            .unwrap()
            .map(|e| {
                let units = e.name.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).take_while(|u| *u != 0);
                (*e.kind, e.first, e.blocks(h), char::decode_utf16(units).map(|c| c.unwrap()).collect())
            })
            .collect()
    }

    #[test]
    fn a_changed_bit_is_no_table() {
        let blocks = 4096;
        let (primary, _, mut entries) = table(512, blocks);
        let h = header(&primary, blocks, crc32_update).unwrap().unwrap();
        for bit in (0..92 * 8).filter(|b| !(0..64).contains(b)) {
            let mut p = primary.clone();
            p[bit / 8] ^= 1 << (bit % 8);
            assert!(header(&p, blocks, crc32_update).is_err(), "bit {bit}");
        }
        // Without its signature it is no GPT at all.
        let mut p = primary.clone();
        p[0] ^= 1;
        assert_eq!(header(&p, blocks, crc32_update), Ok(None));
        entries[40] ^= 1;
        assert!(silica_formats::gpt::entries(&h, &entries, crc32_update).is_err());
        assert!(silica_formats::gpt::entries(&h, &entries[..TABLE - 1], crc32_update).is_err());
    }

    #[test]
    fn a_partition_outside_the_usable_blocks_has_no_blocks() {
        let h = Header { entries_at: 2, count: 1, entry_bytes: 128, entries_crc: 0, first_usable: 34, last_usable: 1000, disk: [0; 16] };
        let e = |first, last| Entry { index: 0, kind: &[1; 16], id: &[0; 16], first, last, name: &[0; 72] };
        assert_eq!(e(34, 1000).blocks(&h), Some(967));
        assert_eq!(e(33, 1000).blocks(&h), None);
        assert_eq!(e(34, 1001).blocks(&h), None);
        assert_eq!(e(50, 49).blocks(&h), None);
        assert_eq!(e(u64::MAX, u64::MAX).blocks(&h), None);
    }

    #[test]
    fn a_disk_too_small_for_a_table_has_no_usable_blocks() {
        assert_eq!(usable(512, 67), None);
        assert_eq!(usable(512, 68), Some((34, 34)));
        assert_eq!(usable(4096, 11), None);
        assert_eq!(usable(4096, 12), Some((6, 6)));
    }
}
