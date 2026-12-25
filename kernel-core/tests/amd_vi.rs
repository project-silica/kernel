//! AMD's IOMMU: the words written for it, against the specification's tables.

use kernel_core::amd_vi::*;
use silica_abi::{IRQ_LINES, Rights};

const LINES: usize = IRQ_LINES as usize;

#[test]
fn page_table_entries_are_the_units() {
    // Figures 9 and 10: next level in 11:9, permissions at 61 and 62.
    assert_eq!(table_entry(0x1234_5000, 0), 0x6000_0000_1234_5201);
    assert_eq!(table_entry(0x1234_5000, 2), 0x6000_0000_1234_5601);
    assert_eq!(page_entry(0x1234_5000, Rights::READ, false), 0x3000_0000_1234_5001);
    assert_eq!(page_entry(0x1220_0000, Rights(Rights::READ.0 | Rights::WRITE.0), true), 0x7000_0000_1220_0081);
    // A page's next level is 0 whatever its size: the level's own size.
    assert_eq!(page_entry(!0xFFF & ADDRESS, Rights::READ, true) >> 9 & 7, 0);
}

#[test]
fn device_table_entries_block_and_translate() {
    assert_eq!(translated(0x7F00_1000), 0x6000_0000_7F00_1803);
    assert_eq!(root_of(translated(0x7F00_1000)), 0x7F00_1000);
    assert_eq!(root_of(BLOCKED), 0);
    assert_eq!(sys_mgt(0xD7), 1 << 40);
    assert_eq!(in_domain(sys_mgt(0x30) | QUIET | 7, 9), 3 << 40 | 1 << 34 | 9);
    // Table length 2^8, remapped (10b in 61:60 of the word).
    assert_eq!(interrupts_through(0xABCD_E000), 0x2000_0000_ABCD_E011);
    assert_eq!(delivers_to(0x12_3456), 0x1234_5601);
    assert!(nameable(0xFE, false) && !nameable(0xFF, false) && nameable(0xFF, true) && !nameable(1 << 24, true));
}

/// What a range command covers, read back as the unit reads it: the
/// lowest clear bit from bit 12 up gives the size.
fn covers(c: [u64; 2]) -> (u64, u64) {
    if c[1] & 1 == 0 {
        return (c[1] & !0xFFF, 4096);
    }
    let size = 1u64 << ((c[1] | 0xFFF).trailing_ones() + 1);
    (c[1] & !(size - 1), size)
}

#[test]
fn a_range_is_forgotten_whole_and_no_more() {
    for bits in 12..48u8 {
        for address in [0, 0x1234_5678_9000, 0xFC_FFFF_F000] {
            let at = address & !((1u64 << bits) - 1);
            let c = forget_range(5, address, bits, 0);
            assert_eq!((c[0], covers(c)), (3 << 60 | 5 << 32, (at, 1 << bits)), "{bits}");
            assert_eq!(c[1] & 0b110, 0, "page table pointers are kept");
        }
    }
    // A page unmapped with the table it was the last in: the 2 MiB the
    // table translated, pointers included.
    let c = forget_range(5, 0x4567_8000, 12, 21);
    assert_eq!((covers(c), c[1] & 0b110), ((0x4560_0000, 2 << 20), 0b10));
    // Its table's table too.
    assert_eq!(covers(forget_range(5, 0x4567_8000, 12, 30)), (0x4000_0000, 1 << 30));
    // A range that is larger than the tables freed in it.
    assert_eq!(covers(forget_range(5, 0x4000_0000, 30, 21)), (0x4000_0000, 1 << 30));
    assert_eq!(forget_range(5, 0x1000, 12, 48), forget_domain(5));
}

#[test]
fn events_say_what_was_refused() {
    let fault = |flags: u64, address| event([2 << 60 | flags << 48 | 7 << 32 | 0x108, address]);
    let refused = |write| Some(Event::Access { device: 0x108, address: 0x10_0000, write });
    assert_eq!(fault(0, 0x10_0000), refused(None));
    // RW without PR says nothing.
    assert_eq!(fault(1 << 5, 0x10_0000), refused(None));
    assert_eq!(fault(1 << 4, 0x10_0000), refused(Some(false)));
    assert_eq!(fault(1 << 4 | 1 << 5, 0x10_0000), refused(Some(true)));
    for address in [0xFEE0_0000, 0xFEEF_FFFC, 0xFD_F800_1234] {
        assert_eq!(fault(1 << 3, address), Some(Event::Interrupt { device: 0x108 }));
    }
    assert_eq!(event([8 << 60 | 0x20, 0xFD_FC00_0000]), Some(Event::Request { device: 0x20, address: 0xFD_FC00_0000 }));
    assert_eq!(event([3 << 60 | 0x20, 0x5000]), Some(Event::Failure { code: 3, address: 0x5000 }));
    assert_eq!(event([0x20, 0x5000]), None);
}

/// Any order of binding, against the plain statement of the rule: two
/// devices never share a table, and a table freed is reported before it
/// is another's.
#[test]
fn every_device_has_a_table_of_its_own() {
    let mut t = Tables::new();
    let mut owner = [None; LINES];
    // How many lines each device holds.
    let mut held = std::collections::BTreeMap::<u16, usize>::new();
    let mut x = 1u64;
    let steps = if cfg!(miri) { 2_000 } else { 200_000 };
    for step in 0..steps {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        // Many devices with a line each at first, then few with many.
        let devices = if step < steps / 2 { 4096 } else { 5 };
        let (line, device) = ((x >> 33) as usize % LINES, (x >> 45) as u16 % devices);
        let before = owner[line].replace(device);
        let known = held.contains_key(&device);
        let (left, table, new) = t.bind(line, device);
        *held.entry(device).or_default() += 1;
        if let Some(d) = before {
            let n = held.get_mut(&d).unwrap();
            *n -= 1;
            if *n == 0 {
                held.remove(&d);
            }
        }
        match left {
            Some(l) => {
                assert_eq!(before, Some(l.device));
                assert_ne!(l.device, device);
                assert_eq!(l.last, !held.contains_key(&l.device));
            }
            None => assert!(before.is_none() || before == Some(device)),
        }
        assert_eq!(new, !known);
        assert_eq!(t.of(line), Some((table, device)));
    }
    let mut of_table = std::collections::BTreeMap::new();
    for (line, &device) in owner.iter().enumerate() {
        let (table, d) = t.of(line).unwrap();
        assert_eq!(Some(d), device);
        assert_eq!(*of_table.entry(table).or_insert(d), d);
    }
    assert_eq!(Tables::new().of(3), None);
    assert_eq!(t.of(LINES), None);
}
