use kernel_core::riscv_iommu::*;
use silica_abi::Rights;

const BOTH: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
const FULL: u64 = 0x10 | 1 << 9 | 1 << 10 | 1 << 22 | 1 << 23 | 2 << 28 | 56 << 32;

#[test]
fn a_device_reads_and_writes_what_the_frame_allows_and_runs_nothing() {
    assert_eq!(table_entry(0x8123_4000), 0x2048_D001);
    assert_eq!(page_entry(0x8123_4000, Rights::READ), 0x2048_D053);
    assert_eq!(page_entry(0x8123_4000, BOTH), 0x2048_D0D7);
    assert_eq!(table_of(table_entry(0xFF_1234_5678_9000)), 0xFF_1234_5678_9000);
}

#[test]
fn units_are_used_for_what_all_of_them_can() {
    let full = Abilities::read(FULL).unwrap();
    assert_eq!((full.messages, full.signals, full.address_bits), (Messages::OwnLines, true, 56));
    assert_eq!(Abilities::read(FULL & !(1 << 23)).unwrap().messages, Messages::AnyLineByTable);
    assert_eq!(Abilities::read(FULL & !(1 << 22)).unwrap().messages, Messages::AnyLine);
    assert!(!Abilities::read(FULL & !(3 << 28) | 1 << 28).unwrap().signals, "only by wire");
    assert!(Abilities::read(FULL & !(3 << 28)).unwrap().signals, "only by message");
    for unknown in [FULL ^ 0x30, FULL & !(3 << 9), FULL & !(63 << 32), FULL | 63 << 32] {
        assert_eq!(Abilities::read(unknown), None, "{unknown:#x}");
    }
    let less = Abilities::read(FULL & !(1 << 23 | 1 << 10) ^ (56 ^ 40) << 32).unwrap();
    for both in [full.and(less), less.and(full)] {
        assert_eq!(both, less);
    }
}

#[test]
fn doorbells_are_above_every_address_a_program_can_map() {
    for (capabilities, slot) in [(FULL, 1u64 << 39), (FULL & !(1 << 10), 1 << 30)] {
        let with = Abilities::read(capabilities).unwrap();
        assert_eq!(with.top() + slot, slot << 8, "the last slot below the sign bit");
        assert_eq!(with.doorbell(128), with.top() + 128 * 4096);
        assert!(with.doorbell(255) < with.top() + slot);
        assert_eq!(with.doorbell_entry(0x8000_0000), with.start(0x8000_0000) + with.top() / slot * 8);
        assert_eq!(slot, 1 << (12 + 9 * with.doorbell_tables()));
    }
}

#[test]
fn a_device_is_given_its_space_and_its_lines() {
    let with = Abilities::read(FULL).unwrap();
    let words = translated(0x8000_1000, 7, with, 0x8000_0000);
    assert_eq!(words, [1, 0, 7 << 12, 9 << 60 | 0x8_0001, 1 << 60 | 0x8_0000, 255, (1 << 44) - 256, 0]);
    let three = Abilities::read(FULL & !(1 << 10)).unwrap();
    assert_eq!(translated(0x8000_1000, 7, three, 0)[3], 8 << 60 | 0x8_0002);
    let plain = Abilities::read(FULL & !(1 << 22)).unwrap();
    assert_eq!(translated(0x8000_1000, 7, plain, 0x8000_0000)[4..], [0; 4]);
    assert_eq!(with.message_pages(), ((1 << 56) - (256 << 12), 1 << 56));
}

#[test]
fn a_line_is_what_a_device_raises_whatever_it_writes() {
    let with = Abilities::read(FULL).unwrap();
    let [first, second] = line_entry(with, 0x481, 0x2800_1000, 0x8000_0200);
    assert_eq!(first & 0b111, 0b011, "valid, a file in memory");
    assert_eq!((first >> 7 & ((1 << 47) - 1)) << 9, 0x8000_0200);
    assert_eq!(table_of(second), 0x2800_1000);
    assert_eq!(second & 0x3FF | (second >> 60) << 10, 0x481);
    let shared = Abilities::read(FULL & !(1 << 23)).unwrap();
    assert_eq!(line_entry(shared, 130, 0x2800_1000, 0x8000_0200), [0xA00_0407, 0]);
}

#[test]
fn every_device_has_a_place_of_its_own() {
    for wide in [true, false] {
        let mut seen = std::collections::BTreeSet::new();
        for id in (0..0x100_0000u32).step_by(if cfg!(miri) { 6_211 } else { 97 }) {
            let place = [2, 1, 0].map(|level| index(id, level, wide));
            let size = if wide { 64 } else { 32 };
            assert!(place[0] < 4096 && place[1] < 4096 && place[2] <= 4096 - size && place[2] % size == 0);
            assert!(seen.insert(place), "{id:#x}");
            for level in levels(id)..3 {
                assert_eq!(index(id, level, wide), 0, "{id:#x} needs no level {level}");
            }
        }
    }
    assert_eq!([0, 63, 64, 0x7FFF, 0x8000, 0xFF_FFFF].map(levels), [1, 1, 2, 2, 3, 3]);
}

#[test]
fn a_range_is_forgotten_whole_and_no_more() {
    for bits in 12..40u8 {
        let at = 5u64 << 40;
        let all: Vec<_> = forget_range(9, at + 123, bits, false).collect();
        let step = if bits < 21 { 12 } else { 21 };
        if bits - step > 4 {
            assert_eq!(all, [forget_domain(9)], "{bits}");
            continue;
        }
        let pages: Vec<_> = all.iter().map(|c| c[1] >> 10 << 12).collect();
        assert_eq!(pages, (0..1u64 << (bits - step)).map(|i| at + (i << step)).collect::<Vec<_>>(), "{bits}");
        assert!(all.iter().all(|c| c[0] == forget_domain(9)[0] | 1 << 10 && c[1] & 0x3FF == 0));
        assert!(forget_range(9, at, bits, true).eq([forget_domain(9)]), "tables are not forgotten by address");
    }
}

#[test]
fn a_refused_access_names_its_device() {
    let record = |cause: u64, kind: u64| [cause | kind << 34 | 0xAB_CDEF << 40, 0, 0x1234];
    let access = |write| Event::Access { id: 0xAB_CDEF, address: 0x1234, write };
    assert_eq!(event(record(15, 3)), (access(true), 15));
    assert_eq!(event(record(13, 2)), (access(false), 13));
    assert_eq!(event(record(262, 3)), (access(true), 262), "a line that is not the device's");
    for cause in [256, 257, 258, 259, 268, 272, 273] {
        let other = Event::Other { id: 0xAB_CDEF, address: 0x1234 };
        assert_eq!(event(record(cause, 3)), (other, cause), "recorded though the device is quiet");
    }
}
