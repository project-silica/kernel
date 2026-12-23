//! Arm's SMMUv3: the words written for it, against the specification's tables.

use kernel_core::smmu_v3::*;
use silica_abi::Rights;

const BOTH: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

#[test]
fn page_table_entries_are_stage_twos() {
    assert_eq!(table_entry(0x1234_5000), 0x1234_5003);
    // AF, inner shareable, normal write-back, S2AP read, a page.
    assert_eq!(page_entry(0x1234_5000, Rights::READ, false), 0x1234_577F);
    assert_eq!(page_entry(0x1234_5000, BOTH, false), 0x1234_57FF);
    // A 2 MiB block's low bits are 01.
    assert_eq!(page_entry(0x1220_0000, BOTH, true), 0x1220_07FD);
    // Device-nGnRE, written and never read.
    assert_eq!(registers_entry(0x0809_0000), 0x0809_0487);
}

#[test]
fn addresses_are_no_wider_than_a_unit_puts_out() {
    let bits: Vec<u32> = (0..8).map(output_bits).collect();
    assert_eq!(bits, [32, 36, 40, 42, 44, 48, 48, 48]);
    // (output size, input size, the level the walk starts at in S2SL0)
    for (size, input, sl0) in [(0u32, 32, 1u64), (1, 36, 1), (2, 39, 1), (3, 39, 1), (4, 44, 2), (5, 48, 2), (6, 48, 2)] {
        let shape = Shape::of(output_bits(size));
        let ste = translated(0x8000_0000, 7, shape, size, true);
        assert_eq!(ste[0], 0b1101, "valid, stage 2");
        assert_eq!(ste[2] & 0xFFFF, 7);
        let control = ste[2] >> 32;
        assert_eq!((64 - (control & 63), control >> 6 & 3), (input, sl0), "{size}");
        assert_eq!(control >> 8 & 0x3F, 0b11_01_01, "write-back, inner shareable");
        assert_eq!(control >> 14 & 3, 0, "4 KiB");
        assert_eq!(control >> 16 & 7, (size as u64).min(5));
        // S2AA64 and S2R, and neither stalls (57) nor hardware updates.
        assert_eq!(ste[2] >> 51, 1 | 1 << 7);
        assert_eq!(ste[3], if sl0 == 2 { 0x8000_0000 } else { 0x8000_1000 });

        // Drivers get all but what the last entry of the first table maps,
        // and the doorbell is in that.
        let slot = 1u64 << if sl0 == 2 { 39 } else { 30 };
        assert_eq!(shape.top(), (1 << input) - slot);
        assert!((shape.top()..shape.top() + slot).contains(&shape.doorbell()));
        assert_eq!(shape.doorbell_entry(0x8000_0000), ste[3] + ((1u64 << input) / slot - 1) * 8);
        assert_eq!(shape.doorbell_tables(), if sl0 == 2 { 3 } else { 2 });
        assert!((0..shape.doorbell_tables()).all(|level| shape.index(level) == 511));
    }
    assert_eq!(translated(0, 1, Shape::of(48), 5, false)[2] >> 40 & 0x3F, 0b10_00_00, "not cached");
}

#[test]
fn first_level_entries_name_a_page_of_streams() {
    assert_eq!(streams_at(0x9_0000), 0x9_0007);
    assert_eq!(table_of(streams_at(0x9_0000)), 0x9_0000);
}

/// The bytes a command makes a unit forget, and whether pointers to page
/// tables go with them.
fn covers(c: [u64; 2]) -> (u64, u64, bool) {
    assert_eq!((c[0] & 0xFF, c[0] >> 32), (0x2A, 5));
    let (num, scale, granule) = (c[0] >> 12 & 31, c[0] >> 20 & 31, c[1] >> 10 & 3);
    // No range, or 4 KiB pages; NUM, SCALE and TTL all zero is reserved.
    assert!(granule == 0 && num == 0 && scale == 0 || granule == 1 && scale != 0, "{c:x?}");
    assert_eq!(c[1] >> 8 & 3, 0, "no hint of a level");
    (c[1] & !0xFFF, ((num + 1) << scale) * 4096, c[1] & 1 == 0)
}

#[test]
fn a_range_is_forgotten_whole_and_no_more() {
    for ranges in [false, true] {
        for tables in [false, true] {
            for bits in 12..40u8 {
                let at = 0x1234_5678_9000 & !((1u64 << bits) - 1);
                let commands: Vec<_> = forget_range(5, 0x1234_5678_9000, bits, tables, ranges).collect();
                if commands == [forget_domain(5)] {
                    assert!(!ranges && (17..21).contains(&bits) || !ranges && bits > 25, "{bits}");
                    continue;
                }
                assert!(commands.len() <= 16);
                assert!(commands.iter().all(|&c| covers(c).2 == tables));
                if bits < 21 || ranges {
                    let mut next = at;
                    for &c in &commands {
                        assert_eq!(covers(c).0, next);
                        next += covers(c).1;
                    }
                    // One entry maps 2 MiB: any address in it will do.
                    assert_eq!(next, at + if bits == 21 { 4096 } else { 1 << bits });
                } else {
                    let each: Vec<u64> = commands.iter().map(|&c| covers(c).0).collect();
                    assert_eq!(each, (0..1u64 << (bits - 21)).map(|i| at + (i << 21)).collect::<Vec<_>>());
                }
            }
        }
    }
    // What cannot be said as a range.
    assert!(forget_range(5, 0, 44, true, true).eq([forget_domain(5)]));
}

#[test]
fn a_place_tells_full_from_empty() {
    let empty = Place::new(3);
    let mut p = empty;
    for i in 0..8 {
        assert_eq!(p.index(), i);
        p = p.next();
        assert!(!p.is(empty.value()));
    }
    assert_eq!((p.index(), p.value()), (0, 8));
    (0..8).for_each(|_| p = p.next());
    assert_eq!(p, empty);
    // The bit above both is the queue's own.
    assert!(p.is(1 << 31));
    assert_eq!(p.from(1 << 31 | 0xD).index(), 5);
}

#[test]
fn events_say_who_and_what() {
    let words = |code: u64, read: u64| [code | 0x18 << 32, read << 35 | 1 << 39, 0x10_0040];
    for code in 0x10..=0x13 {
        assert_eq!(event(words(code, 0)), Event::Access { stream: 0x18, address: 0x10_0040, write: true });
        assert_eq!(event(words(code, 1)), Event::Access { stream: 0x18, address: 0x10_0040, write: false });
    }
    assert_eq!(event(words(0x04, 0)), Event::Other { stream: 0x18, address: 0x10_0040 });
}
