use kernel_core::boot::{
    Region, RegionKind, SecretKept as K, SecretPlan as P, convert_map, entropy_verdict, framebuffer_is_apart, secret_plan,
};

const U: u32 = RegionKind::Usable as u32;
const N: u32 = RegionKind::FirmwareMemory as u32;
const F: u32 = RegionKind::Firmware as u32;

fn convert(map: &[(u64, u64, u32)]) -> Result<Vec<(u64, u64, u32)>, &'static str> {
    let mut out = [Region { base: 0, len: 0, kind: 0, reserved: 0 }; 16];
    let n = convert_map(map.len(), |i| map[i], &mut out)?;
    Ok(out[..n].iter().map(|r| (r.base, r.len, r.kind)).collect())
}

#[test]
fn overlapping_ranges_take_the_most_restrictive_kind() {
    let map = [(0x0, 0x10_0000, U), (0x8_0000, 0x1000, N), (0x9_0000, 0x2000, F)];
    assert_eq!(
        convert(&map).unwrap(),
        [(0x0, 0x8_0000, U), (0x8_0000, 0x1000, N), (0x8_1000, 0xF000, U), (0x9_0000, 0x2000, F), (0x9_2000, 0x6_E000, U)]
    );
    let map = [(0x3000, 0x1000, U), (0x1000, 0x2000, U), (0x10_000, 0x1000, F)];
    assert_eq!(convert(&map).unwrap(), [(0x1000, 0x3000, U), (0x10_000, 0x1000, F)]);
    const W: u32 = RegionKind::Withheld as u32;
    let map = [(0x0, 0x4000, F), (0x2000, 0x4000, W), (0x5000, 0x2000, U)];
    assert_eq!(convert(&map).unwrap(), [(0x0, 0x2000, F), (0x2000, 0x4000, W), (0x6000, 0x1000, U)]);
}

#[test]
fn a_range_past_the_top_is_refused_by_name() {
    let map = [(0x1000, 0x1000, U), (u64::MAX - 0xFFF, 0x2000, U)];
    assert_eq!(convert(&map), Err("the firmware memory map has a range past the top of the address space"));
}

#[test]
fn a_framebuffer_inside_usable_memory_is_refused() {
    let regions =
        [Region { base: 0, len: 0x1000_0000, kind: U, reserved: 0 }, Region { base: 0x8000_0000, len: 0x100_0000, kind: F, reserved: 0 }];
    assert!(framebuffer_is_apart(&regions, 0x8000_0000, 0x40_0000));
    assert!(!framebuffer_is_apart(&regions, 0x0FF0_0000, 0x40_0000), "overlaps usable memory");
    assert!(!framebuffer_is_apart(&regions, u64::MAX - 10, 0x40_0000), "wraps");
}

#[test]
fn a_secret_lasts_only_from_a_trusted_seed_and_survives_a_failed_read() {
    for (kept, trusted, want) in [
        (K::Exactly, true, P::Use),
        (K::Exactly, false, P::Use),
        (K::Missing, true, P::MakeAndKeep),
        (K::Otherwise, true, P::MakeAndKeep),
        (K::Missing, false, P::ThisBoot),
        (K::Otherwise, false, P::ThisBoot),
        (K::Unreadable, true, P::ThisBoot),
        (K::Unreadable, false, P::ThisBoot),
    ] {
        assert_eq!(secret_plan(kept, trusted), want, "{kept:?}, trusted {trusted}");
    }
}

#[test]
fn a_boot_with_no_trusted_source_is_refused_unless_the_owner_accepts() {
    assert!(entropy_verdict(0, None).is_err());
    assert!(entropy_verdict(0, Some(b"yes")).is_err());
    assert!(matches!(entropy_verdict(0, Some(b"accept")), Ok(Some(_))));
    assert_eq!(entropy_verdict(1, None), Ok(None));
    assert_eq!(entropy_verdict(3, Some(b"accept")), Ok(None));
}

#[test]
fn region_table_reserve_withholds_rmrr_from_usable_ram() {
    use kernel_core::boot::RegionTable;
    let mut table = RegionTable::new();
    table.fill(&[
        Region { base: 0x1000_0000, len: 0x1000_0000, kind: U, reserved: 0 },
        Region { base: 0x8000_0000, len: 0x100_0000, kind: F, reserved: 0 },
    ]);
    // Reserving inside Firmware is a no-op on RegionTable.
    assert!(table.reserve(0x8000_0000, 0x8010_0000));
    assert_eq!(table.as_slice().len(), 2);
    // Reserving an RMRR inside Usable splits it and marks the overlap Withheld.
    assert!(table.reserve(0x1800_0000, 0x1900_0000));
    let slices: Vec<_> = table.as_slice().iter().map(|r| (r.base, r.len, r.kind)).collect();
    assert_eq!(
        slices,
        [
            (0x1000_0000, 0x0800_0000, U),
            (0x1800_0000, 0x0100_0000, RegionKind::Withheld as u32),
            (0x1900_0000, 0x0700_0000, U),
            (0x8000_0000, 0x0100_0000, F),
        ]
    );
    // Reserving an already-withheld range is idempotent (allocates no extra slots).
    assert!(table.reserve(0x1800_0000, 0x1900_0000));
    let slices_after: Vec<_> = table.as_slice().iter().map(|r| (r.base, r.len, r.kind)).collect();
    assert_eq!(slices_after, slices);
    // Carving cannot land inside the withheld RMRR range.
    let carved = table.carve(0x0100_0000, 0x1000, 0x1800_0000, 0x1900_0000);
    assert_eq!(carved, None);
}
