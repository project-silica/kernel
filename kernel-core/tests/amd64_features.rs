//! The processor features Silica requires (`kernel_core::amd64::check`),
//! decided from CPUID tables of processors it must refuse and accept.

mod support;

use kernel_core::amd64::{Leaf, check};
use std::collections::HashMap;

/// A processor as CPUID describes it: the AMD64 v3 baseline with NX, an
/// invariant TSC, x2APIC and XSAVE (a Haswell, say), less what `off` names
/// as (leaf, register, bit), plus what `on` adds.
fn cpu(off: &[(u32, usize, u32)], on: &[(u32, usize, u32)]) -> impl Fn(u32, u32) -> Leaf {
    let mut t: HashMap<u32, Leaf> = HashMap::new();
    t.insert(0, [0xD, 0, 0, 0]);
    t.insert(0x8000_0000, [0x8000_0008, 0, 0, 0]);
    let ecx1 = [0, 9, 12, 13, 19, 20, 21, 22, 23, 26, 27, 28, 29].iter().fold(0u32, |a, b| a | 1 << b);
    t.insert(1, [0, 0, ecx1, 1 << 4 | 1 << 8]);
    t.insert(7, [0, 1 << 3 | 1 << 5 | 1 << 8, 0, 0]);
    t.insert(0x8000_0001, [0, 0, 1 | 1 << 5, 1 << 20 | 1 << 29]);
    t.insert(0x8000_0007, [0, 0, 0, 1 << 8]);
    for &(leaf, reg, bit) in off {
        t.get_mut(&leaf).unwrap()[reg] &= !(1 << bit);
    }
    for &(leaf, reg, bit) in on {
        t.get_mut(&leaf).unwrap()[reg] |= 1 << bit;
    }
    move |leaf, _| t.get(&leaf).copied().unwrap_or([0; 4])
}

#[test]
fn the_baseline_processor_is_accepted() {
    let v = check(cpu(&[], &[]));
    assert_eq!((v.missing, v.tsc_trusted), (None, false));
}

#[test]
fn comparing_counters_requires_a_fresh_sample_and_a_bounded_interval() {
    use core::cell::Cell;
    use kernel_core::amd64::counters_agree;
    let check = |offset: i64, stalled: u64| {
        let ticks = Cell::new(0u64);
        counters_agree(
            || {
                ticks.set(ticks.get() + 1);
                ticks.get()
            },
            || if ticks.get() < stalled { 0 } else { ticks.get().wrapping_add_signed(offset) },
            100_000,
        )
    };
    assert!(check(0, 200), "a descheduled publisher can resume");
    assert!(!check(40, 0));
    assert!(!check(-40, 0));
    assert!(!check(0, u64::MAX), "a stopped publisher cannot hold boot forever");
}

/// A processor the hypervisor does not run beside the boot processor (a
/// host with more virtual processors runnable than real ones) gets no
/// window short enough to judge: that is no evidence its counter
/// disagrees. Before, a second of such windows refused it, and a guest on
/// a loaded host came up without it (a hosted runner, 2026-12-05: "could
/// not verify timestamp synchronization on 1 processor(s)").
#[test]
fn windows_too_long_to_judge_do_not_refuse_a_processor() {
    use core::cell::Cell;
    use kernel_core::amd64::counters_agree;
    let hz = 100_000u64;
    // In step with the boot processor throughout; for its first `crowded`
    // ticks each read of its counter comes 10 ticks after the last (it is
    // descheduled between any two), past the 5-tick window.
    let check = |crowded: u64, offset: i64| {
        let ticks = Cell::new(0u64);
        counters_agree(
            || {
                ticks.set(ticks.get() + if ticks.get() < crowded { 10 } else { 1 });
                ticks.get()
            },
            || ticks.get().wrapping_add_signed(offset),
            hz,
        )
    };
    assert!(check(2 * hz, 0), "two seconds crowded, then judged: it agrees");
    assert!(!check(2 * hz, 40), "two seconds crowded, then judged: it disagrees");
    assert!(!check(u64::MAX, 0), "never judged: refused, in the end");
}

#[test]
fn a_processor_without_avx_avx2_or_nx_is_refused_by_name() {
    assert_eq!(check(cpu(&[(1, 2, 28)], &[])).missing, Some("AVX (AMD64 v3)"));
    assert_eq!(check(cpu(&[(7, 1, 5)], &[])).missing, Some("AVX2 (AMD64 v3)"));
    assert_eq!(check(cpu(&[(0x8000_0001, 3, 20)], &[])).missing, Some("NX (no-execute pages)"));
    assert_eq!(check(cpu(&[(1, 2, 21)], &[])).missing, Some("x2APIC"));
    assert_eq!(check(cpu(&[(0x8000_0001, 2, 5)], &[])).missing, Some("LZCNT (AMD64 v3)"));
    // A processor whose CPUID stops before leaf 7 has no AVX2.
    let old = cpu(&[], &[]);
    let short = move |l: u32, s: u32| if l == 0 { [1, 0, 0, 0] } else { old(l, s) };
    assert_eq!(check(short).missing, Some("AVX2 (AMD64 v3)"));
}

#[test]
fn a_tsc_that_is_not_invariant_is_refused_on_bare_metal_and_trusted_under_a_hypervisor() {
    let v = check(cpu(&[(0x8000_0007, 3, 8)], &[]));
    assert_eq!(v.missing, Some("an invariant TSC"));
    let v = check(cpu(&[(0x8000_0007, 3, 8)], &[(1, 2, 31)]));
    assert_eq!((v.missing, v.tsc_trusted), (None, true));
}

#[test]
fn an_iommu_unit_that_cannot_be_driven_confines_nothing() {
    use kernel_core::amd64::{UnitUse as U, unit_use};
    let limit = 1 << 40;
    assert_eq!(unit_use(0xFED9_0000, 0, limit, 0, 32), U::Drive);
    assert_eq!(unit_use(0xFED9_0800, 0, limit, 0, 32), U::Undriven, "registers not page-aligned");
    assert_eq!(unit_use(limit, 0, limit, 0, 32), U::Undriven, "registers past the physical map");
    assert_eq!(unit_use(!0xFFF, 0, u64::MAX, 0, 32), U::Undriven, "a base whose end wraps");
    assert_eq!(unit_use(0xFED9_0000, 0, limit, 32, 32), U::Undriven, "one unit too many");
    assert_eq!(unit_use(0, 0, limit, 0, 32), U::Undriven);
    assert_eq!(unit_use(0xFED9_0000, 1, limit, 0, 32), U::Block);
    assert_eq!(unit_use(0xFED9_0800, 1, limit, 0, 32), U::Unreachable);
}

/// A device of segment 0 is translated only where a driven unit covers it:
/// a unit that covers every device no other names (INCLUDE_PCI_ALL), or a
/// device scope naming it, or naming the bridge it is below. QEMU's units
/// name every device on bus 0 and each root port as a sub-hierarchy; a
/// device none of them reaches is translated by no unit (the review of
/// 2026-11-27: every device of segment 0 was taken to be translated).
#[test]
fn only_a_device_a_driven_unit_covers_is_confined() {
    use kernel_core::amd64::{MAX_PATH, Scope, covered};
    let scope = |sub: bool, bus: u8, path: &[(u8, u8)]| {
        let mut s = Scope { sub, start_bus: bus, len: path.len() as u8, ..Default::default() };
        s.path[..path.len()].copy_from_slice(path);
        s
    };
    let id = |bus: u32, dev: u32, func: u32| bus << 8 | dev << 3 | func;
    // Bus 0: an endpoint at 00:01.0, a root port at 00:02.0 with buses 1 to
    // 3 below it, and on bus 1 a switch's port 01:00.0 leading to bus 2.
    let bridge = |bus: u8, devfn: u8| match (bus, devfn) {
        (0, 0x10) => Some((1, 3)),
        (1, 0x00) => Some((2, 2)),
        _ => None,
    };
    let scopes = [scope(false, 0, &[(1, 0)]), scope(true, 0, &[(2, 0)])];
    assert!(covered(id(0, 1, 0), true, &[], bridge), "a unit covering the rest covers everything");
    assert!(covered(id(0, 1, 0), false, &scopes, bridge), "the endpoint a scope names");
    assert!(!covered(id(0, 1, 1), false, &scopes, bridge), "another function of that device");
    assert!(!covered(id(0, 4, 0), false, &scopes, bridge), "a device on bus 0 no scope names");
    assert!(covered(id(0, 2, 0), false, &scopes, bridge), "the bridge of a sub-hierarchy");
    assert!(covered(id(1, 0, 0), false, &scopes, bridge) && covered(id(3, 31, 7), false, &scopes, bridge), "the buses below it");
    assert!(!covered(id(4, 0, 0), false, &scopes, bridge), "a bus past the bridge's subordinate");
    assert!(!covered(id(1, 0, 0), false, &[scope(false, 0, &[(2, 0)])], bridge), "below a bridge named only as an endpoint");
    // A path that crosses a bridge: 00:02.0, then 01:00.0, then 02:05.0.
    let deep = [scope(false, 0, &[(2, 0), (0, 0), (5, 0)])];
    assert!(covered(id(2, 5, 0), false, &deep, bridge));
    assert!(!covered(id(1, 5, 0), false, &deep, bridge), "the last element is on the bridge's secondary bus, not the first's");
    assert!(!covered(id(2, 5, 0), false, &deep, |_, _| None), "a path through a bridge that cannot be read reaches nothing");
    assert!(!covered(id(0, 1, 0), false, &[scope(false, 0, &[])], bridge), "an empty path names nothing");
    assert!(!covered(id(0, 1, 0), false, &[Scope { len: MAX_PATH as u8 + 1, ..scopes[0] }], bridge), "nor one past the longest kept");
    assert!(!covered(1 << 16 | id(0, 1, 0), true, &scopes, bridge), "another segment's device");
    assert!(!covered(id(0, 1, 0), false, &[], bridge), "no scope and no unit covering the rest: nothing");
}

/// A bridge whose buses are not numbered (secondary 0, as an empty root
/// port's may be) leads nowhere: a path crossing it names nothing, and a
/// sub-hierarchy below it holds no bus. Crossing one fell back to bus 0,
/// so a scope through an unnumbered 00:02.0 to (5, 0) covered 00:05.0
/// (the review of 2026-11-27). Each crossing needs the bridge's buses
/// below its own (`at < secondary <= subordinate`), as the device
/// manager's scan requires.
#[test]
fn a_path_through_an_unnumbered_bridge_reaches_nothing() {
    use kernel_core::amd64::{Scope, covered};
    let scope = |sub: bool, path: &[(u8, u8)]| {
        let mut s = Scope { sub, start_bus: 0, len: path.len() as u8, ..Default::default() };
        s.path[..path.len()].copy_from_slice(path);
        s
    };
    let id = |bus: u32, dev: u32, func: u32| bus << 8 | dev << 3 | func;
    let unnumbered = |bus: u8, devfn: u8| ((bus, devfn) == (0, 0x10)).then_some((0, 0));
    assert!(!covered(id(0, 5, 0), false, &[scope(false, &[(2, 0), (5, 0)])], unnumbered), "a path through an unnumbered bridge");
    assert!(!covered(id(0, 1, 0), false, &[scope(true, &[(2, 0)])], unnumbered), "below an unnumbered bridge");
    // Buses that go backwards or upside down are no more numbered.
    let backwards = |bus: u8, devfn: u8| ((bus, devfn) == (3, 0x10)).then_some((2, 5));
    let mut s = scope(false, &[(2, 0), (5, 0)]);
    s.start_bus = 3;
    assert!(!covered(id(2, 5, 0), false, &[s], backwards), "a secondary bus at or before the bridge's own");
    let inverted = |bus: u8, devfn: u8| ((bus, devfn) == (0, 0x10)).then_some((4, 2));
    assert!(!covered(id(3, 0, 0), false, &[scope(true, &[(2, 0)])], inverted), "a subordinate bus before the secondary");
    // Numbered, the same scopes reach what is below.
    let numbered = |bus: u8, devfn: u8| ((bus, devfn) == (0, 0x10)).then_some((1, 1));
    assert!(covered(id(1, 5, 0), false, &[scope(false, &[(2, 0), (5, 0)])], numbered));
    assert!(covered(id(1, 0, 0), false, &[scope(true, &[(2, 0)])], numbered));
}

/// Configuration space is at the MCFG window's base plus the bus's own
/// offset: the base is bus 0's address even when the window starts at a
/// later bus (PCI Firmware Specification 3.2, table 4-3). Counting from the
/// window's first bus read another bus's devices (the review of
/// 2026-11-27). A bus outside every window has none; a window is used only
/// where its buses lie inside the kernel's physical map.
#[test]
fn configuration_space_is_found_from_bus_zero_s_address() {
    use kernel_core::amd64::{ecam_address, ecam_window_fits};
    let windows = [(0xE000_0000u64, 0x10u8, 0x1Fu8), (0xF000_0000, 0x80, 0x80)];
    assert_eq!(ecam_address(&windows, 0x10, 0), Some(0xE000_0000 + (0x10 << 20)));
    assert_eq!(ecam_address(&windows, 0x1F, 0xFF), Some(0xE000_0000 + (0x1F << 20 | 0xFF << 12)));
    assert_eq!(ecam_address(&windows, 0x80, 0x08), Some(0xF000_0000 + (0x80 << 20 | 0x08 << 12)));
    assert_eq!(ecam_address(&windows, 0x0F, 0), None, "before the first window");
    assert_eq!(ecam_address(&windows, 0x20, 0), None, "between windows");
    assert_eq!(ecam_address(&[], 0, 0), None);
    let limit = 0x1_0000_0000;
    assert!(ecam_window_fits((0xE000_0000, 0x10, 0x1F), limit));
    assert!(ecam_window_fits((0xF000_0000, 0x00, 0xFF), limit), "its last bus ending at the map's end");
    assert!(!ecam_window_fits((0xF010_0000, 0x00, 0xFF), limit), "its last bus past the map");
    assert!(ecam_window_fits((0xF000_0000, 0x00, 0x0F), limit));
    assert!(!ecam_window_fits((0xE000_8000, 0x00, 0x0F), limit), "a base not on a 1 MiB boundary");
    assert!(!ecam_window_fits((!0xF_FFFF, 0, 0xFF), u64::MAX), "a window whose end wraps");
}

#[test]
fn fault_msi_uses_extended_dest_id_with_eime() {
    use kernel_core::amd64::fault_msi;
    assert_eq!(fault_msi(0, false, 0xF1), Some((0xF1, 0xFEE0_0000, 0)));
    assert_eq!(fault_msi(0xFE, false, 0xF1), Some((0xF1, 0xFEEF_E000, 0)));
    assert_eq!(fault_msi(0xFF, false, 0xF1), None);
    assert_eq!(fault_msi(0x105, false, 0xF1), None);
    assert_eq!(fault_msi(0xFF, true, 0xF1), Some((0xF1, 0xFEEF_F000, 0)));
    assert_eq!(fault_msi(0x105, true, 0xF1), Some((0xF1, 0xFEE0_5000, 0x100)));
    assert_eq!(fault_msi(u32::MAX, true, 0xF1), None);
}

/// Tiger Lake-LP (Intel NUC11PAQ) exposes two segment-0 DRHDs: DRHD0 scoped
/// explicitly to Iris Xe iGPU `00:02.0` and DRHD1 with `INCLUDE_PCI_ALL`
/// covering xHCI (`00:14.0`), HDA (`00:1f.3`), NVMe, and I225-V behind root
/// ports. Every segment-0 endpoint is covered while segment 1 remains excluded.
#[test]
fn tiger_lake_dual_drhd_covers_igpu_and_pch_devices() {
    use kernel_core::amd64::{MAX_PATH, Scope, covered};
    let mut path = [(0u8, 0u8); MAX_PATH];
    path[0] = (2, 0); // 00:02.0 iGPU
    let igpu = Scope { sub: false, start_bus: 0, path, len: 1 };
    let no_bridges = |_, _| None;
    let id = |seg: u32, bus: u32, dev: u32, func: u32| seg << 16 | bus << 8 | dev << 3 | func;
    // DRHD0 alone covers only iGPU 00:02.0.
    assert!(covered(id(0, 0, 2, 0), false, &[igpu], no_bridges));
    assert!(!covered(id(0, 0, 0x14, 0), false, &[igpu], no_bridges));
    // With DRHD1 INCLUDE_PCI_ALL, iGPU + xHCI + HDA + bridged I225-V/NVMe are covered.
    assert!(covered(id(0, 0, 2, 0), true, &[igpu], no_bridges));
    assert!(covered(id(0, 0, 0x14, 0), true, &[igpu], no_bridges));
    assert!(covered(id(0, 0, 0x1f, 3), true, &[igpu], no_bridges));
    assert!(covered(id(0, 2, 0, 0), true, &[igpu], no_bridges));
    // Segment 1 stays excluded until multi-segment VT-d lands.
    assert!(!covered(id(1, 0, 0, 0), true, &[igpu], no_bridges));
}

#[test]
fn resolve_scope_sid_walks_single_and_multi_hop_bridges() {
    use kernel_core::amd64::resolve_scope_sid;
    let bridge = |bus: u8, devfn: u8| match (bus, devfn) {
        (0, 0xE0) => Some((1, 4)), // 00:1c.0 -> secondary bus 1, sub 4
        (1, 0x00) => Some((2, 3)), // 01:00.0 -> secondary bus 2, sub 3
        (0, 0xF0) => Some((0, 0)), // unnumbered bridge
        _ => None,
    };
    // Single-hop I/O APIC or endpoint directly on bus 0 (00:1f.0).
    assert_eq!(resolve_scope_sid(0, &[(0x1f, 0)], bridge), Some(0x00F8));
    // Two-hop through root port 00:1c.0 -> 01:00.1.
    assert_eq!(resolve_scope_sid(0, &[(0x1c, 0), (0, 1)], bridge), Some(0x0101));
    // Three-hop through root port 00:1c.0 -> switch 01:00.0 -> I/O APIC 02:05.2.
    assert_eq!(resolve_scope_sid(0, &[(0x1c, 0), (0, 0), (5, 2)], bridge), Some(0x022A));
    // Unnumbered bridge or empty path returns None.
    assert_eq!(resolve_scope_sid(0, &[(0x1e, 0), (0, 0)], bridge), None);
    assert_eq!(resolve_scope_sid(0, &[], bridge), None);
    assert_eq!(resolve_scope_sid(0, &[(32, 0)], bridge), None);
}

#[test]
fn llc_shift_reads_amd_topoext_and_intel_leaf_4() {
    use kernel_core::amd64::llc_shift;
    // Intel: leaf 4 reports L1 (sharing 2), L2 (sharing 2), L3 (sharing 16 -> shift 4).
    let intel = |leaf: u32, sub: u32| match (leaf, sub) {
        (0, 0) => [0x16, 0, 0, 0],
        (0x8000_0000, 0) => [0x8000_0008, 0, 0, 0],
        (4, 0) => [1 | (1 << 5) | (1 << 14), 0, 0, 0],
        (4, 1) => [3 | (2 << 5) | (1 << 14), 0, 0, 0],
        (4, 2) => [3 | (3 << 5) | (15 << 14), 0, 0, 0],
        _ => [0; 4],
    };
    assert_eq!(llc_shift(intel), 4);

    // AMD Zen: leaf 4 is empty, TOPOEXT (0x8000_0001:ECX[22]) + 0x8000_001D
    // reports L3 shared by 8 threads -> shift 3.
    let amd = |leaf: u32, sub: u32| match (leaf, sub) {
        (0, 0) => [0xD, 0, 0, 0],
        (0x8000_0000, 0) => [0x8000_001E, 0, 0, 0],
        (0x8000_0001, 0) => [0, 0, 1 << 22, 0],
        (0x8000_001D, 0) => [1 | (1 << 5) | (1 << 14), 0, 0, 0],
        (0x8000_001D, 1) => [3 | (2 << 5) | (1 << 14), 0, 0, 0],
        (0x8000_001D, 2) => [3 | (3 << 5) | (7 << 14), 0, 0, 0],
        _ => [0; 4],
    };
    assert_eq!(llc_shift(amd), 3);
}

#[test]
fn tiger_lake_multi_unit_dmar_keeps_interrupt_remapping_when_igpu_lacks_ir() {
    use kernel_core::amd64::ir_policy_enabled;
    // Tiger Lake: DRHD #0 (iGPU, !include_all, !ioapic, IR=false) +
    // DRHD #1 (PCIe + I/O APIC, include_all=true, ioapic=true, IR=true).
    assert!(ir_policy_enabled(&[(false, false, false), (true, true, true)]));
    // If the INCLUDE_PCI_ALL unit lacks IR, machine-wide IR stays off.
    assert!(!ir_policy_enabled(&[(false, false, true), (true, false, false)]));
    // If an I/O APIC unit lacks IR, machine-wide IR stays off.
    assert!(!ir_policy_enabled(&[(false, true, false), (true, false, true)]));
    // No unit with IR -> off.
    assert!(!ir_policy_enabled(&[(true, true, false)]));
}

#[test]
fn rmrr_slpt_pages_bounds_table_allocation() {
    use kernel_core::amd64::rmrr_slpt_pages;
    // 64 MiB 2 MiB-aligned range with 4-level + 2 MiB superpages: 1 PML4 + 1 PDPT + 1 PD = 3 pages.
    assert_eq!(rmrr_slpt_pages(&[(0x7A00_0000, 0x7E00_0000)], true, true), 3);
    // Same range with 3-level + 2 MiB superpages: 1 PDPT + 1 PD = 2 pages.
    assert_eq!(rmrr_slpt_pages(&[(0x7A00_0000, 0x7E00_0000)], false, true), 2);
    // Unaligned 128 KiB USB RMRR: 1 PML4 + 1 PDPT + 1 PD + 1 PT = 4 pages.
    assert_eq!(rmrr_slpt_pages(&[(0x7A00_1000, 0x7A02_1000)], true, true), 4);
    // Without 2 MiB superpages, 4 MiB needs 1 PML4 + 1 PDPT + 1 PD + 2 PTs = 5 pages.
    assert_eq!(rmrr_slpt_pages(&[(0x7A00_0000, 0x7A40_0000)], true, false), 5);
}

/// Ranges mapped to themselves, in both vendors' formats, walked back: every
/// page of them translates to itself, no page beside them translates, and the
/// tables taken are never more than were planned.
#[test]
fn an_identity_map_holds_the_ranges_and_nothing_else() {
    use kernel_core::amd_vi;
    use kernel_core::amd64::{identity_map, rmrr_slpt_pages};
    use silica_abi::Rights;
    const PAGE: u64 = 4096;
    const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let ranges = [(0x7A00_1000, 0x7A02_1000), (0x7A20_0000, 0x7A60_3000), (0x7A3F_F000, 0x7A41_0000), (0xFF_FFFF_F000, 0x100_0000_1000)];
    for (amd, top) in [(false, 3u8), (true, 3), (false, 2)] {
        // Three levels reach 512 GiB.
        let ranges = if top == 3 { &ranges[..] } else { &ranges[..3] };
        for large in [false, true] {
            let planned = rmrr_slpt_pages(ranges, top == 3, large);
            support::with_memory(planned as usize + 1, |phys| {
                let mut used = 1;
                let mut take = |limit: u64| {
                    used += 1;
                    (used <= limit).then_some(used * PAGE)
                };
                let table = |t: u64, level: u8| if amd { amd_vi::table_entry(t, level) } else { t | 3 };
                let page = |f: u64, l: bool| if amd { amd_vi::page_entry(f, rw, l) } else { f | 3 | (l as u64) << 7 };
                for &range in ranges {
                    assert!(identity_map(phys, (PAGE, top), range, large, table, page, || take(planned)));
                }
                let walk = |va: u64| {
                    let mut t = PAGE;
                    for level in (0..=top).rev() {
                        let e = phys.read_word(t + (va >> (12 + 9 * level as u32) & 511) * 8);
                        if e & 1 == 0 {
                            return None;
                        }
                        if amd {
                            // What the unit itself reads of the entry.
                            let next = if level == 0 || e & 1 << 7 != 0 { 0 } else { level as u64 };
                            assert_eq!(e >> 9 & 7, next);
                        }
                        if level == 0 || e & 1 << 7 != 0 {
                            let within = (1u64 << (12 + 9 * level as u32)) - 1;
                            return Some(e & ADDRESS | va & within);
                        }
                        t = e & ADDRESS;
                    }
                    None
                };
                for &(lo, hi) in ranges {
                    for va in (lo - 4 * PAGE..hi + 4 * PAGE).step_by(PAGE as usize) {
                        let mapped = ranges.iter().any(|&(lo, hi)| (lo..hi).contains(&va));
                        assert_eq!(walk(va), mapped.then_some(va), "amd {amd} large {large} {va:#x}");
                    }
                }
                assert!(!identity_map(phys, (PAGE, top), (1 << 32, (1 << 32) + PAGE), large, table, page, || None));
            });
        }
    }
}

#[test]
fn bounded_fault_drain_stops_storming_device() {
    use kernel_core::amd64::{MAX_FAULT_PASSES, drain_faults_bounded};
    // Normal single fault: cleared on pass 0, pass 1 sees none -> returns true.
    let mut pending = 1u32;
    let mut visits = 0usize;
    let drained = drain_faults_bounded(4, |i| {
        visits += 1;
        if i == 0 && pending > 0 {
            pending -= 1;
            true
        } else {
            false
        }
    });
    assert!(drained);
    assert_eq!(visits, 8);

    // Perpetual storm: capped strictly at MAX_FAULT_PASSES * fault_count visits, returns false.
    let mut storm_visits = 0usize;
    let drained = drain_faults_bounded(4, |_| {
        storm_visits += 1;
        true
    });
    assert!(!drained);
    assert_eq!(storm_visits, MAX_FAULT_PASSES * 4);
}

#[test]
fn tiger_lake_dual_drhd_unit_remaps_distinguishes_igpu_from_pcie() {
    use kernel_core::amd64::{MAX_PATH, Scope, UnitIr, ir_policy_enabled, unit_remaps};
    let mut path = [(0u8, 0u8); MAX_PATH];
    path[0] = (2, 0); // 00:02.0 iGPU
    let scopes = [Scope { sub: false, start_bus: 0, path, len: 1 }];
    let units = [
        // DRHD #0: graphics-only, ECAP.IR == 0.
        UnitIr { segment: 0, include_all: false, remap: false, scope_start: 0, scope_end: 1 },
        // DRHD #1: INCLUDE_PCI_ALL + I/O APIC, ECAP.IR == 1 && ECAP.EIM == 1.
        UnitIr { segment: 0, include_all: true, remap: true, scope_start: 1, scope_end: 1 },
    ];
    let global_ir = ir_policy_enabled(&[(false, false, false), (true, true, true)]);
    assert!(global_ir);

    let bdf = |seg: u64, bus: u64, dev: u64, func: u64| seg << 16 | bus << 8 | dev << 3 | func;
    let no_bridges = |_, _| None;

    // iGPU 00:02.0 is behind non-IR DRHD #0 -> MUST NOT get remappable MSI.
    assert!(!unit_remaps(bdf(0, 0, 2, 0), global_ir, &units, &scopes, no_bridges));
    // PCIe / PCH devices fall through to DRHD #1 (INCLUDE_PCI_ALL, IR=true).
    assert!(unit_remaps(bdf(0, 0, 0x14, 0), global_ir, &units, &scopes, no_bridges)); // xHCI
    assert!(unit_remaps(bdf(0, 0, 0x1f, 3), global_ir, &units, &scopes, no_bridges)); // HDA
    assert!(unit_remaps(bdf(0, 1, 0, 0), global_ir, &units, &scopes, no_bridges)); // NVMe
    assert!(unit_remaps(bdf(0, 0, 2, 1), global_ir, &units, &scopes, no_bridges)); // other function
    // Non-segment-0 devices are never remapped.
    assert!(!unit_remaps(bdf(1, 0, 0x14, 0), global_ir, &units, &scopes, no_bridges));
    // When global IR is disabled, no unit remaps.
    assert!(!unit_remaps(bdf(0, 0, 0x14, 0), false, &units, &scopes, no_bridges));

    // When DRHD #0 also supports IR, iGPU remaps too.
    let all_ir = [UnitIr { remap: true, ..units[0] }, units[1]];
    assert!(unit_remaps(bdf(0, 0, 2, 0), true, &all_ir, &scopes, no_bridges));

    // Sub-hierarchy scope (Type 2) on a non-IR unit covers downstream buses.
    let mut rp_path = [(0u8, 0u8); MAX_PATH];
    rp_path[0] = (1, 0); // root port 00:01.0 -> buses 1..=3
    let sub_scopes = [Scope { sub: true, start_bus: 0, path: rp_path, len: 1 }];
    let bridge = |bus: u8, devfn: u8| ((bus, devfn) == (0, 1 << 3)).then_some((1, 3));
    assert!(!unit_remaps(bdf(0, 0, 1, 0), true, &units, &sub_scopes, bridge));
    assert!(!unit_remaps(bdf(0, 2, 0, 0), true, &units, &sub_scopes, bridge));
    assert!(unit_remaps(bdf(0, 4, 0, 0), true, &units, &sub_scopes, bridge));
}

#[test]
fn rmrr_budget_overflow_fails_closed() {
    use kernel_core::amd64::{RmrrBudget, RmrrBudgetError, plan_rmrr_pages};
    let budget = RmrrBudget { max_entries: 4, max_devs: 2, max_pages: 10 };
    let mut sids = [0u16; 2];

    // Valid bindings: iGPU 00:02.0 (64 MiB 2 MiB-aligned -> 3 pages) + xHCI 00:14.0 (128 KiB -> 4 pages) = 7 pages.
    let ok_bindings = [(0x0010, 0x7A00_0000, 0x7E00_0000), (0x00A0, 0x7E00_1000, 0x7E02_1000)];
    let (ndevs, pages) = plan_rmrr_pages(&ok_bindings, false, budget, true, true, &mut sids).unwrap();
    assert_eq!((ndevs, pages), (2, 7));
    assert_eq!(&sids[..ndevs], &[0x0010, 0x00A0]);

    // Entry count overflow (either via flag or slice length) fails closed.
    assert_eq!(plan_rmrr_pages(&ok_bindings, true, budget, true, true, &mut sids), Err(RmrrBudgetError::TooManyEntries));
    let five = [(0x0010, 0x1000, 0x2000); 5];
    assert_eq!(plan_rmrr_pages(&five, false, budget, true, true, &mut sids), Err(RmrrBudgetError::TooManyEntries));

    // Distinct device overflow fails closed.
    let three_devs = [(0x0010, 0x1000, 0x2000), (0x00A0, 0x2000, 0x3000), (0x00B0, 0x3000, 0x4000)];
    assert_eq!(plan_rmrr_pages(&three_devs, false, budget, true, true, &mut sids), Err(RmrrBudgetError::TooManyDevices));

    // SLPT page budget overflow fails closed with exact needed count (never silently clamped).
    let tight = RmrrBudget { max_entries: 4, max_devs: 2, max_pages: 6 };
    assert_eq!(
        plan_rmrr_pages(&ok_bindings, false, tight, true, true, &mut sids),
        Err(RmrrBudgetError::PageBudgetExceeded { needed: 7, limit: 6 })
    );
}

#[test]
fn wave2_topology_and_mwait_cpuid_helpers() {
    use kernel_core::amd64::{core_kind, mwait_info, smt_shift};
    use silica_abi::root::{CPU_KIND_EFFICIENCY, CPU_KIND_STANDARD};

    // Intel 0x1F SMT shift = 1 (2 threads/core), hybrid E-core (0x20), MWAIT C1..C6.
    let intel_ecore = |leaf: u32, sub: u32| -> [u32; 4] {
        match (leaf, sub) {
            (0, 0) => [0x1F, 0, 0, 0],
            (1, 0) => [0, 0, 1 << 3, 0],
            (5, 0) => [64, 64, 0x3, 0x0111_1110], // C1..C6 supported
            (7, 0) => [0, 0, 0, 1 << 15],         // Hybrid
            (0x1A, 0) => [0x20 << 24, 0, 0, 0],   // Atom / E-core
            (0x1F, 0) => [1, 2, 1 << 8, 0],       // SMT level, shift 1
            _ => [0; 4],
        }
    };
    assert_eq!(smt_shift(intel_ecore), 1);
    assert_eq!(core_kind(intel_ecore), CPU_KIND_EFFICIENCY);
    assert_eq!(mwait_info(intel_ecore), Some(0x50)); // C6 -> hint (6 - 1) << 4

    // Under a hypervisor (ECX[31]), MWAIT is declined in favor of HLT.
    let hv = |leaf: u32, sub: u32| -> [u32; 4] {
        let mut r = intel_ecore(leaf, sub);
        if (leaf, sub) == (1, 0) {
            r[2] |= 1 << 31;
        }
        r
    };
    assert_eq!(mwait_info(hv), None);

    // Intel P-core (0x40), no MWAIT interrupt-break -> None.
    let intel_pcore = |leaf: u32, sub: u32| -> [u32; 4] {
        match (leaf, sub) {
            (0, 0) => [0x1A, 0, 0, 0],
            (1, 0) => [0, 0, 1 << 3, 0],
            (5, 0) => [64, 64, 0x1, 0x0010], // missing ECX[1]
            (7, 0) => [0, 0, 0, 1 << 15],
            (0x1A, 0) => [0x40 << 24, 0, 0, 0],
            (0x0B, 0) => [1, 2, 1 << 8, 0],
            _ => [0; 4],
        }
    };
    assert_eq!(smt_shift(intel_pcore), 1);
    assert_eq!(core_kind(intel_pcore), CPU_KIND_STANDARD);
    assert_eq!(mwait_info(intel_pcore), None);

    // AMD TOPOEXT 0x8000_001E: 2 threads per core -> shift 1.
    let amd_smt = |leaf: u32, sub: u32| -> [u32; 4] {
        match (leaf, sub) {
            (0x8000_0000, 0) => [0x8000_001E, 0, 0, 0],
            (0x8000_0001, 0) => [0, 0, 1 << 22, 0],
            (0x8000_001E, 0) => [0, 1 << 8, 0, 0], // threads_per_core - 1 = 1 -> 2
            _ => [0; 4],
        }
    };
    assert_eq!(smt_shift(amd_smt), 1);
    assert_eq!(core_kind(amd_smt), CPU_KIND_STANDARD);
}

#[test]
fn wave3_vtd_page_selective_iotlb_and_multi_segment() {
    use kernel_core::amd64::{UnitIr, covered_seg, unit_remaps, vtd_iotlb_desc};

    // 4 KiB page-selective IOTLB descriptor: Type=2, G=3, DR=1, DW=1, DID=7, AM=0.
    let d4k = vtd_iotlb_desc(7, 0x0012_3456, 12, 9);
    assert_eq!(d4k[0], 2 | (3 << 4) | (1 << 6) | (1 << 7) | (7 << 16));
    assert_eq!(d4k[1], 0x0012_3000);

    // 2 MiB page-selective IOTLB descriptor: AM=9, aligned to 2 MiB.
    let d2m = vtd_iotlb_desc(7, 0x0034_5000, 21, 9);
    assert_eq!(d2m[0], 2 | (3 << 4) | (1 << 6) | (1 << 7) | (7 << 16));
    assert_eq!(d2m[1], 0x0020_0000 | 9);

    // When AM exceeds CAP.MAMV (e.g. MAMV=4) or range > 2 MiB, fall back to domain-wide (G=2).
    let dfall = vtd_iotlb_desc(7, 0x0020_0000, 21, 4);
    assert_eq!(dfall[0], 2 | (2 << 4) | (1 << 6) | (1 << 7) | (7 << 16));
    assert_eq!(dfall[1], 0);
    let d1g = vtd_iotlb_desc(7, 0x4000_0000, 30, 63);
    assert_eq!(d1g[0], 2 | (2 << 4) | (1 << 6) | (1 << 7) | (7 << 16));

    // Multi-segment coverage and unit_remaps distinguish segment 0 vs segment 1.
    let bdf = |seg: u32, bus: u32, dev: u32, func: u32| seg << 16 | bus << 8 | dev << 3 | func;
    assert!(covered_seg(bdf(1, 0, 1, 0), 1, true, &[], |_, _| None));
    assert!(!covered_seg(bdf(0, 0, 1, 0), 1, true, &[], |_, _| None));

    let units = [
        UnitIr { segment: 0, include_all: true, remap: true, scope_start: 0, scope_end: 0 },
        UnitIr { segment: 1, include_all: true, remap: false, scope_start: 0, scope_end: 0 },
    ];
    assert!(unit_remaps(bdf(0, 0, 4, 0) as u64, true, &units, &[], |_, _| None));
    assert!(!unit_remaps(bdf(1, 0, 4, 0) as u64, true, &units, &[], |_, _| None));
    assert!(!unit_remaps(bdf(2, 0, 4, 0) as u64, true, &units, &[], |_, _| None));
}

#[test]
fn wave3_amd64_cpu_features_gates_avx512_pku_and_cet_by_os_state() {
    use kernel_core::amd64::cpu_features;
    let rich_cpu = |leaf: u32, sub: u32| -> [u32; 4] {
        match (leaf, sub) {
            (0, 0) => [7, 0, 0, 0],
            (1, 0) => [0, 0, (1 << 25) | (1 << 28), 0], // AES-NI | AVX
            (7, 0) => [1, (1 << 5) | (1 << 16) | (1 << 30), (1 << 3) | (1 << 7) | (1 << 9), 1 << 20], // AVX2|AVX512F|BW, PKU|CET_SS|VAES, CET_IBT
            (7, 1) => [1 << 5, 0, 0, 0],                                                              // AVX512_BF16
            (0x8000_0000, 0) => [0x8000_0001, 0, 0, 0],
            (0x8000_0001, 0) => [0, 0, 1 << 5, 1 << 27], // LZCNT, RDTSCP
            _ => [0; 4],
        }
    };

    // Without AVX-512 XCR0, CR4.PKE, or CR4.CET: those bits MUST be masked off.
    let gated = cpu_features(rich_cpu, 0b111, false, false);
    assert_ne!(gated[0] & (1 << 25), 0); // AES-NI kept
    assert_ne!(gated[1] & (1 << 5), 0); // AVX2 kept
    assert_eq!(gated[1] & (1 << 16), 0); // AVX-512F masked
    assert_eq!(gated[1] & (1u64 << (32 + 3)), 0); // PKU masked
    assert_eq!(gated[1] & (1u64 << (32 + 7)), 0); // CET_SS masked
    assert_eq!(gated[2] & (1 << 20), 0); // CET_IBT masked
    assert_eq!(gated[2] & (1u64 << (32 + 5)), 0); // AVX512_BF16 masked

    // With AVX-512 XCR0 (0xE7), CR4.PKE=true, CR4.CET=true: all exposed cleanly.
    let full = cpu_features(rich_cpu, 0xE7, true, true);
    assert_ne!(full[1] & (1 << 16), 0); // AVX-512F exposed
    assert_ne!(full[1] & (1u64 << (32 + 3)), 0); // PKU exposed
    assert_ne!(full[1] & (1u64 << (32 + 4)), 0); // OSPKE exposed
    assert_ne!(full[1] & (1u64 << (32 + 7)), 0); // CET_SS exposed
    assert_ne!(full[2] & (1 << 20), 0); // CET_IBT exposed
    assert_ne!(full[2] & (1u64 << (32 + 5)), 0); // AVX512_BF16 exposed
}
