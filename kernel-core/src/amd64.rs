pub type Leaf = [u32; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub missing: Option<&'static str>,
    pub tsc_trusted: bool,
}

pub fn check(cpuid: impl Fn(u32, u32) -> Leaf) -> Verdict {
    let max = cpuid(0, 0)[0];
    let ext_max = cpuid(0x8000_0000, 0)[0];
    let f1 = cpuid(1, 0);
    let f7 = if max >= 7 { cpuid(7, 0) } else { [0; 4] };
    let e1 = if ext_max >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { [0; 4] };
    let e7 = if ext_max >= 0x8000_0007 { cpuid(0x8000_0007, 0) } else { [0; 4] };
    let ecx1 = |bit: u32| f1[2] & 1 << bit != 0;
    let required: [(bool, &'static str); 21] = [
        (e1[3] & 1 << 20 != 0, "NX (no-execute pages)"),
        (e1[3] & 1 << 29 != 0, "long mode"),
        (ecx1(21), "x2APIC"),
        (ecx1(26), "XSAVE"),
        (f1[3] & 1 << 4 != 0, "a TSC"),
        (f1[3] & 1 << 8 != 0, "CMPXCHG8B"),
        (ecx1(0), "SSE3 (AMD64 v2)"),
        (ecx1(9), "SSSE3 (AMD64 v2)"),
        (ecx1(13), "CMPXCHG16B (AMD64 v2)"),
        (ecx1(19), "SSE4.1 (AMD64 v2)"),
        (ecx1(20), "SSE4.2 (AMD64 v2)"),
        (ecx1(23), "POPCNT (AMD64 v2)"),
        (e1[2] & 1 != 0, "LAHF in long mode (AMD64 v2)"),
        (ecx1(28), "AVX (AMD64 v3)"),
        (f7[1] & 1 << 5 != 0, "AVX2 (AMD64 v3)"),
        (f7[1] & 1 << 3 != 0, "BMI1 (AMD64 v3)"),
        (f7[1] & 1 << 8 != 0, "BMI2 (AMD64 v3)"),
        (ecx1(12), "FMA (AMD64 v3)"),
        (ecx1(29), "F16C (AMD64 v3)"),
        (ecx1(22), "MOVBE (AMD64 v3)"),
        (e1[2] & 1 << 5 != 0, "LZCNT (AMD64 v3)"),
    ];
    let mut missing = required.iter().find(|(has, _)| !has).map(|(_, name)| *name);
    let invariant = e7[3] & 1 << 8 != 0;
    let hypervisor = ecx1(31);
    if missing.is_none() && !invariant && !hypervisor {
        missing = Some("an invariant TSC");
    }
    Verdict { missing, tsc_trusted: missing.is_none() && !invariant && hypervisor }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitUse {
    Drive,
    Block,
    Undriven,
    Unreachable,
}

pub fn unit_use(base: u64, segment: u64, limit: u64, driven: usize, max: usize) -> UnitUse {
    let fits = base != 0 && base.is_multiple_of(4096) && base.checked_add(4096).is_some_and(|e| e <= limit);
    match (segment, fits) {
        (0, true) if driven < max => UnitUse::Drive,
        (0, _) => UnitUse::Undriven,
        (_, true) => UnitUse::Block,
        (_, false) => UnitUse::Unreachable,
    }
}

pub const INCLUDE_PCI_ALL: u8 = 1;

pub const MAX_SCOPES: usize = 64;
pub const MAX_PATH: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub sub: bool,
    pub start_bus: u8,
    pub path: [(u8, u8); MAX_PATH],
    pub len: u8,
}

fn scope_matches(s: &Scope, bus: u8, devfn: u8, bridge: &impl Fn(u8, u8) -> Option<(u8, u8)>) -> bool {
    let n = s.len as usize;
    if n == 0 || n > MAX_PATH {
        return false;
    }
    let below = |at: u8, (secondary, subordinate): (u8, u8)| at < secondary && secondary <= subordinate;
    let mut at = s.start_bus;
    for &(d, f) in &s.path[..n - 1] {
        match bridge(at, d << 3 | f) {
            Some(b) if below(at, b) => at = b.0,
            _ => return false,
        }
    }
    let (d, f) = s.path[n - 1];
    let target = d << 3 | f;
    if (bus, devfn) == (at, target) {
        return true;
    }
    s.sub && bridge(at, target).is_some_and(|b| below(at, b) && (b.0..=b.1).contains(&bus))
}

pub fn covered(id: u32, all: bool, scopes: &[Scope], bridge: impl Fn(u8, u8) -> Option<(u8, u8)>) -> bool {
    covered_seg(id, 0, all, scopes, bridge)
}

pub fn covered_seg(id: u32, segment: u16, all: bool, scopes: &[Scope], bridge: impl Fn(u8, u8) -> Option<(u8, u8)>) -> bool {
    if (id >> 16) as u16 != segment {
        return false;
    }
    if all {
        return true;
    }
    let (bus, devfn) = ((id >> 8) as u8, id as u8);
    scopes.iter().any(|s| scope_matches(s, bus, devfn, &bridge))
}

pub const fn vtd_iotlb_desc(did: u64, vaddr: u64, bits: u8, mamv: u64) -> [u64; 2] {
    if bits >= 12 && bits <= 21 {
        let am = (bits - 12) as u64;
        if am <= mamv {
            let aligned = vaddr & !((1u64 << bits) - 1);
            return [2 | (3 << 4) | (1 << 6) | (1 << 7) | (did << 16), aligned | (am & 0x3F)];
        }
    }
    [2 | (2 << 4) | (1 << 6) | (1 << 7) | (did << 16), 0]
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnitIr {
    pub segment: u16,
    pub include_all: bool,
    pub remap: bool,
    pub scope_start: usize,
    pub scope_end: usize,
}

pub fn unit_remaps(
    source: u64,
    global_remap: bool,
    units: &[UnitIr],
    scopes: &[Scope],
    bridge: impl Fn(u8, u8) -> Option<(u8, u8)>,
) -> bool {
    if !global_remap || source >> 32 != 0 {
        return false;
    }
    let seg = (source >> 16) as u16;
    let (bus, devfn) = ((source >> 8) as u8, source as u8);
    for u in units {
        if u.segment != seg {
            continue;
        }
        if let Some(unit_scopes) = scopes.get(u.scope_start..u.scope_end)
            && unit_scopes.iter().any(|sc| scope_matches(sc, bus, devfn, &bridge))
        {
            return u.remap;
        }
    }
    units.iter().find(|u| u.segment == seg && u.include_all).is_some_and(|u| u.remap)
}

pub const MAX_WINDOWS: usize = 16;

pub fn ecam_address(windows: &[(u64, u8, u8)], bus: u8, devfn: u8) -> Option<u64> {
    windows
        .iter()
        .find(|&&(base, first, last)| base != 0 && (first..=last).contains(&bus))
        .map(|&(base, _, _)| base + ((bus as u64) << 20 | (devfn as u64) << 12))
}

pub fn ecam_window_fits((base, first, last): (u64, u8, u8), limit: u64) -> bool {
    first <= last && base.is_multiple_of(1 << 20) && base.checked_add(((last as u64) + 1) << 20).is_some_and(|end| end <= limit)
}

pub fn counters_agree(mut local: impl FnMut() -> u64, mut published: impl FnMut() -> u64, hz: u64) -> bool {
    let start = local();
    let mut judged = false;
    let over = |now: u64, judged: bool| now.wrapping_sub(start) >= hz.saturating_mul(if judged { JUDGED_FOR } else { UNJUDGED_FOR });
    loop {
        let before = local();
        let mut sample = published();
        for _ in 0..2 {
            let previous = sample;
            while sample == previous {
                if over(local(), judged) {
                    return false;
                }
                core::hint::spin_loop();
                sample = published();
            }
        }
        let after = local();
        let elapsed = after.wrapping_sub(before);
        if elapsed <= hz / 20_000 {
            if sample.wrapping_sub(before) <= elapsed {
                return true;
            }
            judged = true;
        }
        if over(after, judged) {
            return false;
        }
    }
}

pub const JUDGED_FOR: u64 = 1;
pub const UNJUDGED_FOR: u64 = 10;

pub fn fault_msi(apic_id: u32, eime: bool, vector: u8) -> Option<(u32, u32, u32)> {
    if eime {
        if apic_id == u32::MAX {
            return None;
        }
        Some((vector as u32, 0xFEE0_0000 | ((apic_id & 0xFF) << 12), apic_id & 0xFFFF_FF00))
    } else if apic_id < 0xFF {
        Some((vector as u32, 0xFEE0_0000 | (apic_id << 12), 0))
    } else {
        None
    }
}

pub const PM_TIMER_HZ: u64 = 3_579_545;

pub fn counter_hz(reference_hz: u64, mask: u32, span: u32, give_up: u64, mut read: impl FnMut() -> (u64, u32, u64)) -> Option<u64> {
    let narrow = |read: &mut dyn FnMut() -> (u64, u32, u64)| {
        let mut best = (0, 0, u64::MAX);
        for _ in 0..4 {
            let (before, at, after) = read();
            let width = after.wrapping_sub(before);
            if width < best.2 {
                best = (before.wrapping_add(width / 2), at, width);
            }
        }
        best
    };
    let mut samples = [(0u64, u64::MAX, 1u64); TRIES];
    let mut taken = 0;
    while taken < TRIES {
        let start = narrow(&mut read);
        loop {
            let (_, at, after) = read();
            if at.wrapping_sub(start.1) & mask >= span {
                break;
            }
            if after.wrapping_sub(start.0) > give_up {
                return None;
            }
        }
        let end = narrow(&mut read);
        let ticks = end.0.wrapping_sub(start.0);
        let counted = (end.1.wrapping_sub(start.1) & mask) as u64;
        samples[taken] = ((ticks as u128 * reference_hz as u128 / counted as u128) as u64, (start.2 + end.2) / 2, ticks.max(1));
        taken += 1;
        samples[..taken].sort_unstable_by_key(|&(_, err, ticks)| (err as u128 * 1_000_000 / ticks as u128, err));
        if taken >= 3 && samples[..3].iter().all(|&(_, err, ticks)| err.saturating_mul(2000) <= ticks) {
            break;
        }
    }
    let mut best = [samples[0].0, samples[1].0, samples[2].0];
    best.sort_unstable();
    Some(best[1])
}

pub const TRIES: usize = 12;

pub fn resolve_scope_sid(start_bus: u8, path: &[(u8, u8)], bridge: impl Fn(u8, u8) -> Option<(u8, u8)>) -> Option<u16> {
    let (&(last_d, last_f), bridges) = path.split_last()?;
    if last_d >= 32 || last_f >= 8 {
        return None;
    }
    let mut bus = start_bus;
    for &(d, f) in bridges {
        if d >= 32 || f >= 8 {
            return None;
        }
        let (sec, sub) = bridge(bus, d << 3 | f)?;
        if !(bus < sec && sec <= sub) {
            return None;
        }
        bus = sec;
    }
    Some((bus as u16) << 8 | (last_d as u16) << 3 | (last_f as u16))
}

pub fn llc_shift(cpuid: impl Fn(u32, u32) -> Leaf) -> u32 {
    let scan = |leaf: u32| -> (u32, u32) {
        let (mut max_lvl, mut shift) = (0u32, 0u32);
        for sub in 0u32..16 {
            let [eax, _, _, _] = cpuid(leaf, sub);
            if eax & 0x1F == 0 {
                break;
            }
            let lvl = (eax >> 5) & 7;
            if lvl >= max_lvl {
                max_lvl = lvl;
                let sharing = ((eax >> 14) & 0xFFF) + 1;
                shift = sharing.next_power_of_two().trailing_zeros();
            }
        }
        (max_lvl, shift)
    };
    let ext_max = cpuid(0x8000_0000, 0)[0];
    if ext_max >= 0x8000_001D && cpuid(0x8000_0001, 0)[2] & (1 << 22) != 0 {
        let (lvl, shift) = scan(0x8000_001D);
        if lvl != 0 {
            return shift;
        }
    }
    if cpuid(0, 0)[0] >= 4 {
        return scan(4).1;
    }
    0
}

pub fn smt_shift(cpuid: impl Fn(u32, u32) -> Leaf) -> u32 {
    let max = cpuid(0, 0)[0];
    for leaf in [0x1F, 0x0B] {
        if max >= leaf {
            let [eax, ebx, ecx, _] = cpuid(leaf, 0);
            if ((ecx >> 8) & 0xFF) == 1 && (ebx & 0xFFFF) != 0 {
                return eax & 0x1F;
            }
        }
    }
    let ext_max = cpuid(0x8000_0000, 0)[0];
    if ext_max >= 0x8000_001E && cpuid(0x8000_0001, 0)[2] & (1 << 22) != 0 {
        let threads_per_core = ((cpuid(0x8000_001E, 0)[1] >> 8) & 0xFF) + 1;
        return threads_per_core.next_power_of_two().trailing_zeros();
    }
    0
}

pub fn core_kind(cpuid: impl Fn(u32, u32) -> Leaf) -> u8 {
    let max = cpuid(0, 0)[0];
    if max >= 0x1A && (cpuid(7, 0)[3] & (1 << 15)) != 0 {
        let core_type = (cpuid(0x1A, 0)[0] >> 24) & 0xFF;
        if core_type == 0x20 {
            return silica_abi::root::CPU_KIND_EFFICIENCY;
        }
    }
    silica_abi::root::CPU_KIND_STANDARD
}

pub fn mwait_info(cpuid: impl Fn(u32, u32) -> Leaf) -> Option<u32> {
    let max = cpuid(0, 0)[0];
    let f1 = cpuid(1, 0);
    if (f1[2] & (1 << 31)) != 0 || (f1[2] & (1 << 3)) == 0 || max < 5 {
        return None;
    }
    let f5 = cpuid(5, 0);
    if (f5[2] & 0x3) != 0x3 {
        return None;
    }
    let timer_always_runs = max >= 6 && cpuid(6, 0)[0] & (1 << 2) != 0;
    if !timer_always_runs {
        return Some(0);
    }
    let edx = f5[3];
    let mut deep_hint = 0u32;
    for c in 1u32..=7 {
        if ((edx >> (c * 4)) & 0xF) != 0 {
            deep_hint = (c - 1) << 4;
        }
    }
    Some(deep_hint)
}

pub fn cpu_features(cpuid: impl Fn(u32, u32) -> Leaf, xcr0: u64, cr4_pke: bool, cr4_cet: bool) -> [u64; 4] {
    let max = cpuid(0, 0)[0];
    let ext_max = cpuid(0x8000_0000, 0)[0];
    let f1 = cpuid(1, 0);
    let f7_0 = if max >= 7 { cpuid(7, 0) } else { [0; 4] };
    let f7_1 = if max >= 7 && f7_0[0] >= 1 { cpuid(7, 1) } else { [0; 4] };
    let e1 = if ext_max >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { [0; 4] };

    let avx512_ok = (xcr0 & 0xE6) == 0xE6;
    const L7_EBX_AVX512: u32 = (1 << 16) | (1 << 17) | (1 << 21) | (1 << 26) | (1 << 27) | (1 << 28) | (1 << 30) | (1 << 31);
    const L7_ECX_AVX512: u32 = (1 << 1) | (1 << 6) | (1 << 11) | (1 << 12) | (1 << 14);
    const L7_ECX_PKU: u32 = (1 << 3) | (1 << 4);
    const L7_ECX_CET_SS: u32 = 1 << 7;
    const L7_EDX_AVX512: u32 = (1 << 2) | (1 << 3) | (1 << 8);
    const L7_EDX_CET_IBT: u32 = 1 << 20;
    const L7_1_EAX_AVX512: u32 = 1 << 5;

    let mut l7_ebx = f7_0[1];
    let mut l7_ecx = f7_0[2];
    let mut l7_edx = f7_0[3];
    let mut l7_1_eax = f7_1[0];
    if !avx512_ok {
        l7_ebx &= !L7_EBX_AVX512;
        l7_ecx &= !L7_ECX_AVX512;
        l7_edx &= !L7_EDX_AVX512;
        l7_1_eax &= !L7_1_EAX_AVX512;
    }
    if !cr4_pke {
        l7_ecx &= !L7_ECX_PKU;
    } else if l7_ecx & (1 << 3) != 0 {
        l7_ecx |= 1 << 4;
    }
    if !cr4_cet {
        l7_ecx &= !L7_ECX_CET_SS;
        l7_edx &= !L7_EDX_CET_IBT;
    }

    [
        (f1[2] as u64) | ((f1[3] as u64) << 32),
        (l7_ebx as u64) | ((l7_ecx as u64) << 32),
        (l7_edx as u64) | ((l7_1_eax as u64) << 32),
        (e1[2] as u64) | ((e1[3] as u64) << 32),
    ]
}

pub fn ir_policy_enabled(units: &[(bool, bool, bool)]) -> bool {
    let any_ir = units.iter().any(|&(_, _, ir)| ir);
    let cover_ok = units.iter().all(|&(include_all, has_ioapic, ir)| (!include_all && !has_ioapic) || ir);
    any_ir && cover_ok
}

pub fn rmrr_slpt_pages(ranges: &[(u64, u64)], four_levels: bool, large: bool) -> u64 {
    const HUGE: u64 = 2 << 20;
    let mut pages = 1u64;
    for &(lo, hi) in ranges {
        if lo >= hi {
            continue;
        }
        let last = hi - 1;
        if four_levels {
            pages = pages.saturating_add((last >> 39) - (lo >> 39) + 1);
        }
        pages = pages.saturating_add((last >> 30) - (lo >> 30) + 1);
        if large {
            let mut pts = 0u64;
            if !lo.is_multiple_of(HUGE) || hi - lo < HUGE {
                pts += 1;
            }
            if !hi.is_multiple_of(HUGE) && (lo >> 21) != (last >> 21) {
                pts += 1;
            }
            pages = pages.saturating_add(pts);
        } else {
            pages = pages.saturating_add((last >> 21) - (lo >> 21) + 1);
        }
    }
    pages
}

pub fn identity_map(
    phys: &crate::mem::Phys,
    (root, top): (u64, u8),
    (lo, hi): (u64, u64),
    large: bool,
    table: impl Fn(u64, u8) -> u64,
    page: impl Fn(u64, bool) -> u64,
    mut alloc: impl FnMut() -> Option<u64>,
) -> bool {
    let mut at = lo;
    while at < hi {
        let (mut t, mut level) = (root, top);
        at = loop {
            let span = 1u64 << (12 + 9 * level as u32);
            let entry = phys.word(t + ((at / span) & 511) * 8);
            let whole = large && level == 1 && at.is_multiple_of(span) && hi - at >= span;
            if level == 0 || (whole && entry.get() & 1 == 0) {
                entry.set(page(at, level == 1));
                break at + span;
            }
            if entry.get() & 1 == 0 {
                let Some(new) = alloc() else { return false };
                entry.set(table(new, level - 1));
            } else if entry.get() & 1 << 7 != 0 {
                break (at & !(span - 1)) + span;
            }
            t = entry.get() & 0x000F_FFFF_FFFF_F000;
            level -= 1;
        };
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmrrBudget {
    pub max_entries: usize,
    pub max_devs: usize,
    pub max_pages: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmrrBudgetError {
    TooManyEntries,
    TooManyDevices,
    PageBudgetExceeded { needed: u64, limit: u64 },
}

pub fn plan_rmrr_pages(
    bindings: &[(u16, u64, u64)],
    bindings_overflowed: bool,
    budget: RmrrBudget,
    four_levels: bool,
    large: bool,
    sids_out: &mut [u16],
) -> Result<(usize, u64), RmrrBudgetError> {
    if bindings_overflowed || bindings.len() > budget.max_entries {
        return Err(RmrrBudgetError::TooManyEntries);
    }
    let dev_cap = budget.max_devs.min(sids_out.len());
    let mut ndevs = 0usize;
    for &(sid, _, _) in bindings {
        if !sids_out[..ndevs].contains(&sid) {
            if ndevs >= dev_cap {
                return Err(RmrrBudgetError::TooManyDevices);
            }
            sids_out[ndevs] = sid;
            ndevs += 1;
        }
    }
    let mut total_pages = 0u64;
    for &sid in &sids_out[..ndevs] {
        let mut dev_pages = 1u64;
        for &(bsid, lo, hi) in bindings {
            if bsid == sid {
                dev_pages = dev_pages.saturating_add(rmrr_slpt_pages(&[(lo, hi)], four_levels, large) - 1);
            }
        }
        total_pages = total_pages.saturating_add(dev_pages);
    }
    if total_pages > budget.max_pages {
        return Err(RmrrBudgetError::PageBudgetExceeded { needed: total_pages, limit: budget.max_pages });
    }
    Ok((ndevs, total_pages))
}

pub const MAX_FAULT_PASSES: usize = 2;

pub fn drain_faults_bounded(fault_count: u64, mut visit: impl FnMut(u64) -> bool) -> bool {
    for _ in 0..MAX_FAULT_PASSES {
        let mut found = false;
        for i in 0..fault_count {
            if visit(i) {
                found = true;
            }
        }
        if !found {
            return true;
        }
    }
    false
}
