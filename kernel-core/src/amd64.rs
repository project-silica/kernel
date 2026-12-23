//! What Silica requires of an amd64 processor, decided from CPUID alone,
//! so the loader (before it sets EFER.NXE and builds tables with the NX
//! bit) and the kernel (on every processor) refuse the same machines with
//! the same message, and the decision is tested on the host.
//!
//! The baseline is AMD64 v3 (Haswell, Excavator and later: every amd64
//! processor made since 2015): the user programs are built for it, so a
//! processor without it would boot and then fault on the first AVX2
//! instruction of the root task, explaining nothing. Above it the kernel
//! needs NX (W^X is a promise of `Map`), x2APIC, XSAVE, and a TSC that
//! counts at a constant rate in every state (the clock, the timers and the
//! idle accounting are the TSC): on bare metal that is the invariant TSC
//! (CPUID 0x80000007 EDX bit 8). A hypervisor often does not report it, and
//! keeps the guest's TSC constant itself (its paravirtual clocks rest on
//! that); there the kernel trusts it, and says so ([`Verdict::tsc_trusted`]).

/// One CPUID result: EAX, EBX, ECX, EDX.
pub type Leaf = [u32; 4];

/// The verdict on a processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The first required feature it lacks, by name (`None`: it has them).
    pub missing: Option<&'static str>,
    /// Running under a hypervisor that does not report an invariant TSC:
    /// the TSC is trusted to be constant, and the boot says so.
    pub tsc_trusted: bool,
}

/// Decide from `cpuid(leaf, subleaf)`.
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
        // AMD64 v2
        (f1[3] & 1 << 8 != 0, "CMPXCHG8B"),
        (ecx1(0), "SSE3 (AMD64 v2)"),
        (ecx1(9), "SSSE3 (AMD64 v2)"),
        (ecx1(13), "CMPXCHG16B (AMD64 v2)"),
        (ecx1(19), "SSE4.1 (AMD64 v2)"),
        (ecx1(20), "SSE4.2 (AMD64 v2)"),
        (ecx1(23), "POPCNT (AMD64 v2)"),
        (e1[2] & 1 != 0, "LAHF in long mode (AMD64 v2)"),
        // AMD64 v3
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

/// What to do with an IOMMU unit (a DMAR hardware unit definition) at
/// register base `base` of PCI segment `segment`, `driven` units of
/// segment 0 being driven already, at most `max`, with the physical map
/// reaching `limit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitUse {
    /// Drive it: its devices are confined.
    Drive,
    /// A unit of another segment: started with an empty root table, so its
    /// devices reach nothing (the kernel does not drive other segments).
    Block,
    /// A unit of segment 0 that cannot be driven (registers out of reach or
    /// misaligned, or one too many): its devices would reach memory
    /// whatever their drivers attach them to, so the machine must confine
    /// none and say so.
    Undriven,
    /// A unit of another segment out of reach: that segment's devices are
    /// not confined (and the kernel attaches none of them).
    Unreachable,
}

/// Decide [`UnitUse`] for one unit.
pub fn unit_use(base: u64, segment: u64, limit: u64, driven: usize, max: usize) -> UnitUse {
    let fits = base != 0 && base.is_multiple_of(4096) && base.checked_add(4096).is_some_and(|e| e <= limit);
    match (segment, fits) {
        (0, true) if driven < max => UnitUse::Drive,
        (0, _) => UnitUse::Undriven,
        (_, true) => UnitUse::Block,
        (_, false) => UnitUse::Unreachable,
    }
}

/// The DMAR hardware unit flag that a unit covers every device of its
/// segment that no other unit's device scope names.
pub const INCLUDE_PCI_ALL: u8 = 1;

/// The most device scopes the kernel keeps of the units it drives; a
/// device named only by a scope past them is not confined (it is refused).
pub const MAX_SCOPES: usize = 64;
/// The longest path of a device scope the kernel follows (bridges to cross
/// and the device): a longer one names nothing it confines.
pub const MAX_PATH: usize = 4;

/// One DMAR device scope of a unit the kernel drives (VT-d section 8.3.1):
/// a PCI endpoint (`sub` false) or a PCI sub-hierarchy (`sub`: a bridge and
/// every bus below it), found from `start_bus` through `path`, each element
/// a (device, function) whose secondary bus the next element is on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub sub: bool,
    pub start_bus: u8,
    pub path: [(u8, u8); MAX_PATH],
    pub len: u8,
}

/// Whether device `id` of segment 0 (bus << 8 | device << 3 | function) is
/// translated by a unit the kernel drives: by one that covers every device
/// no other unit names (`all`, `INCLUDE_PCI_ALL`), or by a scope that names
/// the device or, a sub-hierarchy, the bridge it is below. `bridge(bus,
/// devfn)` reads a bridge's secondary and subordinate bus numbers from its
/// configuration space (`None`: no bridge there, or none readable). A
/// device no scope reaches is translated by no unit and would reach memory
/// whatever it is attached to, so the kernel attaches it to nothing
/// (`Unsupported`), and the device manager starts no driver that does DMA
/// for it (the review of 2026-11-27: every device of segment 0 was taken
/// to be translated, whatever the units named).
fn scope_matches(s: &Scope, bus: u8, devfn: u8, bridge: &impl Fn(u8, u8) -> Option<(u8, u8)>) -> bool {
    let n = s.len as usize;
    if n == 0 || n > MAX_PATH {
        return false;
    }
    // Down the bridges to the last element's bus. A bridge leads to
    // buses below its own only once they are numbered (`at < secondary
    // <= subordinate`, as the device manager's scan requires): an
    // unnumbered one (secondary 0) leads nowhere, not back to bus 0.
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

/// Whether PCI device `id` (`seg << 16 | bus << 8 | devfn`) belonging to PCI
/// segment `segment` is translated by a driven IOMMU unit of that segment.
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

/// VT-d IOTLB invalidation descriptor for domain `did`: uses Address-Selective
/// (`G = 3`, `AM = bits - 12`) when `bits` is a power-of-two range up to 2 MiB
/// supported by `mamv` (`CAP.MAMV`), otherwise falls back to Domain-Selective (`G = 2`).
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

/// Per-DRHD summary used to determine which segment-0 VT-d unit covers a PCI
/// device and whether that covering unit has Interrupt Remapping enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnitIr {
    /// PCI segment group of this DRHD (0 by default).
    pub segment: u16,
    /// DRHD `INCLUDE_PCI_ALL` flag.
    pub include_all: bool,
    /// Whether this unit has `ECAP.IR && ECAP.EIM` enabled.
    pub remap: bool,
    /// Start index (inclusive) of this unit's PCI device scopes in `scopes`.
    pub scope_start: usize,
    /// End index (exclusive) of this unit's PCI device scopes in `scopes`.
    pub scope_end: usize,
}

/// Whether the VT-d unit covering PCI device `source`
/// (`seg << 16 | bus << 8 | dev << 3 | func`) has Interrupt Remapping active.
///
/// Per Intel VT-d §8.3, a device explicitly matched by a DRHD's PCI device
/// scope on its segment belongs to that unit; all remaining devices on that
/// segment fall through to that segment's `INCLUDE_PCI_ALL` unit.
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

/// The configuration windows the kernel keeps (MCFG entries across active PCI segments).
pub const MAX_WINDOWS: usize = 16;

/// Where bus `bus`, function `devfn` has its configuration space, in one of
/// `windows` (MCFG entries of segment 0: base, first bus, last bus). A
/// window's base is bus 0's address whatever bus the window starts at
/// (PCI Firmware Specification 3.2, table 4-3), so the function is at
/// `base + (bus << 20 | devfn << 12)`. `None` on a bus outside every window.
pub fn ecam_address(windows: &[(u64, u8, u8)], bus: u8, devfn: u8) -> Option<u64> {
    windows
        .iter()
        .find(|&&(base, first, last)| base != 0 && (first..=last).contains(&bus))
        .map(|&(base, _, _)| base + ((bus as u64) << 20 | (devfn as u64) << 12))
}

/// Whether window `(base, first, last)` can be read through the first
/// `limit` bytes of physical memory (the kernel's map): its base on a 1 MiB
/// boundary and its last bus's space, up to `base + (last + 1) << 20`,
/// inside the map.
pub fn ecam_window_fits((base, first, last): (u64, u8, u8), limit: u64) -> bool {
    first <= last && base.is_multiple_of(1 << 20) && base.checked_add(((last as u64) + 1) << 20).is_some_and(|end| end <= limit)
}

/// Compare a remote timestamp sampled between two local counter reads.
/// Waiting for two distinct publications excludes a timestamp that was
/// already sampled, but not yet published, at the first local read.
/// A long scheduling delay makes the sample inconclusive: no evidence
/// either way. A sample judged against the counter is retried for a
/// second ([`JUDGED_FOR`]); while none could be judged (a hypervisor that
/// does not run this processor beside the publisher), for
/// [`UNJUDGED_FOR`] seconds. Before, a second of inconclusive samples
/// refused the processor as if its counter disagreed.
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

/// Seconds a processor whose counter was judged to disagree keeps trying.
pub const JUDGED_FOR: u64 = 1;
/// Seconds a processor that could never be judged keeps trying: what a
/// crowded host may cost a boot, rather than a processor.
pub const UNJUDGED_FOR: u64 = 10;

/// VT-d fault event MSI registers `(fedata, feaddr, feuaddr)` targeting
/// `apic_id` on `vector`. Under x2APIC Extended Interrupt Mode (`eime`),
/// bits 8..32 of `apic_id` travel in `FEUADDR` (only `u32::MAX` is broadcast);
/// in legacy xAPIC mode only 8-bit IDs `< 0xFF` are addressable.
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

/// The ACPI power-management timer's rate (Hz).
pub const PM_TIMER_HZ: u64 = 3_579_545;

/// The timestamp counter's rate, measured against a reference timer that
/// counts `reference_hz` and is `mask` wide (it wraps), as the median of
/// three samples of `span` reference ticks each. `read` reads the reference
/// with the counter read on either side: `(before, reference, after)`.
///
/// Each sample's two ends are a reading taken where the counter's bracket
/// is narrowest of several: the reference's value belongs to some counter
/// value inside it, so the bracket's width is the sample's error and
/// nothing else is. A processor taken away between the ends (a host that
/// runs something else; a slow emulated port) costs nothing: both clocks
/// kept counting. Of up to [`TRIES`] samples, the three with the narrowest
/// brackets count, and sampling ends once three are within 1/2,000 (500
/// ppm). Before 2026-12-04 a sample ended at the first reading past the
/// span with the counter read after it: a pause between the two was taken
/// for time the reference had not counted, two disturbed samples of three
/// made the median, and a loaded host's guest measured its counter 20 %
/// fast (3.105 GHz for 2.595): its clocks ran a sixth slow and NTP saw
/// every answer disagree with the last.
///
/// `None` when the reference does not move `span` in `give_up` counter
/// ticks.
pub fn counter_hz(reference_hz: u64, mask: u32, span: u32, give_up: u64, mut read: impl FnMut() -> (u64, u32, u64)) -> Option<u64> {
    // A reading where the counter's bracket was narrowest of four: its
    // counter value (the bracket's middle), its reference value and the
    // bracket's width.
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
    // (rate, error bound in counter ticks, counter ticks measured)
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
        // Narrowest first (error relative to the sample's length).
        samples[..taken].sort_unstable_by_key(|&(_, err, ticks)| (err as u128 * 1_000_000 / ticks as u128, err));
        if taken >= 3 && samples[..3].iter().all(|&(_, err, ticks)| err.saturating_mul(2000) <= ticks) {
            break;
        }
    }
    let mut best = [samples[0].0, samples[1].0, samples[2].0];
    best.sort_unstable();
    Some(best[1])
}

/// The most samples [`counter_hz`] takes.
pub const TRIES: usize = 12;

/// Resolve a DMAR Device Scope path `(start_bus, path)` to its target PCI
/// source identifier (`bus << 8 | dev << 3 | func`) by walking any intermediate
/// PCI-to-PCI bridges via `bridge(bus, devfn) -> Option<(secondary, subordinate)>`.
/// Returns `None` if `path` is empty, contains out-of-range device/function
/// numbers, or crosses an absent/unnumbered bridge.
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

/// Last-level cache sharing shift (bits to right-shift an APIC ID to obtain
/// its LLC domain ID) from CPUID. Uses AMD extended cache topology
/// (`0x8000_001D`) when `0x8000_0001:ECX[22]` (`TOPOEXT`) is set, falling back
/// to Intel deterministic cache parameters (leaf `0x4`).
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

/// Number of low APIC ID bits that distinguish SMT hardware threads sharing
/// one physical core (0 when SMT is absent or not enumerated).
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

/// Core performance class (`CPU_KIND_STANDARD` or `CPU_KIND_EFFICIENCY`) from
/// Intel Hybrid Information Enumeration (CPUID leaf `0x1A`).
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

/// Whether hardware `MONITOR`/`MWAIT` with `ECX[0]=1` (interrupts break MWAIT
/// even with `RFLAGS.IF=0`) is enumerated by CPUID, together with the deepest
/// supported C-state hint (`EAX`) from CPUID leaf `0x5` EDX.
/// Returns `None` when `MONITOR`/`MWAIT` or interrupt-as-break is absent.
pub fn mwait_info(cpuid: impl Fn(u32, u32) -> Leaf) -> Option<u32> {
    let max = cpuid(0, 0)[0];
    let f1 = cpuid(1, 0);
    // On a hypervisor (`ECX[31]`), `HLT` yields the vCPU cleanly and `MWAIT`
    // may fault or spin in the host; use `MONITOR`/`MWAIT` on bare metal only.
    if (f1[2] & (1 << 31)) != 0 || (f1[2] & (1 << 3)) == 0 || max < 5 {
        return None;
    }
    let f5 = cpuid(5, 0);
    // ECX[0] = MWAIT extensions supported, ECX[1] = interrupts break MWAIT with IF=0.
    if (f5[2] & 0x3) != 0x3 {
        return None;
    }
    // Find deepest supported C-state in EDX (nibbles 1..=7 map to C1..C7;
    // MWAIT EAX[7:4] = state - 1, EAX[3:0] = substate 0).
    let edx = f5[3];
    let mut deep_hint = 0u32; // C1 (state 1 -> hint 0x00)
    for c in 1u32..=7 {
        if ((edx >> (c * 4)) & 0xF) != 0 {
            deep_hint = (c - 1) << 4;
        }
    }
    Some(deep_hint)
}

/// Sanitized, OS-gated amd64 CPUID feature block for `RootInfo::cpu_features`.
///
/// Gates AVX-512 bits on `xcr0` having opmask + ZMM_Hi256 + Hi16_ZMM (`0xE0`),
/// PKU/OSPKE on `cr4_pke`, and CET_SS/CET_IBT on `cr4_cet`, so user code never
/// attempts an instruction whose extended state or CR4 enable bit is off.
pub fn cpu_features(cpuid: impl Fn(u32, u32) -> Leaf, xcr0: u64, cr4_pke: bool, cr4_cet: bool) -> [u64; 4] {
    let max = cpuid(0, 0)[0];
    let ext_max = cpuid(0x8000_0000, 0)[0];
    let f1 = cpuid(1, 0);
    let f7_0 = if max >= 7 { cpuid(7, 0) } else { [0; 4] };
    let f7_1 = if max >= 7 && f7_0[0] >= 1 { cpuid(7, 1) } else { [0; 4] };
    let e1 = if ext_max >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { [0; 4] };

    let avx512_ok = (xcr0 & 0xE6) == 0xE6;
    // Mask leaf 7.0 EBX/ECX/EDX and 7.1 EAX by OS-enabled state.
    const L7_EBX_AVX512: u32 = (1 << 16) | (1 << 17) | (1 << 21) | (1 << 26) | (1 << 27) | (1 << 28) | (1 << 30) | (1 << 31);
    const L7_ECX_AVX512: u32 = (1 << 1) | (1 << 6) | (1 << 11) | (1 << 12) | (1 << 14);
    const L7_ECX_PKU: u32 = (1 << 3) | (1 << 4); // PKU | OSPKE
    const L7_ECX_CET_SS: u32 = 1 << 7;
    const L7_EDX_AVX512: u32 = (1 << 2) | (1 << 3) | (1 << 8);
    const L7_EDX_CET_IBT: u32 = 1 << 20;
    const L7_1_EAX_AVX512: u32 = 1 << 5; // AVX512_BF16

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
        l7_ecx |= 1 << 4; // OSPKE active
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

/// Whether machine-wide VT-d Interrupt Remapping should be enabled given
/// per-unit `(include_pci_all, has_ioapic_scope, supports_ir_and_eim)` tuples
/// for segment 0. Enables IR whenever at least one unit supports IR+EIM and
/// every `INCLUDE_PCI_ALL` or I/O-APIC-covering unit supports IR+EIM — so a
/// graphics-only DRHD with `ECAP.IR == 0` (e.g., Intel Tiger Lake iGPU DRHD #0)
/// never disables Interrupt Remapping for PCIe and I/O APICs on DRHD #1.
pub fn ir_policy_enabled(units: &[(bool, bool, bool)]) -> bool {
    let any_ir = units.iter().any(|&(_, _, ir)| ir);
    let cover_ok = units.iter().all(|&(include_all, has_ioapic, ir)| (!include_all && !has_ioapic) || ir);
    any_ir && cover_ok
}

/// Upper bound on second-level page-table pages required to identity-map
/// page-aligned `[lo, hi)` RMRR ranges for one device.
pub fn rmrr_slpt_pages(ranges: &[(u64, u64)], four_levels: bool, large: bool) -> u64 {
    const HUGE: u64 = 2 << 20;
    let mut pages = 1u64; // root table (PML4 or PDPT)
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
            // At most two partial 2 MiB chunks (start and end) need 4 KiB PTs.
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

/// Map page-aligned `[lo, hi)` to itself in the I/O page tables at `root`,
/// whose entries are of level `top` (3: four levels, 2: three), with 2 MiB
/// entries where `large` and it is aligned. `table(page, level)` and
/// `page(frame, large)` make the IOMMU's entries, in which bits 0 and 7 and
/// the address are where the processor has them. What an earlier range mapped
/// 2 MiB of stays. `false`: `alloc`, which gives zeroed pages, ran out.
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

/// Static boot-time limits for DMAR RMRR identity-mapped second-level page
/// tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmrrBudget {
    pub max_entries: usize,
    pub max_devs: usize,
    pub max_pages: u64,
}

/// Failure reason when boot-time DMAR RMRR tables exceed static kernel limits.
/// Any error requires failing closed (aborting IOMMU confinement rather than
/// enabling `GCMD_TE` with missing RMRR identity mappings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmrrBudgetError {
    /// Total resolved `(sid, lo, hi)` RMRR bindings exceeded `max_entries`.
    TooManyEntries,
    /// Distinct PCI devices with RMRR ranges exceeded `max_devs`.
    TooManyDevices,
    /// Required SLPT pages exceeded `max_pages`.
    PageBudgetExceeded { needed: u64, limit: u64 },
}

/// Validate RMRR `(sid, lo, hi)` bindings against static boot-time limits,
/// populate `sids_out` with each distinct PCI source ID, and compute the total
/// second-level page-table pages required. Fails closed with
/// [`RmrrBudgetError`] instead of truncating entries, devices, or page budgets.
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
        let mut dev_pages = 1u64; // root table (PML4 or PDPT)
        for &(bsid, lo, hi) in bindings {
            if bsid == sid {
                // `rmrr_slpt_pages` counts 1 for the root table; subtract 1 so
                // per-range non-root tables sum accurately across this device.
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

/// Maximum number of full passes over a VT-d unit's fault recording registers
/// per fault IRQ before masking `FECTL` to prevent IRQ livelock.
pub const MAX_FAULT_PASSES: usize = 2;

/// Drain fault recording registers on one VT-d unit for at most
/// [`MAX_FAULT_PASSES`] passes (`2 * fault_count` records). Calls `visit(i)`
/// for each register `i` in `0..fault_count`; `visit` returns `true` if a
/// pending fault record was found and cleared. Returns `true` if a full pass
/// saw no pending faults, or `false` if faults kept arriving through the final
/// pass (in which case the caller must mask `FECTL`).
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
