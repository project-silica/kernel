use super::cpu::percpu;
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;
use kernel_core::boot::{BootInfo, RegionTable};
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::refusal::{Bdf, Refused};
use silica_abi::Error;

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 32;
const MAX_SEGMENTS: usize = 8;
const CONTEXT_TABLES: u64 = 256;
const DOMAINS: usize = 256;
pub const FAULT_VECTOR: u64 = 0xF2;

const CAP: u64 = 0x08;
const ECAP: u64 = 0x10;
const GCMD: u64 = 0x18;
const GSTS: u64 = 0x1C;
const RTADDR: u64 = 0x20;
const FSTS: u64 = 0x34;
const FECTL: u64 = 0x38;
const FEDATA: u64 = 0x3C;
const FEADDR: u64 = 0x40;
const FEUADDR: u64 = 0x44;
const IQT: u64 = 0x88;
const IQA: u64 = 0x90;
const IRTA: u64 = 0xB8;
const CAP_RWBF: u64 = 1 << 4;
const ECAP_C: u64 = 1 << 0;
const ECAP_QI: u64 = 1 << 1;
const ECAP_IR: u64 = 1 << 3;
const ECAP_EIM: u64 = 1 << 4;
const GCMD_WBF: u32 = 1 << 27;
const GCMD_IRE: u32 = 1 << 25;
const GCMD_SIRTP: u32 = 1 << 24;
const GCMD_CFI: u32 = 1 << 23;
pub const IRT_ENTRIES: usize = 256;
const IRT_SIZE: u64 = 7;
const MAX_IOAPICS: usize = 8;
const MAX_RMRR_ENTRIES: usize = 32;
const MAX_RMRR_DEVS: usize = 16;
const MAX_RMRR_PAGES: u64 = 256;
const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_QIE: u32 = 1 << 26;

#[derive(Clone, Copy)]
struct Unit {
    base: u64,
    mmio: u64,
    size: u64,
    queue: u64,
    fault_regs: u64,
    fault_count: u64,
    gcmd: u32,
    from_phys_map: bool,
    include_all: bool,
    has_ioapic: bool,
    coherent: bool,
    rwbf: bool,
    remap: bool,
    fault_irq: bool,
    segment: u16,
    seg_idx: u8,
    scope_start: usize,
    scope_end: usize,
    scope_incomplete: bool,
}

const UNIT_EMPTY: Unit = Unit {
    base: 0,
    mmio: 0,
    size: PAGE,
    queue: 0,
    fault_regs: 0,
    fault_count: 0,
    gcmd: 0,
    from_phys_map: false,
    include_all: false,
    has_ioapic: false,
    coherent: true,
    rwbf: false,
    remap: false,
    fault_irq: false,
    segment: 0,
    seg_idx: 0,
    scope_start: 0,
    scope_end: 0,
    scope_incomplete: false,
};

#[derive(Clone, Copy)]
struct Segment {
    id: u16,
    root: u64,
    all_covered: bool,
    per_bus: [u16; 256],
}

const SEGMENT_EMPTY: Segment = Segment { id: 0, root: 0, all_covered: false, per_bus: [0; 256] };

#[derive(Clone, Copy)]
struct RmrrDev {
    sid: u16,
    slpt_root: u64,
    did: u16,
}

const RMRR_DEV_EMPTY: RmrrDev = RmrrDev { sid: 0, slpt_root: 0, did: 0 };

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    segments: [Segment; MAX_SEGMENTS],
    nsegments: usize,
    pool: u64,
    pool_used: u64,
    contexts: u64,
    status: u64,
    four_levels: bool,
    large: bool,
    mamv: u64,
    caching: bool,
    any_noncoherent: bool,
    any_rwbf: bool,
    top: u64,
    domains: [u64; DOMAINS / 64],
    domain_limit: usize,
    rmrr_devs: [RmrrDev; MAX_RMRR_DEVS],
    nrmrr_devs: usize,
    irt: u64,
    eime: bool,
    ioapics: [(u8, u16); MAX_IOAPICS],
    ioapic_count: usize,
    scopes: [kernel_core::amd64::Scope; kernel_core::amd64::MAX_SCOPES],
    nscopes: usize,
    ecam: [(u16, u64, u8, u8); kernel_core::amd64::MAX_WINDOWS],
    windows: usize,
}

struct Racy(UnsafeCell<State>);
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [UNIT_EMPTY; MAX_UNITS],
    n: 0,
    segments: [SEGMENT_EMPTY; MAX_SEGMENTS],
    nsegments: 0,
    pool: 0,
    pool_used: 0,
    contexts: 0,
    status: 0,
    four_levels: true,
    large: true,
    mamv: 0,
    caching: false,
    any_noncoherent: false,
    any_rwbf: false,
    top: 0,
    domains: [1, 0, 0, 0],
    domain_limit: DOMAINS,
    rmrr_devs: [RMRR_DEV_EMPTY; MAX_RMRR_DEVS],
    nrmrr_devs: 0,
    irt: 0,
    eime: false,
    ioapics: [(0, 0); MAX_IOAPICS],
    ioapic_count: 0,
    scopes: [kernel_core::amd64::Scope { sub: false, start_bus: 0, path: [(0, 0); kernel_core::amd64::MAX_PATH], len: 0 };
        kernel_core::amd64::MAX_SCOPES],
    nscopes: 0,
    ecam: [(0, 0, 0, 0); kernel_core::amd64::MAX_WINDOWS],
    windows: 0,
}));
static LOCK: Lock = Lock::new();
static TOP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LARGE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static REMAPPING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static NONCOHERENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static RWBF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn r32(mmio: u64, reg: u64) -> u32 {
    unsafe { ((mmio + reg) as *const u32).read_volatile() }
}
fn w32(mmio: u64, reg: u64, v: u32) {
    unsafe { ((mmio + reg) as *mut u32).write_volatile(v) }
}
fn r64(mmio: u64, reg: u64) -> u64 {
    unsafe { ((mmio + reg) as *const u64).read_volatile() }
}
fn w64(mmio: u64, reg: u64, v: u64) {
    unsafe { ((mmio + reg) as *mut u64).write_volatile(v) }
}

fn word(phys: &Phys, at: u64) -> *mut u64 {
    phys.ptr(at).cast::<u64>()
}

const FSTS_QUEUE_ERRORS: u32 = 1 << 4 | 1 << 5 | 1 << 6;
const ANSWER_NS: u64 = 10_000_000;

fn wait(u: &Unit, what: &str, done: impl Fn() -> bool) {
    let start = super::kernel().hal.now();
    while !done() {
        let status = r32(u.mmio, FSTS);
        if status & FSTS_QUEUE_ERRORS != 0 {
            panic!("the IOMMU at {:#x} reports an invalidation queue error (fault status {status:#x}) during {what}", u.base);
        }
        if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
            panic!("the IOMMU at {:#x} did not answer within 10 ms ({what})", u.base);
        }
        core::hint::spin_loop();
    }
}

fn command(u: &Unit, bit: u32, what: &str) {
    w32(u.mmio, GCMD, u.gcmd | bit);
    wait(u, what, || r32(u.mmio, GSTS) & bit != 0);
}

fn flush_wbf(u: &Unit) {
    if u.rwbf {
        w32(u.mmio, GCMD, u.gcmd | GCMD_WBF);
        wait(u, "flushing write buffers", || r32(u.mmio, GSTS) & GCMD_WBF == 0);
    }
}

fn sync_table(phys: &Phys, s: &State, pa: u64, len: usize) {
    if s.any_noncoherent {
        super::flush_cache_phys(phys, pa, len);
    }
    if s.any_rwbf {
        for u in &s.units[..s.n] {
            flush_wbf(u);
        }
    }
}

pub fn clean(phys: &Phys, pa: Paddr, len: usize) {
    let nc = NONCOHERENT.load(Ordering::Relaxed);
    let rwbf = RWBF.load(Ordering::Relaxed);
    if !nc && !rwbf {
        return;
    }
    if nc {
        super::flush_cache_phys(phys, pa, len);
    }
    if rwbf {
        LOCK.lock();
        let s = unsafe { &*STATE.0.get() };
        for u in &s.units[..s.n] {
            flush_wbf(u);
        }
        LOCK.unlock();
    }
}

fn submit_unit(phys: &Phys, u: &Unit, status_pa: u64, descriptors: &[[u64; 2]]) {
    unsafe { word(phys, status_pa).write_volatile(0) };
    if !u.coherent {
        super::flush_cache_phys(phys, status_pa, 8);
    }
    let mut tail = r64(u.mmio, IQT) >> 4 & 255;
    let wait_desc = [5 | 1 << 5 | 1u64 << 32, status_pa];
    for d in descriptors.iter().chain(core::iter::once(&wait_desc)) {
        let desc_pa = u.queue + tail * 16;
        unsafe {
            word(phys, desc_pa).write_volatile(d[0]);
            word(phys, desc_pa + 8).write_volatile(d[1]);
        }
        if !u.coherent {
            super::flush_cache_phys(phys, desc_pa, 16);
        }
        tail = (tail + 1) & 255;
    }
    w64(u.mmio, IQT, tail << 4);
}

fn wait_unit(phys: &Phys, u: &Unit, status_pa: u64) {
    wait(u, "a queued invalidation", || unsafe { word(phys, status_pa).read_volatile() as u32 } == 1);
}

fn invalidate_unit(phys: &Phys, u: &Unit, status_pa: u64, descriptors: &[[u64; 2]]) {
    submit_unit(phys, u, status_pa, descriptors);
    wait_unit(phys, u, status_pa);
}

fn invalidate(phys: &Phys, s: &State, descriptors: &[[u64; 2]]) {
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        submit_unit(phys, u, s.status + (idx as u64) * 8, descriptors);
    }
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        wait_unit(phys, u, s.status + (idx as u64) * 8);
    }
}

fn invalidate_segment(phys: &Phys, s: &State, seg_idx: usize, descriptors: &[[u64; 2]]) {
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        if u.seg_idx as usize == seg_idx {
            submit_unit(phys, u, s.status + (idx as u64) * 8, descriptors);
        }
    }
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        if u.seg_idx as usize == seg_idx {
            wait_unit(phys, u, s.status + (idx as u64) * 8);
        }
    }
}

fn invalidate_ir(phys: &Phys, s: &State, descriptors: &[[u64; 2]]) {
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        if u.remap {
            submit_unit(phys, u, s.status + (idx as u64) * 8, descriptors);
        }
    }
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        if u.remap {
            wait_unit(phys, u, s.status + (idx as u64) * 8);
        }
    }
}

fn context_of(did: u64, sid: u64) -> [u64; 2] {
    [1 | 3 << 4 | did << 16 | sid << 32, 0]
}
fn domain(did: u64) -> [u64; 2] {
    [2 | 2 << 4 | 1 << 6 | 1 << 7 | did << 16, 0]
}

fn header(phys: &Phys, root: Paddr) -> *mut u64 {
    word(phys, root - PAGE + 2048)
}

fn abort_confinement(s: &mut State) {
    s.n = 0;
    s.nsegments = 0;
    s.nrmrr_devs = 0;
    s.domains = [1, 0, 0, 0];
    s.pool_used = 0;
    s.nscopes = 0;
}

#[cold]
#[inline(never)]
pub fn reserve_rmrrs(bi: &BootInfo, phys: &Phys, table: &mut RegionTable) {
    if let Some(dmar) = super::acpi_table(bi, phys, b"DMAR") {
        for rmrr in silica_formats::acpi::dmar_rmrr_all(dmar) {
            let lo = rmrr.base & !(PAGE - 1);
            let hi = (rmrr.limit | (PAGE - 1)).saturating_add(1);
            if !table.reserve(lo, hi) {
                panic!("iommu: region table capacity exhausted while withholding DMAR RMRR [{lo:#x}..{hi:#x})");
            }
        }
    } else {
        super::amd_vi::reserve_kept(bi, phys, table);
    }
}

#[cold]
#[inline(never)]
pub fn init(bi: &BootInfo, phys: &Phys, table: &mut RegionTable, reserved: &mut [(u64, u64)]) {
    let Some(dmar) = super::acpi_table(bi, phys, b"DMAR") else {
        REMAPPING.store(super::amd_vi::init(bi, phys, table, reserved), Ordering::Release);
        return;
    };
    let s = unsafe { &mut *STATE.0.get() };
    let mut o = 48usize;
    let mut other_segments = [(0u64, 0u64, PAGE, false); MAX_UNITS];
    let mut others = 0usize;
    let mut raw_ioapics = [silica_formats::acpi::DmarDeviceScope {
        kind: 0,
        enum_id: 0,
        start_bus: 0,
        path: [(0, 0); silica_formats::acpi::DMAR_SCOPE_MAX_PATH],
        path_len: 0,
    }; MAX_IOAPICS];
    let mut raw_ioapic_segs = [0u16; MAX_IOAPICS];
    let mut raw_ioapic_count = 0usize;
    let mut undriven = None;
    while o + 4 <= dmar.len() {
        let field = |at: usize, n: usize| dmar.get(o + at..o + at + n).map(|b| b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64));
        let (Some(ty), Some(len)) = (field(0, 2), field(2, 2)) else { break };
        if len < 4 || o + len as usize > dmar.len() {
            break;
        }
        if let (0, Some(segment), Some(base)) = (ty, field(6, 2), field(8, 8)) {
            let seg = segment as u16;
            let drhd_size = silica_formats::acpi::dmar_drhd_size(field(5, 1).unwrap_or(0) as u8);
            let mapped = if base != 0 && base.is_multiple_of(PAGE) && base.checked_add(drhd_size).is_some() {
                if base + drhd_size <= bi.phys_map_len {
                    Some((phys.ptr(base) as u64, true))
                } else {
                    super::map_mmio(phys, table, bi.phys_map_len, base, drhd_size, false).map(|va| (va, false))
                }
            } else {
                None
            };
            let seg_slot = s.segments[..s.nsegments].iter().position(|sg| sg.id == seg).or_else(|| {
                if s.nsegments < MAX_SEGMENTS {
                    let idx = s.nsegments;
                    s.segments[idx] = Segment { id: seg, ..SEGMENT_EMPTY };
                    s.nsegments += 1;
                    Some(idx)
                } else {
                    None
                }
            });
            if let Some(seg_idx) = seg_slot {
                if let Some((mmio, from_phys_map)) = mapped
                    && s.n < MAX_UNITS
                {
                    let include_all = field(4, 1).unwrap_or(0) as u8 & kernel_core::amd64::INCLUDE_PCI_ALL != 0;
                    if include_all {
                        s.segments[seg_idx].all_covered = true;
                    }
                    let u_idx = s.n;
                    let scope_start = s.nscopes;
                    s.units[u_idx] = Unit {
                        base,
                        mmio,
                        size: drhd_size,
                        from_phys_map,
                        include_all,
                        segment: seg,
                        seg_idx: seg_idx as u8,
                        scope_start,
                        scope_end: scope_start,
                        ..UNIT_EMPTY
                    };
                    s.n += 1;
                    let scope_bytes = dmar.get(o + 16..o + len as usize).unwrap_or(&[]);
                    for res in silica_formats::acpi::dmar_device_scopes(scope_bytes) {
                        let sc = match res {
                            Ok(sc) => sc,
                            Err(err) => {
                                s.units[u_idx].scope_incomplete = true;
                                klog!(
                                    super::kernel(),
                                    "kernel: a device scope of the IOMMU at {base:#x} could not be parsed ({err:?}); the devices only it names are not confined"
                                );
                                continue;
                            }
                        };
                        match sc.kind {
                            1 | 2 => {
                                let elems = sc.path_len as usize;
                                if s.nscopes < kernel_core::amd64::MAX_SCOPES && (1..=kernel_core::amd64::MAX_PATH).contains(&elems) {
                                    let mut scope = kernel_core::amd64::Scope {
                                        sub: sc.kind == 2,
                                        start_bus: sc.start_bus,
                                        len: sc.path_len,
                                        ..Default::default()
                                    };
                                    scope.path[..elems].copy_from_slice(&sc.path[..elems]);
                                    s.scopes[s.nscopes] = scope;
                                    s.nscopes += 1;
                                } else {
                                    s.units[u_idx].scope_incomplete = true;
                                    klog!(
                                        super::kernel(),
                                        "kernel: a device scope of the IOMMU at {base:#x} has an empty path or one longer than {} elements, or is past the {} kept; the devices only it names are not confined",
                                        kernel_core::amd64::MAX_PATH,
                                        kernel_core::amd64::MAX_SCOPES
                                    );
                                }
                            }
                            3 => {
                                s.units[u_idx].has_ioapic = true;
                                if sc.path_len > 0 && raw_ioapic_count < MAX_IOAPICS {
                                    raw_ioapics[raw_ioapic_count] = sc;
                                    raw_ioapic_segs[raw_ioapic_count] = seg;
                                    raw_ioapic_count += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    s.units[u_idx].scope_end = s.nscopes;
                } else {
                    undriven = Some(base);
                }
            } else if let Some((mmio, from_phys_map)) = mapped
                && others < MAX_UNITS
            {
                other_segments[others] = (base, mmio, drhd_size, from_phys_map);
                others += 1;
            } else {
                klog!(
                    super::kernel(),
                    "kernel: an IOMMU of segment {segment} at {base:#x} is out of reach; that segment's devices are not confined"
                );
            }
        }
        o += len as usize;
    }
    if let Some(base) = undriven {
        klog!(
            super::kernel(),
            "kernel: the IOMMU at {base:#x} cannot be driven (out of reach, or more than {MAX_UNITS} units): no device is confined"
        );
        abort_confinement(s);
        return;
    }
    if s.n == 0 {
        if others != 0 {
            klog!(super::kernel(), "kernel: no IOMMU covers active PCI segments: no device is confined");
        }
        return;
    }
    let (mut widths, mut mgaw, mut mamv) = (0b110u64, 64u64, 63u64);
    let mut ir_info = [(false, false, false); MAX_UNITS];
    for (idx, u) in s.units[..s.n].iter_mut().enumerate() {
        if u.from_phys_map {
            super::check_uncached(phys, u.base, "an IOMMU");
        }
        let (cap, ecap) = (r64(u.mmio, CAP), r64(u.mmio, ECAP));
        widths &= cap >> 8 & 0x1F;
        mgaw = mgaw.min((cap >> 16 & 0x3F) + 1);
        mamv = mamv.min((cap >> 48) & 0x3F);
        s.large &= cap >> 34 & 1 != 0;
        s.caching |= cap >> 7 & 1 != 0;
        s.domain_limit = s.domain_limit.min(1 << (4 + 2 * (cap & 7)));
        (u.fault_regs, u.fault_count) = ((cap >> 24 & 0x3FF) * 16, (cap >> 40 & 0xFF) + 1);
        u.coherent = ecap & ECAP_C != 0;
        u.rwbf = cap & CAP_RWBF != 0;
        u.remap = ecap & ECAP_IR != 0 && ecap & ECAP_EIM != 0;
        s.any_noncoherent |= !u.coherent;
        s.any_rwbf |= u.rwbf;
        if ecap & ECAP_QI == 0 || u.fault_regs + u.fault_count * 16 > u.size {
            widths = 0;
        }
        ir_info[idx] = (u.include_all || u.scope_incomplete, u.has_ioapic, u.remap);
    }
    s.mamv = mamv;
    if widths == 0 {
        klog!(super::kernel(), "kernel: this machine's IOMMU is of a kind Silica does not drive; devices are not confined");
        abort_confinement(s);
        return;
    }
    s.four_levels = widths & 0b100 != 0;
    let top = 1u64 << mgaw.min(if s.four_levels { 48 } else { 39 });
    let global_remap = kernel_core::amd64::ir_policy_enabled(&ir_info[..s.n]);
    let mcfg = super::acpi_table(bi, phys, b"MCFG");
    let total_buses: u64 = s.segments[..s.nsegments]
        .iter()
        .map(|sg| mcfg.and_then(|t| silica_formats::acpi::mcfg_buses(t, sg.id)).unwrap_or(CONTEXT_TABLES).clamp(1, 256))
        .sum();
    s.contexts = total_buses.clamp(1, 512);
    match mcfg {
        None => klog!(super::kernel(), "kernel: no MCFG: no device below a bridge an IOMMU names is confined"),
        Some(t) => {
            for seg_i in 0..s.nsegments {
                let seg = s.segments[seg_i].id;
                for w in silica_formats::acpi::mcfg_windows(t, seg) {
                    let va_first = if kernel_core::amd64::ecam_window_fits(w, bi.phys_map_len) {
                        Some(phys.ptr(w.0 + ((w.1 as u64) << 20)) as u64)
                    } else if w.1 <= w.2 && w.0.is_multiple_of(1 << 20) {
                        let pa_first = w.0.checked_add((w.1 as u64) << 20);
                        let wlen = ((w.2 as u64 - w.1 as u64) + 1) << 20;
                        pa_first.and_then(|pa| super::map_mmio(phys, table, bi.phys_map_len, pa, wlen, false))
                    } else {
                        None
                    };
                    if let Some(va) = va_first {
                        if s.windows == kernel_core::amd64::MAX_WINDOWS {
                            klog!(
                                super::kernel(),
                                "kernel: more than {} MCFG windows; devices below the bridges of the rest are not confined",
                                s.windows
                            );
                        } else {
                            s.ecam[s.windows] = (seg, va, w.1, w.2);
                            s.windows += 1;
                        }
                    } else {
                        klog!(
                            super::kernel(),
                            "kernel: the MCFG window at {:#x} (seg {seg} buses {:#x} to {:#x}) could not be mapped; devices below its bridges are not confined",
                            w.0,
                            w.1,
                            w.2
                        );
                    }
                }
            }
        }
    }
    for i in 0..raw_ioapic_count {
        let sc = raw_ioapics[i];
        let seg = raw_ioapic_segs[i];
        let st: &State = s;
        if let Some(sid) = source_of(st, seg, sc.start_bus, &sc.path[..sc.path_len as usize]) {
            s.ioapics[s.ioapic_count] = (sc.enum_id, sid);
            s.ioapic_count += 1;
        }
    }
    if !s.segments[..s.nsegments].iter().any(|sg| sg.all_covered) && s.nscopes == 0 {
        klog!(super::kernel(), "kernel: the IOMMUs name no device and cover none of the rest: no device is confined");
    }
    for (base, sz) in s.units[..s.n].iter().map(|u| (u.base, u.size)).chain(other_segments[..others].iter().map(|&(b, _, sz, _)| (b, sz))) {
        let Some(slot) = reserved.iter_mut().find(|r| r.1 == 0) else {
            panic!("iommu: reserved table capacity ({}) exhausted while reserving DRHD registers at {base:#x}", reserved.len());
        };
        *slot = (base, base.saturating_add(sz));
    }
    let mut rmrr_bindings = [(0u16, 0u64, 0u64); MAX_RMRR_ENTRIES];
    let mut nbindings = 0usize;
    let mut bindings_overflow = false;
    let mut rmrr_above_top = false;
    let mut rmrr_scope_err = None;
    for (rmrr, scope_bytes) in silica_formats::acpi::dmar_rmrr_with_scopes(dmar, 0) {
        let lo = rmrr.base & !(PAGE - 1);
        let hi = (rmrr.limit | (PAGE - 1)).saturating_add(1);
        klog!(super::kernel(), "kernel: DMAR RMRR [{:#x}..={:#x}] reserved from usable RAM", rmrr.base, rmrr.limit);
        let Some(slot) = reserved.iter_mut().find(|r| r.1 == 0) else {
            panic!("iommu: reserved table capacity ({}) exhausted while reserving DMAR RMRR [{lo:#x}..{hi:#x})", reserved.len());
        };
        *slot = (lo, hi);
        if !table.reserve(lo, hi) {
            panic!("iommu: region table capacity exhausted while withholding DMAR RMRR [{lo:#x}..{hi:#x})");
        }
        if lo >= hi || hi > top {
            rmrr_above_top = true;
            continue;
        }
        for res in silica_formats::acpi::dmar_device_scopes(scope_bytes) {
            let sc = match res {
                Ok(sc) => sc,
                Err(err) => {
                    rmrr_scope_err.get_or_insert(err);
                    continue;
                }
            };
            if sc.kind == 1 && sc.path_len > 0 {
                let st: &State = s;
                if let Some(sid) = source_of(st, 0, sc.start_bus, &sc.path[..sc.path_len as usize]) {
                    if nbindings < MAX_RMRR_ENTRIES {
                        rmrr_bindings[nbindings] = (sid, lo, hi);
                        nbindings += 1;
                    } else {
                        bindings_overflow = true;
                    }
                }
            }
        }
    }
    if rmrr_above_top {
        klog!(super::kernel(), "ERROR: iommu: DMAR RMRR range exceeds IOMMU address width ({top:#x}); aborting IOMMU confinement");
        abort_confinement(s);
        return;
    }
    if let Some(err) = rmrr_scope_err {
        klog!(
            super::kernel(),
            "ERROR: iommu: DMAR RMRR contains a malformed or unparseable device scope ({err:?}); aborting IOMMU confinement"
        );
        abort_confinement(s);
        return;
    }
    let mut rmrr_sids = [0u16; MAX_RMRR_DEVS];
    let (nrmrr_sids, rmrr_pages) = match kernel_core::amd64::plan_rmrr_pages(
        &rmrr_bindings[..nbindings],
        bindings_overflow,
        kernel_core::amd64::RmrrBudget { max_entries: MAX_RMRR_ENTRIES, max_devs: MAX_RMRR_DEVS, max_pages: MAX_RMRR_PAGES },
        s.four_levels,
        s.large,
        &mut rmrr_sids,
    ) {
        Ok(plan) => plan,
        Err(kernel_core::amd64::RmrrBudgetError::TooManyEntries) => {
            klog!(super::kernel(), "ERROR: iommu: DMAR RMRR bindings exceed {MAX_RMRR_ENTRIES}; aborting IOMMU confinement");
            abort_confinement(s);
            return;
        }
        Err(kernel_core::amd64::RmrrBudgetError::TooManyDevices) => {
            klog!(super::kernel(), "ERROR: iommu: DMAR RMRR devices exceed {MAX_RMRR_DEVS}; aborting IOMMU confinement");
            abort_confinement(s);
            return;
        }
        Err(kernel_core::amd64::RmrrBudgetError::PageBudgetExceeded { needed, limit }) => {
            klog!(
                super::kernel(),
                "ERROR: iommu: DMAR RMRR SLPT requirement ({needed} pages) exceeds budget ({limit}); aborting IOMMU confinement"
            );
            abort_confinement(s);
            return;
        }
    };
    let mut other_units = [UNIT_EMPTY; MAX_UNITS];
    let mut any_other_noncoherent = false;
    for (i, &(base, mmio, sz, from_phys_map)) in other_segments[..others].iter().enumerate() {
        if from_phys_map {
            super::check_uncached(phys, base, "an IOMMU");
        }
        let (cap, ecap) = (r64(mmio, CAP), r64(mmio, ECAP));
        let f_regs = (cap >> 24 & 0x3FF) * 16;
        let f_cnt = (cap >> 40 & 0xFF) + 1;
        let qi = ecap & ECAP_QI != 0;
        let sagaw = (cap >> 8 & 0x1F) & 0b110 != 0;
        if !qi || !sagaw || f_regs + f_cnt * 16 > sz {
            klog!(
                super::kernel(),
                "ERROR: iommu: secondary-segment IOMMU at {base:#x} lacks required capabilities (QI/SAGAW/fault regs); aborting IOMMU confinement"
            );
            abort_confinement(s);
            return;
        }
        let coherent = ecap & ECAP_C != 0;
        any_other_noncoherent |= !coherent;
        other_units[i] = Unit {
            base,
            mmio,
            size: sz,
            queue: 0,
            fault_regs: f_regs,
            fault_count: f_cnt,
            gcmd: 0,
            from_phys_map,
            include_all: false,
            has_ioapic: false,
            coherent,
            rwbf: cap & CAP_RWBF != 0,
            remap: ecap & ECAP_IR != 0 && ecap & ECAP_EIM != 0,
            fault_irq: false,
            segment: 0,
            seg_idx: 0,
            scope_start: 0,
            scope_end: 0,
            scope_incomplete: false,
        };
    }
    let root_pages = s.nsegments as u64;
    let pages = root_pages + 4 + s.contexts + (s.n + others) as u64 + rmrr_pages;
    let Some(mem) = table.carve(pages * PAGE, PAGE, 1 << 20, bi.phys_map_len) else {
        klog!(super::kernel(), "kernel: no memory for the IOMMU's tables; devices are not confined");
        abort_confinement(s);
        return;
    };
    phys.zero(mem, pages * PAGE);
    for seg_i in 0..s.nsegments {
        s.segments[seg_i].root = mem + (seg_i as u64) * PAGE;
    }
    let empty_root = mem + root_pages * PAGE;
    s.status = empty_root + PAGE;
    let irt_page = s.status + PAGE;
    let empty_irt_page = irt_page + PAGE;
    s.pool = empty_irt_page + PAGE;
    let queues = s.pool + s.contexts * PAGE;
    let rmrr_pool = queues + (s.n + others) as u64 * PAGE;
    let seg0_root = s.segments[..s.nsegments].iter().find(|sg| sg.id == 0).map_or(0, |sg| sg.root);
    let mut rmrr_used = 0u64;
    for &sid in &rmrr_sids[..nrmrr_sids] {
        let mut alloc_page = || -> Option<u64> {
            if rmrr_used >= rmrr_pages {
                return None;
            }
            let p = rmrr_pool + rmrr_used * PAGE;
            rmrr_used += 1;
            Some(p)
        };
        let Some(slpt_root) = alloc_page() else {
            klog!(
                super::kernel(),
                "ERROR: iommu: out of RMRR SLPT page budget for {:02x}:{:02x}.{:x}; aborting IOMMU confinement",
                sid >> 8,
                sid >> 3 & 31,
                sid & 7
            );
            abort_confinement(s);
            return;
        };
        let mut ok = true;
        for &(bsid, lo, hi) in &rmrr_bindings[..nbindings] {
            let top = if s.four_levels { 3 } else { 2 };
            let page = |frame: u64, large: bool| frame | 3 | (large as u64) << 7;
            if bsid == sid
                && !kernel_core::amd64::identity_map(phys, (slpt_root, top), (lo, hi), s.large, |t, _| t | 3, page, &mut alloc_page)
            {
                ok = false;
                break;
            }
        }
        if !ok {
            klog!(
                super::kernel(),
                "ERROR: iommu: incomplete RMRR SLPT map for {:02x}:{:02x}.{:x}; aborting IOMMU confinement",
                sid >> 8,
                sid >> 3 & 31,
                sid & 7
            );
            abort_confinement(s);
            return;
        }
        let limit = s.domain_limit.min(DOMAINS);
        let Some(did) = (1..limit).find(|d| s.domains[d / 64] & 1 << (d % 64) == 0) else {
            klog!(
                super::kernel(),
                "ERROR: iommu: exhausted domain IDs installing RMRR for {:02x}:{:02x}.{:x}; aborting IOMMU confinement",
                sid >> 8,
                sid >> 3 & 31,
                sid & 7
            );
            abort_confinement(s);
            return;
        };
        let bus = (sid as u64) >> 8;
        let devfn = (sid as u64) & 0xFF;
        let installed = if seg0_root == 0 {
            false
        } else {
            unsafe {
                let root_entry = word(phys, seg0_root + bus * 16);
                if *root_entry & 1 == 0 {
                    if s.pool_used == s.contexts {
                        false
                    } else {
                        let page = s.pool + s.pool_used * PAGE;
                        s.pool_used += 1;
                        root_entry.write_volatile(page | 1);
                        true
                    }
                } else {
                    true
                }
            }
        };
        if !installed {
            klog!(
                super::kernel(),
                "ERROR: iommu: context table pool exhausted installing RMRR for {:02x}:{:02x}.{:x}; aborting IOMMU confinement",
                sid >> 8,
                sid >> 3 & 31,
                sid & 7
            );
            abort_confinement(s);
            return;
        }
        s.domains[did / 64] |= 1 << (did % 64);
        unsafe {
            let table_pa = *word(phys, seg0_root + bus * 16) & !0xFFF;
            let entry = word(phys, table_pa + devfn * 16);
            entry.add(1).write_volatile((if s.four_levels { 2 } else { 1 }) | (did as u64) << 8);
            entry.write_volatile(slpt_root | 1);
        }
        s.rmrr_devs[s.nrmrr_devs] = RmrrDev { sid, slpt_root, did: did as u16 };
        s.nrmrr_devs += 1;
        klog!(super::kernel(), "kernel: DMAR RMRR identity-mapped for {:02x}:{:02x}.{:x} (domain {did})", sid >> 8, sid >> 3 & 31, sid & 7);
    }
    if s.any_noncoherent || any_other_noncoherent {
        super::flush_cache_phys(phys, mem, (pages * PAGE) as usize);
    }
    let irt = global_remap.then_some(irt_page);
    let empty_irt = Some(empty_irt_page);
    for (i, u) in other_units[..others].iter_mut().enumerate() {
        u.queue = queues + (s.n + i) as u64 * PAGE;
        start(phys, u, empty_root, s.status, if u.remap { empty_irt } else { None });
    }
    let boot_apic = percpu().apic_id;
    for i in 0..s.n {
        let mut u = s.units[i];
        u.queue = queues + i as u64 * PAGE;
        let unit_irt = if global_remap && u.remap { irt } else { None };
        let unit_root = s.segments[u.seg_idx as usize].root;
        start(phys, &mut u, unit_root, s.status + (i as u64) * 8, unit_irt);
        let fmsi = kernel_core::amd64::fault_msi(boot_apic, unit_irt.is_some(), FAULT_VECTOR as u8);
        u.fault_irq = fmsi.is_some();
        if let Some((fedata, feaddr, feuaddr)) = fmsi {
            w32(u.mmio, FEDATA, fedata);
            w32(u.mmio, FEADDR, feaddr);
            w32(u.mmio, FEUADDR, feuaddr);
            w32(u.mmio, FECTL, 0);
        } else {
            w32(u.mmio, FECTL, 1 << 31);
        }
        s.units[i] = u;
    }
    s.top = top;
    NONCOHERENT.store(s.any_noncoherent, Ordering::Release);
    RWBF.store(s.any_rwbf, Ordering::Release);
    TOP.store(s.top, Ordering::Release);
    LARGE.store(s.large, Ordering::Release);
    if let Some(table) = irt {
        (s.irt, s.eime) = (table, true);
        REMAPPING.store(true, Ordering::Release);
        if s.units[..s.n].iter().all(|u| u.remap) {
            klog!(super::kernel(), "kernel: interrupts are remapped: a device raises only the interrupts its driver bound");
        } else {
            klog!(super::kernel(), "kernel: interrupts are partially remapped: devices behind non-IR IOMMU units are refused MSI");
            for (idx, u) in s.units[..s.n].iter().enumerate() {
                if !u.remap {
                    let count = u.scope_end - u.scope_start;
                    klog!(
                        super::kernel(),
                        "kernel: IOMMU unit #{idx} at {:#x} lacks interrupt remapping ({count} device scope(s))",
                        u.base
                    );
                    for sc in &s.scopes[u.scope_start..u.scope_end] {
                        let st: &State = s;
                        if let Some(sid) = source_of(st, u.segment, sc.start_bus, &sc.path[..sc.len as usize]) {
                            let kind = if sc.sub { "sub-hierarchy" } else { "endpoint" };
                            klog!(super::kernel(), "kernel:   non-IR scope ({kind}): {:02x}:{:02x}.{:x}", sid >> 8, sid >> 3 & 31, sid & 7);
                        }
                    }
                }
            }
        }
        if s.ioapic_count == 0 {
            klog!(super::kernel(), "kernel: the DMAR names no I/O APIC: its lines are remapped without checking who raised them");
        }
    } else {
        klog!(super::kernel(), "kernel: this machine's IOMMU does not remap interrupts: a device can raise any interrupt, as anyone");
    }
}

fn start(phys: &Phys, u: &mut Unit, root: u64, status: u64, irt: Option<u64>) {
    u.gcmd = if irt.is_some() { 0 } else { r32(u.mmio, GSTS) & (GCMD_IRE | GCMD_CFI) };
    w32(u.mmio, GCMD, u.gcmd);
    let off = GCMD_TE | GCMD_QIE | if irt.is_some() { GCMD_IRE } else { 0 };
    wait(u, "switching translation off", || r32(u.mmio, GSTS) & off == 0);
    w64(u.mmio, IQT, 0);
    w64(u.mmio, IQA, u.queue);
    u.gcmd |= GCMD_QIE;
    command(u, GCMD_QIE, "switching its queue on");
    if let Some(table) = irt {
        flush_wbf(u);
        w64(u.mmio, IRTA, table | 1 << 11 | IRT_SIZE);
        command(u, GCMD_SIRTP, "taking the interrupt remapping table");
        invalidate_unit(phys, u, status, &[[4, 0]]);
        u.gcmd |= GCMD_IRE;
        command(u, GCMD_IRE, "switching interrupt remapping on");
    }
    flush_wbf(u);
    w64(u.mmio, RTADDR, root);
    command(u, GCMD_SRTP, "taking the root table");
    invalidate_unit(phys, u, status, &[[1 | 1 << 4, 0], [2 | 1 << 4 | 1 << 6 | 1 << 7, 0]]);
    u.gcmd |= GCMD_TE;
    command(u, GCMD_TE, "switching translation on");
}

pub fn top() -> u64 {
    if super::amd_vi::active() {
        return super::amd_vi::TOP;
    }
    TOP.load(Ordering::Acquire)
}

pub fn large() -> bool {
    super::amd_vi::active() || LARGE.load(Ordering::Acquire)
}

pub fn remapping() -> bool {
    REMAPPING.load(Ordering::Acquire)
}

pub fn unit_remaps(phys: &Phys, source: u64) -> bool {
    if super::amd_vi::active() {
        return remapping() && super::amd_vi::has(phys, source);
    }
    if !remapping() || source >> 32 != 0 {
        return false;
    }
    let seg = (source >> 16) as u16;
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let mut caps = [kernel_core::amd64::UnitIr::default(); MAX_UNITS];
    for (dst, u) in caps[..s.n].iter_mut().zip(&s.units[..s.n]) {
        *dst = kernel_core::amd64::UnitIr {
            segment: u.segment,
            include_all: u.include_all,
            remap: u.remap,
            scope_start: u.scope_start,
            scope_end: u.scope_end,
        };
    }
    let remaps =
        kernel_core::amd64::unit_remaps(source, true, &caps[..s.n], &s.scopes[..s.nscopes], |bus, devfn| bridge(s, seg, bus, devfn));
    LOCK.unlock();
    remaps
}

pub fn wire(handle: u16, vector: u32) -> (u32, u32) {
    let handle = handle as u32;
    if super::amd_vi::active() {
        return (0, handle);
    }
    ((handle & 0x7FFF) << 17 | 1 << 16, vector | (handle >> 15 & 1) << 11)
}

pub fn message(handle: u16) -> (u64, u64) {
    let handle = handle as u64;
    if super::amd_vi::active() {
        return (0xFEE0_0000, handle);
    }
    (0xFEE0_0000 | (handle & 0x7FFF) << 5 | 1 << 4 | (handle >> 15 & 1) << 2, 0)
}

pub fn ioapic_source(id: u8) -> Option<u16> {
    if super::amd_vi::active() {
        return super::amd_vi::ioapic_source(id);
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let found = s.ioapics[..s.ioapic_count].iter().find(|(i, _)| *i == id).map(|(_, sid)| *sid);
    LOCK.unlock();
    found
}

pub fn remap(phys: &Phys, line: usize, apic_id: u32, vector: u8, level: bool, source: Option<u16>) -> Option<u16> {
    if !remapping() || line >= IRT_ENTRIES {
        return None;
    }
    if super::amd_vi::active() {
        return super::amd_vi::remap(phys, line, apic_id, vector, source?);
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    let low = 1 | (level as u64) << 4 | (vector as u64) << 16 | (apic_id as u64) << 32;
    let high = source.map_or(0, |sid| sid as u64 | 1 << 18);
    unsafe {
        word(phys, at).write_volatile(0);
        word(phys, at + 8).write_volatile(high);
        word(phys, at).write_volatile(low);
    }
    sync_table(phys, s, at, 16);
    invalidate_ir(phys, s, &[[4 | 1 << 4 | (line as u64) << 32, 0]]);
    LOCK.unlock();
    Some(line as u16)
}

pub fn retarget(phys: &Phys, line: usize, apic_id: u32) -> bool {
    if !remapping() || line >= IRT_ENTRIES {
        return false;
    }
    if super::amd_vi::active() {
        return super::amd_vi::retarget(phys, line, apic_id);
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    let moved = unsafe {
        let low = word(phys, at).read_volatile();
        if low & 1 != 0 {
            word(phys, at).write_volatile(low & 0xFFFF_FFFF | (apic_id as u64) << 32);
        }
        low & 1 != 0
    };
    if moved {
        sync_table(phys, s, at, 16);
        invalidate_ir(phys, s, &[[4 | 1 << 4 | (line as u64) << 32, 0]]);
    }
    LOCK.unlock();
    moved
}

pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    if super::amd_vi::active() {
        return super::amd_vi::attach(phys, id, root);
    }
    if top() == 0 || id >> 32 != 0 {
        return Err(Error::Unsupported);
    }
    let seg = (id >> 16) as u16;
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    let Some(seg_idx) = s.segments[..s.nsegments].iter().position(|sg| sg.id == seg) else {
        LOCK.unlock();
        return Err(Error::Unsupported);
    };
    let translated = {
        let st: &State = s;
        if st.segments[seg_idx].all_covered {
            true
        } else {
            st.units[..st.n].iter().any(|u| {
                u.seg_idx as usize == seg_idx
                    && kernel_core::amd64::covered_seg(id as u32, seg, false, &st.scopes[u.scope_start..u.scope_end], |bus, devfn| {
                        bridge(st, seg, bus, devfn)
                    })
            })
        }
    };
    let r = if translated { attach_locked(phys, s, seg_idx, seg, id & 0xFFFF, root) } else { Err(Error::Unsupported) };
    LOCK.unlock();
    r
}

#[inline(never)]
fn source_of(st: &State, segment: u16, start_bus: u8, path: &[(u8, u8)]) -> Option<u16> {
    kernel_core::amd64::resolve_scope_sid(start_bus, path, |bus, devfn| bridge(st, segment, bus, devfn))
}

fn bridge(s: &State, segment: u16, bus: u8, devfn: u8) -> Option<(u8, u8)> {
    let at = s.ecam[..s.windows]
        .iter()
        .find(|&&(seg, va, first, last)| seg == segment && va != 0 && (first..=last).contains(&bus))
        .map(|&(_, va, first, _)| va + (((bus - first) as u64) << 20 | (devfn as u64) << 12))?;
    let read = |reg: u64| unsafe { ((at + reg) as *const u32).read_volatile() };
    if read(0) & 0xFFFF == 0xFFFF || (read(0x0C) >> 16) & 0x7F != 1 {
        return None;
    }
    let buses = read(0x18);
    Some(((buses >> 8) as u8, (buses >> 16) as u8))
}

fn rmrr_of(s: &State, seg: u16, sid: u16) -> Option<RmrrDev> {
    if seg != 0 {
        return None;
    }
    s.rmrr_devs[..s.nrmrr_devs].iter().copied().find(|r| r.sid == sid)
}

fn is_rmrr_slpt(s: &State, slpt: u64) -> bool {
    slpt != 0 && s.rmrr_devs[..s.nrmrr_devs].iter().any(|r| r.slpt_root == slpt)
}

fn attach_locked(phys: &Phys, s: &mut State, seg_idx: usize, seg: u16, id: u64, root: Paddr) -> Result<Paddr, Error> {
    let (bus, devfn) = (id >> 8, id & 0xFF);
    let seg_root = s.segments[seg_idx].root;
    let skip = if s.four_levels { 0 } else { PAGE };
    let aw = if s.four_levels { 2 } else { 1 };
    unsafe {
        let root_pa = seg_root + bus * 16;
        let root_entry = word(phys, root_pa);
        if *root_entry & 1 == 0 {
            if root == 0 {
                return Ok(0);
            }
            if s.pool_used == s.contexts {
                return Err(Error::NoMemory);
            }
            let page = s.pool + s.pool_used * PAGE;
            s.pool_used += 1;
            sync_table(phys, s, page, PAGE as usize);
            root_entry.write_volatile(page | 1);
            sync_table(phys, s, root_pa, 16);
            if s.caching {
                invalidate_segment(phys, s, seg_idx, &[[1 | 1 << 4, 0]]);
            }
        }
        let ctx_pa = (*root_entry & !0xFFF) + devfn * 16;
        let entry = word(phys, ctx_pa);
        let (lo, hi) = (*entry, *entry.add(1));
        let old_slpt = if lo & 1 != 0 { lo & !0xFFF } else { 0 };
        let was_rmrr = is_rmrr_slpt(s, old_slpt);
        let old = if old_slpt != 0 && !was_rmrr { old_slpt - skip } else { 0 };
        if old == root {
            return Ok(old);
        }
        let mut did = 0;
        if root != 0 {
            did = *header(phys, root);
            if did == 0 {
                let limit = s.domain_limit.min(DOMAINS);
                did = (1..limit).find(|d| s.domains[d / 64] & 1 << (d % 64) == 0).ok_or(Error::NoMemory)? as u64;
                s.domains[did as usize / 64] |= 1 << (did % 64);
                *header(phys, root) = did;
            }
        }
        if old_slpt != 0 {
            let old_did = hi >> 8 & 0xFFFF;
            entry.write_volatile(0);
            entry.add(1).write_volatile(0);
            sync_table(phys, s, ctx_pa, 16);
            invalidate_segment(phys, s, seg_idx, &[context_of(old_did, id), domain(old_did)]);
            if !was_rmrr {
                leave(phys, s, old, old_did);
                s.segments[seg_idx].per_bus[bus as usize] -= 1;
            }
        }
        if root != 0 {
            entry.add(1).write_volatile(aw | did << 8);
            entry.write_volatile((root + skip) | 1);
            sync_table(phys, s, ctx_pa, 16);
            if s.caching {
                invalidate_segment(phys, s, seg_idx, &[context_of(0, id), domain(did)]);
            }
            *header(phys, root).add(1) += 1;
            s.segments[seg_idx].per_bus[bus as usize] += 1;
        } else if let Some(rmrr) = rmrr_of(s, seg, id as u16) {
            entry.add(1).write_volatile(aw | (rmrr.did as u64) << 8);
            entry.write_volatile(rmrr.slpt_root | 1);
            sync_table(phys, s, ctx_pa, 16);
            if s.caching {
                invalidate_segment(phys, s, seg_idx, &[context_of(0, id), domain(rmrr.did as u64)]);
            }
        }
        listen(s);
        Ok(old)
    }
}

unsafe fn leave(phys: &Phys, s: &mut State, root: Paddr, did: u64) {
    unsafe {
        let h = header(phys, root);
        *h.add(1) -= 1;
        if *h.add(1) == 0 {
            *h = 0;
            s.domains[did as usize / 64] &= !(1 << (did % 64));
        }
    }
}

pub fn flush(phys: &Phys, root: Paddr) {
    if super::amd_vi::active() {
        super::amd_vi::flush(phys, root);
        return;
    }
    LOCK.lock();
    let (s, did) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if did != 0 {
        invalidate(phys, s, &[domain(did)]);
    }
    LOCK.unlock();
}

pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
    if super::amd_vi::active() {
        super::amd_vi::flush_range(phys, root, vaddr, bits, tables);
        return;
    }
    LOCK.lock();
    let (s, did) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if did != 0 {
        let desc = kernel_core::amd64::vtd_iotlb_desc(did, vaddr, bits, s.mamv);
        invalidate(phys, s, &[desc]);
    }
    LOCK.unlock();
}

pub fn mapped_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8) {
    if super::amd_vi::active() {
        super::amd_vi::mapped_range(phys, root, vaddr, bits);
        return;
    }
    if unsafe { (*STATE.0.get()).caching } {
        flush_range(phys, root, vaddr, bits, 0);
    }
}

pub fn release(phys: &Phys, root: Paddr) {
    if super::amd_vi::active() {
        super::amd_vi::release(phys, root);
        return;
    }
    LOCK.lock();
    unsafe {
        let s = &mut *STATE.0.get();
        let did = *header(phys, root);
        let target = root + if s.four_levels { 0 } else { PAGE };
        let aw = if s.four_levels { 2 } else { 1 };
        if did != 0 {
            for seg_idx in 0..s.nsegments {
                let seg_id = s.segments[seg_idx].id;
                let seg_root = s.segments[seg_idx].root;
                for bus in 0..256u64 {
                    if s.segments[seg_idx].per_bus[bus as usize] == 0 {
                        continue;
                    }
                    let table = *word(phys, seg_root + bus * 16) & !0xFFF;
                    for devfn in 0..256u64 {
                        let ctx_pa = table + devfn * 16;
                        let entry = word(phys, ctx_pa);
                        if *entry & 1 != 0 && *entry & !0xFFF == target {
                            let sid = bus << 8 | devfn;
                            entry.write_volatile(0);
                            entry.add(1).write_volatile(0);
                            sync_table(phys, s, ctx_pa, 16);
                            invalidate_segment(phys, s, seg_idx, &[context_of(did, sid)]);
                            if let Some(rmrr) = rmrr_of(s, seg_id, sid as u16) {
                                entry.add(1).write_volatile(aw | (rmrr.did as u64) << 8);
                                entry.write_volatile(rmrr.slpt_root | 1);
                                sync_table(phys, s, ctx_pa, 16);
                                if s.caching {
                                    invalidate_segment(phys, s, seg_idx, &[context_of(0, sid), domain(rmrr.did as u64)]);
                                }
                            }
                            s.segments[seg_idx].per_bus[bus as usize] -= 1;
                            leave(phys, s, root, did);
                        }
                    }
                }
            }
            invalidate(phys, s, &[domain(did)]);
        }
        listen(s);
    }
    LOCK.unlock();
}

pub(super) fn report(now: u64, line: core::fmt::Arguments<'_>) {
    kernel_core::refusal::report(super::kernel(), now, line);
}

pub fn fault(phys: &Phys, now: u64) -> Refused {
    let mut out = Refused::default();
    if super::amd_vi::active() {
        super::amd_vi::fault(phys, now, &mut out);
        return out;
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    for u in &s.units[..s.n] {
        let seg_idx = u.seg_idx as usize;
        let seg_hi = (u.segment as u32) << 16;
        let drained = kernel_core::amd64::drain_faults_bounded(u.fault_count, |i| {
            let at = u.fault_regs + i * 16;
            let hi = r64(u.mmio, at + 8);
            if hi >> 63 == 0 {
                return false;
            }
            let lo = r64(u.mmio, at);
            let (address, sid, reason, read) = (lo & !0xFFF, hi & 0xFFFF, hi >> 32 & 0xFF, hi >> 62 & 1 != 0);
            w64(u.mmio, at + 8, 1 << 63);
            out.add(seg_hi | sid as u32);
            if reason >= 0x20 || !unsafe { quiet(phys, s, seg_idx, sid) } {
                w32(u.mmio, FECTL, 1 << 31);
            }
            let device = Bdf(sid as u16);
            if reason == 0x25 {
                report(now, format_args!("device {device} was refused an interrupt in the old format (IOMMU fault reason {reason:#x})"));
            } else if reason >= 0x20 {
                report(now, format_args!("device {device} was refused interrupt entry {} (IOMMU fault reason {reason:#x})", lo >> 48));
            } else {
                let what = if read { "read" } else { "write" };
                report(now, format_args!("device {device} was refused a {what} at {address:#x} (IOMMU fault reason {reason})"));
            }
            true
        });
        if !drained {
            w32(u.mmio, FECTL, 1 << 31);
        }
        let status = r32(u.mmio, FSTS);
        if status & 1 != 0 {
            report(now, format_args!("the IOMMU's fault records overflowed: refused accesses went unreported"));
        }
        w32(u.mmio, FSTS, status & !FSTS_QUEUE_ERRORS);
    }
    LOCK.unlock();
    out
}

unsafe fn quiet(phys: &Phys, s: &State, seg_idx: usize, sid: u64) -> bool {
    unsafe {
        let root_entry = *word(phys, s.segments[seg_idx].root + (sid >> 8) * 16);
        if root_entry & 1 == 0 {
            return false;
        }
        let ctx_pa = (root_entry & !0xFFF) + (sid & 0xFF) * 16;
        let entry = word(phys, ctx_pa);
        let lo = *entry;
        entry.write_volatile(lo | 2);
        sync_table(phys, s, ctx_pa, 16);
        if lo & 1 != 0 || s.caching {
            invalidate_segment(phys, s, seg_idx, &[context_of(*entry.add(1) >> 8 & 0xFFFF, sid)]);
        }
        true
    }
}

fn listen(s: &State) {
    for u in &s.units[..s.n] {
        if u.fault_irq {
            w32(u.mmio, FECTL, 0);
        }
    }
}

pub fn taken(phys: &Phys, root: Paddr) {
    if super::amd_vi::active() {
        super::amd_vi::taken(phys, root);
        return;
    }
    LOCK.lock();
    unsafe {
        let s = &*STATE.0.get();
        let target = root + if s.four_levels { 0 } else { PAGE };
        for seg_idx in 0..s.nsegments {
            let seg_root = s.segments[seg_idx].root;
            for bus in (0..256u64).filter(|b| s.segments[seg_idx].per_bus[*b as usize] != 0) {
                let table = *word(phys, seg_root + bus * 16) & !0xFFF;
                for devfn in 0..256u64 {
                    let ctx_pa = table + devfn * 16;
                    let entry = word(phys, ctx_pa);
                    if *entry & 3 == 3 && *entry & !0xFFF == target {
                        entry.write_volatile(*entry & !2);
                        sync_table(phys, s, ctx_pa, 16);
                        invalidate_segment(phys, s, seg_idx, &[context_of(*entry.add(1) >> 8 & 0xFFFF, bus << 8 | devfn)]);
                    }
                }
            }
        }
        listen(s);
    }
    LOCK.unlock();
}

pub fn space_of(phys: &Phys, id: u32) -> Paddr {
    if super::amd_vi::active() {
        return super::amd_vi::space_of(phys, id);
    }
    if top() == 0 {
        return 0;
    }
    let seg = (id >> 16) as u16;
    let sid = id & 0xFFFF;
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let skip = if s.four_levels { 0 } else { PAGE };
    let (bus, devfn) = (sid as u64 >> 8, sid as u64 & 0xFF);
    let root = s.segments[..s.nsegments].iter().find(|sg| sg.id == seg).map_or(0, |sg| unsafe {
        let root_entry = *word(phys, sg.root + bus * 16);
        if root_entry & 1 == 0 {
            0
        } else {
            let lo = *word(phys, (root_entry & !0xFFF) + devfn * 16);
            let slpt = if lo & 1 != 0 { lo & !0xFFF } else { 0 };
            if slpt != 0 && !is_rmrr_slpt(s, slpt) { slpt - skip } else { 0 }
        }
    });
    LOCK.unlock();
    root
}

pub fn unremap(phys: &Phys, line: usize) {
    if !remapping() || line >= IRT_ENTRIES {
        return;
    }
    if super::amd_vi::active() {
        return super::amd_vi::deliver_at(phys, line, DISCARD_VECTOR);
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    unsafe {
        let low = word(phys, at).read_volatile();
        if low & 1 != 0 {
            word(phys, at).write_volatile(low & !(0xFF << 16) & !(1 << 4) | DISCARD_VECTOR << 16);
        }
    }
    sync_table(phys, s, at, 16);
    invalidate_ir(phys, s, &[[4 | 1 << 4 | (line as u64) << 32, 0]]);
    LOCK.unlock();
}

pub fn hold(phys: &Phys, line: usize, held: bool) {
    if !remapping() || line >= IRT_ENTRIES {
        return;
    }
    let vector = if held { DISCARD_VECTOR } else { super::ioapic::FIRST_VECTOR + line as u64 };
    if super::amd_vi::active() {
        return super::amd_vi::deliver_at(phys, line, vector);
    }
    LOCK.lock();
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    let present = unsafe {
        let low = word(phys, at).read_volatile();
        if low & 1 != 0 {
            word(phys, at).write_volatile(low & !(0xFF << 16) | vector << 16);
        }
        low & 1 != 0
    };
    if present {
        sync_table(phys, s, at, 16);
        invalidate_ir(phys, s, &[[4 | 1 << 4 | (line as u64) << 32, 0]]);
    }
    LOCK.unlock();
}

pub const DISCARD_VECTOR: u64 = 0xF3;
static DISCARDED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn discarded() {
    DISCARDED.fetch_add(1, Ordering::Relaxed);
}

#[allow(dead_code)]
pub fn discarded_count() -> u64 {
    DISCARDED.load(Ordering::Relaxed)
}
