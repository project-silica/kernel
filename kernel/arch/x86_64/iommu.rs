//! Intel VT-d: what a device reaches by DMA (component C16).
//!
//! Every remapping unit the firmware describes (ACPI DMAR) translates from
//! boot on, through one root table the units of segment 0 share, so the
//! kernel need not know which unit a device sits behind. A device reaches
//! nothing until `DeviceAttach` points its context entry at the tables of
//! an address space made for devices, and nothing again once that address
//! space is gone. Units of other segments get an empty root table: their
//! devices reach nothing at all (attaching them is `Unsupported`).
//!
//! A device of segment 0 is attached only where a driven unit translates
//! it: a unit that covers every device no other unit names
//! (INCLUDE_PCI_ALL), or a device scope that names the device or the bridge
//! it is below (read from configuration space when it is attached). Any
//! other device reaches memory whatever it is attached to, so attaching it
//! is `Unsupported` too, and the device manager, which asks before it lets
//! a device master the bus, starts no driver that does DMA for it.
//!
//! Tables are in the legacy second-level format, which is the processor's
//! own radix with read and write bits, so `kernel-core` walks them with the
//! same code. A unit that translates 48 bits is given the address space's
//! root table; one that translates only 39 is given the table under the
//! root's entry 0, which `kernel-core` puts there when the address space is
//! made. Invalidations go through the queued interface and are waited for:
//! when `Unmap` returns, no unit holds the translation.
//!
//! The kernel's own memory for this is carved at boot: the root table, one
//! context table per bus that has an attached device (from a pool sized
//! by the MCFG's buses), and a queue page per unit.
//!
//! A refused access is recorded by the unit and raises its fault interrupt,
//! which says who was refused what and tells whoever attached the device;
//! the device is then held quiet until that report is taken (`fault`).
//!
//! Interrupts are remapped too, where every unit can (ECAP.IR, with
//! extended interrupt mode for x2APIC destinations): a device's message is
//! only an index into the kernel's table of [`IRT_ENTRIES`] entries, one per
//! interrupt line, and the unit delivers it only if the entry names that
//! device as its source ([`remap`]). Messages in the old format, which name
//! a processor and vector directly, are blocked. So a device can raise no
//! interrupt but the ones its driver bound, and none of another device's. The
//! I/O APICs' lines are entries as well, their source the I/O APIC the DMAR
//! table places. Units of other segments get a table of their own, empty.

use super::cpu::percpu;
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;
use kernel_core::boot::{BootInfo, RegionTable};
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use silica_abi::Error;

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 32;
/// Buses that can have an attached device when the firmware gives no MCFG
/// (legacy configuration access reaches 256). With one, the pool holds a
/// context table for every bus of segment 0 it names (`contexts`).
const CONTEXT_TABLES: u64 = 256;
/// Device address spaces that can have devices attached at one time.
const DOMAINS: usize = 256;
/// The vector the units' fault interrupts arrive at.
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
/// Entries of the interrupt remapping table: one per line, one page.
pub const IRT_ENTRIES: usize = 256;
/// The table's size as IRTA says it: 2^(S + 1) entries.
const IRT_SIZE: u64 = 7;
/// I/O APICs whose source identifier the DMAR gives.
const MAX_IOAPICS: usize = 8;
/// Maximum RMRR device-to-range bindings recorded at boot.
const MAX_RMRR_ENTRIES: usize = 32;
/// Maximum distinct PCI devices with boot-time RMRR identity-mapped tables.
const MAX_RMRR_DEVS: usize = 16;
/// Cap on boot-memory pages spent on RMRR identity second-level page tables (1 MiB).
const MAX_RMRR_PAGES: u64 = 256;
const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_QIE: u32 = 1 << 26;

#[derive(Clone, Copy)]
struct Unit {
    /// Physical address of the registers.
    base: u64,
    /// Virtual address of the mapped registers (direct physical map or `map_mmio`).
    mmio: u64,
    /// Register window size in bytes (from DRHD `Size`, default 4 KiB).
    size: u64,
    /// Its invalidation queue: 256 descriptors of 16 bytes.
    queue: u64,
    /// Offset of the fault recording registers, and how many there are.
    fault_regs: u64,
    fault_count: u64,
    /// The GCMD bits that stay set.
    gcmd: u32,
    /// Whether `mmio` came from the direct physical map (checked uncached).
    from_phys_map: bool,
    /// DRHD `INCLUDE_PCI_ALL` flag.
    include_all: bool,
    /// Whether this DRHD listed a Type 3 (I/O APIC) device scope.
    has_ioapic: bool,
    /// Page-walk coherency (`ECAP.C`). False requires explicit cache flushes.
    coherent: bool,
    /// Required write-buffer flushing (`CAP.RWBF`).
    rwbf: bool,
    /// Interrupt Remapping + Extended Interrupt Mode (`ECAP.IR && ECAP.EIM`).
    remap: bool,
    /// Whether this unit's fault interrupt could be targeted at the BSP.
    fault_irq: bool,
    /// Slice of `State::scopes` (`scope_start..scope_end`) owned by this DRHD.
    scope_start: usize,
    scope_end: usize,
    /// True if any PCI endpoint/sub-hierarchy scope on this DRHD could not be kept.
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
    scope_start: 0,
    scope_end: 0,
    scope_incomplete: false,
};

/// A PCI device whose firmware-declared DMAR RMRR ranges are identity-mapped
/// in a kernel-owned second-level page table (installed before `GCMD_TE` and
/// restored whenever a userspace driver detaches or releases its space).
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
    /// The root table of segment 0, and the pool of context tables after it.
    root: u64,
    pool: u64,
    pool_used: u64,
    /// Context tables in the pool: one per bus of segment 0 (the MCFG).
    contexts: u64,
    /// A word the units write when a queued wait completes.
    status: u64,
    /// Whether the units walk four levels (48 bits) or three (39).
    four_levels: bool,
    large: bool,
    /// A unit caches missing translations: tell it about new ones too.
    caching: bool,
    /// At least one driven unit has `ECAP.C == 0` (non-coherent walks).
    any_noncoherent: bool,
    /// At least one driven unit has `CAP.RWBF == 1` (requires `GCMD.WBF`).
    any_rwbf: bool,
    top: u64,
    /// Domain identifiers in use, one bit each (identifier 0 is never used).
    domains: [u64; DOMAINS / 64],
    domain_limit: usize,
    /// Userspace devices attached per bus (RMRR-only contexts are not counted).
    per_bus: [u16; 256],
    /// Devices with boot-time RMRR identity-mapped SLPTs.
    rmrr_devs: [RmrrDev; MAX_RMRR_DEVS],
    nrmrr_devs: usize,
    /// The interrupt remapping table (0: interrupts are not remapped), and
    /// whether its destinations are 32-bit x2APIC identifiers.
    irt: u64,
    eime: bool,
    /// Each I/O APIC's identifier and source identifier, from the DMAR.
    ioapics: [(u8, u16); MAX_IOAPICS],
    ioapic_count: usize,
    /// Which devices of segment 0 the driven units translate
    /// (`kernel_core::x86::covered`): all of them (a unit with
    /// INCLUDE_PCI_ALL), else those their device scopes name.
    all_covered: bool,
    scopes: [kernel_core::x86::Scope; kernel_core::x86::MAX_SCOPES],
    nscopes: usize,
    /// Segment 0's mapped configuration windows: `(va_first_bus, first, last)`.
    ecam: [(u64, u8, u8); kernel_core::x86::MAX_WINDOWS],
    windows: usize,
}

struct Racy(UnsafeCell<State>);
// SAFETY: filled by the boot processor before any other runs; afterwards
// only touched holding `LOCK`.
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [UNIT_EMPTY; MAX_UNITS],
    n: 0,
    root: 0,
    pool: 0,
    pool_used: 0,
    contexts: 0,
    status: 0,
    four_levels: true,
    large: true,
    caching: false,
    any_noncoherent: false,
    any_rwbf: false,
    top: 0,
    domains: [1, 0, 0, 0],
    domain_limit: DOMAINS,
    per_bus: [0; 256],
    rmrr_devs: [RMRR_DEV_EMPTY; MAX_RMRR_DEVS],
    nrmrr_devs: 0,
    irt: 0,
    eime: false,
    ioapics: [(0, 0); MAX_IOAPICS],
    ioapic_count: 0,
    all_covered: false,
    scopes: [kernel_core::x86::Scope { sub: false, start_bus: 0, path: [(0, 0); kernel_core::x86::MAX_PATH], len: 0 };
        kernel_core::x86::MAX_SCOPES],
    nscopes: 0,
    ecam: [(0, 0, 0); kernel_core::x86::MAX_WINDOWS],
    windows: 0,
}));
static LOCK: Lock = Lock::new();
/// `top` again, readable without the lock: 0 until the units translate.
static TOP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LARGE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Interrupts are remapped: readable without the lock.
static REMAPPING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Non-coherent / RWBF fast-path flags for `Hal::io_clean`.
static NONCOHERENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static RWBF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn r32(mmio: u64, reg: u64) -> u32 {
    // SAFETY: a register of a remapping unit mapped uncached at `mmio`
    // (direct physical map or `map_mmio`, checked in `init`).
    unsafe { ((mmio + reg) as *const u32).read_volatile() }
}
fn w32(mmio: u64, reg: u64, v: u32) {
    // SAFETY: as for `r32`.
    unsafe { ((mmio + reg) as *mut u32).write_volatile(v) }
}
fn r64(mmio: u64, reg: u64) -> u64 {
    // SAFETY: as for `r32`.
    unsafe { ((mmio + reg) as *const u64).read_volatile() }
}
fn w64(mmio: u64, reg: u64, v: u64) {
    // SAFETY: as for `r32`.
    unsafe { ((mmio + reg) as *mut u64).write_volatile(v) }
}

/// One 64-bit word of a table the kernel carved for the units.
fn word(phys: &Phys, at: u64) -> *mut u64 {
    phys.ptr(at).cast::<u64>()
}

/// FSTS: the invalidation queue stopped at a descriptor it could not take
/// (IQE), a completion error (ICE), a device-TLB invalidation timed out
/// (ITE). Left set by `fault` for the wait that is held up by them.
const FSTS_QUEUE_ERRORS: u32 = 1 << 4 | 1 << 5 | 1 << 6;
/// The longest a unit may take to do what it is told: it takes
/// microseconds; this is a thousand times that and more.
const ANSWER_NS: u64 = 10_000_000;

/// Spin until `done`, which a working unit `u` makes true within
/// microseconds. A unit that reports a queue error, or does not answer
/// within `ANSWER_NS`, has failed: the kernel can no longer say what the
/// devices behind it reach, so the machine stops, saying which unit and
/// why (never a wait of minutes, every processor that needs the IOMMU
/// stuck behind its lock).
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

/// Give unit `u` a one-shot command, or change a bit that stays, and wait
/// until its status shows it.
fn command(u: &Unit, bit: u32, what: &str) {
    w32(u.mmio, GCMD, u.gcmd | bit);
    wait(u, what, || r32(u.mmio, GSTS) & bit != 0);
}

/// Drain internal write buffers on unit `u` when `CAP.RWBF` is set.
fn flush_wbf(u: &Unit) {
    if u.rwbf {
        w32(u.mmio, GCMD, u.gcmd | GCMD_WBF);
        wait(u, "flushing write buffers", || r32(u.mmio, GSTS) & GCMD_WBF == 0);
    }
}

/// Make modified remapping structures at `[pa, pa + len)` visible to all
/// driven VT-d units (cache-line flush when any unit has `ECAP.C == 0`,
/// plus `GCMD.WBF` when any unit has `CAP.RWBF == 1`).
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

/// `Hal::io_clean`: flush modified second-level page-table entries to memory
/// when any VT-d unit is non-coherent (`ECAP.C == 0`) or requires write-buffer
/// flushing (`CAP.RWBF == 1`). Fast no-op on coherent hardware.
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
        // SAFETY: under `LOCK`.
        let s = unsafe { &*STATE.0.get() };
        for u in &s.units[..s.n] {
            flush_wbf(u);
        }
        LOCK.unlock();
    }
}

/// Queue descriptors on a single unit `u` and wait for completion.
fn invalidate_unit(phys: &Phys, u: &Unit, status: u64, descriptors: &[[u64; 2]]) {
    // SAFETY: the status word is the kernel's, written by the units
    // only when a wait descriptor completes.
    unsafe { word(phys, status).write_volatile(0) };
    if !u.coherent {
        super::flush_cache_phys(phys, status, 8);
    }
    let mut tail = r64(u.mmio, IQT) >> 4 & 255;
    let wait_desc = [5 | 1 << 5 | 1u64 << 32, status];
    for d in descriptors.iter().chain(core::iter::once(&wait_desc)) {
        let desc_pa = u.queue + tail * 16;
        // SAFETY: descriptor `tail` of the unit's queue page; the unit
        // reads it only after the tail register moves past it.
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
    // SAFETY: as above.
    wait(u, "a queued invalidation", || unsafe { word(phys, status).read_volatile() as u32 } == 1);
}

/// Queue DMA invalidation descriptors on every driven unit.
fn invalidate(phys: &Phys, s: &State, descriptors: &[[u64; 2]]) {
    for u in &s.units[..s.n] {
        invalidate_unit(phys, u, s.status, descriptors);
    }
}

/// Queue Interrupt Entry Cache (IEC) invalidation descriptors ONLY on units
/// that support Interrupt Remapping (`u.remap`), so a graphics-only DRHD with
/// `ECAP.IR == 0` never receives a Type 4 descriptor and raises `FSTS.IQE`.
fn invalidate_ir(phys: &Phys, s: &State, descriptors: &[[u64; 2]]) {
    for u in &s.units[..s.n] {
        if u.remap {
            invalidate_unit(phys, u, s.status, descriptors);
        }
    }
}

/// Forget what is cached of the context entry of `sid`.
fn context_of(did: u64, sid: u64) -> [u64; 2] {
    [1 | 3 << 4 | did << 16 | sid << 32, 0]
}
/// Forget every cached translation of domain `did`.
fn domain(did: u64) -> [u64; 2] {
    [2 | 2 << 4 | 1 << 6 | 1 << 7 | did << 16, 0]
}

/// The two words kept per address space in the half of its header page the
/// architecture owns: its domain identifier (0: none) and how many devices
/// are attached to it.
fn header(phys: &Phys, root: Paddr) -> *mut u64 {
    word(phys, root - PAGE + 2048)
}

/// Abort boot-time IOMMU confinement cleanly before any unit has `GCMD_TE`
/// enabled (`TOP` and `REMAPPING` remain 0/false).
fn abort_confinement(s: &mut State) {
    s.n = 0;
    s.nrmrr_devs = 0;
    s.domains = [1, 0, 0, 0];
    s.pool_used = 0;
    s.all_covered = false;
    s.nscopes = 0;
}

/// Withhold every firmware-declared ACPI DMAR Type 1 RMRR range from `table`
/// before any early-boot `table.carve()` (framebuffer MMIO page tables, page-0
/// split table, AP stacks) runs. Even if `iommu=off` or IOMMU confinement
/// aborts later, firmware-managed devices may still DMA into RMRR RAM.
pub fn reserve_rmrrs(bi: &BootInfo, phys: &Phys, table: &mut RegionTable) {
    let Some(dmar) = super::acpi_table(bi, phys, b"DMAR") else { return };
    for rmrr in silica_formats::acpi::dmar_rmrr_all(dmar) {
        let lo = rmrr.base & !(PAGE - 1);
        let hi = (rmrr.limit | (PAGE - 1)).saturating_add(1);
        if !table.reserve(lo, hi) {
            panic!("iommu: region table capacity exhausted while withholding DMAR RMRR [{lo:#x}..{hi:#x})");
        }
    }
}

/// Find the units and make every one translate, with nothing attached except
/// firmware-declared RMRR identity mappings: from here on no device reaches
/// memory outside its RMRR until its driver says what.
/// Boot processor, once, before the root task gets the rest of memory.
pub fn init(bi: &BootInfo, phys: &Phys, table: &mut RegionTable, reserved: &mut [(u64, u64)]) {
    let Some(dmar) = super::acpi_table(bi, phys, b"DMAR") else { return };
    // SAFETY: boot processor, alone.
    let s = unsafe { &mut *STATE.0.get() };
    let mut o = 48usize;
    // Secondary-segment DRHDs: `(base, mmio, size, from_phys_map)`.
    let mut other_segments = [(0u64, 0u64, PAGE, false); MAX_UNITS];
    let mut others = 0usize;
    // Raw Type 3 (I/O APIC) scopes collected during DRHD parsing; resolved
    // once MCFG windows are mapped so multi-hop bridge paths work.
    let mut raw_ioapics = [silica_formats::acpi::DmarDeviceScope {
        kind: 0,
        enum_id: 0,
        start_bus: 0,
        path: [(0, 0); silica_formats::acpi::DMAR_SCOPE_MAX_PATH],
        path_len: 0,
    }; MAX_IOAPICS];
    let mut raw_ioapic_count = 0usize;
    // A unit of segment 0 that cannot be driven: its devices would reach
    // memory whatever their drivers attach them to.
    let mut undriven = None;
    while o + 4 <= dmar.len() {
        let field = |at: usize, n: usize| dmar.get(o + at..o + at + n).map(|b| b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64));
        let (Some(ty), Some(len)) = (field(0, 2), field(2, 2)) else { break };
        if len < 4 || o + len as usize > dmar.len() {
            break;
        }
        if let (0, Some(segment), Some(base)) = (ty, field(6, 2), field(8, 8)) {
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
            if segment == 0 {
                if let Some((mmio, from_phys_map)) = mapped
                    && s.n < MAX_UNITS
                {
                    let include_all = field(4, 1).unwrap_or(0) as u8 & kernel_core::x86::INCLUDE_PCI_ALL != 0;
                    if include_all {
                        s.all_covered = true;
                    }
                    let u_idx = s.n;
                    let scope_start = s.nscopes;
                    s.units[u_idx] =
                        Unit { base, mmio, size: drhd_size, from_phys_map, include_all, scope_start, scope_end: scope_start, ..UNIT_EMPTY };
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
                                if s.nscopes < kernel_core::x86::MAX_SCOPES && (1..=kernel_core::x86::MAX_PATH).contains(&elems) {
                                    let mut scope = kernel_core::x86::Scope {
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
                                        kernel_core::x86::MAX_PATH,
                                        kernel_core::x86::MAX_SCOPES
                                    );
                                }
                            }
                            3 => {
                                s.units[u_idx].has_ioapic = true;
                                if sc.path_len > 0 && raw_ioapic_count < MAX_IOAPICS {
                                    raw_ioapics[raw_ioapic_count] = sc;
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
    // Confinement is promised for every device or for none: with a unit of
    // segment 0 left undriven, or none at all, the machine says it cannot
    // confine DMA (`dma_top` 0, every attach `Unsupported`) rather than
    // attach devices that reach memory anyway.
    if let Some(base) = undriven {
        klog!(
            super::kernel(),
            "kernel: the IOMMU at {base:#x} cannot be driven (out of reach, or more than {MAX_UNITS} units): no device is confined"
        );
        s.n = 0;
        return;
    }
    if s.n == 0 {
        if others != 0 {
            klog!(super::kernel(), "kernel: no IOMMU covers segment 0: no device is confined");
        }
        return;
    }
    // What every unit of segment 0 can do.
    let (mut widths, mut mgaw) = (0b110u64, 64u64);
    let mut ir_info = [(false, false, false); MAX_UNITS];
    for (idx, u) in s.units[..s.n].iter_mut().enumerate() {
        if u.from_phys_map {
            super::check_uncached(phys, u.base, "an IOMMU");
        }
        let (cap, ecap) = (r64(u.mmio, CAP), r64(u.mmio, ECAP));
        widths &= cap >> 8 & 0x1F;
        mgaw = mgaw.min((cap >> 16 & 0x3F) + 1);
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
    if widths == 0 {
        // Too old a unit (no queued invalidation, or neither 39 nor 48
        // bits): the machine runs as one without an IOMMU, and says so.
        klog!(super::kernel(), "kernel: this machine's IOMMU is of a kind Silica does not drive; devices are not confined");
        s.n = 0;
        return;
    }
    s.four_levels = widths & 0b100 != 0;
    let top = 1u64 << mgaw.min(if s.four_levels { 48 } else { 39 });
    let global_remap = kernel_core::x86::ir_policy_enabled(&ir_info[..s.n]);
    // A context table for every bus segment 0 has (the MCFG), not a fixed
    // number: a server with devices past bus 64 had them refused.
    s.contexts =
        super::acpi_table(bi, phys, b"MCFG").and_then(|t| silica_formats::acpi::mcfg_buses(t, 0)).unwrap_or(CONTEXT_TABLES).clamp(1, 256);
    // Where segment 0's bridges are read (a scope's path crosses them, and a
    // sub-hierarchy is the buses below one): the MCFG's windows, mapped via
    // the direct physical map or `map_mmio` when placed above top-of-RAM.
    match super::acpi_table(bi, phys, b"MCFG") {
        None => klog!(super::kernel(), "kernel: no MCFG: no device below a bridge an IOMMU names is confined"),
        Some(t) => {
            for w in silica_formats::acpi::mcfg_windows(t, 0) {
                let va_first = if kernel_core::x86::ecam_window_fits(w, bi.phys_map_len) {
                    Some(phys.ptr(w.0 + ((w.1 as u64) << 20)) as u64)
                } else if w.1 <= w.2 && w.0.is_multiple_of(1 << 20) {
                    let pa_first = w.0.checked_add((w.1 as u64) << 20);
                    let wlen = ((w.2 as u64 - w.1 as u64) + 1) << 20;
                    pa_first.and_then(|pa| super::map_mmio(phys, table, bi.phys_map_len, pa, wlen, false))
                } else {
                    None
                };
                if let Some(va) = va_first {
                    if s.windows == kernel_core::x86::MAX_WINDOWS {
                        klog!(
                            super::kernel(),
                            "kernel: segment 0 has more than {} MCFG windows; devices below the bridges of the rest are not confined",
                            s.windows
                        );
                    } else {
                        s.ecam[s.windows] = (va, w.1, w.2);
                        s.windows += 1;
                    }
                } else {
                    klog!(
                        super::kernel(),
                        "kernel: the MCFG window at {:#x} (buses {:#x} to {:#x}) could not be mapped; devices below its bridges are not confined",
                        w.0,
                        w.1,
                        w.2
                    );
                }
            }
        }
    }
    // Resolve Type 3 (I/O APIC) scopes now that MCFG windows are mapped so
    // multi-hop bridge paths resolve accurately.
    for sc in &raw_ioapics[..raw_ioapic_count] {
        let st: &State = s;
        if let Some(sid) = kernel_core::x86::resolve_scope_sid(sc.start_bus, &sc.path[..sc.path_len as usize], |b, df| bridge(st, b, df)) {
            s.ioapics[s.ioapic_count] = (sc.enum_id, sid);
            s.ioapic_count += 1;
        }
    }
    if !s.all_covered && s.nscopes == 0 {
        klog!(super::kernel(), "kernel: the IOMMUs name no device and cover none of the rest: no device is confined");
    }
    // Reserve DRHD register windows (using each unit's DMAR `Size` field).
    for (base, sz) in s.units[..s.n].iter().map(|u| (u.base, u.size)).chain(other_segments[..others].iter().map(|&(b, _, sz, _)| (b, sz))) {
        let Some(slot) = reserved.iter_mut().find(|r| r.1 == 0) else {
            panic!("iommu: reserved table capacity ({}) exhausted while reserving DRHD registers at {base:#x}", reserved.len());
        };
        *slot = (base, base.saturating_add(sz));
    }
    // Discover DMAR Type 1 RMRRs for segment 0: ALWAYS reserve every range from
    // usable RAM and device memory (panicking if table capacity is exhausted)
    // before checking SLPT/entry budgets, so firmware RMRR physical memory is
    // never handed to userspace even if IOMMU confinement aborts below.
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
                if let Some(sid) =
                    kernel_core::x86::resolve_scope_sid(sc.start_bus, &sc.path[..sc.path_len as usize], |b, df| bridge(st, b, df))
                {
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
    // Validate RMRR entry/device/page budgets strictly (fail closed on any
    // overflow rather than enabling `GCMD_TE` with missing RMRR identity maps).
    let mut rmrr_sids = [0u16; MAX_RMRR_DEVS];
    let (nrmrr_sids, rmrr_pages) = match kernel_core::x86::plan_rmrr_pages(
        &rmrr_bindings[..nbindings],
        bindings_overflow,
        kernel_core::x86::RmrrBudget { max_entries: MAX_RMRR_ENTRIES, max_devs: MAX_RMRR_DEVS, max_pages: MAX_RMRR_PAGES },
        s.four_levels,
        s.large,
        &mut rmrr_sids,
    ) {
        Ok(plan) => plan,
        Err(kernel_core::x86::RmrrBudgetError::TooManyEntries) => {
            klog!(super::kernel(), "ERROR: iommu: DMAR RMRR bindings exceed {MAX_RMRR_ENTRIES}; aborting IOMMU confinement");
            abort_confinement(s);
            return;
        }
        Err(kernel_core::x86::RmrrBudgetError::TooManyDevices) => {
            klog!(super::kernel(), "ERROR: iommu: DMAR RMRR devices exceed {MAX_RMRR_DEVS}; aborting IOMMU confinement");
            abort_confinement(s);
            return;
        }
        Err(kernel_core::x86::RmrrBudgetError::PageBudgetExceeded { needed, limit }) => {
            klog!(
                super::kernel(),
                "ERROR: iommu: DMAR RMRR SLPT requirement ({needed} pages) exceeds budget ({limit}); aborting IOMMU confinement"
            );
            abort_confinement(s);
            return;
        }
    };
    // Validate secondary-segment units before carving tables or enabling any
    // unit: fail closed if any secondary-segment DRHD lacks QI/SAGAW/fault regs
    // so secondary segments are never left silently unconfined.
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
            scope_start: 0,
            scope_end: 0,
            scope_incomplete: false,
        };
    }
    let pages = 5 + s.contexts + (s.n + others) as u64 + rmrr_pages;
    let Some(mem) = table.carve(pages * PAGE, PAGE, 1 << 20, bi.phys_map_len) else {
        klog!(super::kernel(), "kernel: no memory for the IOMMU's tables; devices are not confined");
        abort_confinement(s);
        return;
    };
    phys.zero(mem, pages * PAGE);
    (s.root, s.status, s.pool) = (mem, mem + 2 * PAGE, mem + 5 * PAGE);
    let queues = s.pool + s.contexts * PAGE;
    let rmrr_pool = queues + (s.n + others) as u64 * PAGE;
    let mut rmrr_used = 0u64;
    // Install RMRR identity-mapped second-level page tables before enabling
    // `GCMD_TE`, so firmware-managed devices (USB xHCI, iGPU) never fault on
    // DMA to their declared RMRR ranges during boot/handoff. Any allocation
    // failure aborts IOMMU confinement cleanly without enabling `GCMD_TE`.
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
            if bsid == sid && !map_rmrr_range(phys, slpt_root, lo, hi, s.four_levels, s.large, &mut alloc_page) {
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
        // SAFETY: boot processor alone; `s.root` and `s.pool` are kernel-owned
        // zeroed tables just carved above.
        let installed = unsafe {
            let root_entry = word(phys, s.root + bus * 16);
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
        // SAFETY: as above; installs RMRR context entry before `GCMD_TE`.
        unsafe {
            let table_pa = *word(phys, s.root + bus * 16) & !0xFFF;
            let entry = word(phys, table_pa + devfn * 16);
            entry.add(1).write_volatile((if s.four_levels { 2 } else { 1 }) | (did as u64) << 8);
            entry.write_volatile(slpt_root | 1);
        }
        s.rmrr_devs[s.nrmrr_devs] = RmrrDev { sid, slpt_root, did: did as u16 };
        s.nrmrr_devs += 1;
        klog!(super::kernel(), "kernel: DMAR RMRR identity-mapped for {:02x}:{:02x}.{:x} (domain {did})", sid >> 8, sid >> 3 & 31, sid & 7);
    }
    // Flush all newly constructed VT-d tables (root, empty root, IRT, context
    // tables, queues, and RMRR SLPTs) to DRAM before enabling hardware walks
    // if any unit is non-coherent (`ECAP.C == 0`).
    if s.any_noncoherent || any_other_noncoherent {
        super::flush_cache_phys(phys, mem, (pages * PAGE) as usize);
    }
    // A unit of another segment remaps nothing: its devices' identifiers
    // could be those of segment 0's.
    let irt = global_remap.then_some(mem + 3 * PAGE);
    let empty_irt = Some(mem + 4 * PAGE);
    for (i, u) in other_units[..others].iter_mut().enumerate() {
        u.queue = queues + (s.n + i) as u64 * PAGE;
        start(phys, u, mem + PAGE, s.status, if u.remap { empty_irt } else { None });
    }
    let boot_apic = percpu().apic_id;
    for i in 0..s.n {
        let mut u = s.units[i];
        u.queue = queues + i as u64 * PAGE;
        let unit_irt = if global_remap && u.remap { irt } else { None };
        start(phys, &mut u, s.root, s.status, unit_irt);
        // Its fault interrupt, to the boot processor (using FEUADDR under EIME
        // when this unit has IR+EIM enabled and BSP's x2APIC ID >= 0xFF).
        let fmsi = kernel_core::x86::fault_msi(boot_apic, unit_irt.is_some(), FAULT_VECTOR as u8);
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
                        if let Some(sid) =
                            kernel_core::x86::resolve_scope_sid(sc.start_bus, &sc.path[..sc.len as usize], |b, df| bridge(st, b, df))
                        {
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

/// Identity-map page-aligned `[lo, hi)` read+write in a VT-d second-level page
/// table rooted at `root` (`four_levels`: PML4 root, else PDPT root). Uses
/// 2 MiB superpages where `large` is true and aligned.
fn map_rmrr_range(
    phys: &Phys,
    root: u64,
    lo: u64,
    hi: u64,
    four_levels: bool,
    large: bool,
    alloc_page: &mut impl FnMut() -> Option<u64>,
) -> bool {
    const HUGE: u64 = 2 << 20;
    const PTE_RW: u64 = 3; // R | W in VT-d second-level PTEs
    const PTE_PS: u64 = 1 << 7;
    let mut pa = lo;
    while pa < hi {
        let rem = hi - pa;
        let use_2m = large && rem >= HUGE && pa.is_multiple_of(HUGE);
        // SAFETY: `root` and every page returned by `alloc_page` live inside
        // kernel-owned zeroed boot memory mapped by `phys`.
        let step = unsafe {
            let mut tbl = root;
            if four_levels {
                let pml4e = word(phys, tbl + ((pa >> 39) & 511) * 8);
                if *pml4e & 1 == 0 {
                    let Some(p) = alloc_page() else { return false };
                    *pml4e = p | PTE_RW;
                }
                tbl = *pml4e & !0xFFF;
            }
            let pdpte = word(phys, tbl + ((pa >> 30) & 511) * 8);
            if *pdpte & 1 == 0 {
                let Some(p) = alloc_page() else { return false };
                *pdpte = p | PTE_RW;
            }
            tbl = *pdpte & !0xFFF;
            let pde = word(phys, tbl + ((pa >> 21) & 511) * 8);
            if *pde & 1 != 0 && *pde & PTE_PS != 0 {
                // Already covered by a 2 MiB identity leaf from an earlier RMRR.
                let next_2m = (pa & !(HUGE - 1)).saturating_add(HUGE);
                next_2m.min(hi) - pa
            } else if use_2m && *pde & 1 == 0 {
                *pde = pa | PTE_RW | PTE_PS;
                HUGE
            } else {
                if *pde & 1 == 0 {
                    let Some(p) = alloc_page() else { return false };
                    *pde = p | PTE_RW;
                }
                let pt = *pde & !0xFFF;
                let pte = word(phys, pt + ((pa >> 12) & 511) * 8);
                *pte = pa | PTE_RW;
                PAGE
            }
        };
        pa += step;
    }
    true
}

/// Point unit `u` at root table `root`, switch its queue on, drop whatever
/// the firmware left cached, and make it translate; with `irt`, remap
/// interrupts through that table and block the old format.
fn start(phys: &Phys, u: &mut Unit, root: u64, status: u64, irt: Option<u64>) {
    // Whatever the firmware left on: translation off first, so the root
    // table can change without a window of stale entries. Interrupt
    // remapping, if the firmware uses it and this kernel does not, stays.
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
        // Extended interrupt mode: destinations are x2APIC identifiers.
        w64(u.mmio, IRTA, table | 1 << 11 | IRT_SIZE);
        command(u, GCMD_SIRTP, "taking the interrupt remapping table");
        invalidate_unit(phys, u, status, &[[4, 0]]);
        // On, with the old format blocked (CFI stays clear).
        u.gcmd |= GCMD_IRE;
        command(u, GCMD_IRE, "switching interrupt remapping on");
    }
    flush_wbf(u);
    w64(u.mmio, RTADDR, root);
    command(u, GCMD_SRTP, "taking the root table");
    // Global invalidation of the context cache and the IOTLB.
    invalidate_unit(phys, u, status, &[[1 | 1 << 4, 0], [2 | 1 << 4 | 1 << 6 | 1 << 7, 0]]);
    u.gcmd |= GCMD_TE;
    command(u, GCMD_TE, "switching translation on");
}

/// One past the highest device address; 0 when DMA is not confined.
pub fn top() -> u64 {
    TOP.load(Ordering::Acquire)
}

/// Whether 2 MiB is mapped with one entry.
pub fn large() -> bool {
    LARGE.load(Ordering::Acquire)
}

/// Whether interrupts are remapped: a message line is then raised through
/// [`remap`], and an I/O APIC line too.
pub fn remapping() -> bool {
    REMAPPING.load(Ordering::Acquire)
}

/// Whether the VT-d unit covering PCI device `source`
/// (`seg << 16 | bus << 8 | dev << 3 | func`) has Interrupt Remapping enabled.
/// Returns `false` when machine-wide IR is off, for non-segment-0 devices, or
/// when `source` sits behind a scoped DRHD without `ECAP.IR && ECAP.EIM`.
pub fn unit_remaps(source: u64) -> bool {
    if !remapping() || source >> 16 != 0 {
        return false;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let mut caps = [kernel_core::x86::UnitIr::default(); MAX_UNITS];
    for (dst, u) in caps[..s.n].iter_mut().zip(&s.units[..s.n]) {
        *dst = kernel_core::x86::UnitIr { include_all: u.include_all, remap: u.remap, scope_start: u.scope_start, scope_end: u.scope_end };
    }
    let remaps = kernel_core::x86::unit_remaps(source, true, &caps[..s.n], &s.scopes[..s.nscopes], |bus, devfn| bridge(s, bus, devfn));
    LOCK.unlock();
    remaps
}

/// The source identifier of the I/O APIC with identifier `id`, as the
/// DMAR gives it.
pub fn ioapic_source(id: u8) -> Option<u16> {
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let found = s.ioapics[..s.ioapic_count].iter().find(|(i, _)| *i == id).map(|(_, sid)| *sid);
    LOCK.unlock();
    found
}

/// Make remapping entry `line` deliver `vector` to the processor with x2APIC
/// identifier `apic_id`, level- or edge-triggered, and only when the
/// device with source identifier `source` raises it (`None`: whoever does;
/// for an I/O APIC the DMAR does not place). Returns the entry's handle
/// for the message or the I/O APIC's entry, once no unit holds the old
/// entry; `None` when interrupts are not remapped.
pub fn remap(phys: &Phys, line: usize, apic_id: u32, vector: u8, level: bool, source: Option<u16>) -> Option<u16> {
    if !remapping() || line >= IRT_ENTRIES {
        return None;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    // Present, physical destination, fixed delivery; the source checked
    // in full (SVT 1, SQ 0).
    let low = 1 | (level as u64) << 4 | (vector as u64) << 16 | (apic_id as u64) << 32;
    let high = source.map_or(0, |sid| sid as u64 | 1 << 18);
    // SAFETY: entry `line` of the kernel's table. Not present while it
    // changes, so no unit reads half of the old and half of the new.
    unsafe {
        word(phys, at).write_volatile(0);
        word(phys, at + 8).write_volatile(high);
        word(phys, at).write_volatile(low);
    }
    sync_table(phys, s, at, 16);
    // The entry, by index, out of every IR-capable unit's cache.
    invalidate_ir(phys, s, &[[4 | 1 << 4 | (line as u64) << 32, 0]]);
    LOCK.unlock();
    Some(line as u16)
}

/// Make remapping entry `line`, present already, deliver to the processor
/// with x2APIC identifier `apic_id`, everything else about it unchanged:
/// how a line follows the thread that waits on it without its device (or
/// its I/O APIC entry, which names the remapping entry) being written.
/// `false` when interrupts are not remapped or the entry is not in use.
pub fn retarget(phys: &Phys, line: usize, apic_id: u32) -> bool {
    if !remapping() || line >= IRT_ENTRIES {
        return false;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    // SAFETY: entry `line` of the kernel's table. The destination is the
    // upper half of its first word, which one aligned store replaces whole:
    // a unit reads the old destination or the new, never a mixture.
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

/// `Hal::io_attach`.
pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    if top() == 0 || id >> 16 != 0 {
        return Err(Error::Unsupported);
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &mut *STATE.0.get() };
    // A device no driven unit translates reaches memory whatever it is
    // attached to: it is attached to nothing (`kernel_core::x86::covered`).
    let translated = {
        let st: &State = s;
        kernel_core::x86::covered(id as u32, st.all_covered, &st.scopes[..st.nscopes], |bus, devfn| bridge(st, bus, devfn))
    };
    let r = if translated { attach_locked(phys, s, id, root) } else { Err(Error::Unsupported) };
    LOCK.unlock();
    r
}

/// A bridge's secondary and subordinate bus numbers, read from segment 0's
/// mapped configuration space (`State::ecam`: `(va_first_bus, first, last)`):
/// `None` for a function that is not a bridge, absent, or on a bus outside
/// every window.
fn bridge(s: &State, bus: u8, devfn: u8) -> Option<(u8, u8)> {
    let at = s.ecam[..s.windows]
        .iter()
        .find(|&&(va, first, last)| va != 0 && (first..=last).contains(&bus))
        .map(|&(va, first, _)| va + (((bus - first) as u64) << 20 | (devfn as u64) << 12))?;
    // SAFETY: a dword of segment 0's configuration space, mapped uncached in
    // the direct physical map or via `map_mmio`; reading it has no effect.
    let read = |reg: u64| unsafe { ((at + reg) as *const u32).read_volatile() };
    if read(0) & 0xFFFF == 0xFFFF || (read(0x0C) >> 16) & 0x7F != 1 {
        return None;
    }
    let buses = read(0x18);
    Some(((buses >> 8) as u8, (buses >> 16) as u8))
}

fn rmrr_of(s: &State, sid: u16) -> Option<RmrrDev> {
    s.rmrr_devs[..s.nrmrr_devs].iter().copied().find(|r| r.sid == sid)
}

fn is_rmrr_slpt(s: &State, slpt: u64) -> bool {
    slpt != 0 && s.rmrr_devs[..s.nrmrr_devs].iter().any(|r| r.slpt_root == slpt)
}

fn attach_locked(phys: &Phys, s: &mut State, id: u64, root: Paddr) -> Result<Paddr, Error> {
    let (bus, devfn) = (id >> 8, id & 0xFF);
    // The table a context entry points at for an address space, and back.
    let skip = if s.four_levels { 0 } else { PAGE };
    let aw = if s.four_levels { 2 } else { 1 };
    // SAFETY: the root table, the context tables and the header words are
    // kernel memory nobody else writes; the units read them, and are told to
    // forget what they read where it changes.
    unsafe {
        let root_pa = s.root + bus * 16;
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
                invalidate(phys, s, &[[1 | 1 << 4, 0]]);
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
        // What can fail comes before anything changes.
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
            invalidate(phys, s, &[context_of(old_did, id), domain(old_did)]);
            if !was_rmrr {
                leave(phys, s, old, old_did);
                s.per_bus[bus as usize] -= 1;
            }
        }
        if root != 0 {
            // Note: while attached to a userspace driver's device address space,
            // the driver owns the device and its mappings; the device's RMRR
            // table stays preserved in `s.rmrr_devs` and is restored on detach
            // or address-space release.
            entry.add(1).write_volatile(aw | did << 8);
            entry.write_volatile((root + skip) | 1);
            sync_table(phys, s, ctx_pa, 16);
            if s.caching {
                invalidate(phys, s, &[context_of(0, id), domain(did)]);
            }
            *header(phys, root).add(1) += 1;
            s.per_bus[bus as usize] += 1;
        } else if let Some(rmrr) = rmrr_of(s, id as u16) {
            // Restore the device's firmware RMRR identity-mapped SLPT so
            // firmware-managed DMA stays confined solely to its RMRR ranges.
            entry.add(1).write_volatile(aw | (rmrr.did as u64) << 8);
            entry.write_volatile(rmrr.slpt_root | 1);
            sync_table(phys, s, ctx_pa, 16);
            if s.caching {
                invalidate(phys, s, &[context_of(0, id), domain(rmrr.did as u64)]);
            }
        }
        listen(s);
        Ok(old)
    }
}

/// One device fewer is attached to `root`; with the last, its domain
/// identifier is free for another address space.
///
/// # Safety
/// As for the table accesses of `attach_locked`.
unsafe fn leave(phys: &Phys, s: &mut State, root: Paddr, did: u64) {
    // SAFETY: the caller's.
    unsafe {
        let h = header(phys, root);
        *h.add(1) -= 1;
        if *h.add(1) == 0 {
            *h = 0;
            s.domains[did as usize / 64] &= !(1 << (did % 64));
        }
    }
}

/// `Hal::io_flush`: mappings were removed from `root`.
pub fn flush(phys: &Phys, root: Paddr) {
    LOCK.lock();
    // SAFETY: under `LOCK`; the header word is the kernel's.
    let (s, did) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if did != 0 {
        invalidate(phys, s, &[domain(did)]);
    }
    LOCK.unlock();
}

/// `Hal::io_mapped`: a unit that caches missing translations is told.
pub fn mapped(phys: &Phys, root: Paddr) {
    // SAFETY: `caching` is set at boot and only read afterwards.
    if unsafe { (*STATE.0.get()).caching } {
        flush(phys, root);
    }
}

/// `Hal::io_release`: every device attached to `root` reaches nothing (or its
/// firmware RMRR identity mapping, if it has one).
pub fn release(phys: &Phys, root: Paddr) {
    LOCK.lock();
    // SAFETY: under `LOCK`; table accesses as in `attach_locked`.
    unsafe {
        let s = &mut *STATE.0.get();
        let did = *header(phys, root);
        let target = root + if s.four_levels { 0 } else { PAGE };
        let aw = if s.four_levels { 2 } else { 1 };
        for bus in 0..256u64 {
            if s.per_bus[bus as usize] == 0 || did == 0 {
                continue;
            }
            let table = *word(phys, s.root + bus * 16) & !0xFFF;
            for devfn in 0..256u64 {
                let ctx_pa = table + devfn * 16;
                let entry = word(phys, ctx_pa);
                if *entry & 1 != 0 && *entry & !0xFFF == target {
                    let sid = bus << 8 | devfn;
                    entry.write_volatile(0);
                    entry.add(1).write_volatile(0);
                    sync_table(phys, s, ctx_pa, 16);
                    invalidate(phys, s, &[context_of(did, sid)]);
                    if let Some(rmrr) = rmrr_of(s, sid as u16) {
                        entry.add(1).write_volatile(aw | (rmrr.did as u64) << 8);
                        entry.write_volatile(rmrr.slpt_root | 1);
                        sync_table(phys, s, ctx_pa, 16);
                        if s.caching {
                            invalidate(phys, s, &[context_of(0, sid), domain(rmrr.did as u64)]);
                        }
                    }
                    s.per_bus[bus as usize] -= 1;
                    leave(phys, s, root, did);
                }
            }
        }
        if did != 0 {
            invalidate(phys, s, &[domain(did)]);
        }
        listen(s);
    }
    LOCK.unlock();
}

/// The devices a fault interrupt found refused, by source identifier (at
/// most eight distinct a pass; more are counted in the log's line only).
pub struct Refused {
    pub sids: [u16; 8],
    pub n: usize,
}

/// The console's ration of lines about refused accesses (the kernel log's
/// rate: a serial port takes so many a second, whoever causes them).
static FAULT_RATE: kernel_core::log::Rate = kernel_core::log::Rate::new();

/// A unit's fault interrupt: say which device was refused what, and return
/// the devices, whose attachers are told (`deliver`). Runs with or without
/// the processor's lock; it touches only the units' registers and tables.
///
/// What is reported is then held quiet until someone takes the report,
/// which the kernel is told of ([`taken`]), never for a time: a device
/// refused a memory access has its fault processing disabled in its own
/// context entry (it is still refused, and nobody else's reports stop);
/// what a unit cannot hold per device (a refused interrupt message, a
/// device on a bus with no context table) masks that unit's fault
/// interrupt. Before, ten lines in a second held every unit's fault
/// interrupt off for the rest of it, by the timer.
pub fn fault(phys: &Phys, now: u64) -> Refused {
    let mut out = Refused { sids: [0; 8], n: 0 };
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    for u in &s.units[..s.n] {
        // Bounded drain (at most `MAX_FAULT_PASSES` passes = `2 * u.fault_count`
        // records per IRQ): if a storming or unattached device keeps raising
        // faults across all passes, mask `FECTL` and return immediately so the
        // CPU can never livelock in IRQ context.
        let drained = kernel_core::x86::drain_faults_bounded(u.fault_count, |i| {
            let at = u.fault_regs + i * 16;
            let hi = r64(u.mmio, at + 8);
            if hi >> 63 == 0 {
                return false;
            }
            let lo = r64(u.mmio, at);
            let (address, sid, reason, read) = (lo & !0xFFF, hi & 0xFFFF, hi >> 32 & 0xFF, hi >> 62 & 1 != 0);
            w64(u.mmio, at + 8, 1 << 63);
            if !out.sids[..out.n].contains(&(sid as u16)) && out.n < out.sids.len() {
                out.sids[out.n] = sid as u16;
                out.n += 1;
            }
            // SAFETY: under `LOCK`; table accesses as in `attach_locked`.
            if reason >= 0x20 || !unsafe { quiet(phys, s, sid) } {
                w32(u.mmio, FECTL, 1 << 31);
            }
            if let Some(missed) = FAULT_RATE.allow(now) {
                let (b, d, f) = (sid >> 8, sid >> 3 & 31, sid & 7);
                let k = super::kernel();
                if missed != 0 {
                    klog!(k, "kernel: {missed} refused device accesses were not reported (more than ten a second)");
                }
                if reason == 0x25 {
                    klog!(
                        k,
                        "kernel: device {b:02x}:{d:02x}.{f} was refused an interrupt in the old format (IOMMU fault reason {reason:#x})"
                    );
                } else if reason >= 0x20 {
                    // An interrupt request: the entry it named is in the
                    // top bits of the record (VT-d 7.2.2).
                    klog!(
                        k,
                        "kernel: device {b:02x}:{d:02x}.{f} was refused interrupt entry {} (IOMMU fault reason {reason:#x})",
                        lo >> 48
                    );
                } else {
                    let what = if read { "read" } else { "write" };
                    klog!(k, "kernel: device {b:02x}:{d:02x}.{f} was refused a {what} at {address:#x} (IOMMU fault reason {reason})");
                }
            }
            true
        });
        if !drained {
            w32(u.mmio, FECTL, 1 << 31);
        }
        // Overflow and pending bits are cleared by writing them back. A
        // unit whose records were all full dropped the faults after them
        // (QEMU's has one record): said, so a missing line is explained.
        let status = r32(u.mmio, FSTS);
        if status & 1 != 0 && FAULT_RATE.allow(now).is_some() {
            klog!(super::kernel(), "kernel: the IOMMU's fault records overflowed: refused accesses went unreported");
        }
        // Only the fault records' overflow is cleared here: a queue error
        // is left for the wait it holds up, which says what failed.
        w32(u.mmio, FSTS, status & !FSTS_QUEUE_ERRORS);
    }
    LOCK.unlock();
    out
}

/// Disable fault processing for device `sid`, in its context entry (the
/// bit counts whether or not the entry is present, and goes with the entry
/// when the device is attached anew or detached): the unit still refuses
/// the device and records nothing. `false` when the device's bus has no
/// context table to say it in.
///
/// # Safety
/// As for the table accesses of `attach_locked`.
unsafe fn quiet(phys: &Phys, s: &State, sid: u64) -> bool {
    // SAFETY: the caller's.
    unsafe {
        let root_entry = *word(phys, s.root + (sid >> 8) * 16);
        if root_entry & 1 == 0 {
            return false;
        }
        let ctx_pa = (root_entry & !0xFFF) + (sid & 0xFF) * 16;
        let entry = word(phys, ctx_pa);
        let lo = *entry;
        entry.write_volatile(lo | 2);
        sync_table(phys, s, ctx_pa, 16);
        if lo & 1 != 0 || s.caching {
            invalidate(phys, s, &[context_of(*entry.add(1) >> 8 & 0xFFFF, sid)]);
        }
        true
    }
}

/// The units' fault interrupts are taken again: something changed that
/// makes their reports news (a report was taken, a device was attached or
/// its space went). One masked meanwhile interrupts at once if it holds a
/// record.
fn listen(s: &State) {
    for u in &s.units[..s.n] {
        if u.fault_irq {
            w32(u.mmio, FECTL, 0);
        }
    }
}

/// `Hal::io_taken`: the holder of `root` has read its count of refusals;
/// its devices' next refusals are reported again.
pub fn taken(phys: &Phys, root: Paddr) {
    LOCK.lock();
    // SAFETY: under `LOCK`; table accesses as in `attach_locked`.
    unsafe {
        let s = &*STATE.0.get();
        let target = root + if s.four_levels { 0 } else { PAGE };
        for bus in (0..256u64).filter(|b| s.per_bus[*b as usize] != 0) {
            let table = *word(phys, s.root + bus * 16) & !0xFFF;
            for devfn in 0..256u64 {
                let ctx_pa = table + devfn * 16;
                let entry = word(phys, ctx_pa);
                if *entry & 3 == 3 && *entry & !0xFFF == target {
                    entry.write_volatile(*entry & !2);
                    sync_table(phys, s, ctx_pa, 16);
                    invalidate(phys, s, &[context_of(*entry.add(1) >> 8 & 0xFFFF, bus << 8 | devfn)]);
                }
            }
        }
        listen(s);
    }
    LOCK.unlock();
}

/// The device address space device `sid` is attached to now, by the root
/// `Hal::io_attach` named it with (0: none, including RMRR-only contexts).
pub fn space_of(phys: &Phys, sid: u16) -> Paddr {
    if top() == 0 {
        return 0;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let skip = if s.four_levels { 0 } else { PAGE };
    let (bus, devfn) = (sid as u64 >> 8, sid as u64 & 0xFF);
    // SAFETY: the root and context tables are the kernel's (see `attach_locked`).
    let root = unsafe {
        let root_entry = *word(phys, s.root + bus * 16);
        if root_entry & 1 == 0 {
            0
        } else {
            let lo = *word(phys, (root_entry & !0xFFF) + devfn * 16);
            let slpt = if lo & 1 != 0 { lo & !0xFFF } else { 0 };
            if slpt != 0 && !is_rmrr_slpt(s, slpt) { slpt - skip } else { 0 }
        }
    };
    LOCK.unlock();
    root
}

/// Remapping entry `line` delivers nothing from now on (its line was
/// unbound): a device that writes its message is refused, and the entry
/// is out of every unit's cache when this returns.
pub fn unremap(phys: &Phys, line: usize) {
    if !remapping() || line >= IRT_ENTRIES {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    // The entry stays present, its source check and destination kept, and
    // delivers to the discard vector: the line is gone, but its device may
    // still have the vector unmasked (its driver was ended, and nothing has
    // reached the device yet). A message through a not-present entry is a
    // fault the unit records for every message, and QEMU's VT-d model,
    // updating KVM's route for a vector still in use, aborted on it (about
    // one `recovery` run in five).
    // SAFETY: entry `line` of the kernel's table; one aligned store changes
    // the vector, so a unit reads the old entry or the parked one.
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

/// Hold the message line `line` off (its entry delivers to the discard
/// vector) or let it interrupt again at its own vector: how a line that fires
/// again before its waiter took its news stops costing a processor. One
/// aligned store changes the vector; the entry stays present.
pub fn hold(phys: &Phys, line: usize, held: bool) {
    if !remapping() || line >= IRT_ENTRIES {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let at = s.irt + line as u64 * 16;
    let vector = if held { DISCARD_VECTOR } else { super::ioapic::FIRST_VECTOR + line as u64 };
    // SAFETY: entry `line` of the kernel's table; only its vector changes.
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

/// The vector a released line's remapping entry delivers to ([`unremap`]):
/// counted and acknowledged, never anyone's line.
pub const DISCARD_VECTOR: u64 = 0xF3;
static DISCARDED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A device raised a line that was released: counted.
pub fn discarded() {
    DISCARDED.fetch_add(1, Ordering::Relaxed);
}

/// How many messages released lines have delivered since boot.
#[allow(dead_code)]
pub fn discarded_count() -> u64 {
    DISCARDED.load(Ordering::Relaxed)
}
