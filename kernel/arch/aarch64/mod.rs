//! aarch64 architecture glue (component B05).
//!
//! The loader enters `_start` at EL1 with the MMU on (the kernel half in
//! TTBR1, all RAM at `PHYS_MAP_BASE`, see `boot-uefi/src/arch/aarch64.rs`).
//! The kernel takes its boot stack and vectors (`cpu.rs`), maps the console
//! UART the ACPI SPCR table names and the GICv3 the MADT describes into its
//! device window (`gic.rs`), sets up the EL1 virtual timer and starts the
//! root task. User address spaces are TTBR0's; the kernel's mappings are
//! TTBR1's and never change. PSCI starts the other processors. Every address-space switch
//! currently flushes the local TLB.

mod cpu;
mod gic;
#[cfg(feature = "harness")]
mod harness;
mod its;
mod smmuv3;
mod smp;

use core::arch::{asm, global_asm};
use core::cell::Cell;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use cpu::{PerCpu, percpu};
use kernel_core::Kernel;
use kernel_core::boot::{BOOT_MAGIC, BOOT_VERSION, BootInfo, Cmdline, PHYS_MAP_BASE, Region, RegionKind, RegionTable};
use kernel_core::hal::Hal;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::root::RootSpec;
use silica_abi::{Fault, Rights};

const BLOCK: u64 = 2 << 20;
const STACK_SIZE: usize = 64 << 10;
pub(super) const MAX_GICR_REGIONS: usize = 8;
/// Byte offset inside a 4 KiB Thread object for per-thread `FEAT_PAuth` keys
/// (64 bytes, immediately after the 512-byte NEON save area).
const PAUTH_KEY_OFFSET: u64 = kernel_core::thread::FPU_OFFSET as u64 + 512;

static PAUTH_ENABLED: AtomicBool = AtomicBool::new(false);
static PAUTH_SEED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static PAUTH_COUNTER: AtomicU64 = AtomicU64::new(1);
static BTI_ENABLED: AtomicBool = AtomicBool::new(false);

/// Smallest data/unified cache line size in bytes, from `CTR_EL0.DminLine`.
pub(super) fn dcache_line_size() -> u64 {
    let ctr: u64;
    // SAFETY: reading the cache type register has no side effect.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) }
    4u64 << ((ctr >> 16) & 0xF)
}

/// Clean `[va, va + len)` to the Point of Coherency (`dc cvac` + `dsb sy`).
pub(super) fn clean_poc(va: u64, len: u64) {
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let mut a = va & !(line - 1);
    let end = va.saturating_add(len);
    while a < end {
        // SAFETY: cleaning cache lines of kernel-owned memory to PoC.
        unsafe { asm!("dc cvac, {}", in(reg) a, options(nostack, preserves_flags)) }
        a = a.saturating_add(line);
    }
    // SAFETY: full-system data synchronization barrier.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}

/// Clean and invalidate `[va, va + len)` to the Point of Coherency
/// (`dc civac` + `dsb sy`), for non-coherent device/ITS tables.
pub(super) fn clean_inv_poc(va: u64, len: u64) {
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let mut a = va & !(line - 1);
    let end = va.saturating_add(len);
    while a < end {
        // SAFETY: cleaning and invalidating cache lines of kernel-owned memory to PoC.
        unsafe { asm!("dc civac, {}", in(reg) a, options(nostack, preserves_flags)) }
        a = a.saturating_add(line);
    }
    // SAFETY: full-system data synchronization barrier.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}

/// The boot processor's stack.
#[repr(C, align(4096))]
struct Stack(UnsafeCell<[u8; STACK_SIZE]>);
// SAFETY: used only as the boot processor's stack, through the stack pointer.
unsafe impl Sync for Stack {}
// SAFETY: the linker puts only this page-aligned stack in the segment.
#[unsafe(link_section = ".boot_stack")]
static BOOT_STACK: Stack = Stack(UnsafeCell::new([0; STACK_SIZE]));

global_asm!(
    r#"
.section .text.boot, "ax"
.global _start
_start:
    msr daifset, #0xf
    adrp x9, {stack}
    add x9, x9, :lo12:{stack}
    add x9, x9, #{size}
    mov sp, x9
    adrp x9, vectors
    add x9, x9, :lo12:vectors
    msr vbar_el1, x9
    isb
    mov x29, #0
    mov x30, #0
    bl {kmain}
    b .

"#,
    stack = sym BOOT_STACK,
    size = const STACK_SIZE,
    kmain = sym kmain,
);

// ---- console ---------------------------------------------------------------

/// The console UART's virtual address (0: none known).
static UART: AtomicU64 = AtomicU64::new(0);
/// The console's lock, its bytes not yet sent (16 KiB), and when it must be
/// fed again (`u64::MAX`: nothing waits): as on amd64 (`serial.rs`), the
/// UART is given what its FIFO takes and never waited for; every processor
/// arms its timer no later than `CONSOLE_DUE`.
static CONSOLE_LOCK: kernel_core::lock::Lock = kernel_core::lock::Lock::new();
static CONSOLE: kernel_core::log::TxRing<16384> = kernel_core::log::TxRing::new();
static CONSOLE_DUE: AtomicU64 = AtomicU64::new(u64::MAX);

/// The PL011's transmit FIFO (32 bytes at 115,200 baud: 2.8 ms) takes at
/// least half its depth again within this long.
const CONSOLE_DRAIN_NS: u64 = 1_400_000;

/// Give the UART what it takes now (while its transmit FIFO is not full)
/// and say when to look again. Holding `CONSOLE_LOCK`.
fn console_feed(now: u64) {
    let uart = UART.load(Ordering::Relaxed);
    // SAFETY: `uart` is a PL011-compatible UART mapped as device memory in
    // the device window: flag register at 0x18 (bit 5: transmit FIFO
    // full), data register at 0.
    while CONSOLE.pending() && unsafe { core::ptr::read_volatile((uart + 0x18) as *const u32) } & 0x20 == 0 {
        if let Some(b) = CONSOLE.take() {
            // SAFETY: as above.
            unsafe { core::ptr::write_volatile(uart as *mut u32, b as u32) }
        }
    }
    CONSOLE_DUE.store(if CONSOLE.pending() { now.saturating_add(CONSOLE_DRAIN_NS) } else { u64::MAX }, Ordering::Relaxed);
}

/// Feed the console if it is due at `now` (a timer interrupt, the idle path).
fn console_drain(now: u64) {
    if CONSOLE_DUE.load(Ordering::Relaxed) > now || UART.load(Ordering::Relaxed) == 0 {
        return;
    }
    CONSOLE_LOCK.lock();
    console_feed(now);
    CONSOLE_LOCK.unlock();
}

/// The panic and boot path: what the console still holds, then `s`,
/// waiting for the UART (a bounded number of times per byte). Takes no
/// lock: the processor may hold it already.
fn write_bytes(s: &[u8]) {
    let uart = UART.load(Ordering::Relaxed);
    if uart == 0 {
        return;
    }
    for b in core::iter::from_fn(|| CONSOLE.take()).chain(s.iter().copied()) {
        let mut spins = 0;
        // SAFETY: `uart` is a PL011-compatible UART mapped as device memory
        // in the device window: flag register at 0x18 (bit 5: transmit FIFO
        // full), data register at 0.
        unsafe {
            while core::ptr::read_volatile((uart + 0x18) as *const u32) & 0x20 != 0 && spins < 100_000 {
                spins += 1;
            }
            core::ptr::write_volatile(uart as *mut u32, b as u32);
        }
    }
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_bytes(s.as_bytes());
        record(s.as_bytes());
        Ok(())
    }
}

/// The crash record's region (`kernel_core::crash`, physical; 0: none), and
/// this kernel's part in writing it. As on amd64.
static CRASH: AtomicU64 = AtomicU64::new(0);
static RECORD: kernel_core::crash::Recorder = kernel_core::crash::Recorder::new();

/// The crash record's region, mapped, when there is one.
fn crash_region() -> Option<&'static mut [u8]> {
    let at = CRASH.load(Ordering::Relaxed);
    // SAFETY: the region the loader kept for the record, `REGION_BYTES`
    // long, in the physical map; nothing else maps or uses it, and only the
    // boot processor (at boot) or the first processor to panic touches it.
    (at != 0)
        .then(|| unsafe { core::slice::from_raw_parts_mut((PHYS_MAP_BASE + at) as *mut u8, kernel_core::crash::REGION_BYTES as usize) })
}

/// A panic begins its record: the console's last lines first.
fn record_panic() {
    RECORD.begin(crash_region(), |last| CONSOLE.recent(last));
}

/// What the panic says goes into its record as well.
fn record(bytes: &[u8]) {
    RECORD.say(crash_region, bytes);
}

/// The end of a panic: its record sealed, then the machine reset (PSCI, as
/// the power capability's reset). Where the firmware has no PSCI the kernel
/// stops with the record kept.
fn after_panic() -> ! {
    RECORD.seal(crash_region());
    if let Some(region) = crash_region() {
        clean_poc(region.as_ptr() as u64, region.len() as u64);
    }
    // A test image told that a harness listens stops for it to read.
    #[cfg(feature = "harness")]
    if harness::listens() {
        die();
    }
    let _ = write!(Out, "kernel: resetting the machine\r\n");
    smp::system_reset();
    die()
}

/// At boot: the last boot's crash record, if one survived, said on the
/// console whole, kept for the root task (returned), and cleared.
fn last_panic(at: u64) -> &'static [u8] {
    struct Kept(core::cell::UnsafeCell<[u8; silica_abi::root::LAST_PANIC]>);
    // SAFETY: written once by the boot processor before any other starts.
    unsafe impl Sync for Kept {}
    static KEPT: Kept = Kept(core::cell::UnsafeCell::new([0; silica_abi::root::LAST_PANIC]));
    CRASH.store(at, Ordering::Relaxed);
    let Some(region) = crash_region() else {
        let _ = write!(Out, "kernel: no memory kept for a crash record: a panic halts this machine\r\n");
        return &[];
    };
    // SAFETY: written once, by the boot processor, before the root task
    // reads the copy the kernel makes of it.
    let kept = unsafe { &mut *KEPT.0.get() };
    let out = RECORD.start(region, kept, |was, text| {
        let _ = write!(Out, "kernel: the last boot (boot {was}) ended in a panic; its record:\r\n");
        write_bytes(text);
        let _ = write!(Out, "\r\nkernel: end of the last boot's record\r\n");
    });
    clean_poc(region.as_ptr() as u64, region.len() as u64);
    out
}

/// A panic is under way: a processor taking a kick stops for good.
static PANICKING: AtomicBool = AtomicBool::new(false);
/// Processors that stopped for the panic.
static STOPPED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Stop every other processor (the kick SGI, which they take while a panic
/// is under way as a stop) before touching the console or crash record, so
/// live CPUs do not race on `CONSOLE` or mutate kernel state behind the panic.
/// Returns `Some((stopped, total))` when there were other online processors.
/// GICv3 without pseudo-NMIs has no interrupt that reaches a processor with
/// interrupts masked: one spinning in the kernel with them off does not stop,
/// and the count says so.
fn stop_others() -> Option<(usize, usize)> {
    if PANICKING.swap(true, Ordering::AcqRel) {
        return None;
    }
    let tpidr: u64;
    // SAFETY: reading this processor's data pointer (0 before `install`).
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) tpidr, options(nomem, nostack, preserves_flags)) }
    if tpidr == 0 {
        return None;
    }
    let me = percpu().index;
    let mut others = 0;
    for i in 0..kernel_core::smp::MAX_CPUS {
        let Some(c) = cpu::percpu_of(i) else { break };
        if i != me && c.online.load(Ordering::Acquire) {
            gic::kick(c.mpidr.load(Ordering::Relaxed));
            others += 1;
        }
    }
    if others == 0 {
        return None;
    }
    // A bounded wait: each answers within microseconds if it can at all.
    for _ in 0..50_000_000u64 {
        if STOPPED.load(Ordering::Acquire) == others {
            break;
        }
        core::hint::spin_loop();
    }
    Some((STOPPED.load(Ordering::Acquire), others))
}

/// Stop this processor for good (a test image first tells a listening
/// harness that the kernel failed).
fn die() -> ! {
    #[cfg(feature = "harness")]
    harness::exit(kernel_core::ExitStatus::Failure);
    loop {
        // SAFETY: masking interrupts and waiting change nothing else.
        unsafe { asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) }
    }
}

// ---- the device window -------------------------------------------------------
//
// Device registers are mapped Device-nGnRE in 2 MiB blocks at DEVICE_BASE,
// through two tables in the kernel image, so the window exists before the
// kernel owns any memory. Normal memory is never mapped over devices.

const DEVICE_BASE: u64 = 0xFFFF_FF00_0000_0000;
const ATTR_DEVICE: u64 = 1 << 2;
/// MAIR_EL1 index 2 (`0x44`, Normal Non-Cacheable): write-combining framebuffers.
const ATTR_WC: u64 = 2 << 2;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDR: u64 = 0x0000_FFFF_FFFF_F000;

#[repr(C, align(4096))]
struct Table(UnsafeCell<[u64; 512]>);
// SAFETY: changed only by the boot processor during boot.
unsafe impl Sync for Table {}
static DEVICE_L1: Table = Table(UnsafeCell::new([0; 512]));
static DEVICE_L2: Table = Table(UnsafeCell::new([0; 512]));
static DEVICE_USED: AtomicU64 = AtomicU64::new(0);

/// Where the kernel image is in physical memory: (virtual start, physical start).
static IMAGE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn image_phys(v: u64) -> u64 {
    v - IMAGE[0].load(Ordering::Relaxed) + IMAGE[1].load(Ordering::Relaxed)
}

/// Ensure the device-window L1/L2 tables are linked into TTBR1's root.
///
/// # Safety
/// Boot processor only, during boot.
unsafe fn ensure_device_tables() {
    // SAFETY: guaranteed by caller; TTBR1's root is the loader's table,
    // mapped through the physical map.
    unsafe {
        let l1 = &mut *DEVICE_L1.0.get();
        if l1[0] == 0 {
            let root: u64;
            asm!("mrs {}, ttbr1_el1", out(reg) root, options(nomem, nostack, preserves_flags));
            l1[0] = image_phys(DEVICE_L2.0.get() as u64) | 0b11;
            let root = (PHYS_MAP_BASE + (root & ADDR)) as *mut u64;
            *root.add((DEVICE_BASE >> 39 & 511) as usize) = image_phys(DEVICE_L1.0.get() as u64) | 0b11;
        }
    }
}

/// Map `[phys, phys + len)` of device registers into a fresh contiguous range
/// of virtual slots and return the virtual address of `phys`. Boot processor,
/// boot only.
fn map_device_range(phys: u64, len: u64) -> Option<u64> {
    let first = phys & !(BLOCK - 1);
    let end = phys.checked_add(len.max(1))?;
    let blocks = end.div_ceil(BLOCK) - first / BLOCK;
    if blocks == 0 || blocks > 512 {
        return None;
    }
    let used = DEVICE_USED.load(Ordering::Relaxed);
    if used.checked_add(blocks)? > 512 {
        return None;
    }
    let base_slot = used as usize;
    DEVICE_USED.store(used + blocks, Ordering::Relaxed);
    // SAFETY: the tables are the boot processor's alone during boot, and
    // `base_slot + blocks <= 512`.
    unsafe {
        ensure_device_tables();
        let l2 = &mut *DEVICE_L2.0.get();
        for b in 0..blocks as usize {
            l2[base_slot + b] = (first + b as u64 * BLOCK) | 0b01 | ATTR_DEVICE | AF | PXN | UXN;
        }
        asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
    Some(DEVICE_BASE + base_slot as u64 * BLOCK + (phys - first))
}

/// Map the device registers at physical `phys` (with the rest of their
/// 2 MiB block) and return their virtual address. Boot processor, boot only.
fn map_device(phys: u64) -> Option<u64> {
    map_device_range(phys, 1)
}

/// The loader's table of memory regions (address, entries), recorded first
/// thing at boot: what the physical map covers, for reading firmware tables.
static BOOT_REGIONS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Whether `[p, p + len)` lies in memory the physical map covers: every page
/// of it in a region the loader mapped (anything but device and reserved
/// ranges, which are holes in the map; reading one would fault).
fn mapped(p: u64, len: u64) -> bool {
    let (at, n) = (BOOT_REGIONS[0].load(Ordering::Relaxed), BOOT_REGIONS[1].load(Ordering::Relaxed));
    if at == 0 {
        return false;
    }
    // SAFETY: the loader's region table, in loader memory the physical map
    // covers, read-only for the kernel's life.
    let regions = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + at) as *const Region, n as usize) };
    let Some(end) = p.checked_add(len) else { return false };
    let mut page = p & !0xFFF;
    while page < end {
        let held = regions.iter().any(|r| {
            r.kind != RegionKind::Firmware as u32
                && r.kind != RegionKind::Withheld as u32
                && r.base <= page
                && page < r.base.saturating_add(r.len)
        });
        if !held {
            return false;
        }
        page += 0x1000;
    }
    true
}

/// Read physical memory for the shared ACPI walker: false where the map
/// does not reach.
fn phys_read(p: u64, buf: &mut [u8]) -> bool {
    if !mapped(p, buf.len() as u64) {
        return false;
    }
    // SAFETY: just checked to lie in mapped memory; firmware tables are
    // memory nothing writes.
    unsafe { core::ptr::copy_nonoverlapping((PHYS_MAP_BASE + p) as *const u8, buf.as_mut_ptr(), buf.len()) };
    true
}

/// The ACPI table with signature `sig`, whole: found by the shared walker
/// (`kernel_core::acpi::find_table`, the one the tests check), and only
/// where it lies in mapped memory. `None` otherwise.
fn acpi_table(rsdp: u64, sig: &[u8; 4]) -> Option<&'static [u8]> {
    let (t, len) = kernel_core::acpi::find_table(&mut phys_read, rsdp, sig)?;
    // SAFETY: as in `phys_read`, the whole of it checked.
    mapped(t, len as u64).then(|| unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + t) as *const u8, len as usize) })
}

/// Little-endian fields of a table, `None` past its end.
fn t32(t: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(t.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn t64(t: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(t.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// The entries of a MADT (`table`), as (type, bytes): ends at the first
/// malformed one.
fn madt_entries(t: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = 44usize;
    core::iter::from_fn(move || {
        let (kind, n) = (*t.get(at)?, *t.get(at + 1)? as usize);
        if n < 2 {
            return None;
        }
        let e = t.get(at..at.checked_add(n)?)?;
        at += n;
        Some((kind, e))
    })
}

/// The base of the UART the ACPI SPCR table names, if it is a PL011 or an
/// SBSA generic UART in memory space.
fn spcr_uart(rsdp: u64) -> Option<u64> {
    let t = acpi_table(rsdp, b"SPCR")?;
    let (kind, space, base) = (*t.get(36)?, *t.get(40)?, t64(t, 44)?);
    (t.len() >= 80 && matches!(kind, 0x03 | 0x0E) && space == 0 && base != 0).then_some(base)
}

/// What the MADT says about the GIC: the distributor, up to `MAX_GICR_REGIONS`
/// redistributor regions (or per-processor redistributors from GICC entries
/// when no redistributor region exists), and the first ITS.
struct Madt {
    gicd: u64,
    gicr: [(u64, u64); MAX_GICR_REGIONS],
    gicr_count: usize,
    /// The first ITS's registers (0: none).
    its: u64,
}

fn madt(rsdp: u64) -> Option<Madt> {
    let t = acpi_table(rsdp, b"APIC")?;
    let mut m = Madt { gicd: 0, gicr: [(0, 0); MAX_GICR_REGIONS], gicr_count: 0, its: 0 };
    let mut gicc_gicr = [(0u64, 0u64); MAX_GICR_REGIONS];
    let mut gicc_count = 0usize;
    let me = gic::my_affinity();
    for (kind, e) in madt_entries(t) {
        match kind {
            0x0C if e.len() >= 24 => m.gicd = t64(e, 8)?,
            0x0F if e.len() >= 20 && m.its == 0 => m.its = t64(e, 8)?,
            0x0E if e.len() >= 16 => {
                let (base, len) = (t64(e, 4)?, t32(e, 12)? as u64);
                if base != 0 && len != 0 && m.gicr_count < MAX_GICR_REGIONS {
                    m.gicr[m.gicr_count] = (base, len);
                    m.gicr_count += 1;
                }
            }
            // Per-CPU redistributor addresses from GICC entries, used only
            // when the MADT lists no Type 0x0E redistributor regions.
            0x0B if e.len() >= 76 => {
                let r = t64(e, 60)?;
                if r != 0 {
                    let is_me = gic::affinity(t64(e, 68)?) == me;
                    if is_me {
                        if gicc_count == 0 {
                            gicc_gicr[0] = (r, 0x2_0000);
                            gicc_count = 1;
                        } else if !gicc_gicr[..gicc_count].iter().any(|&(b, _)| b == r) {
                            let idx = gicc_count.min(MAX_GICR_REGIONS - 1);
                            gicc_gicr[idx] = gicc_gicr[0];
                            gicc_gicr[0] = (r, 0x2_0000);
                            gicc_count = (gicc_count + 1).min(MAX_GICR_REGIONS);
                        }
                    } else if gicc_count < MAX_GICR_REGIONS && !gicc_gicr[..gicc_count].iter().any(|&(b, _)| b == r) {
                        gicc_gicr[gicc_count] = (r, 0x2_0000);
                        gicc_count += 1;
                    }
                }
            }
            _ => {}
        }
    }
    if m.gicr_count == 0 && gicc_count > 0 {
        m.gicr[..gicc_count].copy_from_slice(&gicc_gicr[..gicc_count]);
        m.gicr_count = gicc_count;
    }
    (m.gicd != 0 && m.gicr_count > 0).then_some(m)
}

// ---- faults and panics -------------------------------------------------------

/// Check the installed translation on the processor that will use the stack.
fn verify_stack(top: u64) {
    let base = top - STACK_SIZE as u64;
    let (guard, first): (u64, u64);
    // SAFETY: translation probes only update PAR_EL1. Interrupts are masked.
    unsafe {
        asm!("at s1e1r, {below}", "isb", "mrs {guard}, par_el1",
             "at s1e1w, {base}", "isb", "mrs {first}, par_el1",
             below = in(reg) base - 1, base = in(reg) base,
             guard = out(reg) guard, first = out(reg) first, options(nostack));
    }
    // PAR.F and FST[5:2]: a translation fault, at any table level.
    assert!(guard & 0x79 == 9 && first & 1 == 0, "invalid kernel stack mappings at {base:#x}: guard {guard:#x}, stack {first:#x}");
}

/// Walk frame records only on the stack this processor is actually using.
/// The boot stack is available even before per-processor state is installed.
fn backtrace(first: u64, mut fp: u64) {
    let slide = SLIDE.load(Ordering::Relaxed);
    let _ = write!(Out, "#0 {:#018x}\r\n", first.wrapping_sub(slide));
    let sp: u64;
    // SAFETY: reading our current stack pointer.
    unsafe { asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    let boot_top = BOOT_STACK.0.get() as u64 + STACK_SIZE as u64;
    let tops = core::iter::once(boot_top)
        .chain((1..kernel_core::smp::MAX_CPUS).filter_map(cpu::percpu_of).map(|p| p.kstack_top.load(Ordering::Relaxed)));
    let Some(hi) = tops.into_iter().find(|&top| (top - STACK_SIZE as u64..top).contains(&sp)) else { return };
    for n in 1..32 {
        if !(fp.is_multiple_of(16) && fp >= sp && fp <= hi - 16) {
            break;
        }
        // SAFETY: `fp` was just checked to lie inside this processor's kernel stack.
        let (next, ret) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
        if ret == 0 {
            break;
        }
        let _ = write!(Out, "#{} {:#018x}\r\n", n, ret.wrapping_sub(slide));
        if next <= fp {
            break;
        }
        fp = next;
    }
}

static SLIDE: AtomicU64 = AtomicU64::new(0);

/// The kernel panicked: say why, show where, stop.
pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let stopped = stop_others();
    record_panic();
    let _ = write!(Out, "\r\nPANIC: {}\r\n", info.message());
    if let Some(l) = info.location() {
        let _ = write!(Out, "  at {}:{}\r\n", l.file(), l.line());
    }
    let _ = write!(Out, "  kernel slide {:#x}; backtrace (link addresses):\r\n", SLIDE.load(Ordering::Relaxed));
    let (pc, fp): (u64, u64);
    // SAFETY: reads the program counter and the frame pointer.
    unsafe { asm!("adr {}, .", "mov {}, x29", out(reg) pc, out(reg) fp, options(nomem, nostack)) }
    backtrace(pc, fp);
    if let Some((got, total)) = stopped {
        let _ = write!(Out, "kernel: {got} of {total} other processors stopped\r\n");
    }
    after_panic()
}

/// An exception taken in the kernel (the only kind there is so far).
extern "C" fn kernel_fault(esr: u64, elr: u64, far: u64, entry: u64, fp: u64) -> ! {
    let stopped = stop_others();
    record_panic();
    let _ = write!(
        Out,
        "\r\nPANIC: kernel exception through vector {} (syndrome {:#x}: class {:#x}) at {:#x}, address {:#x}\r\n  kernel slide {:#x}; backtrace (link addresses):\r\n",
        entry,
        esr,
        esr >> 26 & 0x3F,
        elr.wrapping_sub(SLIDE.load(Ordering::Relaxed)),
        far,
        SLIDE.load(Ordering::Relaxed)
    );
    backtrace(elr, fp);
    if let Some((got, total)) = stopped {
        let _ = write!(Out, "kernel: {got} of {total} other processors stopped\r\n");
    }
    after_panic()
}

// ---- the kernel's view of the machine ---------------------------------------

/// What the aarch64 layer knows about the machine. Set by the boot
/// processor before any other starts, then only read.
pub struct Arm {
    /// Counter value at monotonic time 0.
    count0: Cell<u64>,
    /// Nanoseconds per tick and ticks per nanosecond, 32.32 fixed point.
    ns_per_tick: Cell<u64>,
    ticks_per_ns: Cell<u64>,
    /// An empty first-level table: TTBR0 when no user address space is loaded.
    empty_root: Cell<u64>,
    /// The largest ASID: 255 or 65535 (the loader enables 16-bit ASIDs
    /// where the processor has them).
    asid_max: Cell<u64>,
}

struct Global(Kernel<Arm>);
// SAFETY: every processor enters the kernel through `Kernel::enter`, and
// kernel-core's lock protocol decides what each may touch. The `Arm` fields
// are written by the boot processor before any other starts.
unsafe impl Sync for Global {}

static KERNEL: Global = Global(Kernel::new(
    Arm { count0: Cell::new(0), ns_per_tick: Cell::new(0), ticks_per_ns: Cell::new(0), empty_root: Cell::new(0), asid_max: Cell::new(255) },
    // SAFETY: the loader maps all RAM at PHYS_MAP_BASE and the kernel only
    // uses addresses from the boot regions through it.
    unsafe { Phys::direct_map() },
));

/// The kernel.
pub fn kernel() -> &'static Kernel<Arm> {
    &KERNEL.0
}

pub(super) fn counter_frequency() -> u64 {
    let f: u64;
    // SAFETY: reading the counter frequency.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack, preserves_flags)) }
    f
}

impl Arm {
    /// The monotonic time of counter value `count`.
    #[inline(always)]
    fn ns_at(&self, count: u64) -> u64 {
        let ticks = count.wrapping_sub(self.count0.get());
        ((ticks as u128 * self.ns_per_tick.get() as u128) >> 32) as u64
    }

    /// The counter value of monotonic time `deadline`.
    fn count_at(&self, deadline: u64) -> u64 {
        let ticks = (deadline as u128 * self.ticks_per_ns.get() as u128) >> 32;
        (self.count0.get() as u128 + ticks).min(u64::MAX as u128 - 1) as u64
    }

    /// The table TTBR0 holds when no user address space is loaded.
    pub fn empty_root(&self) -> u64 {
        self.empty_root.get()
    }

    /// The TTBR0 value that loads `root`. With ASIDs a switch keeps the
    /// translations cached for each address space: it has an ASID per
    /// processor for that processor's current generation, kept in its
    /// header page (words owned by this module from offset 2048, as on
    /// amd64). A processor hands out its ASIDs in order; when they run out
    /// it starts a new generation, so every address space takes a fresh one
    /// there. An ASID is dropped from this processor's TLB as it is handed
    /// out, so whatever an earlier holder left cached is gone first. ASID 0
    /// is the empty root's.
    fn ttbr0_for(&self, phys: &Phys, root: Paddr) -> u64 {
        if root == self.empty_root.get() {
            return root;
        }
        let me = percpu();
        let generation = me.asid_gen.get();
        // SAFETY: `root` is the root table of a live AddressSpace object,
        // whose header page precedes it; kernel-core uses only its first
        // bytes, and the second half holds one word per processor.
        let slot = unsafe { &mut *phys.ptr(root - 4096 + 2048 + me.index as u64 * 8).cast::<u64>() };
        if *slot >> 16 == generation {
            return root | (*slot & 0xFFFF) << 48;
        }
        let id = me.asid_next.get();
        if id >= self.asid_max.get() {
            me.asid_next.set(1);
            me.asid_gen.set(generation + 1);
        } else {
            me.asid_next.set(id + 1);
        }
        *slot = generation << 16 | id;
        // SAFETY: TLB maintenance only drops cached translations.
        unsafe { asm!("tlbi aside1, {}", "dsb nsh", in(reg) id << 48, options(nostack, preserves_flags)) }
        root | id << 48
    }
}

/// This processor's translation control register.
fn tcr() -> u64 {
    let v: u64;
    // SAFETY: reading a system register.
    unsafe { asm!("mrs {}, tcr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

pub(super) fn counter() -> u64 {
    let v: u64;
    // SAFETY: reading the virtual count; ISB keeps it in program order.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

fn ttbr0() -> u64 {
    let v: u64;
    // SAFETY: reading the translation table base.
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v & ADDR
}

/// The ASID TTBR0 holds now.
fn current_asid() -> u64 {
    let v: u64;
    // SAFETY: reading the translation table base.
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v >> 48
}

/// Load a TTBR0 value (a root and its ASID). Translations cached for other
/// ASIDs stay: user mappings are not global, so each is tagged with its
/// address space's ASID (`Arm::ttbr0_for`).
fn load_ttbr0(value: u64) {
    // SAFETY: TTBR0 holds only user mappings; the kernel runs from TTBR1,
    // which this does not touch.
    unsafe { asm!("msr ttbr0_el1, {}", "isb", in(reg) value, options(nostack, preserves_flags)) }
}

/// Load `root` (with ASID 0) and drop every cached translation on this
/// processor: once at start-up, when the loader's may still be cached.
fn reset_ttbr0(root: u64) {
    // SAFETY: as `load_ttbr0`; TLB maintenance only drops cached translations.
    unsafe { asm!("msr ttbr0_el1, {}", "isb", "tlbi vmalle1", "dsb nsh", "isb", in(reg) root, options(nostack, preserves_flags)) }
}

// Leaf attributes of user mappings.
const PAGE_L3: u64 = 0b11;
const BLOCK_L2: u64 = 0b01;
const AP_EL0: u64 = 1 << 6;
const AP_RO: u64 = 1 << 7;
const SH_INNER: u64 = 3 << 8;
const NG: u64 = 1 << 11;
/// Software-available PTE bits (55..56) recording the underlying Frame
/// capability's maximum rights for `Syscall::Protect` (ignored by hardware).
const PTE_SW_MAX_W: u64 = 1 << 55;
const PTE_SW_MAX_X: u64 = 1 << 56;

impl Hal for Arm {
    const IP: usize = cpu::REG_PC;
    const SP: usize = cpu::REG_SP;
    const FP: usize = 29;
    const FLAGS: usize = cpu::REG_SPSR;
    const SYS: usize = 8;
    const BY_SYSCALL: usize = cpu::REG_BY_SVC;
    const ARG: [usize; 6] = [0, 1, 2, 3, 4, 5];
    /// EL0, interrupts unmasked.
    const FLAGS_INIT: u64 = 0;
    const SYSCALL_LEN: u64 = 4;
    const USER_TOP: u64 = 0x0000_7FFF_FFFF_F000;
    /// The kernel runs on TTBR1; TTBR0 holds only the program's half.
    const KERNEL_IN_ROOT: bool = false;
    const BROADCAST_TLB: bool = true;
    const ARCH_ID: u32 = silica_abi::ARCH_AARCH64;
    const TLS_REG: usize = cpu::REG_TLS;

    fn sanitize_flags(flags: u64) -> u64 {
        // Keep user NZCV condition flags only; EL0t mode and DAIF remain 0.
        flags & 0xF000_0000
    }

    fn fpu_size(&self) -> usize {
        512
    }

    #[cold]
    #[inline(never)]
    fn flush_thread_state(&self, phys: &Phys, thread: Paddr) {
        let me = percpu();
        let area = phys.ptr(thread + kernel_core::thread::FPU_OFFSET as u64);
        let regs = kernel().regs(thread);
        if me.fpu_active.get() {
            // SAFETY: `thread` is the live loaded 4 KiB Thread object on this CPU.
            unsafe {
                cpu::silica_simd_save(area);
                regs[cpu::REG_FPCTL].set(cpu::silica_fp_control());
            }
            me.fpu_active.set(false);
            me.fpu_need_clear.set(false);
            cpu::fpu_trap_el0();
        } else if me.fpu_need_clear.replace(false) {
            phys.zero(thread + kernel_core::thread::FPU_OFFSET as u64, 512);
        }
    }

    fn has_1g(&self) -> bool {
        true
    }
    fn has_bti(&self) -> bool {
        BTI_ENABLED.load(Ordering::Relaxed)
    }
    fn pte_with_attrs(pte: u64, _pkey: u8, guarded: bool) -> u64 {
        if guarded { pte | (1u64 << 50) } else { pte & !(1u64 << 50) }
    }
    fn pte_attrs(pte: u64) -> (u8, bool) {
        (0, (pte & (1u64 << 50)) != 0)
    }

    fn pte_table(table: Paddr) -> u64 {
        table | 0b11
    }
    fn pte_leaf(frame: Paddr, rights: Rights, level: u8, cache: kernel_core::hal::Cache) -> u64 {
        Self::pte_leaf_max(frame, rights, rights, level, cache)
    }
    fn pte_leaf_max(frame: Paddr, rights: Rights, cap_rights: Rights, level: u8, cache: kernel_core::hal::Cache) -> u64 {
        // User memory: not global (tagged by ASID), never executable by EL1.
        let mut e = frame | AF | NG | SH_INNER | PXN;
        if rights.has(Rights::READ) {
            e |= AP_EL0;
        }
        e |= if level == 0 { PAGE_L3 } else { BLOCK_L2 };
        if !rights.has(Rights::WRITE) {
            e |= AP_RO;
        }
        if !rights.has(Rights::EXEC) {
            e |= UXN;
        }
        if cap_rights.has(Rights::WRITE) {
            e |= PTE_SW_MAX_W;
        }
        if cap_rights.has(Rights::EXEC) {
            e |= PTE_SW_MAX_X;
        }
        match cache {
            kernel_core::hal::Cache::Normal => {}
            kernel_core::hal::Cache::Device => e |= ATTR_DEVICE,
            kernel_core::hal::Cache::WriteCombine => e |= ATTR_WC,
        }
        e
    }
    fn pte_meta(pte: u64) -> (Rights, Rights, kernel_core::hal::Cache) {
        let mut cur = 0u8;
        if pte & AP_EL0 != 0 {
            cur |= Rights::READ.0;
        }
        if pte & AP_RO == 0 {
            cur |= Rights::WRITE.0;
        }
        if pte & UXN == 0 {
            cur |= Rights::EXEC.0;
        }
        let mut max = Rights::READ.0;
        if pte & PTE_SW_MAX_W != 0 {
            max |= Rights::WRITE.0;
        }
        if pte & PTE_SW_MAX_X != 0 {
            max |= Rights::EXEC.0;
        }
        let attr = pte & (7 << 2);
        let cache = if attr == ATTR_DEVICE {
            kernel_core::hal::Cache::Device
        } else if attr == ATTR_WC {
            kernel_core::hal::Cache::WriteCombine
        } else {
            kernel_core::hal::Cache::Normal
        };
        (Rights(cur), Rights(max), cache)
    }
    fn pte_present(pte: u64) -> bool {
        pte & 1 != 0
    }
    fn pte_is_leaf(pte: u64, level: u8) -> bool {
        level == 0 || pte & 0b10 == 0
    }
    fn pte_addr(pte: u64) -> Paddr {
        pte & ADDR
    }
    fn io_pte_table(&self, table: Paddr, _child_level: u8) -> u64 {
        smmuv3::io_pte_table(table)
    }
    fn io_pte_leaf(&self, frame: Paddr, rights: Rights, level: u8) -> u64 {
        smmuv3::io_pte_leaf(frame, rights, level)
    }
    fn io_top(&self) -> u64 {
        smmuv3::top()
    }
    fn io_large(&self) -> bool {
        true
    }
    fn io_attach(&self, phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, silica_abi::Error> {
        smmuv3::attach(phys, id, root)
    }
    fn io_flush(&self, phys: &Phys, root: Paddr) {
        smmuv3::flush(phys, root);
    }
    fn io_flush_range(&self, phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
        smmuv3::flush_range(phys, root, vaddr, bits, tables);
    }
    fn io_clean(&self, phys: &Phys, pa: Paddr, len: usize) {
        smmuv3::clean(phys, pa, len);
    }
    fn io_release(&self, phys: &Phys, root: Paddr) {
        smmuv3::release(phys, root);
    }
    fn io_taken(&self, phys: &Phys, root: Paddr) {
        smmuv3::taken(phys, root);
    }

    /// The kernel lives in TTBR1: a user root starts empty.
    fn init_root(&self, _phys: &Phys, _root: Paddr) {}
    /// Retyped memory is zero: all vector registers zero, FPCR default; seed
    /// unique per-thread `FEAT_PAuth` keys from boot entropy when enabled.
    fn init_thread(&self, phys: &Phys, thread: Paddr) {
        if PAUTH_ENABLED.load(Ordering::Relaxed) {
            let s0 = PAUTH_SEED[0].load(Ordering::Relaxed);
            let s1 = PAUTH_SEED[1].load(Ordering::Relaxed);
            let mut z = s0 ^ PAUTH_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ thread;
            let mut next = || {
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut x = z ^ s1;
                x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                x ^ (x >> 31)
            };
            let keys = [next(), next(), next(), next(), next(), next(), next(), next()];
            phys.write_val(thread + PAUTH_KEY_OFFSET, &keys);
        }
    }

    fn sync_icache(&self, phys: &Phys, pa: Paddr, len: usize) {
        if len == 0 {
            return;
        }
        let start = phys.ptr(pa) as u64;
        let end = start.saturating_add(len as u64);
        let line = dcache_line_size();
        let mut a = start & !(line - 1);
        while a < end {
            // SAFETY: cleaning a cache line of kernel-mapped physical RAM to PoU.
            unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack, preserves_flags)) }
            a = a.saturating_add(line);
        }
        // SAFETY: order data-cache clean before inner-shareable I-cache invalidation
        // and synchronize the instruction stream.
        unsafe { asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack, preserves_flags)) }
    }

    fn switch_thread(&self, phys: &Phys, from: Paddr, to: Paddr, root: Paddr, other: bool) {
        if from != to {
            let k = kernel();
            let me = percpu();
            let area = |t: Paddr| phys.ptr(t + kernel_core::thread::FPU_OFFSET as u64);
            // Lazy FPU/NEON via `CPACR_EL1.FPEN`: only save if `from` actually
            // used FP/SIMD during its slice, and defer clearing/loading `to`'s
            // registers until `to` first touches FP/SIMD (`EC = 0x07` trap).
            // Zero SIMD instructions execute on pure IPC / syscall switches.
            //
            // SAFETY: `from` and `to` are live 4 KiB Thread objects.
            unsafe {
                if from != 0 && me.fpu_active.get() {
                    let regs = k.regs(from);
                    if regs[cpu::REG_BY_SVC].get() == 0 {
                        cpu::silica_simd_save(area(from));
                    }
                    regs[cpu::REG_FPCTL].set(cpu::silica_fp_control());
                    me.fpu_active.set(false);
                    cpu::fpu_trap_el0();
                } else if from != 0 && me.fpu_need_clear.get() && k.regs(from)[cpu::REG_BY_SVC].get() == 0 {
                    // An interrupt before the first SIMD access replaced the
                    // SVC marker. Persist the pending zero in this thread's
                    // save area before reusing the CPU flag for another thread.
                    self.flush_thread_state(phys, from);
                }
                let to_regs = k.regs(to);
                me.fpu_need_clear.set(to_regs[cpu::REG_BY_SVC].get() != 0);
                if PAUTH_ENABLED.load(Ordering::Relaxed) {
                    let keys = *phys.ptr(to + PAUTH_KEY_OFFSET).cast::<[u64; 8]>();
                    cpu::load_pauth_keys(&keys);
                }
                me.regs.set(to_regs.as_ptr() as u64);
            }
        }
        if other {
            load_ttbr0(self.ttbr0_for(phys, if root == 0 { self.empty_root.get() } else { root }));
        }
    }

    fn leave_aspace(&self, root: Paddr) {
        if ttbr0() == root {
            load_ttbr0(self.empty_root.get());
        }
    }

    fn tlb_flush(&self, root: Paddr, vaddr: u64, len: u64) {
        if ttbr0() != root {
            // Not loaded: forget its ASID here, so its next load takes a
            // fresh one, whose stale translations are dropped first.
            self.tlb_forget(root, percpu().index);
            return;
        }
        let asid = current_asid() << 48;
        // SAFETY: TLB maintenance only drops cached translations.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
            if len > 32 * 4096 {
                asm!("tlbi aside1, {}", in(reg) asid, options(nostack, preserves_flags));
            } else {
                for page in (vaddr..vaddr + len).step_by(4096) {
                    asm!("tlbi vae1, {}", in(reg) asid | (page >> 12 & 0xFFF_FFFF_FFFF), options(nostack, preserves_flags));
                }
            }
            asm!("dsb nsh", "isb", options(nostack, preserves_flags));
        }
    }

    fn tlb_flush_every_root(&self) {
        // SAFETY: TLB maintenance only drops cached translations.
        unsafe { asm!("dsb ishst", "tlbi vmalle1", "dsb nsh", "isb", options(nostack, preserves_flags)) }
    }

    fn tlb_flush_all(&self, _root: Paddr, vaddr: u64, len: u64) {
        // Because each CPU allocates its own per-CPU ASID for `root`, whether
        // it has it loaded or not, broadcast by VA across all ASIDs
        // (`vaae1is`) or `vmalle1is` for large ranges.
        // SAFETY: TLB maintenance only drops cached translations.
        unsafe {
            asm!("dsb ishst", options(nostack, preserves_flags));
            if len > 32 * 4096 {
                asm!("tlbi vmalle1is", options(nostack, preserves_flags));
            } else {
                for page in (vaddr..vaddr + len).step_by(4096) {
                    asm!("tlbi vaae1is, {}", in(reg) (page >> 12) & 0xFFF_FFFF_FFFF, options(nostack, preserves_flags));
                }
            }
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
    }

    fn now(&self) -> u64 {
        self.ns_at(counter())
    }

    fn set_timer(&self, deadline: u64) {
        // No later than the console must be fed again (`CONSOLE_DUE`).
        let deadline = deadline.min(CONSOLE_DUE.load(Ordering::Relaxed));
        let me = percpu();
        if deadline == u64::MAX {
            me.deadline.set(u64::MAX);
            // SAFETY: disabling the EL1 virtual timer.
            unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack, preserves_flags)) }
            return;
        }
        let at = self.count_at(deadline);
        me.deadline.set(at);
        // SAFETY: an absolute compare value, then enabled and unmasked.
        unsafe {
            asm!("msr cntv_cval_el0, {}", "msr cntv_ctl_el0, {one}", "isb", in(reg) at, one = in(reg) 1u64, options(nostack, preserves_flags))
        }
    }

    fn irq_pending(&self) -> bool {
        counter() >= percpu().deadline.get() || gic::pending()
    }

    fn watch_active(&self) -> bool {
        kernel_core::sched::IDLE_WATCH_NS != 0 && percpu().watch.length() != 0
    }

    fn idle_begin(&self) {
        // "Watching" is said here, under the lock, and never over "idle":
        // a processor that sees "idle" interrupts this one, and an
        // interrupt taken in the watch's window does not end a later halt.
        if kernel_core::sched::IDLE_WATCH_NS != 0 {
            percpu().mode.watch();
        } else {
            percpu().mode.idle();
        }
    }

    fn timer_at(&self) -> u64 {
        match percpu().deadline.get() {
            u64::MAX => u64::MAX,
            count => self.ns_at(count),
        }
    }

    fn idle(&self, until: u64, words: Option<&[kernel_core::hal::Watched]>) -> bool {
        // An idle processor feeds the console first, and wakes no later
        // than when it must be fed again.
        console_drain(self.now());
        let until = until.min(CONSOLE_DUE.load(Ordering::Relaxed));
        // Watch for work first, as on amd64; without `words` (or once `watch`
        // decayed to 0), halt immediately.
        let me = percpu();
        let budget = if kernel_core::sched::IDLE_WATCH_NS == 0 {
            0
        } else if words.is_some_and(|w| !w.is_empty()) {
            me.watch.length()
        } else if me.watch.length() == 0 {
            0
        } else {
            kernel_core::sched::IDLE_WATCH_NS
        };
        if let Some(words) = words
            && budget != 0
        {
            let end = self.now().saturating_add(budget);
            loop {
                // SAFETY: a window for a pending interrupt, taken by
                // `kernel_irq` as in the wait below; masking is restored.
                unsafe { asm!("msr daifclr, #2", "isb", "msr daifset, #2", options(nomem, nostack)) }
                if !me.mode.watching() {
                    break;
                }
                // A watched line's news (`IrqWatch`), before its interrupt.
                if changed(words) {
                    me.mode.enter_kernel();
                    return true;
                }
                let now = self.now();
                if now >= until {
                    me.mode.enter_kernel();
                    return true;
                }
                if now >= end {
                    if !words.is_empty() {
                        me.watch.expired();
                        // Devices told to be quiet are told to interrupt first.
                        me.mode.enter_kernel();
                        return false;
                    }
                    break;
                }
                if words.is_empty() {
                    // Low-power wait for a cross-CPU `Presence::poke()` + `SEV`
                    // or timer/device IRQ without burning power in a spin loop.
                    let until_watch = until.min(end);
                    if until_watch != u64::MAX && self.count_at(until_watch) < me.deadline.get() {
                        self.set_timer(until_watch);
                    }
                    if me.mode.watching() {
                        // SAFETY: WFE wakes on SEV (paired with `poke()`) or any
                        // pending IRQ even while DAIF.I is set.
                        unsafe { asm!("dsb sy", "wfe", options(nomem, nostack)) }
                    }
                } else {
                    core::hint::spin_loop();
                }
            }
            if !me.mode.stop_watching() {
                me.mode.enter_kernel();
                return true;
            }
        } else if kernel_core::sched::IDLE_WATCH_NS != 0 && !me.mode.stop_watching() {
            me.mode.enter_kernel();
            return true;
        }
        // Only ever earlier (`Hal::idle`): a timer armed sooner fires early
        // once and the scheduler comes back here.
        if until != u64::MAX && self.count_at(until) < percpu().deadline.get() {
            self.set_timer(until);
        }
        let halted = self.now();
        // WFI wakes for a pending interrupt even while interrupts are
        // masked, so none is lost between the decision to wait and the
        // wait; it is then taken, briefly unmasked, by `kernel_irq`.
        // SAFETY: masking state is restored before returning.
        unsafe { asm!("dsb sy", "wfi", "msr daifclr, #2", "isb", "msr daifset, #2", options(nomem, nostack)) }
        // Woken before the deadline: work (or a timer armed sooner) ended the
        // halt, and the watch learns from it.
        let now = self.now();
        if now < until && kernel_core::sched::IDLE_WATCH_NS != 0 {
            percpu().watch.woken_after(now - halted);
        }
        percpu().mode.enter_kernel();
        true
    }

    fn cpu(&self) -> usize {
        percpu().index
    }

    fn kick(&self, cpu: usize, wait: bool) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        if !them.online.load(Ordering::Acquire) || them.mode.in_kernel() {
            return;
        }
        if them.mode.poke() {
            // Wake a remote PE sleeping in `WFE` during its watch window.
            // SAFETY: barrier + send-event has no memory side effects.
            unsafe { asm!("dsb ishst", "sev", options(nomem, nostack)) }
            return;
        }
        gic::kick(them.mpidr.load(Ordering::Relaxed));
        // Bounded as on amd64: sent again after a second, then named.
        let mut stall = kernel_core::smp::Stall::new();
        let mut resent = false;
        while wait && them.mode.is_user() {
            let now = self.now();
            stall.turn(now, cpu, "entered the kernel when asked");
            if !resent && stall.longer_than(now, 1_000_000_000) {
                resent = true;
                gic::kick(them.mpidr.load(Ordering::Relaxed));
            }
            core::hint::spin_loop();
        }
    }

    fn interrupt(&self, cpu: usize) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        // SAFETY: a barrier: the interrupted processor sees what was written.
        unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) }
        gic::kick(them.mpidr.load(Ordering::Relaxed));
    }

    fn wait_in_kernel(&self, cpu: usize) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        if !them.online.load(Ordering::Acquire) {
            return;
        }
        let mut stall = kernel_core::smp::Stall::new();
        let mut resent = false;
        while them.mode.is_user() {
            let now = self.now();
            stall.turn(now, cpu, "entered the kernel when asked");
            if !resent && stall.longer_than(now, 1_000_000_000) {
                resent = true;
                gic::kick(them.mpidr.load(Ordering::Relaxed));
            }
            core::hint::spin_loop();
        }
    }

    fn wait_left(&self, cpu: usize, request: &kernel_core::lock::Leave) {
        // Never asked here (`KERNEL_IN_ROOT` is false), but as on amd64: it
        // answers while it waits for its lock.
        let mut stall = kernel_core::smp::Stall::new();
        while !request.answered() {
            stall.turn(self.now(), cpu, "left an address space being destroyed");
            core::hint::spin_loop();
        }
    }

    fn tlb_reset(&self) {
        // A new generation makes every address space's ASID on this
        // processor stale; each takes a fresh one, dropped from the TLB
        // first, when next loaded.
        let me = percpu();
        me.asid_gen.set(me.asid_gen.get() + 1);
        me.asid_next.set(1);
        load_ttbr0(self.empty_root.get());
    }

    fn tlb_forget(&self, root: Paddr, cpu: usize) {
        // SAFETY: that processor's word in the header page of a live
        // address space (see `ttbr0_for`); the caller holds its lock.
        unsafe { *kernel().phys.ptr(root - 4096 + 2048 + cpu as u64 * 8).cast::<u64>() = 0 }
    }

    fn irq_route(&self, line: usize, cpu: usize, level: bool, active_low: bool) -> bool {
        // GIC inputs are active-high; a platform with an active-low line
        // inverts it before the GIC, so a request for one is an error here.
        !active_low && cpu::percpu_of(cpu).is_some_and(|c| gic::route(line, c.mpidr.load(Ordering::Relaxed), level))
    }

    fn irq_mask(&self, line: usize, masked: bool) {
        gic::mask(line, masked);
    }

    fn irq_hold(&self, line: usize, held: bool) {
        // A level line is enabled again by its driver's acknowledgement only.
        if held || !gic::is_level(line) {
            gic::mask(line, held);
        }
    }

    fn irq_move(&self, line: usize, cpu: usize) -> bool {
        let Some(mpidr) = cpu::percpu_of(cpu).map(|c| c.mpidr.load(Ordering::Relaxed)) else { return false };
        if line >= its::FIRST_LINE { its::retarget(line, cpu) } else { gic::retarget(line, mpidr) }
    }

    /// There is no I/O port space on aarch64; no port capability exists.
    fn port_io(&self, _port: u16, _width: u8, _write: bool, _value: u32) -> u32 {
        0
    }

    fn console(&self, bytes: &[u8]) {
        if UART.load(Ordering::Relaxed) == 0 {
            return;
        }
        CONSOLE_LOCK.lock();
        CONSOLE.put(bytes);
        console_feed(self.now());
        CONSOLE_LOCK.unlock();
    }

    fn msi_first(&self) -> usize {
        if its::ready() { its::FIRST_LINE } else { usize::MAX }
    }

    fn isolate(&self, _entering: bool) {
        // Cores with FEAT_CSV2 keep branch predictions apart by context
        // already; without it the firmware's workaround flushes them.
        if SPECTRE_WORKAROUND.load(Ordering::Relaxed) {
            smp::psci(0x8000_8000, 0, 0, 0); // SMCCC_ARCH_WORKAROUND_1
        }
    }
    fn msi_release(&self, line: usize) {
        its::release(line);
    }
    fn msi_route(&self, line: usize, cpu: usize, source: u64) -> Option<(u64, u64)> {
        let (register, event) = its::route(line, cpu, source)?;
        Some((smmuv3::message_address(source, register), event))
    }

    fn power_off(&self, status: u64) {
        #[cfg(feature = "harness")]
        harness::exit(if status == 0 { kernel_core::ExitStatus::Success } else { kernel_core::ExitStatus::Failure });
        let _ = status;
        // PSCI SYSTEM_OFF; it returns only if the firmware has no PSCI.
        smp::system_off();
    }

    fn reset(&self, status: u64) {
        #[cfg(feature = "harness")]
        harness::exit(if status == 0 { kernel_core::ExitStatus::Success } else { kernel_core::ExitStatus::Failure });
        let _ = status;
        smp::system_reset();
    }
}

// ---- entry from user mode ----------------------------------------------------

/// An exception from EL0: `kind` 0 synchronous (SVC or a fault), 1 interrupt.
/// It does not return: it schedules and goes to `restore_user` itself, as
/// amd64's entries do, and keeps no register for a caller it never goes
/// back to.
extern "C" fn user_trap(kind: u64) -> ! {
    let k = kernel();
    handle_trap(k, kind);
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
    // SAFETY: `restore_user` loads the scheduled thread's frame and returns
    // to user mode; it takes nothing from this stack, and puts the stack
    // pointer back to its top for the next entry.
    unsafe { asm!("b {r}", r = sym cpu::restore_user, options(noreturn)) }
}

#[inline(always)]
fn handle_trap(k: &'static Kernel<Arm>, kind: u64) {
    // The entry stub has saved the frame and marked whether a system call
    // saved it (REG_BY_SVC).
    percpu().mode.enter_kernel();
    k.enter();
    if kind == 2 {
        // An SError from a program: its fault when the processor says the
        // error was contained (as an amd64 machine check in user mode is);
        // the machine stops when nothing says so (`kernel_core::arm::serror`).
        let esr: u64;
        // SAFETY: reading the syndrome of this exception.
        unsafe { asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack, preserves_flags)) }
        match kernel_core::arm::serror(esr) {
            kernel_core::arm::SError::Contained => k.fault(Fault::Exception, 0x2F, esr),
            kernel_core::arm::SError::Corrected => {
                let _ = write!(Out, "kernel: the processor corrected an error a program met (syndrome {esr:#x})\r\n");
            }
            kernel_core::arm::SError::Uncontainable => {
                panic!("an SError a program met was not contained (syndrome {esr:#x}): the machine's state may be lost")
            }
        }
        return;
    }
    if kind != 0 {
        irq(true);
        return;
    }
    let esr: u64;
    // SAFETY: reading the syndrome of this exception.
    unsafe { asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack, preserves_flags)) }
    let class = esr >> 26 & 0x3F;
    if class == 0x15 {
        k.syscall();
        return;
    }
    if class == 0x07 {
        // Lazy FPU/NEON activation: current thread touched FP/SIMD while
        // `CPACR_EL1.FPEN` trapped EL0. Enable EL0 access, clear or restore
        // this thread's own state, and re-execute the instruction seamlessly.
        let cur = k.current();
        if cur != 0 {
            let me = percpu();
            cpu::fpu_enable_el0();
            // SAFETY: `cur` is a live 4 KiB Thread object; EL0 FP/SIMD is enabled.
            unsafe {
                if me.fpu_need_clear.replace(false) {
                    cpu::silica_simd_clear();
                } else {
                    cpu::silica_simd_load(k.phys.ptr(cur + kernel_core::thread::FPU_OFFSET as u64));
                }
                cpu::silica_fp_set_control(k.regs(cur)[cpu::REG_FPCTL].get());
            }
            me.fpu_active.set(true);
            return;
        }
    }
    let (kind, address, detail) = kernel_core::arm::user_fault(esr, || {
        let far: u64;
        // SAFETY: user_fault requests FAR_EL1 only for an exception that sets it.
        unsafe { asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack, preserves_flags)) }
        far
    });
    k.fault(kind, address, detail);
}

/// Interrupts for this processor until none is pending. `locked`: it
/// interrupted user code and this processor holds its lock; otherwise it
/// interrupted the idle wait, which looks at everything again when it has
/// the lock.
fn irq(locked: bool) {
    let k = kernel();
    loop {
        let id = gic::acknowledge();
        // 1020 to 1023 say there is nothing (more) to take; LPIs, from
        // 8192, are interrupts like any other and must be ended.
        if (gic::SPECIAL..gic::SPECIAL + 4).contains(&id) {
            return;
        }
        match id {
            gic::PPI_TIMER => {
                // One-shot: silence it until the scheduler arms it again.
                // SAFETY: disabling the EL1 virtual timer.
                unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack, preserves_flags)) }
                percpu().deadline.set(u64::MAX);
                gic::end(id);
                // Feed the console, and keep the timer armed while
                // anything waits there (the scheduler arms it only for its
                // own deadlines).
                console_drain(k.hal.now());
                if CONSOLE_DUE.load(Ordering::Relaxed) != u64::MAX {
                    k.hal.set_timer(u64::MAX);
                }
                if locked {
                    k.on_timer();
                }
            }
            gic::SGI_KICK => {
                gic::end(id);
                // Another processor panicked: this one stops where it is.
                if PANICKING.load(Ordering::Acquire) {
                    STOPPED.fetch_add(1, Ordering::AcqRel);
                    loop {
                        // SAFETY: masking interrupts and waiting change nothing else.
                        unsafe { asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) }
                    }
                }
            }
            id if smmuv3::is_event_irq(id) => {
                gic::end(id);
                let refused = smmuv3::fault(&k.phys);
                if !refused.devices().is_empty() {
                    let space_of = smmuv3::space_of;
                    if locked {
                        k.device_faults(refused.devices(), space_of);
                    } else {
                        percpu().mode.enter_kernel();
                        k.enter();
                        k.device_faults(refused.devices(), space_of);
                        percpu().mode.idle();
                        k.leave();
                    }
                }
            }
            id if id >= gic::SPI_BASE => {
                // An LPI is a message line; anything else a wire.
                let line = its::line_of(id).unwrap_or((id - gic::SPI_BASE) as usize);
                // A level-triggered line stays asserted until its driver has
                // dealt with the device: hold it off until the driver says so.
                if gic::is_level(line) {
                    gic::mask(line, true);
                }
                gic::end(id);
                if locked {
                    k.irq(line);
                } else {
                    percpu().mode.enter_kernel();
                    k.enter();
                    k.irq(line);
                    percpu().mode.idle();
                    k.leave();
                }
            }
            other => {
                gic::end(other);
                let _ = write!(Out, "kernel: unexpected interrupt {other} on processor {}\r\n", percpu().index);
            }
        }
    }
}

extern "C" fn irq_idle() {
    irq(false);
}

/// The way out of the kernel for a processor that was not entered from user
/// mode (`exit_to_user`).
extern "C" fn schedule_rust() {
    let k = kernel();
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
}

// ---- boot ------------------------------------------------------------------

extern "C" fn kmain(info: u64) -> ! {
    // SAFETY: the loader passes the physical address of a BootInfo in loader
    // memory, which the physical map covers and nothing overwrites.
    let bi: BootInfo = unsafe { core::ptr::read((PHYS_MAP_BASE + info) as *const BootInfo) };
    if bi.magic != BOOT_MAGIC || bi.version != BOOT_VERSION {
        die();
    }
    BOOT_REGIONS[0].store(bi.regions, Ordering::Relaxed);
    BOOT_REGIONS[1].store(bi.region_count, Ordering::Relaxed);
    IMAGE[0].store(bi.kernel_virt, Ordering::Relaxed);
    IMAGE[1].store(bi.kernel_phys, Ordering::Relaxed);
    SLIDE.store(bi.kernel_slide, Ordering::Relaxed);
    // SAFETY: loader memory the physical map covers, read-only from here on.
    let cmdline = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + bi.cmdline) as *const u8, bi.cmdline_len as usize) };
    let cmdline = Cmdline(cmdline);
    #[cfg(feature = "harness")]
    harness::words(cmdline);
    if let Some(uart) = spcr_uart(bi.rsdp).and_then(map_device) {
        UART.store(uart, Ordering::Relaxed);
    }
    let last_panic = last_panic(bi.crash);
    // Whether the firmware can reset the machine, known before anything
    // can panic: a panic resets through it.
    smp::detect_psci(bi.rsdp);

    // SAFETY: as for the command line.
    let regions = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + bi.regions) as *const Region, bi.region_count as usize) };
    let usable: u64 = regions.iter().filter(|r| r.kind == 1).map(|r| r.len).sum();
    let (freq, el): (u64, u64);
    // SAFETY: reading the counter frequency and the exception level.
    unsafe { asm!("mrs {}, cntfrq_el0", "mrs {}, CurrentEL", out(reg) freq, out(reg) el, options(nomem, nostack)) }
    let _ = write!(
        Out,
        "silica: aarch64, {} MiB free, counter {} Hz, EL{}, kernel slide {:#x}\r\n",
        usable >> 20,
        freq,
        el >> 2 & 3,
        bi.kernel_slide
    );
    verify_stack(BOOT_STACK.0.get() as u64 + STACK_SIZE as u64);
    // A test image's deliberate panic, once: a boot that follows a panic
    // (its record is here) goes on, so its root task can be seen to be
    // given the record.
    #[cfg(feature = "harness")]
    if last_panic.is_empty() {
        harness::deliberate_early(cmdline);
    }
    let k = kernel();
    #[cfg(feature = "harness")]
    if last_panic.is_empty() {
        harness::deliberate(cmdline, k);
    }
    BOOT_CPU.kstack_top.store(BOOT_STACK.0.get() as u64 + STACK_SIZE as u64, Ordering::Relaxed);
    BOOT_CPU.mpidr.store(gic::my_affinity(), Ordering::Relaxed);
    // SAFETY: once, on the boot processor, with interrupts masked; the
    // per-processor data is a static.
    unsafe { cpu::install(&BOOT_CPU) };
    if !cpu::has_pan() {
        let _ = write!(
            Out,
            "kernel: this processor has no PAN (Armv8.0): the kernel runs without the guard against touching user memory by accident\r\n"
        );
    }
    smp::LOW_ROOT.store(ttbr0(), Ordering::Relaxed);

    // The interrupt controller.
    let Some(m) = madt(bi.rsdp) else {
        let _ = write!(Out, "ERROR: kernel: the ACPI MADT describes no GICv3 distributor and redistributor\r\n");
        die();
    };
    let Some(gicd) = map_device_range(m.gicd, 0x1_0000) else {
        let _ = write!(Out, "ERROR: kernel: the GIC does not fit the kernel's device window\r\n");
        die();
    };
    let mut gicr_regions = [gic::GicrRegion { va: 0, phys: 0, len: 0 }; MAX_GICR_REGIONS];
    for (dst, &(phys, len)) in gicr_regions.iter_mut().zip(m.gicr.iter()).take(m.gicr_count) {
        let Some(va) = map_device_range(phys, len) else {
            let _ = write!(Out, "ERROR: kernel: the GIC does not fit the kernel's device window\r\n");
            die();
        };
        *dst = gic::GicrRegion { va, phys, len };
    }
    let gicr_slice = &gicr_regions[..m.gicr_count];
    gic::init_distributor(gicd);
    let Some((gicr, gicr_phys)) = gic::find_redistributor(gicr_slice, gic::my_affinity()) else {
        let _ = write!(Out, "ERROR: kernel: no GIC redistributor for the boot processor\r\n");
        die();
    };
    if !gic::wake(gicr) {
        panic!("the boot processor's GIC redistributor did not wake within 100 ms (GICR_WAKER.ChildrenAsleep stays set)");
    }
    gic::init_processor(0, gicr);
    BOOT_CPU.online.store(true, Ordering::Release);

    // The other processors' memory comes from the region table before the
    // root task is given the rest. `cpus=1` on the command line keeps them asleep.
    // SAFETY: the boot processor's table, during boot.
    let table = unsafe { &mut *REGIONS.0.get() };
    table.fill(regions);
    let cpus = match cmdline.get("cpus") {
        Some(b"1") => 1,
        _ => smp::prepare(bi.rsdp, table, gicr_slice),
    };
    k.set_cpu_count(cpus);
    if !smp::psci_present() {
        smp::detect_psci(bi.rsdp);
    }
    decide_isolation();
    // Message-signalled interrupts, through the ITS when there is one.
    let iort = acpi_table(bi.rsdp, b"IORT");
    let its_ok =
        m.its != 0 && map_device_range(m.its, 0x2_0000).is_some_and(|its| its::init(its, m.its, cpus, table, iort, |p| PHYS_MAP_BASE + p));
    if m.its != 0 && !its_ok {
        let _ = write!(Out, "kernel: the GIC's ITS cannot be used; devices have no message interrupts\r\n");
    }
    its::enable_processor(0, gicr, gicr_phys);
    if cmdline.get("iommu") != Some(b"off") {
        smmuv3::init(iort, &k.phys, table, its_ok.then_some(m.its + 0x1_0000), map_device_range);
    }
    let regions = table.as_slice();

    // Time: the generic timer's counter.
    let h = &k.hal;
    h.count0.set(counter());
    h.ns_per_tick.set(((1_000_000_000u128 << 32) / freq as u128) as u64);
    h.ticks_per_ns.set((((freq as u128) << 32) / 1_000_000_000) as u64);
    h.empty_root.set(image_phys(EMPTY_ROOT.0.get() as u64));
    h.asid_max.set(if tcr() & 1 << 36 != 0 { u16::MAX as u64 } else { u8::MAX as u64 });
    reset_ttbr0(h.empty_root.get());
    k.enter();

    // SAFETY: loader memory, read-only until the root task owns it.
    let ramdisk = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + bi.ramdisk) as *const u8, bi.ramdisk_len as usize) };
    // Nothing in the archive runs, the root task included, unless the whole
    // of it is as the image builder wrote it (`ramdisk::check`).
    if let Err(why) = kernel_core::ramdisk::check(ramdisk, crc32c) {
        let _ = write!(Out, "ERROR: kernel: no root task: the boot archive is refused: {why}\r\n");
        die();
    }
    let Some(image) = kernel_core::ramdisk::find(ramdisk, "root") else {
        let _ = write!(Out, "ERROR: kernel: no root task: the boot archive has no entry named \"root\"\r\n");
        die();
    };
    // Device memory is handed out as far as the processor's physical
    // addresses go: firmware puts 64-bit device registers above all memory
    // (QEMU's virt machine at 512 GiB).
    let parange: u64;
    // SAFETY: reading an ID register.
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) parange, options(nomem, nostack, preserves_flags)) }
    let width = [32u32, 36, 40, 42, 44, 48, 52].get((parange & 0xF) as usize).copied().unwrap_or(48).min(48);
    let top = regions.last().map_or(0, |r| r.base + r.len).max(1 << width);
    let uart = spcr_uart(bi.rsdp).unwrap_or(0) & !0xFFF;
    let mut reserved = [(0u64, 0u64); 3 + MAX_GICR_REGIONS + smmuv3::MAX_UNITS];
    let mut res_n = 0;
    reserved[res_n] = (m.gicd, m.gicd + 0x1_0000);
    res_n += 1;
    if uart != 0 {
        reserved[res_n] = (uart, uart + 0x1000);
        res_n += 1;
    }
    if m.its != 0 {
        reserved[res_n] = (m.its, m.its + 0x2_0000);
        res_n += 1;
    }
    for &(base, len) in &m.gicr[..m.gicr_count] {
        reserved[res_n] = (base, base + len);
        res_n += 1;
    }
    for unit in smmuv3::registers() {
        reserved[res_n] = unit;
        res_n += 1;
    }
    match kernel_core::boot::entropy_verdict(bi.entropy_sources, cmdline.get("entropy")) {
        Err(why) => {
            let _ = write!(Out, "{why}\r\n");
            die();
        }
        Ok(Some(warning)) => {
            let _ = write!(Out, "{warning}\r\n");
        }
        Ok(None) => {}
    }
    // The other processors, started and counted (those that arrived)
    // before the root task is told how many there are.
    let launch_start = h.now();
    let cpus = if cpus > 1 { smp::launch(cpus) } else { 1 };
    k.set_cpu_count(cpus);
    // Compute sanitized lowest-common-denominator AArch64 ISA feature block
    // across all online CPUs (handling big.LITTLE asymmetry safely).
    let mut cpu_features = kernel_core::arm::sanitize_id_regs([
        BOOT_CPU.id_regs[0].load(Ordering::Acquire),
        BOOT_CPU.id_regs[1].load(Ordering::Acquire),
        BOOT_CPU.id_regs[2].load(Ordering::Acquire),
        BOOT_CPU.id_regs[3].load(Ordering::Acquire),
    ]);
    for i in 1..cpus {
        // Admission reserves an index before the secondary installs its
        // registers and interrupt controller. Pair with ap_main's release
        // before reading either the ID registers or the GIC topology.
        let p = smp::wait_online(i);
        cpu_features = kernel_core::arm::intersect_id_regs(cpu_features, p.id_regs.each_ref().map(|reg| reg.load(Ordering::Relaxed)));
    }
    let launch_us = h.now().saturating_sub(launch_start) / 1000;
    let _ = write!(Out, "kernel: boot: {cpus} processors started in {launch_us} us\r\n");
    #[cfg(feature = "harness")]
    harness::ALL_ONLINE.store(true, Ordering::Release);
    PAUTH_SEED[0].store(u64::from_le_bytes(bi.entropy[0..8].try_into().unwrap()), Ordering::Relaxed);
    PAUTH_SEED[1].store(u64::from_le_bytes(bi.entropy[8..16].try_into().unwrap()), Ordering::Relaxed);
    if (cpu_features[1] & 0xFF0) != 0 {
        PAUTH_ENABLED.store(true, Ordering::Release);
    }
    if (cpu_features[3] & 0xF) != 0 {
        BTI_ENABLED.store(true, Ordering::Release);
    }
    let mut cpu_llc = [0u16; silica_abi::root::MAX_CPUS];
    let mut cpu_smt_sibling = [silica_abi::root::SMT_NONE; silica_abi::root::MAX_CPUS];
    let mut cpu_numa = [0u8; silica_abi::root::MAX_CPUS];
    let mut cpu_kind = [silica_abi::root::CPU_KIND_STANDARD; silica_abi::root::MAX_CPUS];
    let mut numa_ranges = [(0u64, 0u64, 0u8); 64];
    let numa_range_n =
        collect_arm_topology(bi.rsdp, cpus, &mut cpu_llc, &mut cpu_smt_sibling, &mut cpu_numa, &mut cpu_kind, &mut numa_ranges);
    let spec = RootSpec {
        regions,
        elf: image,
        machine: kernel_core::elf::EM_AARCH64,
        // The GIC, the SMMUs and the kernel's console stay with the kernel.
        reserved: &reserved[..res_n],
        device_top: top,
        ports: false,
        ramdisk: [bi.ramdisk, bi.ramdisk_len],
        rsdp: bi.rsdp,
        framebuffer: [bi.fb_base, bi.fb_width as u64, bi.fb_height as u64, bi.fb_stride as u64, bi.fb_format as u64],
        clock: [freq, bi.loader_tsc, h.count0.get()],
        wall_clock: [bi.wall_secs, ((bi.wall_tsc.wrapping_sub(h.count0.get()) as i64 as i128 * 1_000_000_000) / freq as i128) as u64],
        entropy: bi.entropy,
        entropy_sources: bi.entropy_sources,
        cmdline: cmdline.0,
        cpus: cpus as u64,
        cpu_llc: &cpu_llc[..cpus],
        cpu_smt_sibling: &cpu_smt_sibling[..cpus],
        cpu_numa: &cpu_numa[..cpus],
        cpu_kind: &cpu_kind[..cpus],
        numa_ranges: &numa_ranges[..numa_range_n],
        cpu_features,
        last_panic,
    };
    if let Err(e) = k.boot_root(&spec) {
        let _ = write!(Out, "ERROR: kernel: cannot start the root task: {e:?}\r\n");
        die();
    }
    // SAFETY: the vectors, the processor and the root thread are set up and
    // the kernel is entered; this is the first exit to user mode.
    unsafe { cpu::exit_to_user() }
}

struct RegionCell(UnsafeCell<RegionTable>);
// SAFETY: used by the boot processor alone, during boot.
unsafe impl Sync for RegionCell {}
static REGIONS: RegionCell = RegionCell(UnsafeCell::new(RegionTable::new()));

/// The boot processor's data.
static BOOT_CPU: PerCpu = PerCpu::new(0, 0, 0);

/// The first-level table TTBR0 holds while no user address space is loaded.
static EMPTY_ROOT: Table = Table(UnsafeCell::new([0; 512]));

/// Whether a watched word (`Hal::idle`) no longer holds what it held at the
/// line's last delivery.
#[inline(always)]
fn changed(words: &[kernel_core::hal::Watched]) -> bool {
    words.iter().any(|w| {
        // SAFETY: as on amd64: `at` is in the kernel's window on physical
        // memory, in a frame of RAM live when the scheduler gathered it; a
        // read of reused memory only makes the kernel look again under the
        // lock. The device's write is seen through coherent DMA.
        let v = unsafe { w.at.read_volatile() };
        v & w.mask != w.seen
    })
}

/// Continue a CRC32C over `data`: with the processor's CRC32 instructions
/// where it has them (ID_AA64ISAR0_EL1.CRC32: every Armv8.1 core, most
/// Armv8.0 ones), eight bytes an instruction; else the portable code.
fn crc32c(state: u32, data: &[u8]) -> u32 {
    let isar0: u64;
    // SAFETY: reading an identification register has no effect.
    unsafe { asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags)) }
    if isar0 >> 16 & 0xF == 0 {
        return kernel_core::ramdisk::crc32c_update(state, data);
    }
    let (words, tail) = data.as_chunks::<8>();
    let mut c = state;
    for w in words {
        // SAFETY: CRC32CX only computes on registers; the processor has it.
        unsafe {
            asm!(".arch_extension crc", "crc32cx {c:w}, {c:w}, {v}", c = inout(reg) c, v = in(reg) u64::from_le_bytes(*w), options(pure, nomem, nostack))
        }
    }
    for &b in tail {
        // SAFETY: as above.
        unsafe {
            asm!(".arch_extension crc", "crc32cb {c:w}, {c:w}, {b:w}", c = inout(reg) c, b = in(reg) b as u32, options(pure, nomem, nostack))
        }
    }
    c
}

/// Isolating an address space (`Hal::isolate`) calls the firmware's
/// SMCCC_ARCH_WORKAROUND_1: set at boot on a core without FEAT_CSV2 whose
/// firmware offers it.
static SPECTRE_WORKAROUND: AtomicBool = AtomicBool::new(false);

/// What isolating an address space needs on this core, decided once at boot
/// (after PSCI is known): nothing where the core keeps branch predictions
/// apart by context (FEAT_CSV2, ID_AA64PFR0_EL1 bits 59:56); the firmware's
/// workaround where it offers one (SMCCC 1.1, ARCH_FEATURES says 0); else
/// the boot says isolation against branch-target injection is not there.
fn decide_isolation() {
    let pfr0: u64;
    // SAFETY: reading an identification register.
    unsafe { asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack, preserves_flags)) }
    if pfr0 >> 56 & 0xF != 0 || !smp::psci_present() {
        if pfr0 >> 56 & 0xF == 0 {
            let _ = write!(
                Out,
                "WARNING: kernel: this core lacks FEAT_CSV2 and the firmware has no SMCCC: isolated address spaces are not protected from branch-target injection\r\n"
            );
        }
        return;
    }
    let version = smp::psci(0x8000_0000, 0, 0, 0); // SMCCC_VERSION
    if version >= 0x1_0001 && smp::psci(0x8000_0001, 0x8000_8000, 0, 0) == 0 {
        SPECTRE_WORKAROUND.store(true, Ordering::Relaxed);
    } else {
        let _ = write!(
            Out,
            "WARNING: kernel: this core lacks FEAT_CSV2 and the firmware has no workaround: isolated address spaces are not protected from branch-target injection\r\n"
        );
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn collect_arm_topology(
    rsdp: u64,
    cpus: usize,
    cpu_llc: &mut [u16; silica_abi::root::MAX_CPUS],
    cpu_smt_sibling: &mut [u16; silica_abi::root::MAX_CPUS],
    cpu_numa: &mut [u8; silica_abi::root::MAX_CPUS],
    cpu_kind: &mut [u8; silica_abi::root::MAX_CPUS],
    numa_ranges: &mut [(u64, u64, u8); 64],
) -> usize {
    let mut mpidr = [u64::MAX; silica_abi::root::MAX_CPUS];
    let mut raw_mpidr = [0u64; silica_abi::root::MAX_CPUS];
    let mut part = [0u16; silica_abi::root::MAX_CPUS];
    let mut min_part = u16::MAX;
    let mut max_part = 0u16;
    for i in 0..cpus {
        let m = gic::MPIDR[i].load(Ordering::Relaxed);
        mpidr[i] = m;
        raw_mpidr[i] = gic::RAW_MPIDR[i].load(Ordering::Relaxed);
        if m != u64::MAX {
            cpu_llc[i] = ((m >> 8) & 0xFFFF) as u16;
        }
        let p = ((gic::MIDR[i].load(Ordering::Relaxed) >> 4) & 0xFFF) as u16;
        part[i] = p;
        if p != 0 {
            min_part = min_part.min(p);
            max_part = max_part.max(p);
        }
    }
    // SMT siblings when MPIDR_EL1.MT (bit 24) is set: matching Aff3:Aff2:Aff1.
    for i in 0..cpus {
        if raw_mpidr[i] & (1 << 24) == 0 || mpidr[i] == u64::MAX {
            continue;
        }
        let core_i = mpidr[i] & !0xFF;
        for j in 0..cpus {
            if i != j && (raw_mpidr[j] & (1 << 24) != 0) && mpidr[j] != u64::MAX && (mpidr[j] & !0xFF) == core_i {
                cpu_smt_sibling[i] = j as u16;
                break;
            }
        }
    }
    // Heterogeneous big.LITTLE detection via MIDR_EL1 PartNum.
    if min_part != u16::MAX && max_part != min_part {
        for i in 0..cpus {
            let is_little = matches!(part[i], 0xD03 | 0xD04 | 0xD05 | 0xD46 | 0xD80) || part[i] == min_part;
            if is_little {
                cpu_kind[i] = silica_abi::root::CPU_KIND_EFFICIENCY;
            }
        }
    }
    // ACPI SRAT (GICC Affinity type 3 via MADT GICC ACPI Processor UID + Memory Affinity type 1).
    let mut cpu_uid = [u32::MAX; silica_abi::root::MAX_CPUS];
    if let Some(madt_tbl) = acpi_table(rsdp, b"APIC") {
        for (kind, e) in madt_entries(madt_tbl) {
            if kind == 0x0B && e.len() >= 76 {
                let uid = t32(e, 8).unwrap_or(u32::MAX);
                let aff = gic::affinity(t64(e, 68).unwrap_or(0));
                for i in 0..cpus {
                    if mpidr[i] == aff {
                        cpu_uid[i] = uid;
                    }
                }
            }
        }
    }
    let Some(srat) = acpi_table(rsdp, b"SRAT") else {
        return 0;
    };
    let mut domains = [u32::MAX; 32];
    let mut n_domains = 0usize;
    let mut map_domain = |d: u32| -> u8 {
        if let Some(pos) = domains[..n_domains].iter().position(|&x| x == d) {
            return pos as u8;
        }
        if n_domains < domains.len() {
            let id = n_domains;
            domains[id] = d;
            n_domains += 1;
            id as u8
        } else {
            0
        }
    };
    for c in silica_formats::acpi::srat_cpus(srat) {
        if c.is_gicc {
            let node = map_domain(c.domain);
            for i in 0..cpus {
                if cpu_uid[i] == c.id {
                    cpu_numa[i] = node;
                }
            }
        }
    }
    let mut n_ranges = 0usize;
    for m in silica_formats::acpi::srat_mem(srat) {
        if n_ranges < numa_ranges.len() {
            numa_ranges[n_ranges] = (m.base, m.len, map_domain(m.domain));
            n_ranges += 1;
        }
    }
    n_ranges
}
