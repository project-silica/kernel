//! AMD-Vi (IOMMUv1/v2) DMA confinement parsed from ACPI `IVRS`.
//!
//! Selected automatically at boot when ACPI `DMAR` (Intel VT-d) is absent and
//! ACPI `IVRS` is present. Uses 4-level 48-bit AMD I/O page tables through the
//! same `Hal::io_*` interface as VT-d (`io_pte_table` / `io_pte_leaf`), per-unit
//! Device Tables sized to MCFG buses, Command Buffer + `COMPLETION_WAIT` for
//! synchronous page-selective IOTLB invalidation, and Event Log draining.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::boot::{BootInfo, RegionTable};
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use silica_abi::{Error, Rights};

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 8;
const DOMAINS: usize = 256;
const MMIO_SIZE: u64 = 16 * 1024;

// AMD-Vi MMIO register offsets (AMD IOMMU Spec §3.3).
const DEV_TAB_BASE: u64 = 0x0000;
const CMD_BUF_BASE: u64 = 0x0008;
const EVT_LOG_BASE: u64 = 0x0010;
const CONTROL: u64 = 0x0018;
const CMD_HEAD: u64 = 0x2000;
const CMD_TAIL: u64 = 0x2008;
const EVT_HEAD: u64 = 0x2010;
const EVT_TAIL: u64 = 0x2018;
const STATUS: u64 = 0x2020;

const CTRL_IOMMU_EN: u64 = 1 << 0;
const CTRL_HT_TUN_EN: u64 = 1 << 1;
const CTRL_EVT_LOG_EN: u64 = 1 << 2;
const CTRL_CMD_BUF_EN: u64 = 1 << 12;

const PTE_PR: u64 = 1 << 0;
const PTE_IR: u64 = 1 << 61;
const PTE_IW: u64 = 1 << 62;

const ANSWER_NS: u64 = 10_000_000;

#[derive(Clone, Copy)]
struct Unit {
    base: u64,
    mmio: u64,
    segment: u16,
    devtab: u64,
    devtab_entries: usize,
    cmdbuf: u64,
    evtlog: u64,
}

const UNIT_EMPTY: Unit = Unit { base: 0, mmio: 0, segment: 0, devtab: 0, devtab_entries: 0, cmdbuf: 0, evtlog: 0 };

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    status: u64,
    domains: [u64; DOMAINS / 64],
}

struct Racy(UnsafeCell<State>);
// SAFETY: filled on the boot processor before APs use it; afterwards touched only under `LOCK`.
unsafe impl Sync for Racy {}

static STATE: Racy = Racy(UnsafeCell::new(State { units: [UNIT_EMPTY; MAX_UNITS], n: 0, status: 0, domains: [1, 0, 0, 0] }));
static LOCK: Lock = Lock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static TOP: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

#[inline(always)]
pub fn top() -> u64 {
    TOP.load(Ordering::Acquire)
}

#[inline(always)]
pub fn io_pte_table(table: Paddr, child_level: u8) -> u64 {
    // AMD-Vi v1 non-leaf entry: PR=1, NextLevel = child_level + 1 (1=PT, 2=PD, 3=PDP), IR|IW.
    table | PTE_PR | (((child_level as u64) + 1) << 9) | PTE_IR | PTE_IW
}

#[inline(always)]
pub fn io_pte_leaf(frame: Paddr, rights: Rights) -> u64 {
    // AMD-Vi v1 4 KiB leaf entry: PR=1, NextLevel=0, IR (+ IW when writable).
    frame | PTE_PR | PTE_IR | if rights.has(Rights::WRITE) { PTE_IW } else { 0 }
}

fn r64(mmio: u64, reg: u64) -> u64 {
    // SAFETY: uncached MMIO register of an AMD-Vi unit mapped at boot.
    unsafe { ((mmio + reg) as *const u64).read_volatile() }
}

fn w64(mmio: u64, reg: u64, v: u64) {
    // SAFETY: as for `r64`.
    unsafe { ((mmio + reg) as *mut u64).write_volatile(v) }
}

fn word(phys: &Phys, pa: u64) -> *mut u64 {
    phys.ptr(pa).cast::<u64>()
}

fn header(phys: &Phys, root: Paddr) -> *mut u64 {
    word(phys, root - PAGE + 2048)
}

/// Queue `cmds` + `COMPLETION_WAIT` on `u` using `status_pa` and wait synchronously.
fn exec_unit(phys: &Phys, u: &Unit, status_pa: u64, cmds: &[[u64; 2]]) {
    // SAFETY: `status_pa` is a kernel-owned status word in the carved status page.
    unsafe { word(phys, status_pa).write_volatile(0) };
    let mut tail = (r64(u.mmio, CMD_TAIL) >> 4) & 255;
    let wait_cmd = [(0x01u64 << 60) | (status_pa & 0x000F_FFFF_FFFF_FFF8) | (1 << 0) | (1 << 2), 1u64];
    for c in cmds.iter().chain(core::iter::once(&wait_cmd)) {
        let at = u.cmdbuf + tail * 16;
        // SAFETY: command ring slot owned by the kernel under `LOCK`.
        unsafe {
            word(phys, at).write_volatile(c[0]);
            word(phys, at + 8).write_volatile(c[1]);
        }
        tail = (tail + 1) & 255;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    w64(u.mmio, CMD_TAIL, tail << 4);
    let start = super::kernel().hal.now();
    // SAFETY: reading the status word updated by AMD-Vi `COMPLETION_WAIT`.
    while unsafe { word(phys, status_pa).read_volatile() } != 1 {
        if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
            panic!(
                "AMD-Vi at {:#x} did not complete command within 10 ms (head={:#x} tail={:#x})",
                u.base,
                r64(u.mmio, CMD_HEAD),
                r64(u.mmio, CMD_TAIL)
            );
        }
        core::hint::spin_loop();
    }
}

/// Execute `cmds` across all units in parallel (submit all, then wait all).
fn exec_all(phys: &Phys, s: &State, cmds: &[[u64; 2]]) {
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        let status_pa = s.status + (idx as u64) * 8;
        // SAFETY: per-unit status slot in kernel-owned status page.
        unsafe { word(phys, status_pa).write_volatile(0) };
        let mut tail = (r64(u.mmio, CMD_TAIL) >> 4) & 255;
        let wait_cmd = [(0x01u64 << 60) | (status_pa & 0x000F_FFFF_FFFF_FFF8) | (1 << 0) | (1 << 2), 1u64];
        for c in cmds.iter().chain(core::iter::once(&wait_cmd)) {
            let at = u.cmdbuf + tail * 16;
            // SAFETY: command ring slot owned by kernel under `LOCK`.
            unsafe {
                word(phys, at).write_volatile(c[0]);
                word(phys, at + 8).write_volatile(c[1]);
            }
            tail = (tail + 1) & 255;
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        w64(u.mmio, CMD_TAIL, tail << 4);
    }
    let start = super::kernel().hal.now();
    for (idx, u) in s.units[..s.n].iter().enumerate() {
        let status_pa = s.status + (idx as u64) * 8;
        // SAFETY: reading completion status word.
        while unsafe { word(phys, status_pa).read_volatile() } != 1 {
            if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
                panic!("AMD-Vi at {:#x} did not complete command within 10 ms", u.base);
            }
            core::hint::spin_loop();
        }
    }
}

fn cmd_inv_devtab(devid: u16) -> [u64; 2] {
    [(0x02u64 << 60) | (devid as u64), 0]
}

fn cmd_inv_pages_domain(did: u64) -> [u64; 2] {
    // Full-domain invalidation: Address = 0x7FFF_FFFF_FFFF_F000, S=1, PDE=1.
    [(0x03u64 << 60) | ((did & 0xFFFF) << 32), 0x7FFF_FFFF_FFFF_F000 | 0b11]
}

fn cmd_inv_pages_range(did: u64, vaddr: u64, bits: u8) -> [u64; 2] {
    if bits == 12 {
        // Single 4 KiB page: S=0, PDE=1.
        [(0x03u64 << 60) | ((did & 0xFFFF) << 32), (vaddr & !0xFFF) | 0b10]
    } else if bits > 12 && bits <= 48 {
        // Power-of-two size > 4 KiB: AMD IOMMU Spec §2.4.3 size encoding:
        // set bits `(bits - 2)..=12` to 1, clear bit `bits - 1`, S=1, PDE=1.
        let aligned = vaddr & !((1u64 << bits) - 1);
        let mask = ((1u64 << (bits - 1)) - 1) & !0xFFF;
        [(0x03u64 << 60) | ((did & 0xFFFF) << 32), aligned | mask | 0b11]
    } else {
        cmd_inv_pages_domain(did)
    }
}

/// Reserve ACPI IVRS IVMD memory regions from usable RAM before early carving.
#[cold]
#[inline(never)]
pub fn reserve_ivmds(bi: &BootInfo, phys: &Phys, table: &mut RegionTable) {
    let Some(ivrs) = super::acpi_table(bi, phys, b"IVRS") else { return };
    for ivmd in silica_formats::acpi::ivrs_ivmds(ivrs) {
        let lo = ivmd.start & !(PAGE - 1);
        let hi = ivmd.start.saturating_add(ivmd.len).saturating_add(PAGE - 1) & !(PAGE - 1);
        if lo < hi && !table.reserve(lo, hi) {
            panic!("amd-vi: region table capacity exhausted withholding IVMD [{lo:#x}..{hi:#x})");
        }
    }
}

/// Discover and initialize AMD-Vi hardware units from ACPI `IVRS`.
#[cold]
#[inline(never)]
pub fn init(bi: &BootInfo, phys: &Phys, table: &mut RegionTable, reserved: &mut [(u64, u64)]) {
    let Some(ivrs) = super::acpi_table(bi, phys, b"IVRS") else { return };
    // SAFETY: boot processor, alone.
    let s = unsafe { &mut *STATE.0.get() };
    let mcfg = super::acpi_table(bi, phys, b"MCFG");

    for ivhd in silica_formats::acpi::ivrs_ivhds(ivrs) {
        // Deduplicate by MMIO base (IVRS often lists both 0x10 and 0x11/0x40 for the same unit).
        if s.units[..s.n].iter().any(|u| u.base == ivhd.base) {
            continue;
        }
        if s.n >= MAX_UNITS {
            klog!(super::kernel(), "kernel: AMD-Vi has more than {MAX_UNITS} units; devices are not confined");
            s.n = 0;
            return;
        }
        let mmio = if ivhd.base.saturating_add(MMIO_SIZE) <= bi.phys_map_len {
            super::check_uncached(phys, ivhd.base, "an AMD-Vi IOMMU");
            phys.ptr(ivhd.base) as u64
        } else if let Some(va) = super::map_mmio(phys, table, bi.phys_map_len, ivhd.base, MMIO_SIZE, false) {
            va
        } else {
            klog!(super::kernel(), "kernel: AMD-Vi at {:#x} cannot be mapped; devices are not confined", ivhd.base);
            s.n = 0;
            return;
        };
        let buses = mcfg.and_then(|t| silica_formats::acpi::mcfg_buses(t, ivhd.segment)).unwrap_or(256).clamp(1, 256);
        s.units[s.n] =
            Unit { base: ivhd.base, mmio, segment: ivhd.segment, devtab: 0, devtab_entries: (buses as usize) * 256, cmdbuf: 0, evtlog: 0 };
        s.n += 1;
    }
    if s.n == 0 {
        return;
    }

    // Reserve MMIO windows and IVMD ranges from device memory.
    for u in &s.units[..s.n] {
        let Some(slot) = reserved.iter_mut().find(|r| r.1 == 0) else {
            panic!("amd-vi: reserved table exhausted for MMIO {:#x}", u.base);
        };
        *slot = (u.base, u.base.saturating_add(MMIO_SIZE));
    }
    for ivmd in silica_formats::acpi::ivrs_ivmds(ivrs) {
        let lo = ivmd.start & !(PAGE - 1);
        let hi = ivmd.start.saturating_add(ivmd.len).saturating_add(PAGE - 1) & !(PAGE - 1);
        if lo < hi {
            if let Some(slot) = reserved.iter_mut().find(|r| r.1 == 0) {
                *slot = (lo, hi);
            }
            let _ = table.reserve(lo, hi);
        }
    }

    // Carve 1 status page + per-unit (devtab + cmdbuf + evtlog).
    let mut total_pages = 1u64;
    for u in &s.units[..s.n] {
        let dt_pages = (u.devtab_entries as u64 * 32).div_ceil(PAGE);
        total_pages += dt_pages + 2;
    }
    let Some(mem) = table.carve(total_pages * PAGE, PAGE, 1 << 20, bi.phys_map_len) else {
        klog!(super::kernel(), "kernel: no memory for AMD-Vi tables; devices are not confined");
        s.n = 0;
        return;
    };
    phys.zero(mem, total_pages * PAGE);
    s.status = mem;
    let mut cur = mem + PAGE;

    for i in 0..s.n {
        let u = &mut s.units[i];
        let dt_pages = (u.devtab_entries as u64 * 32).div_ceil(PAGE);
        u.devtab = cur;
        cur += dt_pages * PAGE;
        u.cmdbuf = cur;
        cur += PAGE;
        u.evtlog = cur;
        cur += PAGE;

        // Pre-populate all DTEs as Valid + TranslationValid + Mode=0 (block all DMA by default).
        for d in 0..u.devtab_entries {
            // SAFETY: freshly carved zeroed device table owned by kernel.
            unsafe {
                word(phys, u.devtab + (d as u64) * 32).write_volatile(0b11);
            }
        }

        // Disable before reprogramming bases.
        w64(u.mmio, CONTROL, 0);
        w64(u.mmio, DEV_TAB_BASE, u.devtab | (dt_pages - 1));
        w64(u.mmio, CMD_BUF_BASE, u.cmdbuf | (0x8u64 << 56));
        w64(u.mmio, EVT_LOG_BASE, u.evtlog | (0x8u64 << 56));
        w64(u.mmio, CMD_HEAD, 0);
        w64(u.mmio, CMD_TAIL, 0);
        w64(u.mmio, EVT_HEAD, 0);
        w64(u.mmio, EVT_TAIL, 0);
        w64(u.mmio, STATUS, 0);
        w64(u.mmio, CONTROL, CTRL_IOMMU_EN | CTRL_HT_TUN_EN | CTRL_EVT_LOG_EN | CTRL_CMD_BUF_EN);
        exec_unit(phys, u, s.status + (i as u64) * 8, &[[0x08u64 << 60, 0]]);
    }

    ACTIVE.store(true, Ordering::Release);
    TOP.store(1u64 << 48, Ordering::Release);
    klog!(super::kernel(), "kernel: AMD-Vi enabled ({} unit(s), 48-bit DMA confinement)", s.n);
}

pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    if !active() || id >> 32 != 0 {
        return Err(Error::Unsupported);
    }
    let seg = (id >> 16) as u16;
    let devid = (id & 0xFFFF) as usize;
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &mut *STATE.0.get() };
    let res = (|| -> Result<Paddr, Error> {
        let u_idx = s.units[..s.n].iter().position(|u| u.segment == seg && devid < u.devtab_entries).ok_or(Error::Unsupported)?;
        let u = s.units[u_idx];
        let dte_pa = u.devtab + (devid as u64) * 32;
        // SAFETY: valid DTE inside kernel-owned device table under `LOCK`.
        unsafe {
            let dte = word(phys, dte_pa);
            let old_w0 = dte.read_volatile();
            let old_w1 = dte.add(1).read_volatile();
            let old_mode = (old_w0 >> 9) & 7;
            let old_root = if old_mode != 0 { old_w0 & 0x000F_FFFF_FFFF_F000 } else { 0 };
            if old_root == root {
                return Ok(old_root);
            }
            let mut did = 0u64;
            if root != 0 {
                did = *header(phys, root);
                if did == 0 {
                    did = (1..DOMAINS).find(|d| s.domains[d / 64] & (1 << (d % 64)) == 0).ok_or(Error::NoMemory)? as u64;
                    s.domains[did as usize / 64] |= 1 << (did % 64);
                    *header(phys, root) = did;
                }
            }
            let old_did = old_w1 & 0xFFFF;
            if old_root != 0 {
                // Block first, invalidate DTE + old domain before releasing old DID.
                dte.write_volatile(0b11);
                dte.add(1).write_volatile(0);
                exec_unit(phys, &u, s.status + (u_idx as u64) * 8, &[cmd_inv_devtab(devid as u16), cmd_inv_pages_domain(old_did)]);
                let h = header(phys, old_root);
                *h.add(1) -= 1;
                if *h.add(1) == 0 {
                    *h = 0;
                    s.domains[old_did as usize / 64] &= !(1 << (old_did % 64));
                }
            }
            if root != 0 {
                dte.add(1).write_volatile(did);
                // V=1, TV=1, Mode=4 (4-level 48-bit), Root=root, IR=1, IW=1.
                dte.write_volatile(0b11 | (4u64 << 9) | (root & 0x000F_FFFF_FFFF_F000) | PTE_IR | PTE_IW);
                exec_unit(phys, &u, s.status + (u_idx as u64) * 8, &[cmd_inv_devtab(devid as u16), cmd_inv_pages_domain(did)]);
                *header(phys, root).add(1) += 1;
            }
            Ok(old_root)
        }
    })();
    LOCK.unlock();
    res
}

pub fn flush(phys: &Phys, root: Paddr) {
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let (s, did) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if did != 0 {
        exec_all(phys, s, &[cmd_inv_pages_domain(did)]);
    }
    LOCK.unlock();
}

pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8) {
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let (s, did) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if did != 0 {
        exec_all(phys, s, &[cmd_inv_pages_range(did, vaddr, bits)]);
    }
    LOCK.unlock();
}

pub fn release(phys: &Phys, root: Paddr) {
    LOCK.lock();
    // SAFETY: under `LOCK`.
    unsafe {
        let s = &mut *STATE.0.get();
        let did = *header(phys, root);
        if did != 0 {
            for idx in 0..s.n {
                let u = s.units[idx];
                let mut detached = false;
                for devid in 0..u.devtab_entries {
                    let dte = word(phys, u.devtab + (devid as u64) * 32);
                    let w0 = dte.read_volatile();
                    if ((w0 >> 9) & 7) != 0 && (w0 & 0x000F_FFFF_FFFF_F000) == root {
                        dte.write_volatile(0b11);
                        dte.add(1).write_volatile(0);
                        exec_unit(phys, &u, s.status + (idx as u64) * 8, &[cmd_inv_devtab(devid as u16)]);
                        detached = true;
                    }
                }
                if detached {
                    exec_unit(phys, &u, s.status + (idx as u64) * 8, &[cmd_inv_pages_domain(did)]);
                }
            }
            let h = header(phys, root);
            *h = 0;
            *h.add(1) = 0;
            s.domains[did as usize / 64] &= !(1 << (did % 64));
        }
    }
    LOCK.unlock();
}

pub fn space_of(phys: &Phys, id: u32) -> Paddr {
    if !active() {
        return 0;
    }
    let seg = (id >> 16) as u16;
    let devid = (id & 0xFFFF) as usize;
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let root = s.units[..s.n].iter().find(|u| u.segment == seg && devid < u.devtab_entries).map_or(0, |u| {
        // SAFETY: valid DTE inside kernel-owned device table.
        let w0 = unsafe { word(phys, u.devtab + (devid as u64) * 32).read_volatile() };
        if ((w0 >> 9) & 7) != 0 { w0 & 0x000F_FFFF_FFFF_F000 } else { 0 }
    });
    LOCK.unlock();
    root
}

/// Drain pending AMD-Vi Event Log entries (IO_PAGE_FAULT) into `out`.
pub fn drain_events(phys: &Phys, now: u64, out: &mut super::iommu::Refused) {
    if !active() {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    for u in &s.units[..s.n] {
        let mut head = (r64(u.mmio, EVT_HEAD) >> 4) & 255;
        let tail = (r64(u.mmio, EVT_TAIL) >> 4) & 255;
        let mut budget = 64u32;
        while head != tail && budget > 0 {
            budget -= 1;
            let at = u.evtlog + head * 16;
            // SAFETY: event log ring owned by kernel.
            let (w0, w1) = unsafe { (word(phys, at).read_volatile(), word(phys, at + 8).read_volatile()) };
            let code = (w0 >> 60) & 0xF;
            let devid = (w0 & 0xFFFF) as u32;
            let full_id = ((u.segment as u32) << 16) | devid;
            if code == 0x2 {
                if !out.sids[..out.n].contains(&full_id) && out.n < out.sids.len() {
                    out.sids[out.n] = full_id;
                    out.n += 1;
                }
                if super::iommu::allow_fault_log(now) {
                    let (b, d, f) = (devid >> 8, (devid >> 3) & 31, devid & 7);
                    let rw = if (w0 >> 49) & 1 != 0 { "write" } else { "read" };
                    klog!(super::kernel(), "kernel: AMD-Vi device {:04x}:{b:02x}:{d:02x}.{f} refused {rw} at {w1:#x}", u.segment);
                }
            }
            head = (head + 1) & 255;
        }
        w64(u.mmio, EVT_HEAD, head << 4);
        w64(u.mmio, STATUS, 0b111);
    }
    LOCK.unlock();
}
