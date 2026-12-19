//! ARM SMMUv3 DMA confinement (IHI 0070), discovered from ACPI `IORT` (Node Type 4).
//!
//! Uses Stage-2 AArch64 4 KiB 4-level translation tables (matching `kernel-core`'s
//! radix walker), a linear Stream Table per SMMUv3 unit (defaulting every StreamID
//! to `Valid=1, Config=Abort`), Command Queue with `CMD_TLBI_S2_IPA` page-selective
//! invalidation + synchronous `CMD_SYNC`, and Event Queue fault draining.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::boot::RegionTable;
use kernel_core::hal::Hal as _;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use silica_abi::{Error, Rights};

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 8;
const DOMAINS: usize = 256;
const MMIO_SIZE: u64 = 0x2_0000;
const LOG2_CMDQ: u32 = 8; // 256 entries * 16 B = 4 KiB
const LOG2_EVTQ: u32 = 7; // 128 entries * 32 B = 4 KiB
const MAX_LOG2_SID: u32 = 10; // up to 1024 linear STEs = 64 KiB per unit

// SMMUv3 register offsets (IHI 0070 §6.3).
const IDR0: u64 = 0x0000;
const IDR1: u64 = 0x0004;
const IDR5: u64 = 0x0014;
const CR0: u64 = 0x0020;
const CR0ACK: u64 = 0x0024;
const CR1: u64 = 0x0028;
const CR2: u64 = 0x002C;
const IRQ_CTRL: u64 = 0x0050;
const IRQ_CTRLACK: u64 = 0x0054;
const GERROR: u64 = 0x0060;
const GERRORN: u64 = 0x0064;
const STRTAB_BASE: u64 = 0x0080;
const STRTAB_BASE_CFG: u64 = 0x0088;
const CMDQ_BASE: u64 = 0x0090;
const CMDQ_PROD: u64 = 0x0098;
const CMDQ_CONS: u64 = 0x009C;
const EVENTQ_BASE: u64 = 0x00A0;
const EVENTQ_PROD: u64 = 0x00A8;
const EVENTQ_CONS: u64 = 0x00AC;

const CR0_SMMUEN: u32 = 1 << 0;
const CR0_EVENTQEN: u32 = 1 << 2;
const CR0_CMDQEN: u32 = 1 << 3;
const ANSWER_NS: u64 = 10_000_000;

#[derive(Clone, Copy)]
struct Unit {
    base: u64,
    mmio: u64,
    strtab: u64,
    cmdq: u64,
    evtq: u64,
    max_sids: u32,
    oas: u32,
    coherent: bool,
    event_gsiv: u32,
}

const UNIT_EMPTY: Unit = Unit { base: 0, mmio: 0, strtab: 0, cmdq: 0, evtq: 0, max_sids: 0, oas: 0, coherent: true, event_gsiv: 0 };

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    iort: &'static [u8],
    domains: [u64; DOMAINS / 64],
    four_levels: bool,
    any_noncoherent: bool,
}

struct Racy(UnsafeCell<State>);
// SAFETY: initialized by boot CPU before APs use it; afterwards touched only under `LOCK`.
unsafe impl Sync for Racy {}

static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [UNIT_EMPTY; MAX_UNITS],
    n: 0,
    iort: &[],
    domains: [1, 0, 0, 0],
    four_levels: true,
    any_noncoherent: false,
}));
static LOCK: Lock = Lock::new();
static TOP: AtomicU64 = AtomicU64::new(0);
static NONCOHERENT: AtomicBool = AtomicBool::new(false);

pub struct Refused {
    pub sids: [u32; 8],
    pub n: usize,
}

#[inline(always)]
pub fn top() -> u64 {
    TOP.load(Ordering::Acquire)
}

#[inline(always)]
pub fn io_pte_table(table: Paddr) -> u64 {
    table | 0b11
}

#[inline(always)]
pub fn io_pte_leaf(frame: Paddr, rights: Rights, level: u8) -> u64 {
    // Stage-2 AArch64 4 KiB granule: AF=1, SH=InnerShareable(3), MemAttr=Normal WB(0xF),
    // S2AP[0]=Read, S2AP[1]=Write, type=0b11 (L3 page) or 0b01 (L2 2 MiB block).
    let mut e = frame | (1 << 10) | (3 << 8) | (0xF << 2) | (1 << 6);
    if rights.has(Rights::WRITE) {
        e |= 1 << 7;
    }
    e | if level == 0 { 0b11 } else { 0b01 }
}

fn r32(mmio: u64, reg: u64) -> u32 {
    // SAFETY: SMMUv3 MMIO register mapped as device memory at boot.
    unsafe { ((mmio + reg) as *const u32).read_volatile() }
}
fn w32(mmio: u64, reg: u64, v: u32) {
    // SAFETY: as for `r32`.
    unsafe { ((mmio + reg) as *mut u32).write_volatile(v) }
}
fn w64(mmio: u64, reg: u64, v: u64) {
    // SAFETY: as for `r32`.
    unsafe { ((mmio + reg) as *mut u64).write_volatile(v) }
}

fn word(phys: &Phys, pa: u64) -> *mut u64 {
    phys.ptr(pa).cast::<u64>()
}

fn header(phys: &Phys, root: Paddr) -> *mut u64 {
    word(phys, root - PAGE + 2048)
}

fn sync_mem(phys: &Phys, coherent: bool, pa: u64, len: usize) {
    if !coherent {
        super::clean_poc(phys.ptr(pa) as u64, len as u64);
    } else {
        core::sync::atomic::fence(Ordering::SeqCst);
    }
}

fn wait_ack(u: &Unit, reg: u64, mask: u32, want: u32) -> bool {
    let start = super::kernel().hal.now();
    while (r32(u.mmio, reg) & mask) != want {
        if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn submit_cmds(phys: &Phys, u: &Unit, cmds: &[[u64; 2]]) {
    let qsize = 1u32 << LOG2_CMDQ;
    let idx_mask = qsize - 1;
    let wrap_bit = qsize;
    let mut prod = r32(u.mmio, CMDQ_PROD);
    let sync_cmd = [0x46u64, 0u64]; // CMD_SYNC CS=0
    for c in cmds.iter().chain(core::iter::once(&sync_cmd)) {
        let slot = (prod & idx_mask) as u64;
        let at = u.cmdq + slot * 16;
        // SAFETY: command queue slot owned by kernel under `LOCK`.
        unsafe {
            word(phys, at).write_volatile(c[0]);
            word(phys, at + 8).write_volatile(c[1]);
        }
        sync_mem(phys, u.coherent, at, 16);
        let next_idx = (prod + 1) & idx_mask;
        let next_wrap = if next_idx == 0 { (prod ^ wrap_bit) & wrap_bit } else { prod & wrap_bit };
        prod = next_wrap | next_idx;
    }
    w32(u.mmio, CMDQ_PROD, prod);
    let start = super::kernel().hal.now();
    let want = prod & (wrap_bit | idx_mask);
    while (r32(u.mmio, CMDQ_CONS) & (wrap_bit | idx_mask)) != want {
        if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
            panic!("SMMUv3 at {:#x} command queue timeout (prod={prod:#x} cons={:#x})", u.base, r32(u.mmio, CMDQ_CONS));
        }
        core::hint::spin_loop();
    }
}

fn cmd_cfgi_ste(sid: u32) -> [u64; 2] {
    [0x03u64 | ((sid as u64) << 32), 1]
}

fn cmd_tlbi_vmall(vmid: u64) -> [u64; 2] {
    [0x28u64 | ((vmid & 0xFFFF) << 32), 0]
}

fn cmd_tlbi_s2_ipa(vmid: u64, vaddr: u64) -> [u64; 2] {
    [0x2Au64 | ((vmid & 0xFFFF) << 32), vaddr & !0xFFF]
}

fn oas_bits(oas: u32) -> u32 {
    match oas & 7 {
        0 => 32,
        1 => 36,
        2 => 40,
        3 => 42,
        4 => 44,
        _ => 48,
    }
}

/// Discover and initialize SMMUv3 hardware units from ACPI `IORT`.
#[cold]
#[inline(never)]
pub fn init(iort: Option<&'static [u8]>, phys: &Phys, table: &mut RegionTable, map_mmio: impl Fn(u64, u64) -> Option<u64>) {
    let Some(iort) = iort else { return };
    // SAFETY: boot processor, alone.
    let s = unsafe { &mut *STATE.0.get() };
    s.iort = iort;
    let mut min_oas_bits = 48u32;

    for node in silica_formats::acpi::iort_smmuv3_nodes(iort) {
        if s.n >= MAX_UNITS {
            s.n = 0;
            return;
        }
        let Some(mmio) = map_mmio(node.base, MMIO_SIZE) else {
            s.n = 0;
            return;
        };
        let idr0 = r32(mmio, IDR0);
        let idr1 = r32(mmio, IDR1);
        let idr5 = r32(mmio, IDR5);
        // Require Stage-2 translation (`S2P`), AArch64 table format (`TTF[1]`), and 4 KiB granule.
        if (idr0 & 1) == 0 || ((idr0 >> 12) & 0b10) == 0 || (idr5 & (1 << 4)) == 0 {
            s.n = 0;
            return;
        }
        let sid_bits = (idr1 & 0x3F).min(MAX_LOG2_SID);
        let max_sids = 1u32 << sid_bits;
        let oas = idr5 & 7;
        min_oas_bits = min_oas_bits.min(oas_bits(oas));
        let coherent = (node.flags & 1) != 0 || (idr0 & (1 << 4)) != 0;
        s.any_noncoherent |= !coherent;

        let strtab_pages = ((max_sids as u64) * 64).div_ceil(PAGE);
        let Some(mem) = table.carve((strtab_pages + 2) * PAGE, (strtab_pages * PAGE).max(PAGE), 0, u64::MAX) else {
            s.n = 0;
            return;
        };
        phys.zero(mem, (strtab_pages + 2) * PAGE);
        let strtab = mem;
        let cmdq = mem + strtab_pages * PAGE;
        let evtq = cmdq + PAGE;

        // Pre-populate all STEs as Valid=1, Config=0b000 (Abort all DMA).
        for sid in 0..max_sids {
            // SAFETY: freshly carved zeroed stream table owned by kernel.
            unsafe { word(phys, strtab + (sid as u64) * 64).write_volatile(1) };
        }
        sync_mem(phys, coherent, strtab, (strtab_pages * PAGE) as usize);

        let u = Unit { base: node.base, mmio, strtab, cmdq, evtq, max_sids, oas, coherent, event_gsiv: node.event_gsiv };
        // Disable SMMU before configuring tables.
        w32(mmio, CR0, 0);
        if !wait_ack(&u, CR0ACK, CR0_SMMUEN | CR0_CMDQEN | CR0_EVENTQEN, 0) {
            s.n = 0;
            return;
        }
        w32(mmio, CR1, (3 << 10) | (1 << 8) | (1 << 6) | (3 << 4) | (1 << 2) | 1);
        w32(mmio, CR2, 1 << 1); // RECINVSID
        w64(mmio, STRTAB_BASE, strtab | (1u64 << 62));
        w32(mmio, STRTAB_BASE_CFG, sid_bits);
        w64(mmio, CMDQ_BASE, cmdq | (1u64 << 62) | LOG2_CMDQ as u64);
        w32(mmio, CMDQ_PROD, 0);
        w32(mmio, CMDQ_CONS, 0);
        w64(mmio, EVENTQ_BASE, evtq | (1u64 << 62) | LOG2_EVTQ as u64);
        w32(mmio, EVENTQ_PROD, 0);
        w32(mmio, EVENTQ_CONS, 0);
        // Acknowledge any stale global errors.
        let gerr = r32(mmio, GERROR);
        w32(mmio, GERRORN, gerr);

        w32(mmio, CR0, CR0_CMDQEN | CR0_EVENTQEN);
        if !wait_ack(&u, CR0ACK, CR0_CMDQEN | CR0_EVENTQEN, CR0_CMDQEN | CR0_EVENTQEN) {
            s.n = 0;
            return;
        }
        // Invalidate all STE & TLB caches before enabling translation.
        submit_cmds(phys, &u, &[[0x04, 31], [0x2C, 0]]);
        w32(mmio, CR0, CR0_SMMUEN | CR0_CMDQEN | CR0_EVENTQEN);
        if !wait_ack(&u, CR0ACK, CR0_SMMUEN, CR0_SMMUEN) {
            s.n = 0;
            return;
        }
        if node.event_gsiv >= super::gic::SPI_BASE {
            w32(mmio, IRQ_CTRL, 1 << 2);
            let _ = wait_ack(&u, IRQ_CTRLACK, 1 << 2, 1 << 2);
            super::gic::route((node.event_gsiv - super::gic::SPI_BASE) as usize, super::gic::my_affinity(), false);
        }
        s.units[s.n] = u;
        s.n += 1;
    }

    if s.n == 0 {
        return;
    }
    s.four_levels = min_oas_bits >= 40;
    let ipa_bits = if s.four_levels { 48u32.min(min_oas_bits) } else { 39 };
    NONCOHERENT.store(s.any_noncoherent, Ordering::Release);
    TOP.store(1u64 << ipa_bits, Ordering::Release);
}

pub fn clean(phys: &Phys, pa: Paddr, len: usize) {
    if NONCOHERENT.load(Ordering::Acquire) {
        super::clean_poc(phys.ptr(pa) as u64, len as u64);
    }
}

fn resolve_unit<'a>(s: &'a State, id: u64) -> Option<(usize, u32)> {
    let seg = (id >> 16) as u32;
    let rid = (id & 0xFFFF) as u32;
    let (base, sid) = silica_formats::acpi::iort_smmuv3_stream(s.iort, seg, rid)?;
    let idx = s.units[..s.n].iter().position(|u| u.base == base && sid < u.max_sids)?;
    Some((idx, sid))
}

pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    if top() == 0 || id >> 32 != 0 {
        return Err(Error::Unsupported);
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &mut *STATE.0.get() };
    let res = (|| -> Result<Paddr, Error> {
        let (u_idx, sid) = resolve_unit(s, id).ok_or(Error::Unsupported)?;
        let u = s.units[u_idx];
        let skip = if s.four_levels { 0 } else { PAGE };
        let ste_pa = u.strtab + (sid as u64) * 64;
        // SAFETY: STE inside kernel-owned linear Stream Table under `LOCK`.
        unsafe {
            let ste = word(phys, ste_pa);
            let old_w0 = ste.read_volatile();
            let old_w2 = ste.add(2).read_volatile();
            let old_w3 = ste.add(3).read_volatile();
            let old_cfg = (old_w0 >> 1) & 7;
            let old_root = if old_cfg == 0b110 { (old_w3 & 0x000F_FFFF_FFFF_F000) - skip } else { 0 };
            if old_root == root {
                return Ok(old_root);
            }
            let mut vmid = 0u64;
            if root != 0 {
                vmid = *header(phys, root);
                if vmid == 0 {
                    vmid = (1..DOMAINS).find(|d| s.domains[d / 64] & (1 << (d % 64)) == 0).ok_or(Error::NoMemory)? as u64;
                    s.domains[vmid as usize / 64] |= 1 << (vmid % 64);
                    *header(phys, root) = vmid;
                }
            }
            if old_root != 0 {
                let old_vmid = old_w2 & 0xFFFF;
                // Transition safely through Abort (V=1, Config=0b000).
                ste.write_volatile(1);
                sync_mem(phys, u.coherent, ste_pa, 64);
                submit_cmds(phys, &u, &[cmd_cfgi_ste(sid), cmd_tlbi_vmall(old_vmid)]);
                let h = header(phys, old_root);
                *h.add(1) -= 1;
                if *h.add(1) == 0 {
                    *h = 0;
                    s.domains[old_vmid as usize / 64] &= !(1 << (old_vmid % 64));
                }
            }
            if root != 0 {
                let (t0sz, sl0) = if s.four_levels { (16u64, 2u64) } else { (25u64, 1u64) };
                let w2 = (vmid & 0xFFFF)
                    | (t0sz << 32)
                    | (sl0 << 38)
                    | (1u64 << 40) // S2IR0 WB
                    | (1u64 << 42) // S2OR0 WB
                    | (3u64 << 44) // S2SH0 ISH
                    | ((u.oas as u64 & 7) << 48)
                    | (1u64 << 51) // S2AA64
                    | (1u64 << 53) // S2AFFD
                    | (1u64 << 56); // S2R
                ste.add(2).write_volatile(w2);
                ste.add(3).write_volatile((root + skip) & 0x000F_FFFF_FFFF_F000);
                sync_mem(phys, u.coherent, ste_pa + 16, 16);
                // Publish V=1, Config=0b110 (Stage-2 translate).
                ste.write_volatile(1 | (0b110 << 1));
                sync_mem(phys, u.coherent, ste_pa, 64);
                submit_cmds(phys, &u, &[cmd_cfgi_ste(sid), cmd_tlbi_vmall(vmid)]);
                *header(phys, root).add(1) += 1;
            }
            Ok(old_root)
        }
    })();
    LOCK.unlock();
    res
}

pub fn flush(phys: &Phys, root: Paddr) {
    if top() == 0 {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let (s, vmid) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if vmid != 0 {
        for u in &s.units[..s.n] {
            submit_cmds(phys, u, &[cmd_tlbi_vmall(vmid)]);
        }
    }
    LOCK.unlock();
}

pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8) {
    if top() == 0 {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let (s, vmid) = unsafe { (&*STATE.0.get(), *header(phys, root)) };
    if vmid != 0 {
        // Page-selective `CMD_TLBI_S2_IPA` for single 4 KiB pages; domain-wide for larger ranges.
        let cmd = if bits == 12 { cmd_tlbi_s2_ipa(vmid, vaddr) } else { cmd_tlbi_vmall(vmid) };
        for u in &s.units[..s.n] {
            submit_cmds(phys, u, &[cmd]);
        }
    }
    LOCK.unlock();
}

pub fn release(phys: &Phys, root: Paddr) {
    if top() == 0 {
        return;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    unsafe {
        let s = &mut *STATE.0.get();
        let vmid = *header(phys, root);
        let skip = if s.four_levels { 0 } else { PAGE };
        let target = root + skip;
        if vmid != 0 {
            for u in &s.units[..s.n] {
                let mut detached = false;
                for sid in 0..u.max_sids {
                    let ste_pa = u.strtab + (sid as u64) * 64;
                    let ste = word(phys, ste_pa);
                    let w0 = ste.read_volatile();
                    if ((w0 >> 1) & 7) == 0b110 && (ste.add(3).read_volatile() & 0x000F_FFFF_FFFF_F000) == target {
                        ste.write_volatile(1);
                        sync_mem(phys, u.coherent, ste_pa, 64);
                        submit_cmds(phys, u, &[cmd_cfgi_ste(sid)]);
                        detached = true;
                    }
                }
                if detached {
                    submit_cmds(phys, u, &[cmd_tlbi_vmall(vmid)]);
                }
            }
            let h = header(phys, root);
            *h = 0;
            *h.add(1) = 0;
            s.domains[vmid as usize / 64] &= !(1 << (vmid % 64));
        }
    }
    LOCK.unlock();
}

pub fn is_event_irq(intid: u32) -> bool {
    if top() == 0 || intid < super::gic::SPI_BASE {
        return false;
    }
    // SAFETY: `units[..n]` is immutable after boot.
    let s = unsafe { &*STATE.0.get() };
    s.units[..s.n].iter().any(|u| u.event_gsiv == intid)
}

pub fn fault(phys: &Phys) -> Refused {
    let mut out = Refused { sids: [0; 8], n: 0 };
    if top() == 0 {
        return out;
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let qsize = 1u32 << LOG2_EVTQ;
    let idx_mask = qsize - 1;
    let wrap_bit = qsize;
    for (u_idx, u) in s.units[..s.n].iter().enumerate() {
        let mut cons = r32(u.mmio, EVENTQ_CONS);
        let prod = r32(u.mmio, EVENTQ_PROD);
        let mut budget = 64u32;
        while (cons & (wrap_bit | idx_mask)) != (prod & (wrap_bit | idx_mask)) && budget > 0 {
            budget -= 1;
            let slot = (cons & idx_mask) as u64;
            let at = u.evtq + slot * 32;
            // SAFETY: event queue slot owned by kernel.
            let w0 = unsafe { word(phys, at).read_volatile() };
            let sid = (w0 >> 32) as u32;
            let encoded = ((u_idx as u32) << 24) | (sid & 0x00FF_FFFF);
            if !out.sids[..out.n].contains(&encoded) && out.n < out.sids.len() {
                out.sids[out.n] = encoded;
                out.n += 1;
            }
            let next_idx = (cons + 1) & idx_mask;
            let next_wrap = if next_idx == 0 { (cons ^ wrap_bit) & wrap_bit } else { cons & wrap_bit };
            cons = next_wrap | next_idx;
        }
        w32(u.mmio, EVENTQ_CONS, cons);
    }
    LOCK.unlock();
    out
}

pub fn space_of(phys: &Phys, encoded: u32) -> Paddr {
    if top() == 0 {
        return 0;
    }
    let u_idx = (encoded >> 24) as usize;
    let sid = encoded & 0x00FF_FFFF;
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let s = unsafe { &*STATE.0.get() };
    let root = if u_idx < s.n && sid < s.units[u_idx].max_sids {
        let u = s.units[u_idx];
        let skip = if s.four_levels { 0 } else { PAGE };
        // SAFETY: STE inside kernel-owned linear Stream Table.
        unsafe {
            let ste = word(phys, u.strtab + (sid as u64) * 64);
            if ((ste.read_volatile() >> 1) & 7) == 0b110 { (ste.add(3).read_volatile() & 0x000F_FFFF_FFFF_F000) - skip } else { 0 }
        }
    } else {
        0
    };
    LOCK.unlock();
    root
}
