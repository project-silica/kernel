use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::boot::RegionTable;
use kernel_core::lock::Lock;
use kernel_core::smp::MAX_CPUS;

pub const FIRST_LINE: usize = 128;
pub const LINES: usize = silica_abi::IRQ_LINES as usize - FIRST_LINE;
pub const LPI_BASE: u32 = 8192;
const ID_BITS: u32 = 14;
const EVENT_BITS: u32 = 6;
const _: () = assert!(LINES <= 1 << EVENT_BITS && LPI_BASE as usize + LINES <= 1 << ID_BITS);
const PRIORITY: u8 = 0x80;
const PAGE: u64 = 4096;
const DEVICES: usize = 128;

struct State {
    base: u64,
    translater: u64,
    props: u64,
    props_phys: u64,
    props_len: u64,
    pending: u64,
    queue: u64,
    queue_phys: u64,
    write: u64,
    itt: u64,
    itt_phys: u64,
    itt_size: u64,
    itt_owner: [u64; DEVICES],
    collections: [bool; MAX_CPUS],
    pta: bool,
    non_coherent: bool,
    line_device: [u64; LINES],
    line_cpu: [usize; LINES],
    devices: u64,
    iort: Option<&'static [u8]>,
}

struct Racy(UnsafeCell<State>);
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    base: 0,
    translater: 0,
    props: 0,
    props_phys: 0,
    props_len: 0,
    pending: 0,
    queue: 0,
    queue_phys: 0,
    write: 0,
    itt: 0,
    itt_phys: 0,
    itt_size: 0,
    itt_owner: [u64::MAX; DEVICES],
    collections: [false; MAX_CPUS],
    pta: false,
    non_coherent: false,
    line_device: [u64::MAX; LINES],
    line_cpu: [0; LINES],
    devices: 0,
    iort: None,
}));
static LOCK: Lock = Lock::new();
pub static GICR_PHYS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static READY: AtomicU64 = AtomicU64::new(0);
static PROPS_NON_COHERENT: AtomicBool = AtomicBool::new(false);

fn rd64(a: u64) -> u64 {
    unsafe { core::ptr::read_volatile(a as *const u64) }
}
fn wr64(a: u64, v: u64) {
    unsafe { core::ptr::write_volatile(a as *mut u64, v) }
}
fn rd32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn wr32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn barrier() {
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) }
}

const CACHE: u64 = 0b111 << 59 | 0b01 << 10;
const CACHE_R: u64 = 0b111 << 7 | 0b01 << 10;
const CACHE_NC: u64 = 0b001 << 59;
const CACHE_R_NC: u64 = 0b001 << 7;

fn wait_quiescent(base: u64) -> bool {
    let (t0, limit) = (super::counter(), (super::counter_frequency() / 10).max(1));
    while rd32(base) & (1 << 31) == 0 {
        if super::counter().wrapping_sub(t0) > limit {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn clear_basers(base: u64) {
    for n in 0..8u64 {
        let reg = base + 0x100 + n * 8;
        wr64(reg, rd64(reg) & !(1 << 63));
    }
}

pub fn ready() -> bool {
    READY.load(Ordering::Acquire) != 0
}

pub fn init(base: u64, phys: u64, cpus: usize, table: &mut RegionTable, iort: Option<&'static [u8]>, virt: impl Fn(u64) -> u64) -> bool {
    let s = unsafe { &mut *STATE.0.get() };
    s.iort = iort;
    let typer = rd64(base + 0x8);
    let itt_entry = (typer >> 4 & 0xF) + 1;
    let dev_bits = (typer >> 13 & 0x1F) + 1;
    s.pta = typer & 1 << 19 != 0;
    if typer & 1 == 0 || dev_bits < 16 {
        return false;
    }
    wr32(base, rd32(base) & !1);
    if !wait_quiescent(base) {
        let _ = write!(super::Out, "kernel: GIC ITS did not become quiescent after disable (GITS_CTLR {:#x})\r\n", rd32(base));
        return false;
    }
    let props_len = (1u64 << ID_BITS) - LPI_BASE as u64;
    let (Some(props), Some(pending), Some(queue)) = (
        table.carve(props_len.next_multiple_of(PAGE), 1 << 16, 1 << 20, u64::MAX),
        table.carve(cpus as u64 * 0x1_0000, 0x1_0000, 1 << 20, u64::MAX),
        table.carve(PAGE, 1 << 16, 1 << 20, u64::MAX),
    ) else {
        return false;
    };
    s.itt_size = (itt_entry << EVENT_BITS).next_multiple_of(256);
    let Some(itt) = table.carve((s.itt_size * DEVICES as u64).next_multiple_of(PAGE), 1 << 16, 1 << 20, u64::MAX) else { return false };
    for (p, len) in [(props, props_len), (pending, cpus as u64 * 0x1_0000), (queue, PAGE), (itt, s.itt_size * DEVICES as u64)] {
        unsafe { core::ptr::write_bytes(virt(p) as *mut u8, 0, len as usize) };
    }
    (s.base, s.translater, s.props, s.props_phys, s.props_len, s.pending) = (base, phys + 0x1_0040, virt(props), props, props_len, pending);
    (s.queue, s.queue_phys, s.itt, s.itt_phys) = (virt(queue), queue, virt(itt), itt);
    for n in 0..8u64 {
        let reg = base + 0x100 + n * 8;
        let v = rd64(reg);
        let (kind, entry) = (v >> 56 & 7, (v >> 48 & 0x1F) + 1);
        let entries = match kind {
            1 => {
                s.devices = 1u64 << dev_bits.min(16);
                s.devices
            }
            4 => cpus.next_power_of_two() as u64,
            _ => continue,
        };
        let mut chosen = None;
        for (ps_code, ps_bytes) in [(0u64, 4096u64), (1, 16384), (2, 65536)] {
            let pages = (entries * entry).div_ceil(ps_bytes).max(1);
            if pages > 256 {
                continue;
            }
            wr64(reg, (v & (7 << 56 | 0x1F << 48)) | (ps_code << 8));
            if (rd64(reg) >> 8) & 3 == ps_code {
                chosen = Some((ps_code, ps_bytes, pages));
                break;
            }
        }
        let Some((ps_code, ps_bytes, pages)) = chosen else {
            let _ =
                write!(super::Out, "kernel: GIC ITS BASER{n} (type {kind}) has no supported flat page size for {entries} x {entry} B\r\n");
            clear_basers(base);
            return false;
        };
        let total = pages * ps_bytes;
        let Some(t) = table.carve(total, 1 << 16, 1 << 20, u64::MAX) else {
            clear_basers(base);
            return false;
        };
        let t_va = virt(t);
        unsafe { core::ptr::write_bytes(t_va as *mut u8, 0, total as usize) };
        let pa_field = if ps_code == 2 { (t & 0x0000_FFFF_FFFF_0000) | ((t >> 36) & 0xF000) } else { t & 0x0000_FFFF_FFFF_F000 };
        let base_bits = 1 << 63 | (v & (7 << 56 | 0x1F << 48)) | pa_field | (ps_code << 8) | (pages - 1);
        wr64(reg, base_bits | CACHE);
        let got = rd64(reg);
        if got & (1 << 63) == 0 || (got >> 8) & 3 != ps_code {
            let _ = write!(super::Out, "kernel: GIC ITS BASER{n} rejected page size code {ps_code} (readback {got:#x})\r\n");
            clear_basers(base);
            return false;
        }
        if (got >> 10) & 3 == 0 {
            s.non_coherent = true;
            super::clean_inv_poc(t_va, total);
            wr64(reg, base_bits | CACHE_NC);
        }
    }
    wr64(base + 0x80, 1 << 63 | CACHE | queue);
    if (rd64(base + 0x80) >> 10) & 3 == 0 {
        s.non_coherent = true;
        super::clean_inv_poc(s.queue, PAGE);
        wr64(base + 0x80, 1 << 63 | CACHE_NC | queue);
    }
    if s.non_coherent {
        super::clean_inv_poc(s.itt, s.itt_size * DEVICES as u64);
    }
    wr64(base + 0x88, 0);
    barrier();
    wr32(base, rd32(base) | 1);
    READY.store(1, Ordering::Release);
    true
}

pub fn enable_processor(cpu: usize, gicr: u64, gicr_phys: u64) {
    if !ready() {
        return;
    }
    if rd64(gicr + 0x8) & 1 == 0 {
        return;
    }
    GICR_PHYS[cpu].store(gicr_phys, Ordering::Relaxed);
    let s = unsafe { &*STATE.0.get() };
    wr64(gicr + 0x70, s.props_phys | CACHE_R | (ID_BITS as u64 - 1));
    if (rd64(gicr + 0x70) >> 10) & 3 == 0 {
        PROPS_NON_COHERENT.store(true, Ordering::Release);
        super::clean_inv_poc(s.props, s.props_len);
        wr64(gicr + 0x70, s.props_phys | CACHE_R_NC | (ID_BITS as u64 - 1));
    }
    let pend_pa = s.pending + cpu as u64 * 0x1_0000;
    wr64(gicr + 0x78, pend_pa | CACHE_R | 1 << 62);
    if (rd64(gicr + 0x78) >> 10) & 3 == 0 {
        super::clean_inv_poc(super::PHYS_MAP_BASE + pend_pa, 0x1_0000);
        wr64(gicr + 0x78, pend_pa | CACHE_R_NC | 1 << 62);
    }
    barrier();
    wr32(gicr, rd32(gicr) | 1);
}

fn sync_prop(s: &State, n: usize) {
    if s.non_coherent || PROPS_NON_COHERENT.load(Ordering::Acquire) {
        super::clean_inv_poc(s.props + n as u64, 1);
    } else {
        barrier();
    }
}

fn command(s: &mut State, words: [u64; 4]) -> bool {
    if rd64(s.base + 0x90) & 1 != 0 {
        return false;
    }
    let at = s.write;
    for (i, w) in words.iter().enumerate() {
        unsafe { core::ptr::write_volatile((s.queue + at + i as u64 * 8) as *mut u64, *w) };
    }
    let next = (at + 32) % PAGE;
    if s.non_coherent {
        super::clean_inv_poc(s.queue + at, 32);
    } else {
        barrier();
    }
    s.write = next;
    wr64(s.base + 0x88, next);
    for _ in 0..10_000_000 {
        let creadr = rd64(s.base + 0x90);
        if creadr & 1 != 0 {
            let _ = write!(super::Out, "kernel: GIC ITS command queue stalled (GITS_CREADR {creadr:#x})\r\n");
            return false;
        }
        if creadr & 0xF_FFE0 == next {
            return true;
        }
        core::hint::spin_loop();
    }
    let _ = write!(super::Out, "kernel: GIC ITS command queue timed out\r\n");
    false
}

fn target(s: &State, cpu: usize) -> Option<u64> {
    let phys = GICR_PHYS.get(cpu)?.load(Ordering::Relaxed);
    if phys == 0 {
        return None;
    }
    Some(if s.pta { phys } else { (rd64(super::gic::GICR[cpu].load(Ordering::Relaxed) + 0x8) >> 8 & 0xFFFF) << 16 })
}

fn sync(s: &mut State, cpu: usize) -> bool {
    match target(s, cpu) {
        Some(t) => command(s, [0x05, 0, t, 0]),
        None => true,
    }
}

pub fn route(line: usize, cpu: usize, device: u64) -> Option<(u64, u64)> {
    let n = line.checked_sub(FIRST_LINE).filter(|n| *n < LINES && ready())?;
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    let r = device_id(s, device).and_then(|id| route_locked(s, n, cpu, id));
    LOCK.unlock();
    r
}

fn device_id(s: &State, device: u64) -> Option<u64> {
    let (segment, rid) = (u32::try_from(device >> 16).ok()?, (device & 0xFFFF) as u32);
    let id = match s.iort {
        Some(t) => kernel_core::acpi::iort_its_device(t, segment, rid)?,
        None if segment == 0 => rid,
        None => return None,
    };
    (u64::from(id) < s.devices).then_some(u64::from(id))
}

pub fn release(line: usize) {
    let Some(n) = line.checked_sub(FIRST_LINE).filter(|n| *n < LINES && ready()) else { return };
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    unmap_line(s, n);
    LOCK.unlock();
}

fn unmap_line(s: &mut State, n: usize) {
    let old = s.line_device[n];
    if old == u64::MAX {
        return;
    }
    let old_cpu = s.line_cpu[n];
    unsafe { core::ptr::write_volatile((s.props + n as u64) as *mut u8, PRIORITY) };
    sync_prop(s, n);
    let inv_ok = command(s, [0x0C | old << 32, n as u64, 0, 0]);
    let discard_ok = inv_ok && command(s, [0x0F | old << 32, n as u64, 0, 0]);
    s.line_device[n] = u64::MAX;
    if !s.line_device.contains(&old)
        && let Some(slot) = s.itt_owner.iter().position(|o| *o == old)
    {
        let mapd_ok = discard_ok && command(s, [0x08 | old << 32, 0, 0, 0]);
        if mapd_ok && sync(s, old_cpu) {
            s.itt_owner[slot] = u64::MAX;
        }
    } else if discard_ok {
        let _ = sync(s, old_cpu);
    }
}

fn route_locked(s: &mut State, n: usize, cpu: usize, device: u64) -> Option<(u64, u64)> {
    let rd = target(s, cpu)?;
    if !s.collections[cpu] {
        if !command(s, [0x09, 0, 1 << 63 | rd | cpu as u64, 0]) {
            return None;
        }
        s.collections[cpu] = true;
    }
    unmap_line(s, n);
    if !s.itt_owner.contains(&device) {
        let slot = s.itt_owner.iter().position(|o| *o == u64::MAX)?;
        let itt_va = s.itt + slot as u64 * s.itt_size;
        unsafe { core::ptr::write_bytes(itt_va as *mut u8, 0, s.itt_size as usize) };
        if s.non_coherent {
            super::clean_inv_poc(itt_va, s.itt_size);
        } else {
            barrier();
        }
        let itt = s.itt_phys + slot as u64 * s.itt_size;
        if !command(s, [0x08 | device << 32, EVENT_BITS as u64 - 1, 1 << 63 | itt, 0]) {
            return None;
        }
        s.itt_owner[slot] = device;
    }
    if !command(s, [0x0A | device << 32, n as u64 | (LPI_BASE as u64 + n as u64) << 32, cpu as u64, 0]) {
        return None;
    }
    s.line_device[n] = device;
    s.line_cpu[n] = cpu;
    unsafe { core::ptr::write_volatile((s.props + n as u64) as *mut u8, PRIORITY | 1) };
    sync_prop(s, n);
    if !command(s, [0x0C | device << 32, n as u64, 0, 0]) || !sync(s, cpu) {
        return None;
    }
    Some((s.translater, n as u64))
}

pub fn retarget(line: usize, cpu: usize) -> bool {
    let Some(n) = line.checked_sub(FIRST_LINE).filter(|n| *n < LINES && ready()) else { return false };
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    let device = s.line_device[n];
    let moved = match target(s, cpu) {
        Some(rd) if device != u64::MAX => {
            if !s.collections[cpu] {
                if !command(s, [0x09, 0, 1 << 63 | rd | cpu as u64, 0]) {
                    LOCK.unlock();
                    return false;
                }
                s.collections[cpu] = true;
            }
            if command(s, [0x01 | device << 32, n as u64, cpu as u64, 0]) && sync(s, cpu) {
                s.line_cpu[n] = cpu;
                true
            } else {
                false
            }
        }
        _ => false,
    };
    LOCK.unlock();
    moved
}

pub fn mask(line: usize, masked: bool) {
    let Some(n) = line.checked_sub(FIRST_LINE).filter(|n| *n < LINES && ready()) else { return };
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    let device = s.line_device[n];
    if device != u64::MAX {
        unsafe { core::ptr::write_volatile((s.props + n as u64) as *mut u8, PRIORITY | !masked as u8) };
        sync_prop(s, n);
        if command(s, [0x0C | device << 32, n as u64, 0, 0]) {
            let _ = sync(s, s.line_cpu[n]);
        }
    }
    LOCK.unlock();
}

pub fn line_of(id: u32) -> Option<usize> {
    let n = id.checked_sub(LPI_BASE)? as usize;
    (n < LINES).then_some(FIRST_LINE + n)
}
