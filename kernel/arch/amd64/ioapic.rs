use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use kernel_core::boot::BootInfo;
use kernel_core::lock::Lock;
use kernel_core::mem::Phys;
use silica_abi::IRQ_LINES;

pub const FIRST_VECTOR: u64 = 0x30;

#[derive(Clone, Copy)]
struct IoApic {
    base: u64,
    first: u32,
    count: u32,
    id: u8,
}

struct Racy(UnsafeCell<[IoApic; 8]>);
unsafe impl Sync for Racy {}
static IOAPICS: Racy = Racy(UnsafeCell::new([IoApic { base: 0, first: 0, count: 0, id: 0 }; 8]));
static COUNT: AtomicUsize = AtomicUsize::new(0);
static REGS: Lock = Lock::new();
static LEVEL: [AtomicBool; IRQ_LINES as usize] = [const { AtomicBool::new(false) }; IRQ_LINES as usize];

fn read(phys: &Phys, base: u64, reg: u32) -> u32 {
    unsafe {
        phys.ptr(base).cast::<u32>().write_volatile(reg);
        phys.ptr(base + 0x10).cast::<u32>().read_volatile()
    }
}

fn write(phys: &Phys, base: u64, reg: u32, v: u32) {
    unsafe {
        phys.ptr(base).cast::<u32>().write_volatile(reg);
        phys.ptr(base + 0x10).cast::<u32>().write_volatile(v);
    }
}

#[cold]
#[inline(never)]
pub fn init(bi: &BootInfo, phys: &Phys) {
    let Some(madt) = super::acpi_table(bi, phys, b"APIC") else { return };
    let (mut n, mut o) = (0, 44);
    let list = unsafe { &mut *IOAPICS.0.get() };
    while o + 2 <= madt.len() && n < list.len() {
        let (ty, len) = (madt[o], madt[o + 1] as usize);
        if len < 2 || o + len > madt.len() {
            break;
        }
        if ty == 1 && len >= 12 {
            let u32_at = |i: usize| u32::from_le_bytes([madt[o + i], madt[o + i + 1], madt[o + i + 2], madt[o + i + 3]]);
            let (base, first) = (u32_at(4) as u64, u32_at(8));
            if base != 0 && base + 0x20 <= bi.phys_map_len {
                super::check_uncached(phys, base, "an I/O APIC");
                let count = (read(phys, base, 1) >> 16 & 0xFF) + 1;
                for pin in 0..count {
                    if read(phys, base, 0x10 + 2 * pin) & 1 << 16 == 0 {
                        write(phys, base, 0x10 + 2 * pin, 1 << 16);
                    }
                }
                list[n] = IoApic { base, first, count, id: madt[o + 2] };
                n += 1;
            }
        }
        o += len;
    }
    COUNT.store(n, Ordering::Release);
}

fn find(line: usize) -> Option<(u64, u32, u8)> {
    let list = unsafe { &*IOAPICS.0.get() };
    list[..COUNT.load(Ordering::Acquire)]
        .iter()
        .find(|a| line as u32 >= a.first && (line as u32) < a.first + a.count)
        .map(|a| (a.base, line as u32 - a.first, a.id))
}

pub fn lines() -> usize {
    let list = unsafe { &*IOAPICS.0.get() };
    list[..COUNT.load(Ordering::Acquire)].iter().map(|a| (a.first + a.count) as usize).max().unwrap_or(0).min(IRQ_LINES as usize)
}

pub fn ids() -> impl Iterator<Item = u8> {
    let list = unsafe { &*IOAPICS.0.get() };
    list[..COUNT.load(Ordering::Acquire)].iter().map(|a| a.id)
}

pub fn route(phys: &Phys, line: usize, apic_id: u32, level: bool, active_low: bool) -> bool {
    let Some((base, pin, id)) = find(line) else { return false };
    if line >= IRQ_LINES as usize {
        return false;
    }
    let vector = FIRST_VECTOR as u32 + line as u32;
    let (high, low) = if super::iommu::remapping() {
        let Some(h) = super::iommu::remap(phys, line, apic_id, vector as u8, level, super::iommu::ioapic_source(id)) else { return false };
        super::iommu::wire(h, vector)
    } else if apic_id > 0xFE {
        return false;
    } else {
        (apic_id << 24, vector)
    };
    LEVEL[line].store(level, Ordering::Release);
    let low = low | (active_low as u32) << 13 | (level as u32) << 15;
    REGS.lock();
    write(phys, base, 0x10 + 2 * pin, 1 << 16);
    write(phys, base, 0x11 + 2 * pin, high);
    write(phys, base, 0x10 + 2 * pin, low);
    REGS.unlock();
    true
}

pub fn retarget(phys: &Phys, line: usize, apic_id: u32) -> bool {
    let Some((base, pin, _)) = find(line) else { return false };
    if apic_id > 0xFE {
        return false;
    }
    REGS.lock();
    let low = read(phys, base, 0x10 + 2 * pin);
    write(phys, base, 0x10 + 2 * pin, low | 1 << 16);
    write(phys, base, 0x11 + 2 * pin, apic_id << 24);
    write(phys, base, 0x10 + 2 * pin, low);
    REGS.unlock();
    true
}

pub fn mask(phys: &Phys, line: usize, masked: bool) {
    let Some((base, pin, _)) = find(line) else { return };
    REGS.lock();
    let low = read(phys, base, 0x10 + 2 * pin);
    write(phys, base, 0x10 + 2 * pin, if masked { low | 1 << 16 } else { low & !(1 << 16) });
    REGS.unlock();
}

pub fn is_level(line: usize) -> bool {
    LEVEL.get(line).is_some_and(|l| l.load(Ordering::Acquire))
}
