use super::{kernel_phys, read_satp};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::boot::{KERNEL_BASE, PHYS_MAP_BASE, Region, RegionKind, RegionTable};
use kernel_core::riscv::{PTE_A, PTE_D, PTE_G, PTE_R, PTE_V, PTE_W, PTE_X};

pub const PAGE: u64 = 4096;
pub const BLOCK: u64 = 2 << 20;
pub const SV48: u64 = 9 << 60;
pub const PPN: u64 = (1 << 44) - 1;
pub const DEVICE_BASE: u64 = 0xFFFF_FF00_0000_0000;
pub const DIRECT_MAX: u64 = DEVICE_BASE - PHYS_MAP_BASE;
pub const EARLY_MAX: u64 = 512 << 30;

pub const READ: u64 = PTE_V | PTE_R | PTE_A | PTE_G;
pub const WRITE: u64 = READ | PTE_W | PTE_D;
const CODE: u64 = READ | PTE_X;

#[repr(C, align(4096))]
pub struct Table(UnsafeCell<[u64; 512]>);
unsafe impl Sync for Table {}
impl Table {
    pub const fn new() -> Table {
        Table(UnsafeCell::new([0; 512]))
    }
}

static DEVICE_HIGH: AtomicU64 = AtomicU64::new(0);
static DEVICE_BLOCKS: AtomicU64 = AtomicU64::new(0);
static DEVICE_USED: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    static __kernel_start: u8;
    static __rodata_start: u8;
    static __data_start: u8;
    static __data_end: u8;
    static __kernel_end: u8;
}

pub fn image() -> [u64; 5] {
    [&raw const __kernel_start, &raw const __rodata_start, &raw const __data_start, &raw const __data_end, &raw const __kernel_end]
        .map(|p| p as u64)
}

pub const fn table(at: u64) -> u64 {
    at >> 2 | PTE_V
}

pub const fn leaf(at: u64, flags: u64) -> u64 {
    at >> 2 | flags
}

pub const fn target(entry: u64) -> u64 {
    (entry >> 10 & PPN) << 12
}

fn entry(table: u64, i: u64) -> *mut u64 {
    (PHYS_MAP_BASE + table + i * 8) as *mut u64
}

pub fn walk(root: u64, at: u64) -> (u64, u8) {
    let mut table = root;
    let mut level = 3u8;
    loop {
        let e = unsafe { entry(table, at >> (12 + 9 * level) & 511).read() };
        if level == 0 || e & PTE_V == 0 || e & (PTE_R | PTE_W | PTE_X) != 0 {
            return (e, level);
        }
        table = target(e);
        level -= 1;
    }
}

struct Builder {
    root: u64,
    next: u64,
    end: u64,
}

impl Builder {
    fn page(&mut self) -> u64 {
        assert!(self.next < self.end, "the kernel's page tables need more pages than were counted");
        let at = self.next;
        self.next += PAGE;
        at
    }

    fn map(&mut self, mut va: u64, mut pa: u64, end: u64, flags: u64) {
        while pa < end {
            let level = (0..3u64).rev().find(|l| (va | pa) & ((PAGE << (9 * l)) - 1) == 0 && end - pa >= PAGE << (9 * l)).unwrap_or(0);
            let mut table_at = self.root;
            for l in (level + 1..=3).rev() {
                let e = entry(table_at, va >> (12 + 9 * l) & 511);
                unsafe {
                    if e.read() & PTE_V == 0 {
                        e.write(table(self.page()));
                    }
                    table_at = target(e.read());
                }
            }
            unsafe { entry(table_at, va >> (12 + 9 * level) & 511).write(leaf(pa, flags)) }
            va += PAGE << (9 * level);
            pa += PAGE << (9 * level);
        }
    }
}

pub fn held(r: &Region) -> bool {
    r.kind != RegionKind::Firmware as u32 && r.kind != RegionKind::Withheld as u32
}

pub fn build(regions: &mut RegionTable) -> u64 {
    let count = 10 + 5 * regions.as_slice().len() as u64;
    let Some(at) = regions.carve(count * PAGE, PAGE, 0, EARLY_MAX) else { panic!("no memory for the kernel's page tables") };
    unsafe { core::ptr::write_bytes((PHYS_MAP_BASE + at) as *mut u8, 0, (count * PAGE) as usize) }
    let mut b = Builder { root: at, next: at + PAGE, end: at + count * PAGE };
    let [start, rodata, data, data_end, end] = image();
    for (lo, hi, flags) in [(start, rodata, CODE), (rodata, data, READ), (data, data_end, WRITE), (data_end + PAGE, end, WRITE)] {
        b.map(lo, kernel_phys(lo), kernel_phys(hi), flags);
    }
    let image = (kernel_phys(start), kernel_phys(end));
    for r in regions.as_slice().iter().filter(|r| held(r)) {
        for (lo, hi) in [(r.base, (r.base + r.len).min(image.0)), (r.base.max(image.1), r.base + r.len)] {
            if lo < hi {
                b.map(PHYS_MAP_BASE + lo, lo, hi, WRITE);
            }
        }
    }
    let (high, blocks) = (b.page(), b.page());
    unsafe {
        entry(at, DEVICE_BASE >> 39 & 511).write(table(high));
        entry(high, 0).write(table(blocks));
    }
    DEVICE_HIGH.store(high, Ordering::Relaxed);
    DEVICE_BLOCKS.store(blocks, Ordering::Relaxed);
    unsafe { asm!("sfence.vma", "csrw satp, {}", "sfence.vma", in(reg) SV48 | at >> 12, options(nostack)) }
    at
}

pub fn stacks(blocks: u64) {
    unsafe { entry(DEVICE_HIGH.load(Ordering::Relaxed), 1).write(table(blocks)) }
    super::hal::flush_all();
}

pub fn device(phys: u64, len: u64) -> Option<u64> {
    let first = phys & !(BLOCK - 1);
    let blocks = phys.checked_add(len.max(1))?.div_ceil(BLOCK) - first / BLOCK;
    let used = DEVICE_USED.load(Ordering::Relaxed);
    if used + blocks > 512 {
        return None;
    }
    DEVICE_USED.store(used + blocks, Ordering::Relaxed);
    for b in 0..blocks {
        unsafe { entry(DEVICE_BLOCKS.load(Ordering::Relaxed), used + b).write(leaf(first + b * BLOCK, WRITE | super::io_bits())) }
    }
    unsafe { asm!("sfence.vma", options(nostack)) }
    Some(DEVICE_BASE + used * BLOCK + (phys - first))
}

pub fn verify_stack(top: u64) {
    let root = (read_satp() & PPN) << 12;
    let base = top - super::STACK_SIZE as u64;
    let (guard, _) = walk(root, base - 1);
    let (first, _) = walk(root, base);
    assert!(
        guard & PTE_V == 0 && first & (WRITE | PTE_X) == WRITE,
        "invalid kernel stack mappings at {base:#x}: guard {guard:#x}, stack {first:#x}"
    );
}

pub fn verify_image() {
    let root = (read_satp() & PPN) << 12;
    let [start, rodata, data, data_end, _] = image();
    for (at, flags) in [(start, CODE), (rodata - PAGE, CODE), (rodata, READ), (data, WRITE), (data_end - PAGE, WRITE)] {
        let (e, _) = walk(root, at);
        assert!(e & (WRITE | CODE) == flags, "the kernel's page at {at:#x} is mapped {e:#x}, not {flags:#x}");
        let (alias, _) = walk(root, PHYS_MAP_BASE + kernel_phys(at));
        assert!(alias & PTE_V == 0, "the kernel's page at {at:#x} is mapped a second time");
    }
    assert!(walk(root, KERNEL_BASE - PAGE).0 & PTE_V == 0 && walk(root, PHYS_MAP_BASE).0 & PTE_V == 0);
}
