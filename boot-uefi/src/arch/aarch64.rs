use crate::efi;
use core::arch::asm;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

pub const MACHINE: u16 = kernel_core::elf::EM_AARCH64;
pub const NOT_OURS: &str = "SILICA\\KERNEL.ELF is not an aarch64 ELF image";
pub const SPLIT_ROOTS: bool = true;
pub const MAP_ALL: bool = false;

pub const MAIR: u64 = 0x00_44_04_FF;

static CON_OUT: AtomicPtr<efi::TextOutput> = AtomicPtr::new(core::ptr::null_mut());
static UART: AtomicU64 = AtomicU64::new(0);

pub fn counter() -> u64 {
    let v: u64;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

pub fn cpu_random() -> Option<u64> {
    let isar0: u64;
    unsafe { asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags)) }
    if isar0 >> 60 & 0xF == 0 {
        return None;
    }
    let step = |reseed: bool| -> Option<u64> {
        let (v, ok): (u64, u64);
        unsafe {
            if reseed {
                asm!("mrs {}, s3_3_c2_c4_1", "cset {}, ne", out(reg) v, out(reg) ok, options(nomem, nostack));
            } else {
                asm!("mrs {}, s3_3_c2_c4_0", "cset {}, ne", out(reg) v, out(reg) ok, options(nomem, nostack));
            }
        }
        (ok != 0).then_some(v)
    };
    for i in 0..80 {
        if let Some(v) = step(i < 64) {
            return Some(v);
        }
    }
    None
}

pub fn console(st: *const efi::SystemTable) {
    CON_OUT.store(unsafe { (*st).con_out }, Ordering::Relaxed);
}

pub fn console_after_exit() {
    CON_OUT.store(core::ptr::null_mut(), Ordering::Relaxed);
}

pub fn console_from_acpi(rsdp: u64) {
    if let Some(base) = spcr_uart(rsdp) {
        UART.store(base, Ordering::Relaxed);
    }
}

fn read<T: Copy>(p: u64) -> T {
    unsafe { (p as *const T).read_unaligned() }
}

fn spcr_uart(rsdp: u64) -> Option<u64> {
    if rsdp == 0 || read::<[u8; 8]>(rsdp) != *b"RSD PTR " || read::<u8>(rsdp + 15) < 2 {
        return None;
    }
    let xsdt: u64 = read(rsdp + 24);
    if xsdt == 0 || read::<[u8; 4]>(xsdt) != *b"XSDT" {
        return None;
    }
    let len = read::<u32>(xsdt + 4) as u64;
    let mut at = xsdt + 36;
    while at + 8 <= xsdt + len {
        let t: u64 = read(at);
        at += 8;
        if t == 0 || read::<[u8; 4]>(t) != *b"SPCR" || read::<u32>(t + 4) < 80 {
            continue;
        }
        let kind: u8 = read(t + 36);
        let (space, base): (u8, u64) = (read(t + 40), read(t + 44));
        if matches!(kind, 0x03 | 0x0E) && space == 0 && base != 0 {
            return Some(base);
        }
    }
    None
}

pub fn print(s: &str) {
    let uart = UART.load(Ordering::Relaxed);
    if uart != 0 {
        for b in s.bytes() {
            let mut spins = 0;
            unsafe {
                while core::ptr::read_volatile((uart + 0x18) as *const u32) & 0x20 != 0 && spins < 100_000 {
                    spins += 1;
                }
                core::ptr::write_volatile(uart as *mut u32, b as u32);
            }
        }
        return;
    }
    let out = CON_OUT.load(Ordering::Relaxed);
    if out.is_null() {
        return;
    }
    let mut wide = [0u16; 128];
    for chunk in s.as_bytes().chunks(wide.len() - 1) {
        for (i, b) in chunk.iter().enumerate() {
            wide[i] = *b as u16;
        }
        wide[chunk.len()] = 0;
        unsafe { ((*out).output_string)(out, wide.as_ptr()) };
    }
}

#[cfg(feature = "harness")]
pub fn tell(code: u8) {
    let block = [0x2_0026u64, (code as u64) << 1 | 1];
    unsafe { asm!("hlt #0xf000", in("w0") 0x20u32, in("x1") block.as_ptr(), options(nostack)) }
}

pub fn halt() -> ! {
    loop {
        unsafe { asm!("wfe", options(nomem, nostack)) }
    }
}

const VALID: u64 = 1;
const TABLE: u64 = 0b11;
const BLOCK: u64 = 0b01;
const PAGE: u64 = 0b11;
const NORMAL: u64 = 0 << 2;
const READ_ONLY: u64 = 1 << 7;
const INNER_SHAREABLE: u64 = 3 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDR: u64 = 0x0000_FFFF_FFFF_F000;

pub fn present(e: u64) -> bool {
    e & VALID != 0
}
pub fn table(addr: u64) -> u64 {
    addr | TABLE
}
pub fn address(e: u64) -> u64 {
    e & ADDR
}
fn attrs(write: bool, exec: bool) -> u64 {
    NORMAL | INNER_SHAREABLE | AF | UXN | if write { 0 } else { READ_ONLY } | if exec { 0 } else { PXN }
}
pub fn block(phys: u64, write: bool, exec: bool) -> u64 {
    phys | BLOCK | attrs(write, exec)
}
pub fn page(phys: u64, write: bool, exec: bool) -> u64 {
    phys | PAGE | attrs(write, exec)
}

pub fn sync_code(start: u64, len: u64) {
    let ctr: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) }
    let line = 4u64 << (ctr >> 16 & 0xF);
    let mut a = start & !(line - 1);
    while a < start + len {
        unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack, preserves_flags)) }
        a += line;
    }
    unsafe { asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack, preserves_flags)) }
}

fn tcr() -> u64 {
    let mmfr0: u64;
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack, preserves_flags)) }
    let ips = (mmfr0 & 0xF).min(6);
    let asid16 = if mmfr0 >> 4 & 0xF == 2 { 1u64 << 36 } else { 0 };
    let half = |shift: u32| (16u64 | 1 << 8 | 1 << 10 | 3 << 12) << shift;
    half(0) | half(16) | 2 << 30 | ips << 32 | asid16
}

pub unsafe fn handover(root: u64, low_root: u64, entry: u64, info: u64) -> ! {
    unsafe {
        asm!(
            "msr daifset, #0xf",
            "mrs x9, CurrentEL",
            "cmp x9, #8",
            "b.ne 2f",
            "mrs x10, sctlr_el2",
            "bic x10, x10, #1",
            "msr sctlr_el2, x10",
            "isb",
            "mov x10, #(1 << 31)",
            "msr hcr_el2, x10",
            "isb",
            "mrs x10, cnthctl_el2",
            "orr x10, x10, #3",
            "msr cnthctl_el2, x10",
            "msr cntvoff_el2, xzr",
            "mrs x10, mpidr_el1",
            "msr vmpidr_el2, x10",
            "mrs x10, midr_el1",
            "msr vpidr_el2, x10",
            "mrs x10, id_aa64pfr0_el1",
            "ubfx x10, x10, #24, #4",
            "cbz x10, 3f",
            "mrs x10, icc_sre_el2",
            "orr x10, x10, #0x1",
            "orr x10, x10, #0x8",
            "msr icc_sre_el2, x10",
            "isb",
            "msr ich_hcr_el2, xzr",
            "3:",
            "mov x10, #0x33ff",
            "msr cptr_el2, x10",
            "msr hstr_el2, xzr",
            "ldr x10, =0x30d00800",
            "msr sctlr_el1, x10",
            "mov x10, #0x3c5",
            "msr spsr_el2, x10",
            "adr x10, 2f",
            "msr elr_el2, x10",
            "isb",
            "eret",
            "2:",
            "mov x10, #(3 << 20)",
            "msr cpacr_el1, x10",
            "mrs x9, sctlr_el1",
            "bic x10, x9, #1",
            "msr sctlr_el1, x10",
            "isb",
            "msr mair_el1, x4",
            "msr tcr_el1, x5",
            "msr ttbr0_el1, x2",
            "msr ttbr1_el1, x3",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "orr x9, x9, #1",
            "orr x9, x9, #(1 << 2)",
            "orr x9, x9, #(1 << 12)",
            "msr sctlr_el1, x9",
            "isb",
            "br x1",
            in("x0") info,
            in("x1") entry,
            in("x2") low_root,
            in("x3") root,
            in("x4") MAIR,
            in("x5") tcr(),
            options(noreturn)
        )
    }
}

pub fn unsupported() -> Option<&'static str> {
    None
}
