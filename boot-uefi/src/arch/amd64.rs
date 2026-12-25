use crate::efi;
use core::arch::asm;

pub const MACHINE: u16 = kernel_core::elf::EM_AMD64;
pub const NOT_OURS: &str = "SILICA\\KERNEL.ELF is not an amd64 ELF image";
pub const SPLIT_ROOTS: bool = false;
pub const MAP_ALL: bool = true;

const COM1: u16 = 0x3F8;

fn outb(port: u16, v: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) }
}
fn inb(port: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) }
    v
}

pub fn counter() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (hi as u64) << 32 | lo as u64
}

pub fn cpu_random() -> Option<u64> {
    #[allow(unused_unsafe)]
    let (l1, l7) = unsafe { (core::arch::x86_64::__cpuid(1), core::arch::x86_64::__cpuid_count(7, 0)) };
    let step = |seed: bool| -> Option<u64> {
        let (v, ok): (u64, u8);
        unsafe {
            if seed {
                asm!("rdseed {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack));
            } else {
                asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack));
            }
        }
        (ok != 0).then_some(v)
    };
    if l7.ebx >> 18 & 1 != 0 {
        for _ in 0..64 {
            if let Some(v) = step(true) {
                return Some(v);
            }
            core::hint::spin_loop();
        }
    }
    if l1.ecx >> 30 & 1 != 0 {
        for _ in 0..16 {
            if let Some(v) = step(false) {
                return Some(v);
            }
        }
    }
    None
}

pub fn console(_st: *const efi::SystemTable) {}
pub fn console_from_acpi(_rsdp: u64) {}
pub fn console_after_exit() {}

pub fn print(s: &str) {
    for b in s.bytes() {
        let mut spins = 0;
        while inb(COM1 + 5) & 0x20 == 0 && spins < 100_000 {
            spins += 1;
        }
        outb(COM1, b);
    }
}

#[cfg(feature = "harness")]
pub fn tell(code: u8) {
    outb(0xF4, code);
}

pub fn halt() -> ! {
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

const P: u64 = 1;
const W: u64 = 2;
const A: u64 = 0x20;
const D: u64 = 0x40;
const PS: u64 = 0x80;
const G: u64 = 0x100;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000F_FFFF_FFFF_F000;

pub fn present(e: u64) -> bool {
    e & P != 0
}
pub fn table(addr: u64) -> u64 {
    addr | P | W | A
}
pub fn address(e: u64) -> u64 {
    e & ADDR
}
pub fn block(phys: u64, write: bool, exec: bool) -> u64 {
    page(phys, write, exec) | PS
}
pub fn page(phys: u64, write: bool, exec: bool) -> u64 {
    phys | P | G | A | if write { W | D } else { 0 } | if exec { 0 } else { NX }
}

pub fn sync_code(_start: u64, _len: u64) {}

pub unsafe fn handover(root: u64, _low_root: u64, entry: u64, info: u64) -> ! {
    unsafe {
        asm!(
            "cli",
            "mov ecx, 0xC0000080",
            "rdmsr",
            "or eax, 0x800",
            "wrmsr",
            "mov cr3, r8",
            "jmp r9",
            in("r8") root,
            in("r9") entry,
            in("rdi") info,
            options(noreturn)
        )
    }
}

pub fn unsupported() -> Option<&'static str> {
    kernel_core::amd64::check(|leaf, sub| {
        #[allow(unused_unsafe)]
        let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, sub) };
        [r.eax, r.ebx, r.ecx, r.edx]
    })
    .missing
}

const PCD: u64 = 1 << 4;
const PWT: u64 = 1 << 3;
pub fn block_device(phys: u64) -> u64 {
    block(phys, true, false) | PCD | PWT
}
pub fn page_device(phys: u64) -> u64 {
    page(phys, true, false) | PCD | PWT
}
pub fn page_framebuffer(phys: u64) -> u64 {
    page(phys, true, false) | PWT
}
