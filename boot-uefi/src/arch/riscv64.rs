use crate::efi;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use kernel_core::riscv::{PTE_A, PTE_D, PTE_R, PTE_V, PTE_W, PTE_X};

pub const MACHINE: u16 = kernel_core::elf::EM_RISCV;
pub const NOT_OURS: &str = "SILICA\\KERNEL.ELF is not a riscv64 ELF image";
pub const SPLIT_ROOTS: bool = false;
pub const MAP_ALL: bool = false;

const SV48: u64 = 9 << 60;
const CONSOLE: u64 = 0x4442_434E;
const NOBODY: u64 = u64::MAX;

static CON_OUT: AtomicPtr<efi::TextOutput> = AtomicPtr::new(core::ptr::null_mut());
static FIRMWARE_PRINTS: AtomicBool = AtomicBool::new(false);
static HART: AtomicU64 = AtomicU64::new(NOBODY);

fn sbi(extension: u64, function: u64, argument: u64) -> Option<u64> {
    let (error, value): (i64, u64);
    unsafe {
        asm!(
            "ecall",
            inout("a0") argument => error,
            inout("a1") 0u64 => value,
            in("a2") 0u64,
            in("a6") function,
            in("a7") extension,
            options(nostack),
        )
    }
    (error == 0).then_some(value)
}

pub fn counter() -> u64 {
    let v: u64;
    unsafe { asm!("rdtime {}", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

pub fn cpu_random() -> Option<u64> {
    None
}

pub fn console(st: *const efi::SystemTable) {
    CON_OUT.store(unsafe { (*st).con_out }, Ordering::Relaxed);
    FIRMWARE_PRINTS.store(sbi(0x10, 3, CONSOLE).is_some_and(|has| has != 0), Ordering::Relaxed);
    let bs = unsafe { (*st).boot_services };
    let mut found = core::ptr::null_mut();
    if unsafe { ((*bs).locate_protocol)(&efi::RISCV_BOOT, core::ptr::null_mut(), &mut found) } != efi::SUCCESS || found.is_null() {
        return;
    }
    let boot: *const efi::RiscvBoot = found.cast_const().cast();
    let mut hart = 0;
    if unsafe { ((*boot).get_boot_hart)(boot, &mut hart) } == efi::SUCCESS {
        HART.store(hart as u64, Ordering::Relaxed);
    }
}

pub fn console_from_acpi(_rsdp: u64) {}

pub fn console_after_exit() {
    CON_OUT.store(core::ptr::null_mut(), Ordering::Relaxed);
}

pub fn print(s: &str) {
    if FIRMWARE_PRINTS.load(Ordering::Relaxed) {
        for b in s.bytes() {
            let _ = sbi(CONSOLE, 2, b.into());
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
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            ".balign 16",
            "slli zero, zero, 0x1f",
            "ebreak",
            "srai zero, zero, 7",
            ".option pop",
            inout("a0") 0x20u64 => _,
            in("a1") block.as_ptr(),
            options(nostack)
        )
    }
}

pub fn halt() -> ! {
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}

pub fn present(e: u64) -> bool {
    e & PTE_V != 0
}
pub fn table(addr: u64) -> u64 {
    addr >> 2 | PTE_V
}
pub fn address(e: u64) -> u64 {
    (e >> 10 & ((1 << 44) - 1)) << 12
}
pub fn page(phys: u64, write: bool, exec: bool) -> u64 {
    phys >> 2 | PTE_V | PTE_R | PTE_A | if write { PTE_W | PTE_D } else { 0 } | if exec { PTE_X } else { 0 }
}
pub fn block(phys: u64, write: bool, exec: bool) -> u64 {
    page(phys, write, exec)
}

pub fn sync_code(_start: u64, _len: u64) {
    unsafe { asm!("fence rw, rw", "fence.i", options(nostack, preserves_flags)) }
}

pub unsafe fn handover(root: u64, _low_root: u64, entry: u64, info: u64) -> ! {
    let want = SV48 | root >> 12;
    let got: u64;
    unsafe {
        asm!(
            "csrci sstatus, 2",
            "csrw sie, zero",
            "sfence.vma",
            "csrw satp, {want}",
            "sfence.vma",
            "csrr {got}, satp",
            want = in(reg) want,
            got = out(reg) got,
            options(nostack),
        );
        if got != want {
            crate::fail("this processor has no Sv48 page tables, which Silica requires");
        }
        asm!("jr {entry}", entry = in(reg) entry, in("a0") info, in("a1") HART.load(Ordering::Relaxed), options(noreturn))
    }
}

pub fn unsupported() -> Option<&'static str> {
    (HART.load(Ordering::Relaxed) == NOBODY).then_some("firmware that says which hart it started (RISCV_EFI_BOOT_PROTOCOL)")
}
