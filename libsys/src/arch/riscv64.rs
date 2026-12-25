use core::arch::asm;

pub fn syscall(n: u64, a: [u64; 6]) -> (u64, [u64; 6]) {
    let (status, a0, a1, a2, a3, a4, a5): (u64, u64, u64, u64, u64, u64, u64);
    unsafe {
        asm!(
            "ecall",
            inout("a7") n => status,
            inout("a0") a[0] => a0,
            inout("a1") a[1] => a1,
            inout("a2") a[2] => a2,
            inout("a3") a[3] => a3,
            inout("a4") a[4] => a4,
            inout("a5") a[5] => a5,
            out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _,
            clobber_abi("C"),
            options(nostack),
        );
    }
    (status, [a0, a1, a2, a3, a4, a5])
}

pub fn timestamp() -> u64 {
    let v: u64;
    unsafe { asm!("rdtime {}", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[cfg(target_os = "silica")]
core::arch::global_asm!(
    ".section .text._start, \"ax\"",
    ".global _start",
    "_start:",
    "mv s0, zero",
    "mv ra, zero",
    "andi sp, sp, -16",
    "call silica_main",
    "unimp",
);

pub const BLOCK_WORD: [isize; 2] = [-16, -8];
pub const BLOCK_BELOW: usize = 16;
pub const BLOCK_ABOVE: usize = 0;

pub fn thread_pointer() -> usize {
    let tp: usize;
    unsafe { asm!("mv {}, tp", out(reg) tp, options(nomem, nostack, preserves_flags)) }
    tp
}

pub unsafe fn set_thread_pointer(tp: usize) {
    unsafe { asm!("mv tp, {}", in(reg) tp, options(nostack, preserves_flags)) }
}

pub unsafe fn block_init(tp: usize, words: [usize; 2]) {
    let p = tp as *mut usize;
    unsafe {
        for (w, at) in words.iter().zip(BLOCK_WORD) {
            p.byte_offset(at).write(*w);
        }
    }
}

pub fn block_word(i: usize) -> usize {
    let tp = thread_pointer();
    unsafe { (tp as *const usize).byte_offset(BLOCK_WORD[i & 1]).read() }
}

#[cfg(target_os = "silica")]
core::arch::global_asm!(
    ".section .text.silica_thread_entry, \"ax\"",
    ".global silica_thread_entry",
    "silica_thread_entry:",
    "mv s0, zero",
    "mv ra, zero",
    "ld tp, 0(a0)",
    "ld t1, 8(a0)",
    "ld a0, 16(a0)",
    "jalr t1",
    "unimp",
);

#[cfg(target_os = "silica")]
pub fn thread_entry() -> usize {
    unsafe extern "C" {
        fn silica_thread_entry();
    }
    silica_thread_entry as *const () as usize
}
#[cfg(not(target_os = "silica"))]
pub fn thread_entry() -> usize {
    0
}
