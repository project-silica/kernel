use core::arch::asm;

pub fn syscall(n: u64, a: [u64; 6]) -> (u64, [u64; 6]) {
    let (status, a0, a1, a2, a3, a4, a5): (u64, u64, u64, u64, u64, u64, u64);
    unsafe {
        asm!(
            "svc #0",
            inout("x8") n => status,
            inout("x0") a[0] => a0,
            inout("x1") a[1] => a1,
            inout("x2") a[2] => a2,
            inout("x3") a[3] => a3,
            inout("x4") a[4] => a4,
            inout("x5") a[5] => a5,
            clobber_abi("C"),
            options(nostack),
        );
    }
    (status, [a0, a1, a2, a3, a4, a5])
}

pub fn timestamp() -> u64 {
    let v: u64;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[cfg(target_os = "silica")]
core::arch::global_asm!(
    ".section .text._start, \"ax\"",
    ".global _start",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x9, sp",
    "and x9, x9, #-16",
    "mov sp, x9",
    "bl silica_main",
    "udf #0",
);

pub const BLOCK_WORD: [isize; 2] = [-16, -8];
pub const BLOCK_BELOW: usize = 16;
pub const BLOCK_ABOVE: usize = 16;

pub fn thread_pointer() -> usize {
    let tp: usize;
    unsafe { asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack, preserves_flags)) }
    tp
}

pub unsafe fn set_thread_pointer(tp: usize) {
    unsafe { asm!("msr tpidr_el0, {}", in(reg) tp, options(nostack, preserves_flags)) }
}

pub unsafe fn block_init(tp: usize, words: [usize; 2]) {
    let p = tp as *mut usize;
    unsafe {
        p.write(0);
        p.add(1).write(0);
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
    "mov x29, #0",
    "mov x30, #0",
    "ldr x9, [x0]",
    "msr tpidr_el0, x9",
    "ldr x10, [x0, #8]",
    "ldr x0, [x0, #16]",
    "blr x10",
    "udf #0",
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
