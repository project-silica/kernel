use core::arch::asm;

pub fn syscall(n: u64, a: [u64; 6]) -> (u64, [u64; 6]) {
    let (status, a0, a1, a2, a3, a4, a5): (u64, u64, u64, u64, u64, u64, u64);
    unsafe {
        asm!(
            "syscall",
            inout("rax") n => status,
            inout("rdi") a[0] => a0,
            inout("rsi") a[1] => a1,
            inout("rdx") a[2] => a2,
            inout("r10") a[3] => a3,
            inout("r8") a[4] => a4,
            inout("r9") a[5] => a5,
            clobber_abi("sysv64"),
            options(nostack),
        );
    }
    (status, [a0, a1, a2, a3, a4, a5])
}

pub fn timestamp() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (hi as u64) << 32 | lo as u64
}

#[cfg(target_os = "silica")]
core::arch::global_asm!(
    ".section .text._start, \"ax\"",
    ".global _start",
    "_start:",
    "xor ebp, ebp",
    "and rsp, -16",
    "mov rcx, r10",
    "call silica_main",
    "ud2",
);

pub const BLOCK_WORD: [isize; 2] = [8, 16];
pub const BLOCK_BELOW: usize = 0;
pub const BLOCK_ABOVE: usize = 24;

pub fn thread_pointer() -> usize {
    let tp: usize;
    unsafe { asm!("rdfsbase {}", out(reg) tp, options(nomem, nostack, preserves_flags)) }
    tp
}

pub unsafe fn set_thread_pointer(tp: usize) {
    unsafe { asm!("wrfsbase {}", in(reg) tp, options(nostack, preserves_flags)) }
}

pub unsafe fn block_init(tp: usize, words: [usize; 2]) {
    let p = tp as *mut usize;
    unsafe {
        p.write(tp);
        for (w, at) in words.iter().zip(BLOCK_WORD) {
            p.byte_offset(at).write(*w);
        }
    }
}

pub fn block_word(i: usize) -> usize {
    let v: usize;
    unsafe {
        match i {
            0 => asm!("mov {}, qword ptr fs:[8]", out(reg) v, options(nostack, readonly, preserves_flags)),
            _ => asm!("mov {}, qword ptr fs:[16]", out(reg) v, options(nostack, readonly, preserves_flags)),
        }
    }
    v
}

#[cfg(target_os = "silica")]
core::arch::global_asm!(
    ".section .text.silica_thread_entry, \"ax\"",
    ".global silica_thread_entry",
    "silica_thread_entry:",
    "xor ebp, ebp",
    "mov rax, [rdi]",
    "wrfsbase rax",
    "mov rax, [rdi + 8]",
    "mov rdi, [rdi + 16]",
    "and rsp, -16",
    "call rax",
    "ud2",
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
