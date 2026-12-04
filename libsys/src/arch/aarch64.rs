//! aarch64: the `svc` instruction, the generic timer's counter and process entry.

use core::arch::asm;

/// Make a kernel call. Returns the status and the six result registers.
///
/// This is the only way into the kernel. It is safe to execute with any
/// arguments: the kernel validates every one. The typed wrappers in the
/// crate root mark the operations that can pull memory or a stack out from
/// under running code as `unsafe`.
///
/// Register contract: the call number goes in x8 and the status comes back
/// there; arguments and results are x0 to x5. The kernel preserves the
/// registers a function call preserves (x19 to x29, sp, and FPCR and FPSR)
/// and, like a function call, not the vector registers.
pub fn syscall(n: u64, a: [u64; 6]) -> (u64, [u64; 6]) {
    let (status, a0, a1, a2, a3, a4, a5): (u64, u64, u64, u64, u64, u64, u64);
    // SAFETY: every register the kernel may change is declared: the result
    // registers explicitly, the rest through the calling convention's
    // caller-saved set.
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

/// The generic timer's virtual count (readable from user mode).
pub fn timestamp() -> u64 {
    let v: u64;
    // SAFETY: reading the counter; ISB keeps it in program order.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

// Process entry: the kernel (for the root task) or the process manager
// starts a program here with its start-up argument in x0 and a stack.
// `silica_main` is the program's entry function.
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

// The thread block (`crate::block`): the thread pointer is TPIDR_EL0, which
// the kernel keeps for each thread and the thread sets itself. The ELF TLS
// ABI (variant I) keeps the 16 bytes from it for the runtime and puts
// thread-local data after them; the block's words are the 16 bytes below
// it, which nothing else uses.

/// Where block word `i` is, from the thread pointer.
pub const BLOCK_WORD: [isize; 2] = [-16, -8];
/// Bytes of the block below and from the thread pointer.
pub const BLOCK_BELOW: usize = 16;
pub const BLOCK_ABOVE: usize = 16;

/// The calling thread's thread pointer (0: none yet).
pub fn thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: reading TPIDR_EL0 changes nothing.
    unsafe { asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack, preserves_flags)) }
    tp
}

/// Set the calling thread's thread pointer.
///
/// # Safety
/// `tp` must be a block `block_init` wrote, which stays while the thread
/// runs, with the thread-local data the thread's code expects after it.
pub unsafe fn set_thread_pointer(tp: usize) {
    // SAFETY: the caller vouches for the block.
    unsafe { asm!("msr tpidr_el0, {}", in(reg) tp, options(nostack, preserves_flags)) }
}

/// Write a block at `tp` (its words, and the 16 reserved bytes cleared).
///
/// # Safety
/// `tp - BLOCK_BELOW .. tp + BLOCK_ABOVE` must be memory the caller owns.
pub unsafe fn block_init(tp: usize, words: [usize; 2]) {
    let p = tp as *mut usize;
    // SAFETY: the caller owns the block's bytes.
    unsafe {
        p.write(0);
        p.add(1).write(0);
        for (w, at) in words.iter().zip(BLOCK_WORD) {
            p.byte_offset(at).write(*w);
        }
    }
}

/// Block word `i` of the calling thread.
pub fn block_word(i: usize) -> usize {
    let tp = thread_pointer();
    // SAFETY: the block every thread of a program has from its start
    // (`silica_rt` sets it before anything reads it); `i` is 0 or 1.
    unsafe { (tp as *const usize).byte_offset(BLOCK_WORD[i & 1]).read() }
}

// A thread a program starts (`crate::thread_start` at this code): its first
// argument is a record of three words at its stack's top: the thread
// pointer, the function and its argument.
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

/// Where a thread a program starts begins (`silica_thread_entry`).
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
