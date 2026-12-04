//! x86_64: the `syscall` instruction, the timestamp counter and process entry.

use core::arch::asm;

/// Make a kernel call. Returns the status and the six result registers.
///
/// This is the only way into the kernel. It is safe to execute with any
/// arguments: the kernel validates every one. The typed wrappers in the
/// crate root mark the operations that can pull memory or a stack out from
/// under running code as `unsafe`.
///
/// Register contract: the kernel preserves the general registers a function
/// call preserves (rbx, rbp, rsp, r12 to r15), MXCSR and the x87 control
/// word. Like a function call, it does not preserve vector or x87 data
/// registers; that is what lets a switch to another thread inside a call
/// skip saving them.
pub fn syscall(n: u64, a: [u64; 6]) -> (u64, [u64; 6]) {
    let (status, a0, a1, a2, a3, a4, a5): (u64, u64, u64, u64, u64, u64, u64);
    // SAFETY: every register the kernel may change is declared: the result
    // registers explicitly, the rest through the calling convention's
    // caller-saved set (which includes rcx and r11, used by `syscall` itself).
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

/// The processor's timestamp counter.
pub fn timestamp() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: RDTSC only reads the counter.
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (hi as u64) << 32 | lo as u64
}

// Process entry: the kernel (for the root task) or the process manager
// starts a program here with its start-up argument in the first argument
// register and a stack. `silica_main` is the program's entry function:
// the kernel's argument registers are the C convention's except the
// fourth (r10 for rcx), copied across so the root task's entry gets the
// four words of the boot secret after the record (`root::secret`).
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

// The thread block (`crate::block`): the thread pointer is the FS base,
// which the kernel keeps for each thread and the thread sets itself
// (WRFSBASE, which the kernel enables on every processor that has it, as
// every one the user target's x86-64-v3 names does). Its word 0 is the
// pointer itself, as the ELF TLS ABI has it (variant II: thread-local data
// ends there), and the block's words follow it.

/// Where block word `i` is, from the thread pointer.
pub const BLOCK_WORD: [isize; 2] = [8, 16];
/// Bytes of the block below and from the thread pointer.
pub const BLOCK_BELOW: usize = 0;
pub const BLOCK_ABOVE: usize = 24;

/// The calling thread's thread pointer (0: none yet).
pub fn thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: reading the FS base changes nothing.
    unsafe { asm!("rdfsbase {}", out(reg) tp, options(nomem, nostack, preserves_flags)) }
    tp
}

/// Set the calling thread's thread pointer.
///
/// # Safety
/// `tp` must be a block `block_init` wrote, which stays while the thread
/// runs, with the thread-local data the thread's code expects below it.
pub unsafe fn set_thread_pointer(tp: usize) {
    // SAFETY: the caller vouches for the block; an address WRFSBASE does
    // not accept (not canonical) faults the thread, nothing else.
    unsafe { asm!("wrfsbase {}", in(reg) tp, options(nostack, preserves_flags)) }
}

/// Write a block at `tp` (the pointer itself first, then the words).
///
/// # Safety
/// `tp .. tp + BLOCK_ABOVE` must be memory the caller owns.
pub unsafe fn block_init(tp: usize, words: [usize; 2]) {
    let p = tp as *mut usize;
    // SAFETY: the caller owns the block's bytes.
    unsafe {
        p.write(tp);
        for (w, at) in words.iter().zip(BLOCK_WORD) {
            p.byte_offset(at).write(*w);
        }
    }
}

/// Block word `i` of the calling thread.
pub fn block_word(i: usize) -> usize {
    let v: usize;
    // SAFETY: a read through the FS base, of the block every thread of a
    // program has from its start (`silica_rt` sets it before anything
    // reads it); `i` is 0 or 1 (the match), inside the block.
    unsafe {
        match i {
            0 => asm!("mov {}, qword ptr fs:[8]", out(reg) v, options(nostack, readonly, preserves_flags)),
            _ => asm!("mov {}, qword ptr fs:[16]", out(reg) v, options(nostack, readonly, preserves_flags)),
        }
    }
    v
}

// A thread a program starts (`crate::thread_start` at this code): its first
// argument is a record of three words at its stack's top: the thread
// pointer, the function and its argument. The thread sets its pointer and
// calls the function, which never returns.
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
