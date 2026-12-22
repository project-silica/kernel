//! What the arch-free kernel needs from an architecture
//! (`spec/ARCHITECTURE.md` section 6, HAL). Implemented once per
//! architecture in `kernel/arch/` and once for the host tests.

use crate::mem::{Paddr, Phys};
use silica_abi::{Error, Rights};

/// Number of words in a thread's saved register frame.
pub const NREGS: usize = 40;

/// A word an idle processor watches (`IrqWatch`, `watch.rs`): its address
/// in the kernel's window on physical memory, and what it held, under
/// `mask`, when the line was last delivered.
#[derive(Clone, Copy, Debug)]
pub struct Watched {
    pub at: *const u32,
    pub mask: u32,
    pub seen: u32,
}

impl Watched {
    /// Nothing: a placeholder in an array.
    pub const NONE: Watched = Watched { at: core::ptr::null(), mask: 0, seen: 0 };
}

/// Memory cacheability attribute for a user page-table leaf entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cache {
    /// Normal write-back cacheable RAM.
    Normal,
    /// Strongly ordered / uncached device MMIO registers.
    Device,
    /// Write-combining device memory (linear framebuffers).
    WriteCombine,
}

/// Architecture operations and constants.
pub trait Hal {
    /// Frame index of the instruction pointer.
    const IP: usize;
    /// Frame index of the stack pointer.
    const SP: usize;
    /// Frame index of the frame pointer, which the calling convention keeps.
    const FP: usize;
    /// Frame index of the flags register.
    const FLAGS: usize;
    /// Frame index of the syscall number, and of the status on return.
    const SYS: usize;
    /// Frame indices of the six syscall argument registers.
    const ARG: [usize; 6];
    /// Frame index of a word that is not 0 when a system call saved the
    /// frame (an interrupt or a fault saved it otherwise). The entry marks
    /// it before the processor says it is in the kernel, so another
    /// processor holding this one's lock, and finding its thread in the
    /// kernel, knows whether it is waiting to make a system call.
    const BY_SYSCALL: usize;
    /// Flags a new user thread starts with.
    const FLAGS_INIT: u64;
    /// Length of the syscall instruction, to restart a preempted syscall.
    const SYSCALL_LEN: u64;
    /// One past the highest user virtual address.
    const USER_TOP: u64;
    /// Whether a program's address-space root also maps the kernel, so that
    /// a processor runs the kernel through whichever root it has loaded
    /// (amd64: the upper half of every root is a copy of the kernel's,
    /// [`Hal::init_root`]), in user mode or not: idle, or waiting for its
    /// lock. Then a root's memory is reused only after every processor that
    /// has it loaded has left it (`Kernel::evict`). Where the kernel has a
    /// root of its own (aarch64: TTBR1), a program's root is used only for
    /// the program's addresses, and bringing processors out of user mode is
    /// enough.
    const KERNEL_IN_ROOT: bool;
    /// Whether hardware TLB invalidation broadcasts across all processors
    /// (`tlbi *is` on aarch64), avoiding inter-processor interrupts on
    /// permission changes.
    const BROADCAST_TLB: bool = false;
    /// Architecture identifier written to [`silica_abi::ThreadRegsBuf::arch`].
    const ARCH_ID: u32 = silica_abi::ARCH_AMD64;
    /// Frame index holding the thread's TLS base (`FS_BASE` / `TPIDR_EL0`).
    const TLS_REG: usize = 0;

    /// Make a user-supplied instruction pointer safe to return to.
    fn user_ip_ok(ip: u64) -> bool {
        ip < Self::USER_TOP
    }

    /// Mask user-supplied flags so privileged/interrupt bits cannot be altered.
    fn sanitize_flags(flags: u64) -> u64 {
        let _ = flags;
        Self::FLAGS_INIT
    }

    /// Byte size of the live extended FPU/SIMD state area for `ThreadRegs`.
    fn fpu_size(&self) -> usize {
        512
    }

    /// Validate and sanitize a user-supplied extended FPU/SIMD state buffer
    /// before copying it into a Thread object, returning the active byte count
    /// (or `Error::BadArg` if malformed).
    fn sanitize_fpu(&self, _fpu: &mut [u8; silica_abi::THREAD_FPU_BYTES]) -> Result<usize, Error> {
        Ok(self.fpu_size())
    }

    /// If `thread` currently owns live hardware FPU/TLS state on this CPU,
    /// flush it back into the Thread object before `ThreadRegs(READ)`.
    fn flush_thread_state(&self, _phys: &Phys, _thread: Paddr) {}

    /// A page-table entry pointing to the next-level table at `table`.
    fn pte_table(table: Paddr) -> u64;
    /// A leaf entry mapping `frame` at `level` (0: 4 KiB, 1: 2 MiB, 2: 1 GiB).
    fn pte_leaf(frame: Paddr, rights: Rights, level: u8, cache: Cache) -> u64;
    /// A leaf entry that also records the underlying `Frame` capability's
    /// maximum permitted rights (`cap_rights`) in hardware-ignored PTE bits so
    /// [`silica_abi::Syscall::Protect`] can enforce capability rights in O(1).
    fn pte_leaf_max(frame: Paddr, rights: Rights, cap_rights: Rights, level: u8, cache: Cache) -> u64 {
        let _ = cap_rights;
        Self::pte_leaf(frame, rights, level, cache)
    }
    /// Decode `(current_rights, max_cap_rights, cache)` from a present leaf PTE.
    fn pte_meta(pte: u64) -> (Rights, Rights, Cache) {
        let _ = pte;
        (Rights::READ, Rights::ALL, Cache::Normal)
    }
    /// Whether the hardware supports 1 GiB leaf mappings (level 2).
    fn has_1g(&self) -> bool {
        false
    }
    /// Whether the hardware has amd64 User Memory Protection Keys (`CR4.PKE`).
    fn has_pke(&self) -> bool {
        false
    }
    /// Lazily activate hardware PKE (`CR4.PKE` + `XCR0[9]`) across CPUs on the
    /// first non-zero protection key mapping.
    fn enable_pke(&self) {}
    /// Whether the hardware supports Branch Target Identification guarded pages (`FEAT_BTI`).
    fn has_bti(&self) -> bool {
        false
    }
    /// Apply optional protection key (`pkey`, 0..=15) and BTI guarded flag to a leaf PTE.
    fn pte_with_attrs(pte: u64, _pkey: u8, _guarded: bool) -> u64 {
        pte
    }
    /// Extract `(pkey, guarded)` from a present leaf PTE.
    fn pte_attrs(_pte: u64) -> (u8, bool) {
        (0, false)
    }
    /// Whether the entry maps or points to anything.
    fn pte_present(pte: u64) -> bool;
    /// Whether a present entry at `level` is a leaf.
    fn pte_is_leaf(pte: u64, level: u8) -> bool;
    /// The physical address in a present entry.
    fn pte_addr(pte: u64) -> Paddr;

    /// An entry of a device address space's table (the IOMMU's format)
    /// pointing to the next-level table at `table` (`child_level`: 0 for PT,
    /// 1 for PD, 2 for PDP). Entries of device address spaces are read with
    /// [`Hal::pte_present`], [`Hal::pte_is_leaf`] and [`Hal::pte_addr`].
    fn io_pte_table(&self, table: Paddr, _child_level: u8) -> u64 {
        Self::pte_table(table)
    }
    /// A leaf entry of a device address space: devices may read `frame`,
    /// and write it with `Rights::WRITE`.
    fn io_pte_leaf(&self, frame: Paddr, rights: Rights, level: u8) -> u64 {
        Self::pte_leaf(frame, rights, level, Cache::Normal)
    }
    /// One past the highest address a device address space translates; 0
    /// when the machine has no IOMMU the kernel drives.
    fn io_top(&self) -> u64 {
        0
    }
    /// Whether a device address space maps 2 MiB with one entry.
    fn io_large(&self) -> bool {
        false
    }
    /// From now on the device with identity `id` reaches memory through the
    /// device address space whose root table is `root` (0: reaches nothing),
    /// and nothing it cached of its previous one remains. Returns the root
    /// it was attached to before (0: none). Holding every lock.
    fn io_attach(&self, _phys: &Phys, _id: u64, _root: Paddr) -> Result<Paddr, Error> {
        Err(Error::Unsupported)
    }
    /// Mappings of the device address space `root` were removed: its
    /// devices' cached translations are dropped before this returns.
    fn io_flush(&self, _phys: &Phys, _root: Paddr) {}
    /// Mappings covering `[vaddr, vaddr + (1 << bits))` in device address space
    /// `root` were removed: drop cached translations for that range before
    /// returning (defaults to full-domain [`Hal::io_flush`]).
    fn io_flush_range(&self, phys: &Phys, root: Paddr, _vaddr: u64, _bits: u8) {
        self.io_flush(phys, root);
    }
    /// Flush CPU data-cache lines covering `[pa, pa + len)` to memory for
    /// non-coherent IOMMU page-table walks (`ECAP.C == 0`) and drain write
    /// buffers (`CAP.RWBF`) when required by hardware.
    fn io_clean(&self, _phys: &Phys, _pa: Paddr, _len: usize) {}
    /// Clean data cache to Point of Unification and synchronize instruction
    /// cache for freshly written executable bytes at `[pa, pa + len)`.
    fn sync_icache(&self, _phys: &Phys, _pa: Paddr, _len: usize) {}
    /// A frame was mapped in the device address space `root`, which has
    /// devices attached (an IOMMU that caches missing translations must be
    /// told).
    fn io_mapped(&self, _phys: &Phys, _root: Paddr) {}
    /// A frame of `1 << bits` bytes was mapped at `vaddr` in device address
    /// space `root` with devices attached (defaults to [`Hal::io_mapped`]).
    fn io_mapped_range(&self, phys: &Phys, root: Paddr, _vaddr: u64, _bits: u8) {
        self.io_mapped(phys, root);
    }
    /// The device address space `root` is going away: every device attached
    /// to it reaches nothing from now on.
    fn io_release(&self, _phys: &Phys, _root: Paddr) {}
    /// Whoever holds the device address space `root` has read how many of
    /// its devices' accesses were refused (`Inspect`): a device held quiet
    /// since its last refusal was reported is heard again.
    fn io_taken(&self, _phys: &Phys, _root: Paddr) {}
    /// The first interrupt line that is a message, not a wire.
    fn msi_first(&self) -> usize {
        usize::MAX
    }
    /// Deliver message line `line` (at least [`Hal::msi_first`]) to
    /// processor `cpu`, raised only by the device with identity `source`
    /// where the machine can enforce that. Returns the message's address
    /// and data for the device's registers; `None` when the machine cannot.
    fn msi_route(&self, _line: usize, _cpu: usize, _source: u64) -> Option<(u64, u64)> {
        None
    }
    /// Message line `line` is unbound: no device may raise it any more, and
    /// whatever the machine kept for routing it (an interrupt remapping
    /// entry, an ITS mapping and its device's table) is given back.
    fn msi_release(&self, _line: usize) {}

    /// Fill a new root table with the kernel's half of the address space.
    fn init_root(&self, phys: &Phys, root: Paddr);
    /// Give a new thread's extended-state area its initial contents. The
    /// area is the part of the Thread object from [`crate::thread::FPU_OFFSET`].
    fn init_thread(&self, phys: &Phys, thread: Paddr);
    /// Make `to` the thread this processor returns to: save `from`'s extended
    /// state (when not 0), load `to`'s, and switch to address-space root
    /// `root` (0: kernel mappings only) if it has another loaded (`other`).
    /// Without [`Hal::BROADCAST_TLB`],
    /// translations it keeps from the last time it had `root` loaded are
    /// used only if, looked at once `root` is loaded, no other processor
    /// had this one forget them ([`Hal::tlb_forget`]).
    fn switch_thread(&self, phys: &Phys, from: Paddr, to: Paddr, root: Paddr, other: bool);
    /// This processor is switching between address spaces of which one, at
    /// least, is isolated against speculative execution (`ASPACE_ISOLATED`;
    /// `entering`: the one it switches to is): nothing the previous one
    /// trained in the branch predictors or the return stack may steer the
    /// next, and while an isolated one runs its sibling thread may not steer
    /// it nor its loads bypass earlier stores. Called before
    /// [`Hal::switch_thread`].
    fn isolate(&self, entering: bool) {
        let _ = entering;
    }
    /// Leave address-space root `root` if this processor has it loaded,
    /// for the kernel's mappings only (what `switch_thread` loads for root 0).
    fn leave_aspace(&self, root: Paddr);
    /// On this processor, drop cached translations for `[vaddr, vaddr + len)`
    /// in `root`, loaded or not. Without a lock, and out of the idle wait's
    /// interrupts as well: it touches only what this processor cached.
    fn tlb_flush(&self, root: Paddr, vaddr: u64, len: u64);
    /// Broadcast TLB invalidation across all processors for `[vaddr, vaddr + len)`
    /// in `root` when [`Hal::BROADCAST_TLB`] is true.
    fn tlb_flush_all(&self, root: Paddr, vaddr: u64, len: u64) {
        self.tlb_flush(root, vaddr, len);
    }

    /// [`Hal::tlb_flush`] of everything in every program's root, keeping the
    /// loaded one loaded.
    fn tlb_flush_every_root(&self);

    /// Index of the processor running this code.
    fn cpu(&self) -> usize;
    /// [`crate::smp::cpu_slot`] of that index, which an architecture keeps
    /// beside it: finding this processor's state is then one load.
    fn cpu_slot(&self) -> usize {
        crate::smp::cpu_slot(self.cpu())
    }
    /// This processor's state in `cpus`, the kernel's table: by default its
    /// entry at [`Hal::cpu_slot`]. An architecture that keeps the entry's
    /// address beside its index ([`crate::kernel::Kernel::cpu_state_of`],
    /// recorded when the processor starts) returns it with one load, where
    /// the slot costs a mask, a shift and the table's address as well, on
    /// every lookup of the processor's state.
    fn cpu_state<'a>(&self, cpus: &'a crate::smp::CpuTable) -> &'a crate::smp::Cpu {
        cpus.at_slot(self.cpu_slot())
    }
    /// Interrupt processor `cpu` so that it enters the kernel. With `wait`,
    /// return only when it is no longer running user code: it is in the
    /// kernel, has saved its thread's registers, and will take its lock
    /// (which the caller holds) before doing anything else.
    fn kick(&self, cpu: usize, wait: bool);
    /// Interrupt processor `cpu`, whatever it does and whoever holds its
    /// lock: it calls [`crate::kernel::Kernel::interrupted`] as soon as it
    /// takes interrupts, and sees all this processor wrote before.
    fn interrupt(&self, cpu: usize);
    /// Wait for processor `cpu`, previously kicked with `wait = false`, to
    /// leave user mode (of several, all kicked before any is waited for).
    fn wait_in_kernel(&self, cpu: usize) {
        self.kick(cpu, true);
    }
    /// Return once processor `cpu`, kicked after being asked to leave a root
    /// (`request`, [`crate::lock::Leave`]), has answered: it runs on the
    /// kernel's root and will not load that one again. The caller holds
    /// `cpu`'s lock; the processor answers while it waits for it.
    fn wait_left(&self, cpu: usize, request: &crate::lock::Leave);
    /// On this processor, drop every cached user translation and load the
    /// kernel-only address space. Another processor changed or destroyed
    /// mappings this one may have cached.
    fn tlb_reset(&self);
    /// Processor `cpu` does not have `root` loaded: make its next load of
    /// `root` start with nothing cached. It may be loading it right now
    /// ([`Hal::switch_thread`]).
    fn tlb_forget(&self, root: Paddr, cpu: usize);

    /// Monotonic nanoseconds since boot.
    fn now(&self) -> u64;
    /// Ask for a timer interrupt at `deadline` (`u64::MAX`: none).
    fn set_timer(&self, deadline: u64);
    /// Whether an interrupt is waiting to be taken. Long operations poll this
    /// and restart later when it is true.
    fn irq_pending(&self) -> bool;
    /// This processor is about to wait for an interrupt and let go of its
    /// lock: from now until `idle` returns it counts as idle, not as in the
    /// kernel, so a `kick` interrupts it.
    fn idle_begin(&self);
    /// Make sure this processor's timer fires no later than `until`
    /// (monotonic nanoseconds; `u64::MAX`: no timer needed) and wait for an
    /// interrupt with interrupts enabled; return after its handler has run.
    /// A timer already armed sooner is left alone (programming it leaves a
    /// virtual machine): it fires early, this returns, and the caller idles
    /// again. When the timer armed for `until` fired, return no earlier
    /// than `until`: an architecture may arm it ahead of `until` by the time
    /// this processor takes to come out of the wait, and spin for the rest,
    /// so a deadline is met on time rather than late by the wake-up latency.
    /// Called without this processor's lock, so the handler must not touch
    /// kernel state.
    /// With `Some(words)`, watch for work first ([`crate::sched::Watch`]),
    /// and watch `words` as well (`IrqWatch`): one that no longer holds
    /// `seen` under its mask ends the wait as work would, and the caller
    /// delivers it. When the watch ends with nothing and `words` is not
    /// empty, return `false` without halting: the caller tells the devices
    /// to interrupt again (`IrqQuiet`), looks once more, and calls again
    /// with `None`, which halts without watching. Otherwise `true`.
    fn idle(&self, until: u64, words: Option<&[Watched]>) -> bool;
    /// Whether the idle wait will spin-watch before halting: when `false`,
    /// the kernel skips arming device quiet bits (`IrqQuiet`) so the device
    /// still raises interrupts to end `HLT`/`WFI`.
    fn watch_active(&self) -> bool {
        crate::sched::IDLE_WATCH_NS != 0
    }
    /// When this processor's timer fires, as it is set now (`u64::MAX`: it
    /// is not, or it has fired). Never later than it does.
    fn timer_at(&self) -> u64;
    /// Route interrupt line `line` to processor `cpu`, with the given
    /// trigger and polarity, and let it interrupt. `false` when the machine
    /// has no such line.
    fn irq_route(&self, line: usize, cpu: usize, level: bool, active_low: bool) -> bool;
    /// Hold interrupt line `line` off, or let it interrupt again.
    fn irq_mask(&self, line: usize, masked: bool);
    /// Hold line `line` off because it fired again before its waiter took
    /// its news, or let it interrupt again (`held` false). A level line
    /// stays masked until its driver acknowledges it (`IrqAck`) whatever
    /// this says. By default the line is masked.
    fn irq_hold(&self, line: usize, held: bool) {
        self.irq_mask(line, held)
    }
    /// Deliver line `line`, routed already (by [`Hal::irq_route`] or
    /// [`Hal::msi_route`]), to processor `cpu` from now on, as it was
    /// triggered before, without its device being told anything. `false`
    /// where the machine cannot: a message line whose device names the
    /// processor itself (no interrupt remapping). An interrupt already on
    /// its way may still arrive where the line went before.
    fn irq_move(&self, line: usize, cpu: usize) -> bool {
        let _ = (line, cpu);
        false
    }
    /// Port I/O (amd64). `width` is 1, 2 or 4.
    fn port_io(&self, port: u16, width: u8, write: bool, value: u32) -> u32;
    /// Write to the kernel's console.
    fn console(&self, bytes: &[u8]);
    /// Turn the machine off. A test image's kernel (`harness`) told that a
    /// test harness listens tells it `status` (0: success) instead. Returns
    /// only where that is not possible.
    fn power_off(&self, status: u64);
    /// Reset the machine (`status` as for `power_off`). Returns only where
    /// that is not possible.
    fn reset(&self, status: u64) {
        let _ = status;
    }
}
