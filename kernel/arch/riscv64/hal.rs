use super::cpu::{self, Pending, PerCpu, percpu};
use super::paging::{self, PPN, SV48, leaf, table, target};
use super::{CONSOLE_DUE, aia, console_drain, counter, iommu, plic, read_satp, sbi};
use core::arch::asm;
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::Kernel;
use kernel_core::hal::{Cache, Hal, Watched};
use kernel_core::mem::{Paddr, Phys};
use kernel_core::riscv::{PTE_A, PTE_D, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X};
use kernel_core::riscv_iommu;
use kernel_core::thread::FPU_OFFSET;
use silica_abi::Rights;

const PTE_SW_MAX_W: u64 = 1 << 8;
const PTE_SW_MAX_X: u64 = 1 << 9;
const PTE_NON_CACHEABLE: u64 = 1 << 61;
const PTE_IO: u64 = 2 << 61;
const FLOATS: u64 = 256;
const UNUSED: u64 = FLOATS + 8;
const FLUSH_MOST: u64 = 32 * 4096;

pub static MEMORY_TYPES: AtomicBool = AtomicBool::new(false);
pub static COMPARE: AtomicBool = AtomicBool::new(false);
static CODE: AtomicU64 = AtomicU64::new(1);

pub struct Riscv {
    pub count0: Cell<u64>,
    pub ns_per_tick: Cell<u64>,
    pub ticks_per_ns: Cell<u64>,
    pub kernel_root: Cell<u64>,
    pub asid_max: Cell<u64>,
}

struct Global(Kernel<Riscv>);
unsafe impl Sync for Global {}

static KERNEL: Global = Global(Kernel::new(
    Riscv {
        count0: Cell::new(0),
        ns_per_tick: Cell::new(0),
        ticks_per_ns: Cell::new(0),
        kernel_root: Cell::new(0),
        asid_max: Cell::new(0),
    },
    unsafe { Phys::direct_map() },
));

pub fn kernel() -> &'static Kernel<Riscv> {
    &KERNEL.0
}

pub fn io_bits() -> u64 {
    if MEMORY_TYPES.load(Ordering::Relaxed) { PTE_IO } else { 0 }
}

fn current_root() -> u64 {
    (read_satp() & PPN) << 12
}

fn current_asid() -> u64 {
    read_satp() >> 44 & 0xFFFF
}

pub fn flush_all() {
    unsafe { asm!("sfence.vma", options(nostack, preserves_flags)) }
}

fn flush_asid(asid: u64) {
    unsafe { asm!("sfence.vma zero, {}", in(reg) asid, options(nostack, preserves_flags)) }
}

pub fn flush_current() {
    flush_asid(current_asid());
}

#[inline(always)]
pub fn take_new_code(me: &PerCpu) {
    let code = CODE.load(Ordering::Acquire);
    if me.code.replace(code) != code {
        unsafe { asm!("fence.i", options(nostack, preserves_flags)) }
    }
}

fn load(satp: u64) {
    unsafe { asm!("csrw satp, {}", in(reg) satp, options(nostack, preserves_flags)) }
}

fn only_leaves_changed(root: Paddr, vaddr: u64, len: u64) -> bool {
    len <= FLUSH_MOST
        && (vaddr..vaddr + len).step_by(4096).all(|at| {
            let (entry, level) = paging::walk(root, at);
            level == 0 || entry & PTE_V != 0
        })
}

impl Riscv {
    #[inline(always)]
    fn ns_at(&self, count: u64) -> u64 {
        let ticks = count.wrapping_sub(self.count0.get());
        ((ticks as u128 * self.ns_per_tick.get() as u128) >> 32) as u64
    }

    fn count_at(&self, deadline: u64) -> u64 {
        let ticks = (deadline as u128 * self.ticks_per_ns.get() as u128) >> 32;
        (self.count0.get() as u128 + ticks).min(u64::MAX as u128 - 1) as u64
    }

    pub fn measure_asids(&self) {
        load(SV48 | 0xFFFF << 44 | self.kernel_root.get() >> 12);
        self.asid_max.set(current_asid());
        self.load_kernel_root();
        flush_all();
    }

    pub fn disarm(&self) {
        percpu().deadline.set(0);
        self.arm(u64::MAX);
    }

    fn arm(&self, at: u64) {
        if percpu().deadline.replace(at) == at {
            return;
        }
        if COMPARE.load(Ordering::Relaxed) {
            cpu::set_compare(at);
        } else {
            sbi::set_timer(at);
        }
    }

    pub fn load_kernel_root(&self) {
        load(SV48 | self.kernel_root.get() >> 12);
        if self.asid_max.get() == 0 {
            flush_all();
        }
    }

    fn load_root(&self, phys: &Phys, root: Paddr) {
        if root == 0 {
            return self.load_kernel_root();
        }
        if self.asid_max.get() == 0 {
            load(SV48 | root >> 12);
            return flush_all();
        }
        let me = percpu();
        let generation = me.asid_gen.get();
        let slot = unsafe { &*phys.ptr(root - 4096 + 2048 + me.index as u64 * 8).cast::<Cell<u64>>() };
        if slot.get() >> 16 == generation {
            return load(SV48 | (slot.get() & 0xFFFF) << 44 | root >> 12);
        }
        let id = me.asid_next.get();
        if id >= self.asid_max.get() {
            me.asid_next.set(1);
            me.asid_gen.set(generation + 1);
        } else {
            me.asid_next.set(id + 1);
        }
        slot.set(generation << 16 | id);
        load(SV48 | id << 44 | root >> 12);
        flush_asid(id);
    }

    fn float_leave(&self, phys: &Phys, me: &PerCpu, thread: Paddr, keep: bool) {
        let area = phys.ptr(thread + FPU_OFFSET as u64);
        if keep && cpu::float_changed() {
            unsafe { cpu::silica_float_save(area) }
        }
        if keep && cpu::vector_bytes() != 0 {
            unsafe { cpu::vectors_leave(area) }
        }
        kernel().regs(thread)[cpu::REG_FPCTL].set(cpu::float_control());
        me.fpu_active.set(false);
        cpu::float_off();
    }

    pub fn float_wanted(&self, phys: &Phys, thread: Paddr) -> bool {
        let me = percpu();
        if thread == 0 {
            return false;
        }
        if me.fpu_active.replace(true) {
            return cpu::vectors_start();
        }
        let area = phys.ptr(thread + FPU_OFFSET as u64);
        let fresh = me.fpu_need_clear.replace(false);
        let floats = if fresh { core::ptr::null() } else { area.cast_const() };
        unsafe { cpu::float_load(floats, kernel().regs(thread)[cpu::REG_FPCTL].get()) }
        if !fresh && cpu::vector_bytes() != 0 {
            unsafe { cpu::vectors_return(area) }
        }
        true
    }
}

impl Hal for Riscv {
    const IP: usize = cpu::REG_PC;
    const SP: usize = cpu::REG_SP;
    const FP: usize = cpu::REG_FP;
    const FLAGS: usize = cpu::REG_FLAGS;
    const SYS: usize = cpu::REG_A7;
    const BY_SYSCALL: usize = cpu::REG_BY_ECALL;
    const ARG: [usize; 6] = [cpu::REG_A0, cpu::REG_A0 + 1, cpu::REG_A0 + 2, cpu::REG_A0 + 3, cpu::REG_A0 + 4, cpu::REG_A0 + 5];
    const FLAGS_INIT: u64 = 0;
    const SYSCALL_LEN: u64 = 4;
    const USER_TOP: u64 = 0x0000_7FFF_FFFF_F000;
    const KERNEL_IN_ROOT: bool = true;
    const BROADCAST_CODE: bool = false;
    const ARCH_ID: u32 = silica_abi::ARCH_RISCV64;
    const TLS_REG: usize = cpu::REG_TP;

    fn fpu_size(&self) -> usize {
        match cpu::vector_bytes() as usize {
            0 => FLOATS as usize,
            bytes => cpu::VECTORS + 32 * bytes,
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_thread_state(&self, phys: &Phys, thread: Paddr) {
        let me = percpu();
        if me.fpu_active.get() {
            self.float_leave(phys, me, thread, true);
        } else if me.fpu_need_clear.replace(false) {
            phys.zero(thread + FPU_OFFSET as u64, UNUSED);
        }
    }

    fn has_1g(&self) -> bool {
        true
    }

    fn pte_table(at: Paddr) -> u64 {
        table(at)
    }
    fn pte_leaf(frame: Paddr, rights: Rights, level: u8, cache: Cache) -> u64 {
        Self::pte_leaf_max(frame, rights, rights, level, cache)
    }
    fn pte_leaf_max(frame: Paddr, rights: Rights, cap_rights: Rights, _level: u8, cache: Cache) -> u64 {
        let mut e = leaf(frame, PTE_V | PTE_R | PTE_A);
        if rights.has(Rights::READ) {
            e |= PTE_U;
            if rights.has(Rights::WRITE) {
                e |= PTE_W | PTE_D;
            }
            if rights.has(Rights::EXEC) {
                e |= PTE_X;
            }
        }
        if cap_rights.has(Rights::WRITE) {
            e |= PTE_SW_MAX_W;
        }
        if cap_rights.has(Rights::EXEC) {
            e |= PTE_SW_MAX_X;
        }
        if MEMORY_TYPES.load(Ordering::Relaxed) {
            e |= match cache {
                Cache::Normal => 0,
                Cache::Device => PTE_IO,
                Cache::WriteCombine => PTE_NON_CACHEABLE,
            };
        }
        e
    }
    fn pte_meta(pte: u64) -> (Rights, Rights, Cache) {
        let one = |bit: u64, r: Rights| if pte & bit != 0 { r.0 } else { 0 };
        let cur = one(PTE_U, Rights::READ) | one(PTE_W, Rights::WRITE) | one(PTE_X, Rights::EXEC);
        let max = Rights::READ.0 | one(PTE_SW_MAX_W, Rights::WRITE) | one(PTE_SW_MAX_X, Rights::EXEC);
        let cache = match pte & (PTE_IO | PTE_NON_CACHEABLE) {
            0 => Cache::Normal,
            PTE_NON_CACHEABLE => Cache::WriteCombine,
            _ => Cache::Device,
        };
        (Rights(cur), Rights(max), cache)
    }
    fn pte_present(pte: u64) -> bool {
        pte & PTE_V != 0
    }
    fn pte_is_leaf(pte: u64, level: u8) -> bool {
        level == 0 || pte & (PTE_R | PTE_W | PTE_X) != 0
    }
    fn pte_addr(pte: u64) -> Paddr {
        target(pte)
    }

    fn init_root(&self, phys: &Phys, root: Paddr) {
        unsafe { core::ptr::copy_nonoverlapping(phys.ptr(self.kernel_root.get() + 2048), phys.ptr(root + 2048), 2048) }
    }
    fn init_thread(&self, _phys: &Phys, _thread: Paddr) {}

    fn sync_icache(&self, _phys: &Phys, _pa: Paddr, _len: usize) {
        CODE.fetch_add(1, Ordering::Release);
    }

    fn switch_thread(&self, phys: &Phys, from: Paddr, to: Paddr, root: Paddr, other: bool) {
        if from != to {
            let k = kernel();
            let me = percpu();
            if from != 0 {
                let by_call = k.regs(from)[cpu::REG_BY_ECALL].get() != 0;
                if me.fpu_active.get() {
                    self.float_leave(phys, me, from, !by_call);
                } else if me.fpu_need_clear.get() && !by_call {
                    self.flush_thread_state(phys, from);
                }
            } else if me.fpu_active.replace(false) {
                cpu::float_off();
            }
            let regs = k.regs(to);
            me.fpu_need_clear.set(regs[cpu::REG_BY_ECALL].get() != 0);
            me.regs.set(regs.as_ptr() as u64);
        }
        if other {
            self.load_root(phys, root);
        }
    }

    fn leave_aspace(&self, root: Paddr) {
        if current_root() == root {
            self.load_kernel_root();
        }
    }

    fn tlb_flush(&self, root: Paddr, vaddr: u64, len: u64) {
        if current_root() != root {
            self.tlb_forget(root, percpu().index);
            return;
        }
        let asid = current_asid();
        if !only_leaves_changed(root, vaddr, len) {
            return flush_asid(asid);
        }
        for page in (vaddr..vaddr + len).step_by(4096) {
            unsafe { asm!("sfence.vma {}, {}", in(reg) page, in(reg) asid, options(nostack, preserves_flags)) }
        }
    }

    fn tlb_flush_every_root(&self) {
        flush_all();
    }

    fn now(&self) -> u64 {
        self.ns_at(counter())
    }

    fn set_timer(&self, deadline: u64) {
        let deadline = deadline.min(CONSOLE_DUE.load(Ordering::Relaxed));
        self.arm(if deadline == u64::MAX { u64::MAX } else { self.count_at(deadline) });
    }

    fn irq_pending(&self) -> bool {
        counter() >= percpu().deadline.get() || Pending::read().any()
    }

    fn watch_active(&self) -> bool {
        kernel_core::sched::IDLE_WATCH_NS != 0 && percpu().watch.length() != 0
    }

    fn idle_begin(&self) {
        if kernel_core::sched::IDLE_WATCH_NS != 0 {
            percpu().mode.watch();
        } else {
            percpu().mode.idle();
        }
    }

    fn timer_at(&self) -> u64 {
        match percpu().deadline.get() {
            u64::MAX => u64::MAX,
            count => self.ns_at(count),
        }
    }

    fn idle(&self, until: u64, words: Option<&[Watched]>) -> bool {
        console_drain(self.now());
        let until = until.min(CONSOLE_DUE.load(Ordering::Relaxed));
        let me = percpu();
        let budget = if kernel_core::sched::IDLE_WATCH_NS == 0 {
            0
        } else if words.is_some_and(|w| !w.is_empty()) {
            me.watch.length()
        } else if me.watch.length() == 0 {
            0
        } else {
            kernel_core::sched::IDLE_WATCH_NS
        };
        if let Some(words) = words
            && budget != 0
        {
            let end = self.now().saturating_add(budget);
            loop {
                super::irq(false);
                if !me.mode.watching() {
                    break;
                }
                let now = self.now();
                if changed(words) || now >= until {
                    me.mode.enter_kernel();
                    return true;
                }
                if now >= end {
                    if !words.is_empty() {
                        me.watch.expired();
                        me.mode.enter_kernel();
                        return false;
                    }
                    break;
                }
                core::hint::spin_loop();
            }
            if !me.mode.stop_watching() {
                me.mode.enter_kernel();
                return true;
            }
        } else if kernel_core::sched::IDLE_WATCH_NS != 0 && !me.mode.stop_watching() {
            me.mode.enter_kernel();
            return true;
        }
        if until != u64::MAX && self.count_at(until) < me.deadline.get() {
            self.set_timer(until);
        }
        let halted = self.now();
        cpu::wait();
        super::irq(false);
        let now = self.now();
        if now < until && kernel_core::sched::IDLE_WATCH_NS != 0 {
            me.watch.woken_after(now - halted);
        }
        me.mode.enter_kernel();
        true
    }

    fn cpu(&self) -> usize {
        percpu().index
    }

    fn kick(&self, cpu: usize, wait: bool) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        if !them.online.load(Ordering::Acquire) || them.mode.in_kernel() || them.mode.poke() {
            return;
        }
        self.interrupt(cpu);
        if wait {
            self.wait_in_kernel(cpu);
        }
    }

    fn interrupt(&self, cpu: usize) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        unsafe { asm!("fence rw, rw", options(nostack, preserves_flags)) }
        sbi::interrupt(them.hart.id);
    }

    fn wait_in_kernel(&self, cpu: usize) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        if !them.online.load(Ordering::Acquire) {
            return;
        }
        let mut stall = kernel_core::smp::Stall::new();
        let mut resent = false;
        while them.mode.is_user() {
            let now = self.now();
            stall.turn(now, cpu, "entered the kernel when asked");
            if !resent && stall.longer_than(now, 1_000_000_000) {
                resent = true;
                sbi::interrupt(them.hart.id);
            }
            core::hint::spin_loop();
        }
    }

    fn wait_left(&self, cpu: usize, request: &kernel_core::lock::Leave) {
        let mut stall = kernel_core::smp::Stall::new();
        while !request.answered() {
            stall.turn(self.now(), cpu, "left an address space being destroyed");
            core::hint::spin_loop();
        }
    }

    fn tlb_reset(&self) {
        let me = percpu();
        me.asid_gen.set(me.asid_gen.get() + 1);
        me.asid_next.set(1);
        self.load_kernel_root();
    }

    fn tlb_forget(&self, root: Paddr, cpu: usize) {
        kernel().phys.write_val(root - 4096 + 2048 + cpu as u64 * 8, &0u64);
    }

    fn irq_route(&self, line: usize, cpu: usize, level: bool, active_low: bool) -> bool {
        let Some(to) = cpu::percpu_of(cpu) else { return false };
        if aia::ready() { aia::route(line, &to.hart, level, active_low) } else { !active_low && plic::route(line, to.hart.context, level) }
    }

    fn irq_mask(&self, line: usize, masked: bool) {
        if aia::ready() { aia::mask(line, masked) } else { plic::mask(line, masked) }
    }

    fn irq_hold(&self, line: usize, held: bool) {
        if held || !(aia::is_level(line) || plic::is_level(line)) {
            self.irq_mask(line, held);
        }
    }

    fn irq_move(&self, line: usize, cpu: usize) -> bool {
        let Some(to) = cpu::percpu_of(cpu) else { return false };
        if aia::ready() { aia::retarget(line, &to.hart) } else { plic::retarget(line, to.hart.context) }
    }

    fn msi_first(&self) -> usize {
        if aia::ready() { aia::FIRST_LINE } else { usize::MAX }
    }

    fn msi_route(&self, line: usize, cpu: usize, source: u64) -> Option<(u64, u64)> {
        iommu::message(&super::kernel().phys, line, &cpu::percpu_of(cpu)?.hart, source)
    }

    fn msi_release(&self, line: usize) {
        iommu::unmessage(&super::kernel().phys, line);
    }

    fn io_pte_table(&self, table: Paddr, _child_level: u8) -> u64 {
        riscv_iommu::table_entry(table)
    }
    fn io_pte_leaf(&self, frame: Paddr, rights: Rights, _level: u8) -> u64 {
        riscv_iommu::page_entry(frame, rights)
    }
    fn io_top(&self) -> u64 {
        iommu::top()
    }
    fn io_large(&self) -> bool {
        true
    }
    fn io_attach(&self, phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, silica_abi::Error> {
        iommu::attach(phys, id, root)
    }
    fn io_flush(&self, phys: &Phys, root: Paddr) {
        iommu::flush(phys, root);
    }
    fn io_flush_range(&self, phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
        iommu::flush_range(phys, root, vaddr, bits, tables);
    }
    fn io_release(&self, phys: &Phys, root: Paddr) {
        iommu::release(phys, root);
    }
    fn io_taken(&self, phys: &Phys, root: Paddr) {
        iommu::taken(phys, root);
    }

    fn port_io(&self, _port: u16, _width: u8, _write: bool, _value: u32) -> u32 {
        0
    }

    fn console(&self, bytes: &[u8]) {
        super::console(bytes, self.now());
    }

    fn power_off(&self, status: u64) {
        super::write_bytes(&[]);
        #[cfg(feature = "harness")]
        super::harness::exit(super::harness::outcome(status));
        sbi::power_off(status != 0);
    }

    fn reset(&self, status: u64) {
        super::write_bytes(&[]);
        #[cfg(feature = "harness")]
        super::harness::exit(super::harness::outcome(status));
        let _ = status;
        sbi::reset();
    }
}

#[inline(always)]
fn changed(words: &[Watched]) -> bool {
    words.iter().any(|w| {
        let v = unsafe { w.at.read_volatile() };
        v & w.mask != w.seen
    })
}
