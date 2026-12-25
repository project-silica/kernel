mod amd_vi;
mod cpu;
mod fbcon;
#[cfg(feature = "harness")]
mod harness;
mod ioapic;
mod iommu;
mod serial;
mod smp;

use core::arch::asm;
use core::cell::Cell;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use cpu::percpu;
use cpu::{cpuid, rdmsr, rdtsc, wrmsr};
use kernel_core::boot::{BOOT_MAGIC, BOOT_VERSION, BootInfo, Cmdline, PHYS_MAP_BASE, Region, RegionTable};
use kernel_core::hal::Hal;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::root::RootSpec;
use kernel_core::thread::FPU_OFFSET;
use kernel_core::{Kernel, klog};
use silica_abi::Rights;

const REG_RAX: usize = 0;
const REG_RDX: usize = 3;
const REG_RSI: usize = 4;
const REG_RDI: usize = 5;
const REG_RBP: usize = 6;
const REG_R8: usize = 7;
const REG_R9: usize = 8;
const REG_R10: usize = 9;
const REG_RIP: usize = 15;
const REG_RFLAGS: usize = 16;
const REG_RSP: usize = 17;
const REG_FS_BASE: usize = 18;
const REG_GS_BASE: usize = 19;
const REG_BY_SYSCALL: usize = 20;
const REG_FPCTL: usize = 21;
const REG_PKRU: usize = 22;

pub(super) const PTE_P: u64 = 1;
pub(super) const PTE_W: u64 = 2;
const PTE_U: u64 = 4;
const PTE_PWT: u64 = 0x08;
const PTE_PCD: u64 = 0x10;
const PTE_A: u64 = 0x20;
const PTE_D: u64 = 0x40;
const PTE_PS: u64 = 0x80;
const PTE_SW_MAX_W: u64 = 1 << 9;
const PTE_SW_MAX_X: u64 = 1 << 10;
const PTE_NX: u64 = 1 << 63;
pub(super) const PTE_ADDR: u64 = 0x000F_FFFF_FFFF_F000;

const TIMER_VECTOR: u64 = 0x20;
const KICK_VECTOR: u64 = 0xF1;
pub const FORGET_VECTOR: u64 = 0xF4;
const SPURIOUS_VECTOR: u64 = 0xFF;
const MSR_APIC_BASE: u32 = 0x1B;
const MSR_TSC_DEADLINE: u32 = 0x6E0;
const MSR_X2APIC_EOI: u32 = 0x80B;
const MSR_X2APIC_SVR: u32 = 0x80F;
const MSR_X2APIC_IRR0: u32 = 0x820;
const MSR_X2APIC_LVT_TIMER: u32 = 0x832;
const MSR_X2APIC_TIMER_COUNT: u32 = 0x838;
const MSR_X2APIC_TIMER_NOW: u32 = 0x839;
const MSR_X2APIC_TIMER_DIVIDE: u32 = 0x83E;
const MSR_FS_BASE: u32 = 0xC000_0100;
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

pub struct AMD64 {
    tsc_hz: Cell<u64>,
    tsc0: Cell<u64>,
    ns_per_tick: Cell<u64>,
    ticks_per_ns: Cell<u64>,
    kernel_root: Cell<u64>,
    apic_per_ns: Cell<u64>,
    slide: Cell<u64>,
    xsave_kind: Cell<u8>,
    xsave_size: Cell<usize>,
    xcr0: Cell<u64>,
    xgetbv1: Cell<bool>,
    fpu_mode: core::sync::atomic::AtomicU8,
    fsgsbase: Cell<bool>,
    pcid: Cell<bool>,
    invpcid: Cell<bool>,
    pdpe1gb: Cell<bool>,
    pke: Cell<bool>,
    mitigations: Cell<u8>,
    spec_ctrl: Cell<bool>,
    ibpb: Cell<bool>,
    spec_base: Cell<u64>,
    spec_isolated: Cell<u64>,
}

struct Global(Kernel<AMD64>);
unsafe impl Sync for Global {}

static KERNEL: Global = Global(Kernel::new(
    AMD64 {
        tsc_hz: Cell::new(0),
        tsc0: Cell::new(0),
        ns_per_tick: Cell::new(0),
        ticks_per_ns: Cell::new(0),
        kernel_root: Cell::new(0),
        apic_per_ns: Cell::new(0),
        slide: Cell::new(0),
        xsave_kind: Cell::new(0),
        xsave_size: Cell::new(512),
        xcr0: Cell::new(0),
        xgetbv1: Cell::new(false),
        fpu_mode: core::sync::atomic::AtomicU8::new(0),
        fsgsbase: Cell::new(false),
        pcid: Cell::new(false),
        invpcid: Cell::new(false),
        pdpe1gb: Cell::new(false),
        pke: Cell::new(false),
        mitigations: Cell::new(0),
        spec_ctrl: Cell::new(false),
        ibpb: Cell::new(false),
        spec_base: Cell::new(0),
        spec_isolated: Cell::new(0),
    },
    unsafe { Phys::direct_map() },
));

pub fn kernel() -> &'static Kernel<AMD64> {
    &KERNEL.0
}

impl Hal for AMD64 {
    const IP: usize = REG_RIP;
    const SP: usize = REG_RSP;
    const FP: usize = REG_RBP;
    const FLAGS: usize = REG_RFLAGS;
    const SYS: usize = REG_RAX;
    const BY_SYSCALL: usize = REG_BY_SYSCALL;
    const ARG: [usize; 6] = [REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9];
    const FLAGS_INIT: u64 = 0x202;
    const SYSCALL_LEN: u64 = 2;
    const USER_TOP: u64 = 0x0000_7FFF_FFFF_F000;
    const KERNEL_IN_ROOT: bool = true;
    const ARCH_ID: u32 = silica_abi::ARCH_AMD64;
    const TLS_REG: usize = REG_FS_BASE;

    fn sanitize_flags(flags: u64) -> u64 {
        (flags & 0x0025_0DD5) | Self::FLAGS_INIT
    }

    fn fpu_size(&self) -> usize {
        self.xsave_size.get().min(silica_abi::THREAD_FPU_BYTES)
    }

    #[cold]
    #[inline(never)]
    fn sanitize_fpu(&self, fpu: &mut [u8; silica_abi::THREAD_FPU_BYTES]) -> Result<usize, silica_abi::Error> {
        let mxcsr = u32::from_le_bytes(fpu[24..28].try_into().unwrap()) & 0xFFBF;
        fpu[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        let allowed = self.xcr0.get();
        let xstate_bv = u64::from_le_bytes(fpu[512..520].try_into().unwrap()) & allowed;
        fpu[512..520].copy_from_slice(&xstate_bv.to_le_bytes());
        let xcomp_bv = if self.xsave_kind.get() == 2 { (1u64 << 63) | allowed } else { 0u64 };
        fpu[520..528].copy_from_slice(&xcomp_bv.to_le_bytes());
        fpu[528..576].fill(0);
        Ok(self.fpu_size())
    }

    #[cold]
    #[inline(never)]
    fn flush_thread_state(&self, phys: &Phys, thread: Paddr) {
        let regs = kernel().regs(thread);
        let area = phys.ptr(thread + FPU_OFFSET as u64);
        let kind = self.xsave_kind.get();
        unsafe {
            let mut hw = [0u32; 2];
            asm!("stmxcsr [{p}]", "fnstcw [{p} + 4]", p = in(reg) hw.as_mut_ptr(), options(nostack));
            regs[REG_FPCTL].set(hw[0] as u64 | (hw[1] as u64) << 32);
            match kind {
                2 => asm!("xsaves64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
                1 => asm!("xsaveopt64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
                _ => asm!("xsave64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
            }
            let (fs, gs): (u64, u64);
            if self.fsgsbase.get() {
                asm!("rdfsbase {f}", "swapgs", "rdgsbase {g}", "swapgs", f = out(reg) fs, g = out(reg) gs, options(nostack, nomem));
            } else {
                fs = rdmsr(MSR_FS_BASE);
                gs = rdmsr(MSR_KERNEL_GS_BASE);
            }
            regs[REG_FS_BASE].set(fs);
            regs[REG_GS_BASE].set(gs);
        }
    }

    fn has_1g(&self) -> bool {
        self.pdpe1gb.get()
    }
    fn has_pke(&self) -> bool {
        self.pke.get()
    }
    fn enable_pke(&self) {
        self.activate_pke();
    }
    fn pte_with_attrs(pte: u64, pkey: u8, _guarded: bool) -> u64 {
        (pte & !(0xFu64 << 59)) | (((pkey as u64) & 0xF) << 59)
    }
    fn pte_attrs(pte: u64) -> (u8, bool) {
        (((pte >> 59) & 0xF) as u8, false)
    }

    fn pte_table(table: Paddr) -> u64 {
        table | PTE_P | PTE_W | PTE_U | PTE_A
    }
    fn pte_leaf(frame: Paddr, rights: Rights, level: u8, cache: kernel_core::hal::Cache) -> u64 {
        Self::pte_leaf_max(frame, rights, rights, level, cache)
    }
    #[inline(always)]
    fn pte_leaf_max(frame: Paddr, rights: Rights, cap_rights: Rights, level: u8, cache: kernel_core::hal::Cache) -> u64 {
        let mut e = frame | PTE_P | PTE_A;
        if rights.has(Rights::READ) {
            e |= PTE_U;
        }
        if rights.has(Rights::WRITE) {
            e |= PTE_W | PTE_D;
        }
        if !rights.has(Rights::EXEC) {
            e |= PTE_NX;
        }
        if level >= 1 {
            e |= PTE_PS;
        }
        if cap_rights.has(Rights::WRITE) {
            e |= PTE_SW_MAX_W;
        }
        if cap_rights.has(Rights::EXEC) {
            e |= PTE_SW_MAX_X;
        }
        match cache {
            kernel_core::hal::Cache::Normal => {}
            kernel_core::hal::Cache::Device => e |= PTE_PCD,
            kernel_core::hal::Cache::WriteCombine => e |= PTE_PWT,
        }
        e
    }
    fn pte_meta(pte: u64) -> (Rights, Rights, kernel_core::hal::Cache) {
        let mut cur = 0u8;
        if pte & PTE_U != 0 {
            cur |= Rights::READ.0;
        }
        if pte & PTE_W != 0 {
            cur |= Rights::WRITE.0;
        }
        if pte & PTE_NX == 0 {
            cur |= Rights::EXEC.0;
        }
        let mut max = Rights::READ.0;
        if pte & PTE_SW_MAX_W != 0 {
            max |= Rights::WRITE.0;
        }
        if pte & PTE_SW_MAX_X != 0 {
            max |= Rights::EXEC.0;
        }
        let cache = if pte & PTE_PCD != 0 {
            kernel_core::hal::Cache::Device
        } else if pte & PTE_PWT != 0 {
            kernel_core::hal::Cache::WriteCombine
        } else {
            kernel_core::hal::Cache::Normal
        };
        (Rights(cur), Rights(max), cache)
    }
    fn pte_present(pte: u64) -> bool {
        pte & PTE_P != 0
    }
    fn pte_is_leaf(pte: u64, level: u8) -> bool {
        level == 0 || pte & PTE_PS != 0
    }
    fn pte_addr(pte: u64) -> Paddr {
        pte & PTE_ADDR
    }

    fn io_pte_table(&self, table: Paddr, child_level: u8) -> u64 {
        if amd_vi::active() { amd_vi::io_pte_table(table, child_level) } else { table | PTE_P | PTE_W }
    }
    fn io_pte_leaf(&self, frame: Paddr, rights: Rights, level: u8) -> u64 {
        if amd_vi::active() {
            amd_vi::io_pte_leaf(frame, rights, level == 1)
        } else {
            frame | PTE_P | if rights.has(Rights::WRITE) { PTE_W } else { 0 } | if level == 1 { PTE_PS } else { 0 }
        }
    }
    fn io_top(&self) -> u64 {
        iommu::top()
    }
    fn io_large(&self) -> bool {
        iommu::large()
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
    fn io_clean(&self, phys: &Phys, pa: Paddr, len: usize) {
        iommu::clean(phys, pa, len);
    }
    fn io_mapped_range(&self, phys: &Phys, root: Paddr, vaddr: u64, bits: u8) {
        iommu::mapped_range(phys, root, vaddr, bits);
    }
    fn io_release(&self, phys: &Phys, root: Paddr) {
        iommu::release(phys, root);
    }
    fn io_taken(&self, phys: &Phys, root: Paddr) {
        iommu::taken(phys, root);
    }
    fn msi_first(&self) -> usize {
        ioapic::lines()
    }
    fn isolate(&self, entering: bool) {
        unsafe {
            if self.spec_ctrl.get() {
                wrmsr(0x48, self.spec_base.get() | if entering { self.spec_isolated.get() } else { 0 });
            }
            if self.ibpb.get() {
                wrmsr(0x49, 1);
            }
            asm!(
                "mov {n:e}, 16",
                "2:",
                "call 3f",
                "int3",
                "3:",
                "call 4f",
                "int3",
                "4:",
                "dec {n:e}",
                "jnz 2b",
                "add rsp, 256",
                n = out(reg) _,
            );
        }
    }
    fn msi_release(&self, line: usize) {
        iommu::unremap(&kernel().phys, line);
    }
    fn msi_route(&self, line: usize, cpu: usize, source: u64) -> Option<(u64, u64)> {
        let apic = cpu::percpu_of(cpu)?.apic_id;
        if line >= silica_abi::IRQ_LINES as usize {
            return None;
        }
        let vector = ioapic::FIRST_VECTOR + line as u64;
        if iommu::remapping() {
            if !iommu::unit_remaps(&kernel().phys, source) {
                return None;
            }
            let sid = u16::try_from(source).ok()?;
            let handle = iommu::remap(&kernel().phys, line, apic, vector as u8, false, Some(sid))?;
            return Some(iommu::message(handle));
        }
        (apic < 0xFF).then_some((0xFEE0_0000 | (apic as u64) << 12, vector))
    }

    fn init_root(&self, phys: &Phys, root: Paddr) {
        unsafe { core::ptr::copy_nonoverlapping(phys.ptr(self.kernel_root.get() + 2048), phys.ptr(root + 2048), 2048) }
    }

    fn init_thread(&self, phys: &Phys, thread: Paddr) {
        let area = thread + FPU_OFFSET as u64;
        phys.write_val(area, &0x037Fu16);
        phys.write_val(area + 24, &MXCSR_DEFAULT);
        if self.xsave_kind.get() == 2 {
            phys.write_val(area + 520, &(1u64 << 63 | self.xcr0.get()));
        }
    }

    #[inline(always)]
    fn switch_thread(&self, phys: &Phys, from: Paddr, to: Paddr, root: Paddr, other: bool) {
        if from != to {
            let to_regs = kernel().regs(to);
            let (fs, gs) = (to_regs[REG_FS_BASE].get(), to_regs[REG_GS_BASE].get());
            unsafe {
                let mut hw = [0u32; 2];
                asm!("stmxcsr [{p}]", "fnstcw [{p} + 4]", p = in(reg) hw.as_mut_ptr(), options(nostack));
                let from_regs = if from != 0 { Some(kernel().regs(from)) } else { None };
                if let Some(regs) = from_regs {
                    if regs[REG_BY_SYSCALL].get() != 0 {
                        regs[REG_FPCTL].set(hw[0] as u64 | (hw[1] as u64) << 32);
                    } else {
                        let area = phys.ptr(from + FPU_OFFSET as u64);
                        match self.xsave_kind.get() {
                            2 => asm!("xsaves64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
                            1 => asm!("xsaveopt64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
                            _ => asm!("xsave64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack)),
                        }
                    }
                }
                if to_regs[REG_BY_SYSCALL].get() != 0 {
                    let ctl = to_regs[REG_FPCTL].get();
                    let ctl = [ctl as u32, (ctl >> 32) as u32];
                    let mode = self.fpu_mode.load(core::sync::atomic::Ordering::Relaxed);
                    if mode == 1 {
                        let x87: u32;
                        asm!(
                            "vzeroall", "mov ecx, 1", "xgetbv", "and eax, 1", "jz 2f", "fninit", "2:",
                            out("eax") x87, out("ecx") _, out("edx") _, options(nostack, nomem),
                        );
                        if x87 != 0 {
                            hw[1] = FCW_DEFAULT;
                        }
                    } else if mode == 0 {
                        self.restore(INIT_STATE.0.get().cast());
                        hw = [MXCSR_DEFAULT, FCW_DEFAULT];
                    } else {
                        hw = self.switch_fpu_pke_slow(from_regs, to_regs, mode, hw);
                    }
                    if ctl[0] != hw[0] {
                        asm!("ldmxcsr [{p}]", p = in(reg) ctl.as_ptr(), options(nostack));
                    }
                    if ctl[1] & 0xFFFF != hw[1] & 0xFFFF {
                        asm!("fldcw [{p} + 4]", p = in(reg) ctl.as_ptr(), options(nostack));
                    }
                } else {
                    if self.fpu_mode.load(core::sync::atomic::Ordering::Relaxed) & 2 != 0 {
                        self.save_pkru_slow(from_regs);
                    }
                    self.restore(phys.ptr(to + FPU_OFFSET as u64));
                }
                let (old_fs, old_gs): (u64, u64);
                if self.fsgsbase.get() {
                    asm!(
                        "rdfsbase {of}", "cmp {of}, {nf}", "je 2f", "wrfsbase {nf}", "2:",
                        "swapgs", "rdgsbase {og}", "cmp {og}, {ng}", "je 3f", "wrgsbase {ng}", "3:", "swapgs",
                        of = out(reg) old_fs, nf = in(reg) fs, og = out(reg) old_gs, ng = in(reg) gs,
                        options(nostack, nomem),
                    );
                } else {
                    old_fs = rdmsr(MSR_FS_BASE);
                    old_gs = rdmsr(MSR_KERNEL_GS_BASE);
                    wrmsr(MSR_FS_BASE, fs);
                    wrmsr(MSR_KERNEL_GS_BASE, gs);
                }
                if let Some(regs) = from_regs {
                    regs[REG_FS_BASE].set(old_fs);
                    regs[REG_GS_BASE].set(old_gs);
                }
                cpu::set_regs(to_regs.as_ptr() as u64);
            }
        }
        if other {
            self.load_root(phys, root);
        }
    }

    fn leave_aspace(&self, root: Paddr) {
        if cpu::read_cr3() & PTE_ADDR == root {
            unsafe { cpu::write_cr3(self.cr3_for(&kernel().phys, self.kernel_root.get())) }
        }
    }

    fn tlb_flush(&self, root: Paddr, vaddr: u64, len: u64) {
        let cr3 = cpu::read_cr3();
        if cr3 & PTE_ADDR != root {
            if self.invpcid.get() {
                let me = percpu();
                let slot = self.pcid_of(&kernel().phys, root, me.index).load(Ordering::Relaxed);
                if slot >> 12 == me.pcid_gen.get() {
                    let pcid = slot & 0xFFF;
                    if pcid != 0 {
                        if len > 32 * 4096 {
                            invpcid_exec(1, pcid, 0);
                        } else {
                            for page in (vaddr..vaddr + len).step_by(4096) {
                                invpcid_exec(0, pcid, page);
                            }
                        }
                    }
                    return;
                }
            }
            self.tlb_forget(root, percpu().index);
            return;
        }
        if len > 32 * 4096 {
            if self.invpcid.get() && (cr3 & 0xFFF) != 0 {
                invpcid_exec(1, cr3 & 0xFFF, 0);
                return;
            }
            unsafe { cpu::write_cr3(cr3 & !(1 << 63)) }
            return;
        }
        for page in (vaddr..vaddr + len).step_by(4096) {
            unsafe { asm!("invlpg [{}]", in(reg) page, options(nostack, preserves_flags)) }
        }
    }

    fn tlb_flush_every_root(&self) {
        let me = percpu();
        me.pcid_gen.set(me.pcid_gen.get() + 1);
        me.pcid_next.set(1);
        self.reload(&kernel().phys, cpu::read_cr3() & PTE_ADDR);
    }

    fn now(&self) -> u64 {
        self.ns_at(rdtsc())
    }

    fn set_timer(&self, deadline: u64) {
        let deadline = deadline.min(serial::due());
        let tsc = self.tsc_at(deadline);
        let per_ns = self.apic_per_ns.get();
        if per_ns == 0 && percpu().deadline.replace(tsc) == tsc {
            return;
        }
        percpu().deadline.set(tsc);
        unsafe {
            if per_ns == 0 {
                wrmsr(MSR_TSC_DEADLINE, if tsc == u64::MAX { 0 } else { tsc });
            } else if tsc == u64::MAX {
                wrmsr(MSR_X2APIC_TIMER_COUNT, 0);
            } else {
                let ns = deadline.saturating_sub(self.now());
                let count = ((ns as u128 * per_ns as u128) >> 32).clamp(1, u32::MAX as u128) as u64;
                wrmsr(MSR_X2APIC_TIMER_COUNT, count);
            }
        }
    }

    fn irq_pending(&self) -> bool {
        let me = percpu();
        if rdtsc() >= me.deadline.get() {
            return true;
        }
        let n = me.polls.get().wrapping_add(1);
        me.polls.set(n);
        n.is_multiple_of(16) && (1..8).any(|i| rdmsr(MSR_X2APIC_IRR0 + i) != 0)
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
            tsc => self.ns_at(tsc),
        }
    }

    fn idle(&self, until: u64, words: Option<&[kernel_core::hal::Watched]>) -> bool {
        report_nmis(kernel());
        serial::drain(self.now());
        let until = until.min(serial::due());
        let me = percpu();
        let early = me.wake_ns.get();
        let armed = if until == u64::MAX { u64::MAX } else { until.saturating_sub(early).max(1) };
        let use_mwait = HAS_MWAIT.load(Ordering::Relaxed) && words.is_none_or(|w| w.is_empty());
        if !use_mwait {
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
                    unsafe { asm!("sti", "nop", "cli", options(nomem, nostack)) }
                    if !me.mode.watching() {
                        break;
                    }
                    if changed(words) {
                        me.mode.enter_kernel();
                        return true;
                    }
                    let now = self.now();
                    if now >= until {
                        me.mode.enter_kernel();
                        return true;
                    }
                    if now >= end {
                        me.watch.expired();
                        if !words.is_empty() {
                            me.mode.enter_kernel();
                            return false;
                        }
                        break;
                    }
                    if HAS_WAITPKG.load(Ordering::Relaxed) {
                        let deadline_tsc = rdtsc().wrapping_add(256);
                        unsafe {
                            asm!(
                                "tpause {ctrl:e}",
                                ctrl = in(reg) 0u32,
                                in("eax") deadline_tsc as u32,
                                in("edx") (deadline_tsc >> 32) as u32,
                                options(nomem, nostack)
                            );
                        }
                    } else {
                        core::hint::spin_loop();
                    }
                }
                if !me.mode.stop_watching() {
                    me.mode.enter_kernel();
                    return true;
                }
            } else if kernel_core::sched::IDLE_WATCH_NS != 0 && !me.mode.stop_watching() {
                me.mode.enter_kernel();
                return true;
            }
        }
        if self.tsc_at(armed) < me.deadline.get() {
            self.set_timer(armed);
        }
        let halted = self.now();
        if use_mwait {
            let hint = if me.watch.length() != 0 { 0u32 } else { MWAIT_DEEP_HINT.load(Ordering::Relaxed) };
            unsafe {
                asm!("monitor", in("rax") me.mode.as_ptr(), in("rcx") 0u64, in("rdx") 0u64, options(nostack, preserves_flags));
                if me.mode.watching() {
                    asm!("mwait", in("rax") hint as u64, in("rcx") 1u64, options(nostack, preserves_flags));
                }
                asm!("sti", "nop", "cli", options(nomem, nostack));
            }
        } else {
            unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) }
        }
        let now = self.now();
        if now < armed && kernel_core::sched::IDLE_WATCH_NS != 0 {
            me.watch.woken_after(now - halted);
        }
        if until != u64::MAX && now >= armed {
            let late = (now - armed).min(WAKE_ADVANCE_MAX_NS);
            me.wake_ns.set((early * 7 + late) / 8);
            while self.now() < until {
                core::hint::spin_loop();
            }
        }
        me.mode.enter_kernel();
        true
    }

    fn cpu_slot(&self) -> usize {
        let s: usize;
        unsafe {
            asm!("mov {}, gs:[{off}]", out(reg) s, off = const core::mem::offset_of!(cpu::PerCpu, slot), options(nostack, pure, nomem, preserves_flags))
        }
        s
    }

    fn cpu_state<'a>(&self, cpus: &'a kernel_core::smp::CpuTable) -> &'a kernel_core::smp::Cpu {
        let _ = cpus;
        let p: u64;
        unsafe {
            asm!("mov {}, gs:[{off}]", out(reg) p, off = const core::mem::offset_of!(cpu::PerCpu, state), options(nostack, pure, nomem, preserves_flags));
            &*(p as *const kernel_core::smp::Cpu)
        }
    }

    fn cpu(&self) -> usize {
        let i: usize;
        unsafe { asm!("mov {}, gs:[40]", out(reg) i, options(nostack, pure, nomem, preserves_flags)) }
        i
    }

    fn kick(&self, cpu: usize, wait: bool) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        if !them.online.load(Ordering::Acquire) || them.mode.in_kernel() || them.mode.poke() {
            return;
        }
        unsafe { wrmsr(0x830, (them.apic_id as u64) << 32 | KICK_VECTOR) };
        let mut stall = kernel_core::smp::Stall::new();
        let mut resent = false;
        while wait && them.mode.is_user() {
            let now = self.now();
            stall.turn(now, cpu, "entered the kernel when asked");
            if !resent && stall.longer_than(now, 1_000_000_000) {
                resent = true;
                unsafe { wrmsr(0x830, (them.apic_id as u64) << 32 | KICK_VECTOR) };
            }
            core::hint::spin_loop();
        }
    }

    fn interrupt(&self, cpu: usize) {
        let Some(them) = cpu::percpu_of(cpu) else { return };
        unsafe {
            asm!("mfence", "lfence", options(nostack, preserves_flags));
            wrmsr(0x830, (them.apic_id as u64) << 32 | FORGET_VECTOR);
        }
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
                unsafe { wrmsr(0x830, (them.apic_id as u64) << 32 | KICK_VECTOR) };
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
        if self.pcid.get() {
            me.pcid_gen.set(me.pcid_gen.get() + 1);
            me.pcid_next.set(1);
        }
        unsafe { cpu::write_cr3(self.kernel_root.get()) }
    }

    fn tlb_forget(&self, root: Paddr, cpu: usize) {
        if self.pcid.get() {
            self.pcid_of(&kernel().phys, root, cpu).store(0, Ordering::Relaxed);
        }
    }

    fn irq_route(&self, line: usize, cpu: usize, level: bool, active_low: bool) -> bool {
        cpu::percpu_of(cpu).is_some_and(|c| ioapic::route(&kernel().phys, line, c.apic_id, level, active_low))
    }

    fn irq_mask(&self, line: usize, masked: bool) {
        ioapic::mask(&kernel().phys, line, masked);
    }

    fn irq_hold(&self, line: usize, held: bool) {
        if line < ioapic::lines() {
            if held || !ioapic::is_level(line) {
                ioapic::mask(&kernel().phys, line, held);
            }
        } else {
            iommu::hold(&kernel().phys, line, held);
        }
    }

    fn irq_move(&self, line: usize, cpu: usize) -> bool {
        let Some(apic) = cpu::percpu_of(cpu).map(|c| c.apic_id) else { return false };
        if iommu::remapping() {
            iommu::retarget(&kernel().phys, line, apic)
        } else {
            line < ioapic::lines() && ioapic::retarget(&kernel().phys, line, apic)
        }
    }

    fn port_io(&self, port: u16, width: u8, write: bool, value: u32) -> u32 {
        let mut v = value;
        unsafe {
            match (width, write) {
                (1, true) => {
                    asm!("out dx, al", in("dx") port, in("al") v as u8, options(nomem, nostack, preserves_flags))
                }
                (2, true) => {
                    asm!("out dx, ax", in("dx") port, in("ax") v as u16, options(nomem, nostack, preserves_flags))
                }
                (_, true) => {
                    asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags))
                }
                (1, false) => {
                    let b: u8;
                    asm!("in al, dx", in("dx") port, out("al") b, options(nomem, nostack, preserves_flags));
                    v = b as u32;
                }
                (2, false) => {
                    let w: u16;
                    asm!("in ax, dx", in("dx") port, out("ax") w, options(nomem, nostack, preserves_flags));
                    v = w as u32;
                }
                (_, false) => {
                    asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags))
                }
            }
        }
        v
    }

    fn console(&self, bytes: &[u8]) {
        serial::write_whole(bytes, self.now());
        fbcon::write(bytes);
    }

    fn power_off(&self, status: u64) {
        #[cfg(feature = "harness")]
        harness::exit(status);
        let _ = status;
        let Some(p) = power() else { return };
        let ([a, b], (ta, tb)) = (p.registers.pm1_control, p.s5);
        if a == 0 {
            return;
        }
        acpi_mode(&p.registers);
        let off = |port: u16, typ: u8| {
            let v = serial::inw(port);
            serial::outw(port, (v & !(7 << 10)) | (typ as u16 & 7) << 10 | 1 << 13);
        };
        if b != 0 {
            off(b, tb);
        }
        off(a, ta);
        let t = rdtsc();
        while rdtsc() - t < self.tsc_hz.get() {
            core::hint::spin_loop();
        }
    }

    fn reset(&self, status: u64) {
        #[cfg(feature = "harness")]
        harness::exit(status);
        let _ = status;
        if reset_register() {
            let t = rdtsc();
            while rdtsc() - t < self.tsc_hz.get() {
                core::hint::spin_loop();
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Power {
    registers: kernel_core::acpi::Power,
    s5: (u8, u8),
}

struct PowerCell(core::cell::UnsafeCell<Option<Power>>);
unsafe impl Sync for PowerCell {}
static POWER: PowerCell = PowerCell(core::cell::UnsafeCell::new(None));

fn power() -> Option<Power> {
    unsafe { *POWER.0.get() }
}

#[cold]
#[inline(never)]
fn init_power(bi: &BootInfo, phys: &Phys) {
    let Some(fadt) = acpi_table(bi, phys, b"FACP") else { return };
    let Some(registers) = kernel_core::acpi::power(fadt) else { return };
    let dsdt = {
        let x = if fadt.len() >= 148 { u64::from_le_bytes(fadt[140..148].try_into().unwrap_or([0; 8])) } else { 0 };
        let at = if x != 0 { x } else { u32::from_le_bytes(fadt[40..44].try_into().unwrap_or([0; 4])) as u64 };
        let limit = bi.phys_map_len;
        let header = (at != 0 && at + 36 <= limit).then(|| unsafe { phys.bytes(at, 36) });
        header.filter(|h| &h[..4] == b"DSDT").and_then(|h| {
            let len = u32::from_le_bytes(h[4..8].try_into().ok()?) as u64;
            (at + len <= limit).then(|| unsafe { phys.bytes(at, len) })
        })
    };
    let s5 = dsdt.and_then(|d| kernel_core::acpi::sleep_type(d, b"_S5_"));
    let registers = if s5.is_some() { registers } else { kernel_core::acpi::Power { pm1_control: [0, 0], ..registers } };
    if s5.is_none() {
        klog!(kernel(), "kernel: the firmware describes no soft-off state (\\_S5): the machine cannot be turned off");
    }
    unsafe { *POWER.0.get() = Some(Power { registers, s5: s5.unwrap_or((0, 0)) }) };
}

fn acpi_mode(r: &kernel_core::acpi::Power) {
    if serial::inw(r.pm1_control[0]) & 1 == 0 && r.smi_command != 0 && r.acpi_enable != 0 {
        serial::outb(r.smi_command, r.acpi_enable);
        for _ in 0..1_000_000 {
            if serial::inw(r.pm1_control[0]) & 1 != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

#[repr(C, align(64))]
struct InitState(core::cell::UnsafeCell<[u8; 4096 - FPU_OFFSET]>);
unsafe impl Sync for InitState {}
static INIT_STATE: InitState = InitState(core::cell::UnsafeCell::new([0; 4096 - FPU_OFFSET]));

impl AMD64 {
    #[inline(always)]
    fn ns_at(&self, tsc: u64) -> u64 {
        let ticks = tsc.wrapping_sub(self.tsc0.get());
        ((ticks as u128 * self.ns_per_tick.get() as u128) >> 32) as u64
    }

    fn tsc_at(&self, deadline: u64) -> u64 {
        if deadline == u64::MAX {
            return u64::MAX;
        }
        let ticks = (deadline as u128 * self.ticks_per_ns.get() as u128) >> 32;
        (self.tsc0.get() as u128 + ticks).clamp(1, u64::MAX as u128 - 1) as u64
    }

    #[cold]
    #[inline(never)]
    fn enable_pke_local(&self) {
        if percpu().pke_on.get() || !self.pke.get() {
            return;
        }
        unsafe {
            let mut cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= 1 << 22;
            asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
            let xcr0 = self.xcr0.get() | (1 << 9);
            asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") 0u32, options(nomem, nostack, preserves_flags));
            asm!("xor ecx, ecx", "xor edx, edx", "xor eax, eax", "wrpkru", out("eax") _, out("ecx") _, out("edx") _, options(nostack, nomem));
        }
        percpu().pke_on.set(true);
    }

    #[cold]
    #[inline(never)]
    fn activate_pke(&self) {
        if !self.pke.get() {
            return;
        }
        let first = (self.fpu_mode.fetch_or(2, core::sync::atomic::Ordering::AcqRel) & 2) == 0;
        if !percpu().pke_on.get() {
            self.enable_pke_local();
        }
        if first {
            let me = percpu().index;
            for i in 0..silica_abi::root::MAX_CPUS {
                if i != me && cpu::percpu_of(i).is_some() {
                    self.kick(i, true);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn switch_fpu_pke_slow(
        &self,
        from_regs: Option<&[Cell<u64>; 40]>,
        to_regs: &[Cell<u64>; 40],
        mode: u8,
        mut hw: [u32; 2],
    ) -> [u32; 2] {
        if !percpu().pke_on.get() {
            self.enable_pke_local();
        }
        let cur: u32;
        unsafe {
            asm!("xor ecx, ecx", "rdpkru", out("eax") cur, out("ecx") _, out("edx") _, options(nostack, nomem));
        }
        if let Some(regs) = from_regs
            && regs[REG_BY_SYSCALL].get() != 0
        {
            regs[REG_PKRU].set(cur as u64);
        }
        let want = to_regs[REG_PKRU].get() as u32;
        if mode & 1 != 0 {
            let x87: u32;
            unsafe {
                asm!(
                    "vzeroall", "mov ecx, 1", "xgetbv", "and eax, 1", "jz 2f", "fninit", "2:",
                    out("eax") x87, out("ecx") _, out("edx") _, options(nostack, nomem),
                );
            }
            if x87 != 0 {
                hw[1] = FCW_DEFAULT;
            }
            if want != cur {
                unsafe {
                    asm!("xor ecx, ecx", "xor edx, edx", "wrpkru", in("eax") want, out("ecx") _, out("edx") _, options(nostack, nomem));
                }
            }
            hw
        } else {
            unsafe { self.restore(INIT_STATE.0.get().cast()) };
            unsafe {
                asm!("xor ecx, ecx", "xor edx, edx", "wrpkru", in("eax") want, out("ecx") _, out("edx") _, options(nostack, nomem));
            }
            [MXCSR_DEFAULT, FCW_DEFAULT]
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn save_pkru_slow(&self, from_regs: Option<&[Cell<u64>; 40]>) {
        if !percpu().pke_on.get() {
            self.enable_pke_local();
        }
        if let Some(regs) = from_regs
            && regs[REG_BY_SYSCALL].get() != 0
        {
            let cur: u32;
            unsafe {
                asm!("xor ecx, ecx", "rdpkru", out("eax") cur, out("ecx") _, out("edx") _, options(nostack, nomem));
            }
            regs[REG_PKRU].set(cur as u64);
        }
    }

    unsafe fn restore(&self, area: *const u8) {
        unsafe {
            if self.xsave_kind.get() == 2 {
                asm!("xrstors64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
            } else {
                asm!("xrstor64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
            }
        }
    }

    #[inline(always)]
    fn pcid_of<'a>(&self, phys: &'a Phys, root: Paddr, cpu: usize) -> &'a AtomicU64 {
        unsafe { AtomicU64::from_ptr(phys.ptr(root - 4096 + 2048 + cpu as u64 * 8).cast()) }
    }

    #[inline(always)]
    fn load_root(&self, phys: &Phys, root: Paddr) {
        if root == 0 || !self.pcid.get() {
            unsafe { cpu::write_cr3(if root == 0 { self.cr3_for(phys, self.kernel_root.get()) } else { root }) }
            return;
        }
        let me = percpu();
        let word = self.pcid_of(phys, root, me.index);
        let slot = word.load(Ordering::Relaxed);
        if slot >> 12 != me.pcid_gen.get() {
            self.reload(phys, root);
            return;
        }
        unsafe { cpu::write_cr3(root | (slot & 0xFFF) | 1 << 63) }
        if word.load(Ordering::Relaxed) == 0 {
            self.reload(phys, root);
        }
    }

    #[cold]
    #[inline(never)]
    fn reload(&self, phys: &Phys, root: Paddr) {
        unsafe { cpu::write_cr3(self.cr3_for(phys, root)) }
    }

    #[inline(always)]
    fn cr3_for(&self, phys: &Phys, root: Paddr) -> u64 {
        if !self.pcid.get() {
            return root;
        }
        if root == self.kernel_root.get() {
            return root | 1 << 63;
        }
        let me = percpu();
        let generation = me.pcid_gen.get();
        let word = self.pcid_of(phys, root, me.index);
        let slot = word.load(Ordering::Relaxed);
        if slot >> 12 == generation {
            return root | (slot & 0xFFF) | 1 << 63;
        }
        let id = me.pcid_next.get();
        if id == 4095 {
            me.pcid_next.set(1);
            me.pcid_gen.set(generation + 1);
        } else {
            me.pcid_next.set(id + 1);
        }
        word.store(generation << 12 | id, Ordering::Relaxed);
        root | id
    }
}

const WAKE_ADVANCE_MAX_NS: u64 = 50_000;

const MXCSR_DEFAULT: u32 = 0x1F80;
const FCW_DEFAULT: u32 = 0x037F;

pub(super) fn try_enable_pke_on_ud() -> bool {
    let k = kernel();
    if k.hal.pke.get() && !percpu().pke_on.get() {
        k.hal.activate_pke();
        true
    } else {
        false
    }
}

pub fn irq(vector: u64, locked: bool) {
    let k = kernel();
    match vector {
        TIMER_VECTOR if locked => {
            percpu().deadline.set(u64::MAX);
            console_tick(k);
            k.on_timer()
        }
        TIMER_VECTOR => {
            percpu().deadline.set(u64::MAX);
            console_tick(k);
        }
        KICK_VECTOR => {
            if (k.hal.fpu_mode.load(core::sync::atomic::Ordering::Acquire) & 2 != 0) && !percpu().pke_on.get() {
                k.hal.enable_pke_local();
            }
        }
        iommu::FAULT_VECTOR => {
            let refused = iommu::fault(&k.phys, k.hal.now());
            if !refused.devices().is_empty() {
                let space_of = |sid| iommu::space_of(&k.phys, sid);
                if locked {
                    k.device_faults(refused.devices(), space_of);
                } else {
                    percpu().mode.enter_kernel();
                    k.enter();
                    k.device_faults(refused.devices(), space_of);
                    percpu().mode.idle();
                    k.leave();
                }
            }
        }
        iommu::DISCARD_VECTOR => iommu::discarded(),
        SPURIOUS_VECTOR => return,
        v if (ioapic::FIRST_VECTOR..ioapic::FIRST_VECTOR + silica_abi::IRQ_LINES).contains(&v) => {
            let line = (v - ioapic::FIRST_VECTOR) as usize;
            if ioapic::is_level(line) {
                ioapic::mask(&k.phys, line, true);
            }
            unsafe { wrmsr(MSR_X2APIC_EOI, 0) };
            if locked {
                k.irq(line);
            } else {
                percpu().mode.enter_kernel();
                k.enter();
                k.irq(line);
                percpu().mode.idle();
                k.leave();
            }
            return;
        }
        v => {
            let _ = write!(Out, "kernel: unexpected interrupt vector {v} on processor {}\r\n", percpu().index);
        }
    }
    unsafe { wrmsr(MSR_X2APIC_EOI, 0) }
}

pub extern "C" fn forget() {
    kernel().interrupted();
    unsafe { wrmsr(MSR_X2APIC_EOI, 0) }
}

struct RegionCell(core::cell::UnsafeCell<RegionTable>);
unsafe impl Sync for RegionCell {}
static REGIONS: RegionCell = RegionCell(core::cell::UnsafeCell::new(RegionTable::new()));

fn flush_all() {
    unsafe {
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4 & !(1 << 7), options(nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
}

static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        serial::write(s.as_bytes());
        fbcon::write(s.as_bytes());
        record(s.as_bytes());
        Ok(())
    }
}

static CRASH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RECORD: kernel_core::crash::Recorder = kernel_core::crash::Recorder::new();

fn crash_region() -> Option<&'static mut [u8]> {
    let at = CRASH.load(Ordering::Relaxed);
    (at != 0).then(|| unsafe { core::slice::from_raw_parts_mut(kernel().phys.ptr(at), kernel_core::crash::REGION_BYTES as usize) })
}

fn record_panic() {
    RECORD.begin(crash_region(), serial::recent);
}

fn record(bytes: &[u8]) {
    RECORD.say(crash_region, bytes);
}

static CLFLUSH_LINE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(64);
static HAS_CLFLUSHOPT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static HAS_CLWB: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static HAS_WAITPKG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline(always)]
fn invpcid_exec(kind: u64, pcid: u64, addr: u64) {
    let desc: [u64; 2] = [pcid & 0xFFF, addr];
    unsafe {
        asm!("invpcid {}, [{}]", in(reg) kind, in(reg) desc.as_ptr(), options(readonly, nostack, preserves_flags));
    }
}

pub(super) fn flush_cache_range(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let line = CLFLUSH_LINE.load(Ordering::Relaxed).max(8);
    let use_clwb = HAS_CLWB.load(Ordering::Relaxed);
    let use_opt = HAS_CLFLUSHOPT.load(Ordering::Relaxed);
    let start = (addr as usize) & !(line - 1);
    let end = (addr as usize).saturating_add(len);
    let mut p = start;
    while p < end {
        unsafe {
            if use_clwb {
                asm!("clwb [{}]", in(reg) p, options(nostack, preserves_flags));
            } else if use_opt {
                asm!("clflushopt [{}]", in(reg) p, options(nostack, preserves_flags));
            } else {
                asm!("clflush [{}]", in(reg) p, options(nostack, preserves_flags));
            }
        }
        let next = p.saturating_add(line);
        if next == p {
            break;
        }
        p = next;
    }
    unsafe { asm!("sfence", options(nostack, preserves_flags)) };
}

pub(super) fn flush_cache_phys(phys: &Phys, pa: Paddr, len: usize) {
    flush_cache_range(phys.ptr(pa), len);
}

const MMIO_BASE: u64 = 0xFFFF_FF00_0000_0000;
const MMIO_END: u64 = MMIO_BASE + (1u64 << 39);
const MMIO_PML4_IDX: usize = 510;
const MMIO_PT_PAGES: u64 = 64;

struct MmioMapper {
    next_va: u64,
    pool_base: u64,
    pool_used: u64,
    pool_cap: u64,
}
struct MmioCell(core::cell::UnsafeCell<MmioMapper>);
unsafe impl Sync for MmioCell {}
static MMIO: MmioCell = MmioCell(core::cell::UnsafeCell::new(MmioMapper { next_va: MMIO_BASE, pool_base: 0, pool_used: 0, pool_cap: 0 }));

pub(super) fn map_mmio(phys: &Phys, table: &mut RegionTable, phys_map_len: u64, pa: u64, len: u64, write_combine: bool) -> Option<u64> {
    const PAGE: u64 = 4096;
    const HUGE: u64 = 2 << 20;
    if len == 0 || pa.checked_add(len).is_none() {
        return None;
    }
    let pa_start = pa & !(PAGE - 1);
    let off = pa - pa_start;
    let total = off.checked_add(len)?.checked_add(PAGE - 1)? & !(PAGE - 1);

    let m = unsafe { &mut *MMIO.0.get() };
    let alloc_pt = |m: &mut MmioMapper, table: &mut RegionTable| -> Option<u64> {
        if m.pool_cap == 0 {
            let base = table.carve(MMIO_PT_PAGES * PAGE, PAGE, 1 << 20, phys_map_len)?;
            phys.zero(base, MMIO_PT_PAGES * PAGE);
            m.pool_base = base;
            m.pool_cap = MMIO_PT_PAGES;
            m.pool_used = 0;
        }
        if m.pool_used >= m.pool_cap {
            return None;
        }
        let p = m.pool_base + m.pool_used * PAGE;
        m.pool_used += 1;
        Some(p)
    };

    let mut va_start = m.next_va;
    if total >= HUGE {
        let want = pa_start & (HUGE - 1);
        let cur = va_start & (HUGE - 1);
        let bump = if cur <= want { want - cur } else { HUGE - cur + want };
        va_start = va_start.checked_add(bump)?;
    }
    let va_end = va_start.checked_add(total)?;
    if va_end > MMIO_END {
        return None;
    }

    let cache = if write_combine { PTE_PWT } else { PTE_PCD | PTE_PWT };
    let leaf_4k = PTE_P | PTE_W | PTE_A | PTE_D | PTE_NX | cache;
    let leaf_2m = PTE_P | PTE_W | PTE_A | PTE_D | PTE_PS | PTE_NX | cache;
    let root = kernel().hal.kernel_root.get();

    unsafe {
        let pml4e = phys.ptr(root).cast::<u64>().add(MMIO_PML4_IDX);
        let pdpt = if *pml4e & PTE_P != 0 {
            *pml4e & PTE_ADDR
        } else {
            let p = alloc_pt(m, table)?;
            *pml4e = p | PTE_P | PTE_W | PTE_NX;
            p
        };
        let mut done = 0u64;
        while done < total {
            let va = va_start + done;
            let p = pa_start + done;
            let rem = total - done;
            let pdpt_idx = ((va >> 30) & 511) as usize;
            let pd_idx = ((va >> 21) & 511) as usize;
            let pdpte = phys.ptr(pdpt).cast::<u64>().add(pdpt_idx);
            let pd = if *pdpte & PTE_P != 0 {
                *pdpte & PTE_ADDR
            } else {
                let Some(t) = alloc_pt(m, table) else {
                    m.next_va = va_start + done;
                    flush_all();
                    return None;
                };
                *pdpte = t | PTE_P | PTE_W;
                t
            };
            let pde = phys.ptr(pd).cast::<u64>().add(pd_idx);
            if rem >= HUGE && p.is_multiple_of(HUGE) && va.is_multiple_of(HUGE) {
                *pde = p | leaf_2m;
                done += HUGE;
            } else {
                let pt = if *pde & PTE_P != 0 {
                    *pde & PTE_ADDR
                } else {
                    let Some(t) = alloc_pt(m, table) else {
                        m.next_va = va_start + done;
                        flush_all();
                        return None;
                    };
                    *pde = t | PTE_P | PTE_W;
                    t
                };
                let pt_idx = ((va >> 12) & 511) as usize;
                *phys.ptr(pt).cast::<u64>().add(pt_idx) = p | leaf_4k;
                done += PAGE;
            }
        }
    }
    m.next_va = va_end;
    flush_all();
    Some(va_start + off)
}

fn after_panic() -> ! {
    RECORD.seal(crash_region());
    if let Some(region) = crash_region() {
        flush_cache_range(region.as_ptr(), region.len());
    }
    #[cfg(feature = "harness")]
    if harness::listens() {
        die();
    }
    if power().is_some_and(|p| p.registers.reset.is_some()) {
        let _ = write!(Out, "kernel: resetting the machine\r\n");
        reset_register();
    } else {
        let _ = write!(Out, "kernel: the firmware names no reset register: stopped, the crash record kept for the boot after a reset\r\n");
    }
    die()
}

fn reset_register() -> bool {
    let Some((port, value)) = power().and_then(|p| p.registers.reset) else { return false };
    serial::outb(port, value);
    true
}

fn last_panic(at: u64) -> &'static [u8] {
    struct Kept(core::cell::UnsafeCell<[u8; silica_abi::root::LAST_PANIC]>);
    unsafe impl Sync for Kept {}
    static KEPT: Kept = Kept(core::cell::UnsafeCell::new([0; silica_abi::root::LAST_PANIC]));
    CRASH.store(at, Ordering::Relaxed);
    let Some(region) = crash_region() else {
        klog!(kernel(), "kernel: no memory kept for a crash record: a panic halts this machine");
        return &[];
    };
    let kept = unsafe { &mut *KEPT.0.get() };
    RECORD.start(region, kept, |was, text| {
        let _ = write!(Out, "kernel: the last boot (boot {was}) ended in a panic; its record:\r\n");
        serial::write(text);
        let _ = write!(Out, "\r\nkernel: end of the last boot's record\r\n");
    })
}

fn die() -> ! {
    #[cfg(feature = "harness")]
    harness::exit(kernel_core::ExitStatus::Failure.code() as u64);
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

fn backtrace(first: u64, mut rbp: u64) {
    let slide = kernel().hal.slide.get();
    let _ = write!(Out, "#0 {:#018x}\r\n", first.wrapping_sub(slide));
    let (lo, hi) = if STARTED.load(Ordering::Relaxed) { percpu().stack } else { (cpu::KSTACK.base() + 4096, cpu::KSTACK.top()) };
    let on_stack = |a: u64| a.is_multiple_of(8) && a >= lo && a + 16 <= hi;
    for n in 1..32 {
        if !on_stack(rbp) {
            break;
        }
        let (next, ret) = unsafe { (*(rbp as *const u64), *((rbp + 8) as *const u64)) };
        if ret == 0 {
            break;
        }
        let _ = write!(Out, "#{} {:#018x}\r\n", n, ret.wrapping_sub(slide));
        rbp = next;
    }
}

pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    stop_others();
    record_panic();
    fbcon::panic();
    let _ = write!(Out, "\r\nPANIC: {}\r\n", info.message());
    if let Some(l) = info.location() {
        let _ = write!(Out, "  at {}:{}\r\n", l.file(), l.line());
    }
    let _ = write!(Out, "  kernel slide {:#x}; backtrace (link addresses):\r\n", kernel().hal.slide.get());
    let (rip, rbp): (u64, u64);
    unsafe { asm!("lea {}, [rip]", "mov {}, rbp", out(reg) rip, out(reg) rbp, options(nomem, nostack)) }
    backtrace(rip, rbp);
    after_panic()
}

pub fn kernel_fault(f: &cpu::KernelFrame) -> ! {
    stop_others();
    record_panic();
    let cr2: u64;
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) }
    fbcon::panic();
    let _ = write!(
        Out,
        "\r\nPANIC: kernel exception {} (error {:#x}) at {:#x}, address {:#x}, rsp {:#x}\r\n  kernel slide {:#x}; backtrace (link addresses):\r\n",
        f.vector,
        f.error,
        f.rip,
        cr2,
        f.rsp,
        kernel().hal.slide.get()
    );
    backtrace(f.rip, f.gpr[6]);
    after_panic()
}

fn require(ok: bool, what: &str) {
    if !ok {
        panic!("this processor lacks {what}, which Silica requires");
    }
}

#[cold]
#[inline(never)]
pub(super) fn init_processor(first: bool) {
    let k = kernel();
    let f1 = cpuid(1, 0);
    let f7 = cpuid(7, 0);
    let v = kernel_core::amd64::check(cpuid);
    if let Some(m) = v.missing {
        require(false, m);
    }
    if first && v.tsc_trusted {
        klog!(k, "kernel: the hypervisor reports no invariant TSC; the clock trusts it to count at a constant rate");
    }
    cpu::percpu().cpu_kind.store(kernel_core::amd64::core_kind(cpuid), Ordering::Relaxed);
    if first && let Some(deep_hint) = kernel_core::amd64::mwait_info(cpuid) {
        MWAIT_DEEP_HINT.store(deep_hint, Ordering::Relaxed);
        HAS_MWAIT.store(true, Ordering::Relaxed);
    }
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 & !(1 << 2 | 1 << 3)) | 1 << 1 | 1 << 5 | 1 << 16;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
        wrmsr(0x277, 0x0007_0406_0007_0106);
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4 & !(1 << 7), options(nomem, nostack, preserves_flags));
        cr4 |= 1 << 7 | 1 << 9 | 1 << 10 | 1 << 18;
        if f7[1] & 1 != 0 {
            cr4 |= 1 << 16;
        }
        if f1[2] & 1 << 17 != 0 {
            cr4 |= 1 << 17;
            percpu().pcid_gen.set(1);
        }
        if first {
            let has_pcid = f1[2] & 1 << 17 != 0;
            k.hal.fsgsbase.set(f7[1] & 1 != 0);
            k.hal.pcid.set(has_pcid);
            k.hal.invpcid.set(has_pcid && f7[1] & (1 << 10) != 0);
        }
        if f7[1] & 1 << 7 != 0 {
            cr4 |= 1 << 20;
        }
        if f7[1] & 1 << 20 != 0 {
            cr4 |= 1 << 21;
        }
        if f7[2] & 1 << 2 != 0 {
            cr4 |= 1 << 11;
        }
        let supported = cpuid(0xD, 0)[0] as u64;
        let can_pke = f7[2] & (1 << 3) != 0 && supported & (1 << 9) != 0;
        if (f7[2] & (1 << 7) != 0) || (f7[3] & (1 << 20) != 0) {
            cr4 |= 1 << 23;
        }
        let mca = f1[3] & (1 << 7 | 1 << 14) == 1 << 7 | 1 << 14;
        if mca {
            cr4 |= 1 << 6;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
        if mca {
            init_mca(first);
        }
        let mut xcr0 = supported & 0b111;
        require(xcr0 & 0b111 == 0b111, "SSE and AVX state in XSAVE");
        if supported & 0xE0 == 0xE0 {
            xcr0 |= 0xE0;
        }
        let mut pke_fits = false;
        loop {
            let probe = if can_pke { xcr0 | (1 << 9) } else { xcr0 };
            asm!("xsetbv", in("ecx") 0u32, in("eax") probe as u32, in("edx") 0u32, options(nomem, nostack, preserves_flags));
            if cpuid(0xD, 0)[1] as usize <= 4096 - FPU_OFFSET {
                pke_fits = can_pke;
                break;
            }
            if xcr0 & 0xE0 != 0 {
                xcr0 &= !0xE0;
            } else {
                asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") 0u32, options(nomem, nostack, preserves_flags));
                require(cpuid(0xD, 0)[1] as usize <= 4096 - FPU_OFFSET, "an extended state small enough for a Thread object");
                break;
            }
        }
        if pke_fits {
            asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") 0u32, options(nomem, nostack, preserves_flags));
        }
        if first {
            k.hal.pke.set(pke_fits);
        }
        let xs = cpuid(0xD, 1)[0];
        let kind = if xs & 1 << 3 != 0 {
            wrmsr(0xDA0, 0);
            2
        } else {
            (xs & 1) as u8
        };
        if first {
            let cl_size = (((f1[1] >> 8) & 0xFF) * 8) as usize;
            if cl_size != 0 {
                CLFLUSH_LINE.store(cl_size, Ordering::Relaxed);
            }
            HAS_CLFLUSHOPT.store(f7[1] & (1 << 23) != 0, Ordering::Release);
            HAS_CLWB.store(f7[1] & (1 << 24) != 0, Ordering::Release);
            let bare_metal = f1[2] & (1 << 31) == 0;
            HAS_WAITPKG.store(bare_metal && f7[2] & (1 << 5) != 0, Ordering::Release);
            let e1 = cpuid(0x8000_0001, 0);
            k.hal.pdpe1gb.set(e1[3] & (1 << 26) != 0);
            k.hal.xcr0.set(xcr0);
            k.hal.xsave_kind.set(kind);
            let xsz = (cpuid(0xD, 0)[1] as usize).clamp(512, silica_abi::THREAD_FPU_BYTES);
            k.hal.xsave_size.set(xsz);
            let has_xgetbv1 = xs & 1 << 2 != 0;
            k.hal.xgetbv1.set(has_xgetbv1);
            k.hal.fpu_mode.store(u8::from(xcr0 == 0b111 && has_xgetbv1), core::sync::atomic::Ordering::Release);
            let init = INIT_STATE.0.get().cast::<u8>();
            init.cast::<u16>().write(0x037F);
            init.add(24).cast::<u32>().write(MXCSR_DEFAULT);
            if kind == 2 {
                init.add(520).cast::<u64>().write(1 << 63 | xcr0);
            }
        }
        let feats = kernel_core::amd64::cpu_features(cpuid, xcr0 | if pke_fits { 1 << 9 } else { 0 }, pke_fits, (cr4 & (1 << 23)) != 0);
        if first {
            for (dst, &v) in AMD64_CPU_FEATURES.iter().zip(&feats) {
                dst.store(v, Ordering::Release);
            }
        } else {
            for (dst, &v) in AMD64_CPU_FEATURES.iter().zip(&feats) {
                dst.fetch_and(v, Ordering::AcqRel);
            }
        }
        init_mitigations(first);
        if first {
            for (port, v) in [
                (0x20, 0x11),
                (0xA0, 0x11),
                (0x21, 0xF0),
                (0xA1, 0xF8),
                (0x21, 4),
                (0xA1, 2),
                (0x21, 1),
                (0xA1, 1),
                (0x21, 0xFF),
                (0xA1, 0xFF),
            ] {
                serial::outb(port, v);
            }
        }
        let mut apic_base = rdmsr(MSR_APIC_BASE);
        if apic_base & (1 << 11) == 0 {
            apic_base |= 1 << 11;
            wrmsr(MSR_APIC_BASE, apic_base);
        }
        if apic_base & (1 << 10) == 0 {
            wrmsr(MSR_APIC_BASE, apic_base | 1 << 10);
        }
        wrmsr(MSR_X2APIC_SVR, 0x100 | SPURIOUS_VECTOR);
        wrmsr(0x808, 0);
        wrmsr(0x835, 0x1_0000);
        wrmsr(0x836, 0x400);
        wrmsr(0x837, 0x1_0000);
        if f1[2] & 1 << 24 != 0 {
            wrmsr(MSR_X2APIC_LVT_TIMER, TIMER_VECTOR | 0b10 << 17);
            wrmsr(MSR_TSC_DEADLINE, 0);
        } else {
            wrmsr(MSR_X2APIC_TIMER_DIVIDE, 0b1011);
            wrmsr(MSR_X2APIC_LVT_TIMER, if first { 1 << 16 } else { TIMER_VECTOR });
        }
    }
}

unsafe fn init_mitigations(first: bool) {
    let k = kernel();
    let f7 = cpuid(7, 0);
    let caps = if f7[3] & 1 << 29 != 0 { rdmsr(0x10A) } else { 0 };
    let intel = cpuid(0, 0)[1] == 0x756E_6547;
    let mut spec = 0u64;
    let mut done = 0u8;
    if f7[3] & 1 << 26 != 0 && caps & 1 << 1 != 0 {
        spec |= 1;
        done |= 1;
    }
    if f7[0] >= 2 && cpuid(7, 2)[3] & 1 << 4 != 0 {
        spec |= 1 << 10;
        done |= 2;
    }
    if spec != 0 {
        unsafe { wrmsr(0x48, spec) };
    }
    let amd = if cpuid(0x8000_0000, 0)[0] >= 0x8000_0008 { cpuid(0x8000_0008, 0)[1] } else { 0 };
    let has = |intel_bit: u32, amd_bit: u32| f7[3] & 1 << intel_bit != 0 || amd & 1 << amd_bit != 0;
    if first {
        k.hal.spec_ctrl.set(has(26, 14) || has(27, 15) || has(31, 24));
        k.hal.ibpb.set(has(26, 12));
        k.hal.spec_base.set(spec);
        k.hal.spec_isolated.set(if has(27, 15) { 1 << 1 } else { 0 } | if has(31, 24) { 1 << 2 } else { 0 });
    }
    if caps & 1 << 28 != 0 || (intel && f7[3] & 1 << 10 != 0 && caps & 1 << 5 == 0) {
        cpu::enable_verw();
        done |= 4;
    }
    if done & 1 == 0 {
        done |= 8;
    }
    if intel && caps & 1 == 0 {
        done |= 16;
    }
    if first {
        k.hal.mitigations.set(done);
    }
}

#[cold]
#[inline(never)]
fn init_oneshot_timer(tsc_hz: u64) {
    if cpuid(1, 0)[2] & 1 << 24 != 0 {
        return;
    }
    let mut samples = [0u64; 3];
    for s in &mut samples {
        *s = unsafe {
            wrmsr(MSR_X2APIC_TIMER_COUNT, u32::MAX as u64);
            let t0 = rdtsc();
            while rdtsc() - t0 < tsc_hz / 500 {}
            let left = rdmsr(MSR_X2APIC_TIMER_NOW);
            wrmsr(MSR_X2APIC_TIMER_COUNT, 0);
            u32::MAX as u64 - left
        };
    }
    samples.sort_unstable();
    let counted = samples[1];
    unsafe { wrmsr(MSR_X2APIC_LVT_TIMER, TIMER_VECTOR) };
    let per_ns = ((counted as u128 * 500) << 32) / 1_000_000_000;
    kernel().hal.apic_per_ns.set((per_ns as u64).max(1));
}

#[cold]
#[inline(never)]
fn tsc_frequency(bi: &BootInfo, phys: &Phys) -> u64 {
    if cpuid(0, 0)[0] >= 0x15 {
        let [den, num, hz, _] = cpuid(0x15, 0);
        if den != 0 && num != 0 && hz != 0 {
            return hz as u64 * num as u64 / den as u64;
        }
    }
    let hv = cpuid(0x4000_0000, 0);
    if cpuid(1, 0)[2] & 1 << 31 != 0 && hv[1] == 0x4B4D_564B && hv[2] == 0x564B_4D56 && cpuid(0x4000_0001, 0)[0] & 1 << 3 != 0 {
        #[repr(C, align(64))]
        struct PvClock(core::cell::UnsafeCell<[u32; 16]>);
        unsafe impl Sync for PvClock {}
        static PV: PvClock = PvClock(core::cell::UnsafeCell::new([0; 16]));
        let pa = PV.0.get() as u64 - bi.kernel_virt + bi.kernel_phys;
        let (mul, shift) = unsafe {
            wrmsr(0x4B56_4D01, pa | 1);
            let p = PV.0.get().cast::<u8>();
            let v = (core::ptr::read_volatile(p.add(24).cast::<u32>()), core::ptr::read_volatile(p.add(28).cast::<i8>()));
            wrmsr(0x4B56_4D01, 0);
            v
        };
        if mul != 0 {
            let hz = (1_000_000_000u128 << 32) / mul as u128;
            return if shift >= 0 { (hz >> shift) as u64 } else { (hz << -shift) as u64 };
        }
    }
    if let Some(port) = acpi_pm_timer(bi, phys)
        && let Some(hz) = pm_timer_hz(port)
    {
        return hz;
    }
    if cpuid(0, 0)[0] >= 0x16 && cpuid(0x16, 0)[0] != 0 {
        return cpuid(0x16, 0)[0] as u64 * 1_000_000;
    }
    panic!("no way to measure the timestamp counter: no CPUID leaf 0x15, no KVM clock, no ACPI PM timer")
}

pub(super) fn acpi_table<'a>(bi: &BootInfo, phys: &'a Phys, sig: &[u8; 4]) -> Option<&'a [u8]> {
    let limit = bi.phys_map_len;
    let inside = |p: u64, len: u64| p != 0 && p.checked_add(len).is_some_and(|e| e <= limit);
    let mut read = |p: u64, buf: &mut [u8]| {
        if !inside(p, buf.len() as u64) {
            return false;
        }
        buf.copy_from_slice(unsafe { phys.bytes(p, buf.len() as u64) });
        true
    };
    let (t, len) = kernel_core::acpi::find_table(&mut read, bi.rsdp, sig)?;
    inside(t, len as u64).then(|| unsafe { phys.bytes(t, len as u64) })
}

fn acpi_pm_timer(bi: &BootInfo, phys: &Phys) -> Option<u16> {
    let fadt = acpi_table(bi, phys, b"FACP")?;
    kernel_core::acpi::pm_timer_port(fadt)
}

pub(super) fn kernel_pte(phys: &Phys, vaddr: u64, level: u64) -> Option<*mut u64> {
    let mut table = cpu::read_cr3() & PTE_ADDR;
    for l in (0..4).rev() {
        let e = phys.ptr(table + (vaddr >> (12 + 9 * l) & 511) * 8).cast::<u64>();
        if l == level {
            return Some(e);
        }
        let v = unsafe { *e };
        if v & PTE_P == 0 || v & PTE_PS != 0 {
            return None;
        }
        table = v & PTE_ADDR;
    }
    None
}

pub extern "C" fn kmain(info: u64) -> ! {
    let entered = rdtsc();
    serial::init();
    let k = kernel();
    let bi: BootInfo = unsafe { core::ptr::read(k.phys.ptr(info).cast::<BootInfo>()) };
    if bi.magic != BOOT_MAGIC || bi.version != BOOT_VERSION {
        serial::write(b"ERROR: kernel: the loader's boot information has the wrong magic or version\r\n");
        die();
    }
    k.hal.slide.set(bi.kernel_slide);
    unsafe {
        cpu::init_idt();
        let (base, top, ist) = cpu::boot_stacks();
        cpu::init(cpu::boot_tables(), 0, 0, (base, top), ist);
    }
    kmain_on_cpu(entered, bi)
}

#[cold]
#[inline(never)]
fn kmain_on_cpu(entered: u64, bi: BootInfo) -> ! {
    let k = kernel();
    STARTED.store(true, Ordering::Release);
    init_processor(true);
    let apic_id = rdmsr(0x802) as u32;
    unsafe { (*cpu::boot_tables()).percpu.apic_id = apic_id };
    percpu().online.store(true, Ordering::Release);
    k.enter();

    let root = cpu::read_cr3() & PTE_ADDR;
    k.hal.kernel_root.set(root);
    let guards = cpu::boot_guards().map(|base| kernel_pte(&k.phys, base, 0));
    unsafe {
        let pml4 = k.phys.ptr(root).cast::<u64>();
        for i in 0..256 {
            *pml4.add(i) = 0;
        }
        let phys_slots = bi.phys_map_len.div_ceil(1u64 << 39).min((MMIO_PML4_IDX - 256) as u64) as usize;
        for i in 256..256 + phys_slots {
            let e = pml4.add(i);
            if *e & PTE_P != 0 {
                *e |= PTE_NX;
            }
        }
        for g in guards.into_iter().flatten() {
            *g = 0;
        }
    }
    flush_all();

    let (table, firmware_regions, cmdline, ramdisk) = unsafe {
        let table = &mut *REGIONS.0.get();
        let from = core::slice::from_raw_parts(k.phys.ptr(bi.regions).cast::<Region>(), bi.region_count as usize);
        table.fill(from);
        (table, from, k.phys.bytes(bi.cmdline, bi.cmdline_len), k.phys.bytes(bi.ramdisk, bi.ramdisk_len))
    };
    iommu::reserve_rmrrs(&bi, &k.phys, table);
    fbcon::init(&bi, &k.phys, table, firmware_regions);
    if !serial::present() {
        klog!(
            k,
            "kernel: no serial port: the kernel's lines are on the screen{}",
            if fbcon::present() { " until the system starts, and a panic always" } else { ", and there is no screen either" }
        );
    }
    ioapic::init(&bi, &k.phys);
    init_power(&bi, &k.phys);
    let hz = tsc_frequency(&bi, &k.phys);
    k.hal.tsc_hz.set(hz);
    k.hal.tsc0.set(rdtsc());
    k.hal.ns_per_tick.set(((1_000_000_000u128 << 32) / hz as u128) as u64);
    k.hal.ticks_per_ns.set((((hz as u128) << 32) / 1_000_000_000) as u64);
    init_oneshot_timer(hz);

    #[cfg(feature = "harness")]
    harness::words(cmdline);
    let last_panic = last_panic(bi.crash);
    if let Some(pde) = kernel_pte(&k.phys, PHYS_MAP_BASE, 1) {
        unsafe {
            let v = *pde;
            if v & PTE_P != 0 && v & PTE_PS == 0 {
                *k.phys.ptr(v & PTE_ADDR).cast::<u64>() = 0;
                flush_all();
            }
        }
    }
    if let (Some(pt), Some(pde)) = (table.carve(4096, 4096, 1 << 20, 1 << 32), kernel_pte(&k.phys, PHYS_MAP_BASE, 1)) {
        unsafe {
            let v = *pde;
            if v & PTE_P != 0 && v & PTE_PS != 0 {
                let attrs = v & (0x17F | PTE_NX) & !PTE_PS;
                let base = v & PTE_ADDR & !0x1F_FFFF;
                let t = k.phys.ptr(pt).cast::<u64>();
                *t = 0;
                for i in 1..512u64 {
                    *t.add(i as usize) = (base + i * 4096) | attrs;
                }
                *pde = pt | PTE_P | PTE_W;
                flush_all();
            }
        }
    }

    let cpus = match Cmdline(cmdline).get("cpus") {
        Some(b"1") => 1,
        _ => smp::prepare(&bi, &k.phys, table, root, apic_id),
    };
    k.set_cpu_count(cpus);
    let smp_from = rdtsc();
    if cpus > 1 {
        smp::start(hz);
    }
    let mut reserved = [(0u64, 0u64); 64];
    reserved[0] = (0xFEC0_0000, 0xFED4_0000);
    reserved[1] = (0xFED4_5000, 0xFEF0_0000);
    let t_iommu = rdtsc();
    if Cmdline(cmdline).get("iommu") != Some(b"off") {
        iommu::init(&bi, &k.phys, table, &mut reserved);
    }
    let t_iommu_done = rdtsc();
    let described = cpus;
    let cpus = if cpus > 1 { smp::wait(cpus, hz) } else { 1 };
    let smp_done = rdtsc();
    if cpus < described {
        klog!(k, "kernel: {cpus} of the {described} processors the firmware describes started; the others are not used");
    }
    k.set_cpu_count(cpus);
    let regions = table.as_slice();
    let usable: u64 = regions.iter().filter(|r| r.kind == 1).map(|r| r.len).sum();
    klog!(k, "silica: {} MiB free, {} processors, clock {} Hz, kernel slide {:#x}", usable >> 20, cpus, hz, bi.kernel_slide);
    if iommu::top() == 0 {
        klog!(k, "kernel: no IOMMU in use: a device that does DMA reaches all of memory, whatever its driver holds");
    }
    let m = k.hal.mitigations.get();
    if m & 8 != 0 {
        klog!(
            k,
            "WARNING: kernel: this processor has no enhanced IBRS; kernel indirect branches are not protected from user-mode training"
        );
    }
    if m & 16 != 0 {
        if Cmdline(cmdline).get("meltdown") != Some(b"accept") {
            klog!(
                k,
                "ERROR: kernel: this processor is affected by Meltdown and Silica does not isolate kernel page tables: any program could read all of memory. Not started; `meltdown=accept` on the kernel command line runs it anyway"
            );
            die();
        }
        klog!(
            k,
            "WARNING: kernel: this processor is affected by Meltdown and Silica does not isolate kernel page tables; the owner accepted that any program can read all of memory (meltdown=accept)"
        );
    }
    match kernel_core::boot::entropy_verdict(bi.entropy_sources, Cmdline(cmdline).get("entropy")) {
        Err(why) => {
            klog!(k, "{why}");
            die();
        }
        Ok(Some(warning)) => klog!(k, "{warning}"),
        Ok(None) => {}
    }
    #[cfg(feature = "harness")]
    if last_panic.is_empty() {
        harness::deliberate(cmdline, k);
    }

    if let Err(why) = kernel_core::ramdisk::check(ramdisk, crc32c) {
        klog!(k, "ERROR: kernel: no root task: the boot archive is refused: {why}");
        die();
    }
    let Some(image) = kernel_core::ramdisk::find(ramdisk, "root") else {
        klog!(k, "ERROR: kernel: no root task: the boot archive has no entry named \"root\"");
        die();
    };
    let width = if cpuid(0x8000_0000, 0)[0] >= 0x8000_0008 { (cpuid(0x8000_0008, 0)[0] & 0xFF) as u64 } else { 36 };
    let top = regions.last().map_or(0, |r| r.base + r.len).max(1 << width.clamp(32, 46));
    let mut cpu_llc = [0u16; silica_abi::root::MAX_CPUS];
    let mut cpu_smt_sibling = [silica_abi::root::SMT_NONE; silica_abi::root::MAX_CPUS];
    let mut cpu_numa = [0u8; silica_abi::root::MAX_CPUS];
    let mut cpu_kind = [silica_abi::root::CPU_KIND_STANDARD; silica_abi::root::MAX_CPUS];
    let mut numa_ranges = [(0u64, 0u64, 0u8); 64];
    let numa_range_n =
        collect_amd64_topology(&bi, &k.phys, cpus, &mut cpu_llc, &mut cpu_smt_sibling, &mut cpu_numa, &mut cpu_kind, &mut numa_ranges);
    let spec = RootSpec {
        regions,
        elf: image,
        machine: kernel_core::elf::EM_AMD64,
        reserved: &reserved,
        device_top: top,
        ports: true,
        ramdisk: [bi.ramdisk, bi.ramdisk_len],
        rsdp: bi.rsdp,
        framebuffer: [bi.fb_base, bi.fb_width as u64, bi.fb_height as u64, bi.fb_stride as u64, bi.fb_format as u64],
        clock: [hz, bi.loader_tsc, k.hal.tsc0.get()],
        wall_clock: [bi.wall_secs, ((bi.wall_tsc.wrapping_sub(k.hal.tsc0.get()) as i64 as i128 * 1_000_000_000) / hz as i128) as u64],
        entropy: bi.entropy,
        entropy_sources: bi.entropy_sources,
        cmdline,
        cpus: cpus as u64,
        cpu_llc: &cpu_llc[..cpus],
        cpu_smt_sibling: &cpu_smt_sibling[..cpus],
        cpu_numa: &cpu_numa[..cpus],
        cpu_kind: &cpu_kind[..cpus],
        numa_ranges: &numa_ranges[..numa_range_n],
        cpu_features: [
            AMD64_CPU_FEATURES[0].load(Ordering::Acquire),
            AMD64_CPU_FEATURES[1].load(Ordering::Acquire),
            AMD64_CPU_FEATURES[2].load(Ordering::Acquire),
            AMD64_CPU_FEATURES[3].load(Ordering::Acquire),
        ],
        last_panic,
    };
    if let Err(e) = k.boot_root(&spec) {
        klog!(k, "ERROR: kernel: cannot start the root task: {e:?}");
        die();
    }
    let us = |a: u64, b: u64| b.wrapping_sub(a) / (hz / 1_000_000).max(1);
    let now = rdtsc();
    klog!(
        k,
        "kernel: boot: loader {} us, kernel {} us (the IOMMU {} us), {} processors started in {} us",
        us(bi.loader_tsc, entered),
        us(entered, now),
        us(t_iommu, t_iommu_done),
        cpus,
        us(smp_from, smp_done)
    );
    fbcon::release();
    unsafe { cpu::exit_to_user() }
}

#[inline(always)]
fn changed(words: &[kernel_core::hal::Watched]) -> bool {
    words.iter().any(|w| {
        let v = unsafe { w.at.read_volatile() };
        v & w.mask != w.seen
    })
}

fn crc32c(state: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    let mut c = state as u64;
    for w in words {
        unsafe { asm!("crc32 {c}, {v}", c = inout(reg) c, v = in(reg) u64::from_le_bytes(*w), options(pure, nomem, nostack)) }
    }
    let mut c = c as u32;
    for &b in tail {
        unsafe { asm!("crc32 {c:e}, {b}", c = inout(reg) c, b = in(reg_byte) b, options(pure, nomem, nostack)) }
    }
    c
}

fn console_tick(k: &kernel_core::Kernel<AMD64>) {
    report_nmis(k);
    let now = k.hal.now();
    serial::drain(now);
    if serial::due() != u64::MAX {
        k.hal.set_timer(u64::MAX);
    }
}

const MSR_MCG_CAP: u32 = 0x179;
const MSR_MCG_STATUS: u32 = 0x17A;
const MSR_MCG_CTL: u32 = 0x17B;
const fn mc_ctl(i: u32) -> u32 {
    0x400 + 4 * i
}
const fn mc_status(i: u32) -> u32 {
    0x401 + 4 * i
}
const fn mc_addr(i: u32) -> u32 {
    0x402 + 4 * i
}
const MCI_VAL: u64 = 1 << 63;
const MCI_UC: u64 = 1 << 61;
const MCI_PCC: u64 = 1 << 57;
const MCI_ADDRV: u64 = 1 << 58;
const MCG_RIPV: u64 = 1;

#[cold]
#[inline(never)]
fn init_mca(first: bool) {
    let cap = rdmsr(MSR_MCG_CAP);
    let banks = (cap & 0xFF) as u32;
    if cap & 1 << 8 != 0 {
        mc_write(MSR_MCG_CTL, u64::MAX);
    }
    for i in 0..banks {
        let status = rdmsr(mc_status(i));
        if first && status & MCI_VAL != 0 {
            klog!(kernel(), "kernel: machine-check bank {i} holds an error from before this boot: status {status:#x}");
        }
        mc_write(mc_ctl(i), u64::MAX);
        mc_write(mc_status(i), 0);
    }
}

fn take_machine_check() -> (bool, bool, bool, u64, u64) {
    let banks = (rdmsr(MSR_MCG_CAP) & 0xFF) as u32;
    let (mut any, mut uc, mut pcc, mut status, mut addr) = (false, false, false, 0, 0);
    for i in 0..banks {
        let s = rdmsr(mc_status(i));
        if s & MCI_VAL == 0 {
            continue;
        }
        any = true;
        pcc |= s & MCI_PCC != 0;
        if s & MCI_UC != 0 && !uc {
            uc = true;
            status = s;
            addr = if s & MCI_ADDRV != 0 { rdmsr(mc_addr(i)) } else { 0 };
        }
        mc_write(mc_status(i), 0);
    }
    (any, uc, pcc, status, addr)
}

pub fn machine_check_user(k: &kernel_core::Kernel<AMD64>) {
    let mcg = rdmsr(MSR_MCG_STATUS);
    let (any, uc, pcc, status, addr) = take_machine_check();
    mc_write(MSR_MCG_STATUS, 0);
    if pcc || (uc && mcg & MCG_RIPV == 0) {
        panic!("machine check: the processor's state is lost (bank status {status:#x}, address {addr:#x})");
    }
    if uc {
        k.fault(silica_abi::Fault::Exception, 18, status);
    } else if any {
        klog!(k, "kernel: the processor corrected a machine-check error");
    }
}

pub fn machine_check_kernel() {
    let (any, uc, _, status, addr) = take_machine_check();
    mc_write(MSR_MCG_STATUS, 0);
    if uc {
        panic!("machine check in the kernel (bank status {status:#x}, address {addr:#x})");
    }
    if any {
        NMI_PENDING.fetch_or(2, Ordering::Relaxed);
    }
}

static PANICKING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static NMI_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static NMI_REASON: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static NMI_PENDING: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn nmi() {
    if PANICKING.load(Ordering::Acquire) {
        loop {
            unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
        }
    }
    let reason = serial::inb(0x61) & 0xC0;
    NMI_REASON.fetch_or(reason as u64, Ordering::Relaxed);
    NMI_COUNT.fetch_add(1, Ordering::Relaxed);
    NMI_PENDING.fetch_or(1, Ordering::Relaxed);
}

fn report_nmis(k: &kernel_core::Kernel<AMD64>) {
    if NMI_PENDING.load(Ordering::Relaxed) == 0 {
        return;
    }
    let pending = NMI_PENDING.swap(0, Ordering::Relaxed);
    if pending & 1 != 0 {
        let (n, r) = (NMI_COUNT.swap(0, Ordering::Relaxed), NMI_REASON.swap(0, Ordering::Relaxed));
        klog!(
            k,
            "kernel: {n} NMI(s) from the platform{}{}",
            if r & 0x80 != 0 { "; a memory parity error was reported (SERR#)" } else { "" },
            if r & 0x40 != 0 { "; an I/O channel check was reported" } else { "" }
        );
    }
    if pending & 2 != 0 {
        klog!(k, "kernel: the processor corrected a machine-check error in the kernel");
    }
}

fn stop_others() {
    if PANICKING.swap(true, Ordering::AcqRel) || !STARTED.load(Ordering::Acquire) {
        return;
    }
    unsafe { wrmsr(0x830, 0xC_0400) };
}

fn mc_write(msr: u32, v: u64) {
    unsafe { wrmsr(msr, v) }
}

pub(super) fn mapped_uncached(phys: &Phys, pa: u64) -> bool {
    let va = PHYS_MAP_BASE + pa;
    let mut table = cpu::read_cr3() & PTE_ADDR;
    for l in (0..4).rev() {
        let e = unsafe { *phys.ptr(table + (va >> (12 + 9 * l) & 511) * 8).cast::<u64>() };
        if e & PTE_P == 0 {
            return false;
        }
        if l == 0 || e & PTE_PS != 0 {
            return e & (1 << 4 | 1 << 3) == 1 << 4 | 1 << 3;
        }
        table = e & PTE_ADDR;
    }
    false
}

pub(super) fn check_uncached(phys: &Phys, pa: u64, what: &str) {
    if !mapped_uncached(phys, pa) {
        klog!(kernel(), "ERROR: kernel: {what} at {pa:#x} is mapped cacheable: its registers would be reached through the cache");
    }
}

fn pm_timer_hz(port: u16) -> Option<u64> {
    let read = || {
        let before = rdtsc();
        let at = kernel().hal.port_io(port, 4, false, 0);
        (before, at, rdtsc())
    };
    let hz = kernel_core::amd64::counter_hz(kernel_core::amd64::PM_TIMER_HZ, 0xFF_FFFF, 35_795, 1 << 33, read);
    if hz.is_none() {
        klog!(kernel(), "kernel: the ACPI PM timer does not count; the timestamp counter is not measured against it");
    }
    hz
}

static HAS_MWAIT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static AMD64_CPU_FEATURES: [core::sync::atomic::AtomicU64; 4] = [const { core::sync::atomic::AtomicU64::new(0) }; 4];
static MWAIT_DEEP_HINT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn collect_amd64_topology(
    bi: &BootInfo,
    phys: &Phys,
    cpus: usize,
    cpu_llc: &mut [u16; silica_abi::root::MAX_CPUS],
    cpu_smt_sibling: &mut [u16; silica_abi::root::MAX_CPUS],
    cpu_numa: &mut [u8; silica_abi::root::MAX_CPUS],
    cpu_kind: &mut [u8; silica_abi::root::MAX_CPUS],
    numa_ranges: &mut [(u64, u64, u8); 64],
) -> usize {
    let llc_shift = kernel_core::amd64::llc_shift(cpuid);
    let smt_shift = kernel_core::amd64::smt_shift(cpuid);
    let mut apic = [0u32; silica_abi::root::MAX_CPUS];
    for i in 0..cpus {
        if let Some(pc) = cpu::percpu_of(i) {
            apic[i] = pc.apic_id;
            cpu_llc[i] = (pc.apic_id >> llc_shift) as u16;
            cpu_kind[i] = pc.cpu_kind.load(Ordering::Relaxed);
        }
    }
    if smt_shift > 0 {
        for i in 0..cpus {
            let shares = |&j: &usize| j != i && apic[j] >> smt_shift == apic[i] >> smt_shift;
            if let Some(j) = (0..cpus).find(shares) {
                cpu_smt_sibling[i] = j as u16;
            }
        }
    }
    let mut n_ranges = 0usize;
    let Some(srat) = acpi_table(bi, phys, b"SRAT") else {
        return 0;
    };
    let mut domains = [u32::MAX; 32];
    let mut n_domains = 0usize;
    let mut map_domain = |d: u32| -> u8 {
        if let Some(pos) = domains[..n_domains].iter().position(|&x| x == d) {
            return pos as u8;
        }
        if n_domains < domains.len() {
            let id = n_domains;
            domains[id] = d;
            n_domains += 1;
            id as u8
        } else {
            0
        }
    };
    for c in silica_formats::acpi::srat_cpus(srat) {
        if !c.is_gicc {
            let node = map_domain(c.domain);
            for i in 0..cpus {
                if apic[i] == c.id {
                    cpu_numa[i] = node;
                }
            }
        }
    }
    for m in silica_formats::acpi::srat_mem(srat) {
        if n_ranges < numa_ranges.len() {
            numa_ranges[n_ranges] = (m.base, m.len, map_domain(m.domain));
            n_ranges += 1;
        }
    }
    n_ranges
}
