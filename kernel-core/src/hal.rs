use crate::mem::{Paddr, Phys};
use silica_abi::{Error, Rights};

pub const NREGS: usize = 40;

#[derive(Clone, Copy, Debug)]
pub struct Watched {
    pub at: *const u32,
    pub mask: u32,
    pub seen: u32,
}

impl Watched {
    pub const NONE: Watched = Watched { at: core::ptr::null(), mask: 0, seen: 0 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cache {
    Normal,
    Device,
    WriteCombine,
}

pub trait Hal {
    const IP: usize;
    const SP: usize;
    const FP: usize;
    const FLAGS: usize;
    const SYS: usize;
    const ARG: [usize; 6];
    const BY_SYSCALL: usize;
    const FLAGS_INIT: u64;
    const SYSCALL_LEN: u64;
    const USER_TOP: u64;
    const KERNEL_IN_ROOT: bool;
    const BROADCAST_TLB: bool = false;
    const BROADCAST_CODE: bool = true;
    const ARCH_ID: u32 = silica_abi::ARCH_AMD64;
    const TLS_REG: usize = 0;

    fn user_ip_ok(ip: u64) -> bool {
        ip < Self::USER_TOP
    }

    fn sanitize_flags(flags: u64) -> u64 {
        let _ = flags;
        Self::FLAGS_INIT
    }

    fn fpu_size(&self) -> usize {
        512
    }

    fn sanitize_fpu(&self, _fpu: &mut [u8; silica_abi::THREAD_FPU_BYTES]) -> Result<usize, Error> {
        Ok(self.fpu_size())
    }

    fn flush_thread_state(&self, _phys: &Phys, _thread: Paddr) {}

    fn pte_table(table: Paddr) -> u64;
    fn pte_leaf(frame: Paddr, rights: Rights, level: u8, cache: Cache) -> u64;
    fn pte_leaf_max(frame: Paddr, rights: Rights, cap_rights: Rights, level: u8, cache: Cache) -> u64 {
        let _ = cap_rights;
        Self::pte_leaf(frame, rights, level, cache)
    }
    fn pte_meta(pte: u64) -> (Rights, Rights, Cache) {
        let _ = pte;
        (Rights::READ, Rights::ALL, Cache::Normal)
    }
    fn has_1g(&self) -> bool {
        false
    }
    fn has_pke(&self) -> bool {
        false
    }
    fn enable_pke(&self) {}
    fn has_bti(&self) -> bool {
        false
    }
    fn pte_with_attrs(pte: u64, _pkey: u8, _guarded: bool) -> u64 {
        pte
    }
    fn pte_attrs(_pte: u64) -> (u8, bool) {
        (0, false)
    }
    fn pte_present(pte: u64) -> bool;
    fn pte_is_leaf(pte: u64, level: u8) -> bool;
    fn pte_addr(pte: u64) -> Paddr;

    fn io_pte_table(&self, table: Paddr, _child_level: u8) -> u64 {
        Self::pte_table(table)
    }
    fn io_pte_leaf(&self, frame: Paddr, rights: Rights, level: u8) -> u64 {
        Self::pte_leaf(frame, rights, level, Cache::Normal)
    }
    fn io_top(&self) -> u64 {
        0
    }
    fn io_large(&self) -> bool {
        false
    }
    fn io_attach(&self, _phys: &Phys, _id: u64, _root: Paddr) -> Result<Paddr, Error> {
        Err(Error::Unsupported)
    }
    fn io_flush(&self, _phys: &Phys, _root: Paddr) {}
    fn io_flush_range(&self, phys: &Phys, root: Paddr, _vaddr: u64, _bits: u8, _tables: u8) {
        self.io_flush(phys, root);
    }
    fn io_clean(&self, _phys: &Phys, _pa: Paddr, _len: usize) {}
    fn sync_icache(&self, _phys: &Phys, _pa: Paddr, _len: usize) {}
    fn io_mapped_range(&self, _phys: &Phys, _root: Paddr, _vaddr: u64, _bits: u8) {}
    fn io_release(&self, _phys: &Phys, _root: Paddr) {}
    fn io_taken(&self, _phys: &Phys, _root: Paddr) {}
    fn msi_first(&self) -> usize {
        usize::MAX
    }
    fn msi_route(&self, _line: usize, _cpu: usize, _source: u64) -> Option<(u64, u64)> {
        None
    }
    fn msi_release(&self, _line: usize) {}

    fn init_root(&self, phys: &Phys, root: Paddr);
    fn init_thread(&self, phys: &Phys, thread: Paddr);
    fn switch_thread(&self, phys: &Phys, from: Paddr, to: Paddr, root: Paddr, other: bool);
    fn isolate(&self, entering: bool) {
        let _ = entering;
    }
    fn leave_aspace(&self, root: Paddr);
    fn tlb_flush(&self, root: Paddr, vaddr: u64, len: u64);
    fn tlb_flush_all(&self, root: Paddr, vaddr: u64, len: u64) {
        self.tlb_flush(root, vaddr, len);
    }

    fn tlb_flush_every_root(&self);

    fn cpu(&self) -> usize;
    fn cpu_slot(&self) -> usize {
        crate::smp::cpu_slot(self.cpu())
    }
    fn cpu_state<'a>(&self, cpus: &'a crate::smp::CpuTable) -> &'a crate::smp::Cpu {
        cpus.at_slot(self.cpu_slot())
    }
    fn kick(&self, cpu: usize, wait: bool);
    fn interrupt(&self, cpu: usize);
    fn wait_in_kernel(&self, cpu: usize) {
        self.kick(cpu, true);
    }
    fn wait_left(&self, cpu: usize, request: &crate::lock::Leave);
    fn tlb_reset(&self);
    fn tlb_forget(&self, root: Paddr, cpu: usize);

    fn now(&self) -> u64;
    fn set_timer(&self, deadline: u64);
    fn irq_pending(&self) -> bool;
    fn idle_begin(&self);
    fn idle(&self, until: u64, words: Option<&[Watched]>) -> bool;
    fn watch_active(&self) -> bool {
        crate::sched::IDLE_WATCH_NS != 0
    }
    fn timer_at(&self) -> u64;
    fn irq_route(&self, line: usize, cpu: usize, level: bool, active_low: bool) -> bool;
    fn irq_mask(&self, line: usize, masked: bool);
    fn irq_hold(&self, line: usize, held: bool) {
        self.irq_mask(line, held)
    }
    fn irq_move(&self, line: usize, cpu: usize) -> bool {
        let _ = (line, cpu);
        false
    }
    fn port_io(&self, port: u16, width: u8, write: bool, value: u32) -> u32;
    fn console(&self, bytes: &[u8]);
    fn power_off(&self, status: u64);
    fn reset(&self, status: u64) {
        let _ = status;
    }
}
