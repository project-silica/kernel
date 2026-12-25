use crate::hal::Hal;
use crate::kernel::Kernel;
pub use crate::lock::{Lock, Shoot, Word};
use crate::mem::Paddr;
use core::cell::Cell;

pub const GLOBAL_SHARE: u64 = crate::tuned(option_env!("SILICA_TUNE_GLOBAL_SHARE"), 100);
pub const GLOBAL_BURST_NS: u64 = crate::tuned(option_env!("SILICA_TUNE_GLOBAL_BURST"), 5_000_000);
pub const ENTRY_MOST_NS: u64 = 1_000_000;

const LOOK_NS: i64 = 100;

#[cfg(not(miri))]
pub const MAX_CPUS: usize = 256;
#[cfg(miri)]
pub const MAX_CPUS: usize = 8;

pub const STALL_NS: u64 = 10_000_000_000;

pub struct Stall {
    since: u64,
}

impl Stall {
    pub const fn new() -> Stall {
        Stall { since: 0 }
    }

    #[inline]
    pub fn turn(&mut self, now: u64, cpu: usize, what: &str) {
        if self.over(now) {
            stalled(cpu, what);
        }
    }

    #[inline]
    pub fn over(&mut self, now: u64) -> bool {
        if self.since == 0 {
            self.since = now.max(1);
            return false;
        }
        now.saturating_sub(self.since) > STALL_NS
    }

    pub fn longer_than(&self, now: u64, ns: u64) -> bool {
        self.since != 0 && now.saturating_sub(self.since) > ns
    }
}

impl Default for Stall {
    fn default() -> Stall {
        Stall::new()
    }
}

#[cold]
#[inline(never)]
pub fn stalled(cpu: usize, what: &str) -> ! {
    panic!("processor {cpu} has not {what} in 10 s: the machine stops")
}
const _: () = assert!(MAX_CPUS.is_power_of_two());

#[repr(C, align(4096))]
pub struct CpuTable([Cpu; CPU_SLOTS]);

const PER_PAGE: usize = 4096 / core::mem::size_of::<Cpu>();
const USED: usize = PER_PAGE / 2;
const SKIP: usize = PER_PAGE - USED;
const CPU_SLOTS: usize = MAX_CPUS.div_ceil(USED) * PER_PAGE;
const _: () = assert!(
    CPU_SLOTS.is_power_of_two()
        && 4096 % core::mem::size_of::<Cpu>() == 0
        && USED.is_power_of_two()
        && SKIP * core::mem::size_of::<Cpu>() >= core::mem::size_of::<crate::thread::Thread>()
);

pub const fn cpu_slot(i: usize) -> usize {
    i / USED * PER_PAGE + SKIP + i % USED
}

impl CpuTable {
    pub(crate) const fn new() -> CpuTable {
        CpuTable([const { Cpu::new() }; CPU_SLOTS])
    }
    #[inline]
    pub(crate) fn get(&self, i: usize) -> &Cpu {
        &self.0[cpu_slot(i)]
    }
    #[inline]
    pub(crate) fn at_slot(&self, s: usize) -> &Cpu {
        &self.0[s & (CPU_SLOTS - 1)]
    }
    pub(crate) fn iter(&self, n: usize) -> impl Iterator<Item = &Cpu> {
        (0..n).map(move |i| self.at_slot(cpu_slot(i)))
    }
}

#[repr(align(512))]
pub struct Cpu {
    pub(crate) lock: Lock,
    pub(crate) cur: Cell<Paddr>,
    pub(crate) loaded: Cell<Paddr>,
    pub(crate) loaded_root: Word,
    pub(crate) isolated: Cell<u8>,
    pub(crate) fq_first: Cell<Paddr>,
    pub(crate) fq_last: Cell<Paddr>,
    pub(crate) fq_tree: crate::order::Root,
    pub(crate) timers: Cell<Paddr>,
    pub(crate) timers_last: Cell<Paddr>,
    pub(crate) timer_tree: crate::order::Root,
    pub(crate) timer_at: Cell<u64>,
    pub(crate) preempt_at: Cell<u64>,
    pub(crate) dl_first: Cell<Paddr>,
    pub(crate) dl_last: Cell<Paddr>,
    pub(crate) dl_tree: crate::order::Root,
    pub(crate) min_vr: Cell<u64>,
    pub(crate) since: Cell<u64>,
    pub(crate) account: Cell<Paddr>,
    pub(crate) reserved: Cell<u64>,
    pub(crate) yielded: Cell<bool>,
    pub(crate) woken: Cell<bool>,
    pub(crate) resched: Cell<bool>,
    pub(crate) tick: Cell<bool>,
    pub(crate) direct: Cell<Paddr>,
    pub(crate) dirty: Cell<bool>,
    pub(crate) flush: Cell<bool>,
    pub(crate) pair: Cell<u64>,
    pub(crate) pairs: Cell<u64>,
    pub(crate) global_from: Cell<u64>,
    pub(crate) leave: crate::lock::Leave,
    pub(crate) wait_since: Cell<u64>,
    pub(crate) spins: core::sync::atomic::AtomicU64,
    pub(crate) pause_seen: Cell<(u64, u64)>,
    pub(crate) shoot: Cell<Paddr>,
    pub(crate) shoot_lo: Cell<u64>,
    pub(crate) shoot_hi: Cell<u64>,
    pub(crate) asked: Shoot,
    pub(crate) reload: Cell<bool>,
    pub(crate) unsettled: Cell<bool>,
    pub(crate) stealable: Cell<u32>,
    pub(crate) idle: core::sync::atomic::AtomicBool,
    pub(crate) llc_id: Cell<u16>,
    pub(crate) smt_sibling: Cell<u16>,
    pub(crate) numa_node: Cell<u8>,
    pub(crate) cpu_kind: Cell<u8>,
    pub(crate) isolated_root: core::sync::atomic::AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Cpu>() == 512);

#[derive(Clone, Copy)]
pub(crate) struct Held {
    me: u64,
    pair: u64,
    all: bool,
}

impl Held {
    pub(crate) fn has(self, cpu: u64) -> bool {
        cpu == self.me || cpu.wrapping_add(1) == self.pair || self.all
    }
}

impl Cpu {
    #[inline(always)]
    pub(crate) fn dispatch_pending(&self) -> bool {
        self.fq_first.get() != 0 || self.dl_first.get() != 0 || self.direct.get() != 0
    }

    pub(crate) const fn new() -> Cpu {
        Cpu {
            lock: Lock::new(),
            cur: Cell::new(0),
            loaded: Cell::new(0),
            loaded_root: Word::new(),
            isolated: Cell::new(0),
            fq_first: Cell::new(0),
            fq_last: Cell::new(0),
            fq_tree: crate::order::Root::new(),
            timers: Cell::new(0),
            timers_last: Cell::new(0),
            timer_tree: crate::order::Root::new(),
            timer_at: Cell::new(u64::MAX),
            preempt_at: Cell::new(u64::MAX),
            dl_first: Cell::new(0),
            dl_last: Cell::new(0),
            dl_tree: crate::order::Root::new(),
            min_vr: Cell::new(0),
            since: Cell::new(0),
            account: Cell::new(0),
            reserved: Cell::new(0),
            yielded: Cell::new(false),
            woken: Cell::new(false),
            resched: Cell::new(false),
            tick: Cell::new(false),
            direct: Cell::new(0),
            dirty: Cell::new(true),
            flush: Cell::new(false),
            pair: Cell::new(0),
            pairs: Cell::new(0),
            global_from: Cell::new(0),
            leave: crate::lock::Leave::new(),
            wait_since: Cell::new(0),
            spins: core::sync::atomic::AtomicU64::new(0),
            pause_seen: Cell::new((0, 0)),
            shoot: Cell::new(0),
            shoot_lo: Cell::new(0),
            shoot_hi: Cell::new(0),
            asked: Shoot::new(),
            reload: Cell::new(false),
            unsettled: Cell::new(false),
            stealable: Cell::new(0),
            idle: core::sync::atomic::AtomicBool::new(false),
            llc_id: Cell::new(0),
            smt_sibling: Cell::new(silica_abi::root::SMT_NONE),
            numa_node: Cell::new(0),
            cpu_kind: Cell::new(silica_abi::root::CPU_KIND_STANDARD),
            isolated_root: core::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn runs_on(&self, root: Paddr) -> bool {
        self.loaded_root.get() == root
    }

    pub(crate) fn forget_root(&self) {
        self.loaded_root.set(0);
    }
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn me(&self) -> &Cpu {
        let me = self.hal.cpu_state(&self.cpus);
        debug_assert!(core::ptr::eq(me, self.cpus.get(self.hal.cpu())));
        me
    }

    pub fn lock_wait_turns(&self, cpu: usize) -> &core::sync::atomic::AtomicU64 {
        &self.cpus.get(cpu).spins
    }

    pub fn cpu_state_of(&self, i: usize) -> &Cpu {
        self.cpus.get(i)
    }

    pub fn set_cpu_topology(&self, cpu: usize, llc: u16, smt_sibling: u16, numa: u8, kind: u8) {
        if cpu < self.ncpu() {
            let c = self.cpus.get(cpu);
            c.llc_id.set(llc);
            c.smt_sibling.set(smt_sibling);
            c.numa_node.set(numa);
            c.cpu_kind.set(kind);
        }
    }

    pub fn cpu_count(&self) -> usize {
        self.ncpu()
    }

    pub fn set_cpu_count(&self, n: usize) {
        self.ncpu.store(n.clamp(1, MAX_CPUS), core::sync::atomic::Ordering::Release);
    }

    #[inline(always)]
    pub(crate) fn ncpu(&self) -> usize {
        self.ncpu.load(core::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn unlock(&self, cpu: usize) {
        self.cpus.get(cpu).lock.unlock();
    }

    pub fn enter(&self) {
        let me = self.me();
        me.lock.lock_while(|began| self.lock_wait_turn(me, &me.lock, began));
        self.catch_up(me);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn enter_from_idle(&self) {
        self.enter();
    }

    #[inline(always)]
    fn answer_leave(&self, me: &Cpu) {
        let req = me.leave.asked();
        if req != 0 {
            self.answer_leave_slow(me, req);
        }
    }

    #[cold]
    #[inline(never)]
    fn answer_leave_slow(&self, me: &Cpu, req: u64) {
        if req & 1 != 0 {
            self.hal.flush_thread_state(&self.phys, req & !1);
            me.leave.answer();
        } else if H::KERNEL_IN_ROOT {
            self.hal.leave_aspace(req);
            me.leave.answer();
        }
    }

    #[inline(always)]
    pub(crate) fn answer_shoot(&self, me: &Cpu) {
        if me.asked.pending() {
            self.answer_shoot_slow(me);
        }
    }

    #[cold]
    #[inline(never)]
    fn answer_shoot_slow(&self, me: &Cpu) {
        if let Some(shot) = me.asked.take() {
            if shot.root == 0 {
                self.hal.tlb_flush_every_root();
            } else {
                self.hal.tlb_flush(shot.root, shot.lo, shot.hi - shot.lo);
            }
            me.asked.answer(shot);
        }
    }

    pub fn interrupted(&self) {
        self.answer_shoot(self.me());
    }

    pub(crate) fn idle_over(&self, me: &Cpu) {
        me.idle.store(false, core::sync::atomic::Ordering::Relaxed);
        self.answer_shoot_slow(me);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn flush_loaded(&self, cpu_idx: usize, t: Paddr) {
        let cpu = self.cpus.get(cpu_idx);
        if cpu.loaded.get() != t {
            return;
        }
        if cpu_idx == self.hal.cpu() {
            self.hal.flush_thread_state(&self.phys, t);
        } else {
            cpu.leave.ask(t | 1);
            self.hal.kick(cpu_idx, false);
            self.hal.wait_left(cpu_idx, &cpu.leave);
        }
        cpu.loaded.set(0);
    }

    #[inline(always)]
    fn lock_wait_turn(&self, me: &Cpu, l: &Lock, began: bool) {
        self.answer_leave(me);
        self.answer_shoot(me);
        me.spins.store(me.spins.load(core::sync::atomic::Ordering::Relaxed).wrapping_add(1), core::sync::atomic::Ordering::Relaxed);
        let now = self.hal.now();
        if began {
            me.wait_since.set(now);
        } else if now.saturating_sub(me.wait_since.get()) > STALL_NS {
            self.stalled_on(l);
        }
    }

    #[inline(always)]
    pub(crate) fn take(&self, l: &Lock) {
        if !l.try_lock() {
            self.wait_for(l);
        }
    }

    #[cold]
    #[inline(never)]
    fn wait_for(&self, l: &Lock) {
        let me = self.me();
        l.lock_while(|began| self.lock_wait_turn(me, l, began));
    }

    #[cold]
    #[inline(never)]
    fn stalled_on(&self, l: &Lock) -> ! {
        if core::ptr::eq(l, &self.structure) {
            stalled(self.hal.cpu(), "waited for the mapping structure lock");
        }
        if core::ptr::eq(l, &self.cdt_lock) {
            stalled(self.hal.cpu(), "waited for the capability tree lock");
        }
        let cpu = (0..self.ncpu()).find(|&i| core::ptr::eq(&self.cpus.get(i).lock, l)).unwrap_or(usize::MAX);
        if cpu == usize::MAX {
            stalled(self.hal.cpu(), "waited for an address-space lock");
        }
        if cpu == self.hal.cpu() {
            stalled(cpu, "had its lock back from a processor holding every lock")
        }
        stalled(cpu, "let go of its lock")
    }

    pub fn entered(&self) {
        self.caught_up();
    }

    pub fn cpu_lock(&self, cpu: usize) -> &Lock {
        &self.cpus.get(cpu).lock
    }

    fn caught_up(&self) {
        self.catch_up(self.me());
    }

    fn catch_up(&self, me: &Cpu) {
        if me.flush.replace(false) {
            self.hal.tlb_reset();
            me.forget_root();
            me.dirty.set(true);
        }
    }

    pub fn leave(&self) {
        self.me().lock.unlock();
    }

    pub(crate) fn must_pause(&self) -> bool {
        if self.hal.irq_pending() {
            return true;
        }
        if self.ncpu() == 1 || !self.global.get() {
            return false;
        }
        let me = self.me();
        let sum = self.turns_waited();
        let (entry, seen) = me.pause_seen.get();
        let now = self.globals.get();
        me.pause_seen.set((now, sum));
        entry == now && seen != sum
    }

    pub(crate) fn give_way(&self, me: &Cpu) {
        if self.ncpu() > 1 {
            me.lock.give_way(|l| self.take(l));
            me.dirty.set(true);
        }
    }

    pub(crate) fn turns_waited(&self) -> u64 {
        let me = self.hal.cpu();
        let others = self.cpus.iter(self.ncpu()).enumerate().filter(|(i, _)| *i != me);
        others.fold(0u64, |s, (_, c)| s.wrapping_add(c.spins.load(core::sync::atomic::Ordering::Relaxed)))
    }

    pub(crate) fn go_global(&self) {
        let me = self.me();
        crate::lock::go_global(&me.lock, self.cpus.iter(self.ncpu()).map(|c| &c.lock), |l| self.take(l));
        self.global.set(true);
        self.globals.set(self.globals.get() + 1);
        self.begun.set(self.begun.get() + 1);
        self.settled.set(self.begun.get());
        self.catch_up(me);
    }

    #[inline(always)]
    pub(crate) fn throttled(&self, me: &Cpu, t: Paddr) -> bool {
        let sc = self.sched(self.thread(t).sc.get());
        if sc.global_budget.get() > 0 {
            me.global_from.set(self.hal.now());
            return false;
        }
        self.throttle(me, sc, t)
    }

    #[cold]
    #[inline(never)]
    fn throttle(&self, me: &Cpu, sc: &crate::sched::SchedCtx, t: Paddr) -> bool {
        self.throttle_as(me, sc, t, true)
    }

    pub(crate) fn throttled_fault(&self, me: &Cpu, t: Paddr) -> bool {
        let sc = self.sched(self.thread(t).sc.get());
        if sc.global_budget.get() > 0 {
            me.global_from.set(self.hal.now());
            return false;
        }
        self.throttle_as(me, sc, t, false)
    }

    pub(crate) fn share_back_in(&self, me: &Cpu, t: Paddr, now: u64) -> Option<u64> {
        let s = self.thread(t).sc.get();
        if s == 0 {
            return None;
        }
        let sc = self.sched(s);
        if sc.global_budget.get() > 0 {
            me.global_from.set(now);
            return None;
        }
        self.global_share(me, sc, now)
    }

    fn global_share(&self, me: &Cpu, sc: &crate::sched::SchedCtx, now: u64) -> Option<u64> {
        let n = self.ncpu() as u128;
        let earned = if sc.global_at.get() == 0 {
            GLOBAL_BURST_NS as i128
        } else {
            (now.saturating_sub(sc.global_at.get()) as u128 * GLOBAL_SHARE as u128 / (1000 * n)) as i128
        };
        let budget = (sc.global_budget.get() as i128 + earned).min(GLOBAL_BURST_NS as i128) as i64;
        sc.global_at.set(now);
        sc.global_budget.set(budget);
        if budget > 0 {
            me.global_from.set(now);
            return None;
        }
        let owed = 1 - budget as i128;
        Some((owed as u128 * 1000 * n).div_ceil(GLOBAL_SHARE as u128).min(u64::MAX as u128) as u64)
    }

    #[cold]
    #[inline(never)]
    fn throttle_as(&self, me: &Cpu, sc: &crate::sched::SchedCtx, t: Paddr, syscall: bool) -> bool {
        let now = self.hal.now();
        let Some(wait) = self.global_share(me, sc, now) else { return false };
        if syscall {
            let r = &self.thread(t).regs;
            r[H::IP].set(r[H::IP].get().wrapping_sub(H::SYSCALL_LEN));
        }
        self.block(t, crate::thread::THROTTLED, 0, now.saturating_add(wait));
        true
    }

    #[inline(always)]
    pub(crate) fn spent_global(&self, me: &Cpu, t: Paddr) {
        let s = self.thread(t).sc.get();
        if s == 0 || !self.others().any(|(_, c)| c.cur.get() != 0 || c.dispatch_pending()) {
            return;
        }
        self.spend(me, s);
    }

    fn spend(&self, me: &Cpu, s: Paddr) {
        let held = self.hal.now().saturating_sub(me.global_from.get());
        let cost = held.min(ENTRY_MOST_NS) as i64;
        let sc = self.sched(s);
        sc.global_budget.set(sc.global_budget.get().saturating_sub(cost));
    }

    pub(crate) fn spent_looking(&self, t: Paddr) {
        let sc = self.sched(self.thread(t).sc.get());
        sc.global_budget.set(sc.global_budget.get() - LOOK_NS * self.ncpu() as i64);
    }

    pub(crate) fn spent_asking(&self, me: &Cpu) {
        self.spend(me, self.thread(me.cur.get()).sc.get());
    }

    pub(crate) fn owes_share(&self, t: Paddr) -> bool {
        self.sched(self.thread(t).sc.get()).global_budget.get() < 0
    }

    pub fn global_entries(&self) -> u64 {
        self.globals.get()
    }

    pub(crate) fn go_pair(&self, other: usize) {
        let cpu = self.me();
        crate::lock::go_pair(&cpu.lock, &self.cpus.get(other).lock, other < self.hal.cpu(), |l| self.take(l));
        cpu.pair.set(other as u64 + 1);
        cpu.pairs.set(cpu.pairs.get() + 1);
        self.catch_up(cpu);
    }

    pub(crate) fn leave_pair(&self) {
        let other = self.me().pair.replace(0);
        if other != 0 {
            self.unlock(other as usize - 1);
        }
    }

    pub(crate) fn held(&self) -> Held {
        Held { me: self.hal.cpu() as u64, pair: self.me().pair.get(), all: self.global.get() }
    }

    pub(crate) fn holds(&self, cpu: u64) -> bool {
        self.held().has(cpu)
    }

    pub fn pair_entries(&self) -> u64 {
        self.cpus.iter(self.ncpu()).map(|c| c.pairs.get()).sum()
    }

    pub(crate) fn go_local(&self, charge: Option<Paddr>) {
        self.shoot_pending();
        if let Some(t) = charge {
            self.spent_global(self.me(), t);
        }
        let cpu = self.hal.cpu();
        self.global.set(false);
        crate::lock::go_local(cpu, self.cpus.iter(self.ncpu()).map(|c| &c.lock));
    }

    pub(crate) fn others(&self) -> impl Iterator<Item = (usize, &Cpu)> {
        let me = self.hal.cpu();
        debug_assert!(self.global.get() || self.ncpu() == 1);
        self.cpus.iter(self.ncpu()).enumerate().filter(move |(i, _)| *i != me)
    }
}

pub struct Admission(core::sync::atomic::AtomicU64);

const CLOSED: u64 = 1 << 63;

impl Admission {
    pub const fn new() -> Admission {
        Admission(core::sync::atomic::AtomicU64::new(0))
    }

    pub fn admit(&self) -> Option<usize> {
        use core::sync::atomic::Ordering::{AcqRel, Acquire};
        self.0.try_update(AcqRel, Acquire, |v| (v & CLOSED == 0).then_some(v + 1)).ok().map(|v| v as usize + 1)
    }

    pub fn arrived(&self) -> usize {
        (self.0.load(core::sync::atomic::Ordering::Acquire) & !CLOSED) as usize
    }

    pub fn close(&self) -> usize {
        (self.0.fetch_or(CLOSED, core::sync::atomic::Ordering::AcqRel) & !CLOSED) as usize + 1
    }
}

impl Default for Admission {
    fn default() -> Admission {
        Admission::new()
    }
}
