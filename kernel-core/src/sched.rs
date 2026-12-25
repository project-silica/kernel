use crate::hal::Hal;
use crate::kernel::Kernel;
use crate::mem::{KObj, Paddr};
use crate::order::Tree;
use crate::smp::Cpu;
use crate::thread::RUNNABLE;
use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};
use silica_abi::{Error, SCHED_CPU_MASK, SCHED_DEADLINE, SCHED_DEFAULT_WEIGHT, SCHED_FAIR, SCHED_MAX_WEIGHT};

pub(crate) const GRANULE: u64 = crate::tuned(option_env!("SILICA_TUNE_GRANULE"), 3_000_000);
const SLEEPER_CREDIT: u64 = crate::tuned(option_env!("SILICA_TUNE_SLEEPER_CREDIT"), 3_000_000);
const WAKE_GRANULE: u64 = crate::tuned(option_env!("SILICA_TUNE_WAKE_GRANULE"), 1_000_000);
const MIN_RUN: u64 = crate::tuned(option_env!("SILICA_TUNE_MIN_RUN"), 100_000);

#[inline(always)]
fn scaled(ran: u64, w: u64) -> u64 {
    if w == SCHED_DEFAULT_WEIGHT { ran } else { (ran as u128 * SCHED_DEFAULT_WEIGHT as u128 / w.max(1) as u128) as u64 }
}
pub const IDLE_WATCH_NS: u64 = crate::tuned(option_env!("SILICA_TUNE_IDLE_WATCH"), 5_000);
pub const IDLE_WATCH_MAX_NS: u64 = crate::tuned(option_env!("SILICA_TUNE_IDLE_WATCH_MAX"), 16_000);
pub const IDLE_WATCH_GROW_NS: u64 = crate::tuned(option_env!("SILICA_TUNE_IDLE_WATCH_GROW"), 12_000);

pub struct Watch {
    len: Cell<u64>,
    streak: Cell<u8>,
}

const WATCH_STREAK: u8 = 3;

impl Watch {
    ctor! {
        pub fn new() -> Watch {
            Watch { len: Cell::new(IDLE_WATCH_NS), streak: Cell::new(0) }
        }
    }

    pub fn length(&self) -> u64 {
        self.len.get()
    }

    fn shrink(now: u64) -> u64 {
        let next = now / 2;
        if next < IDLE_WATCH_NS / 4 { 0 } else { next }
    }

    pub fn woken_after(&self, slept: u64) {
        let now = self.len.get();
        let limit = if now != 0 { IDLE_WATCH_GROW_NS + IDLE_WATCH_GROW_NS / 2 } else { IDLE_WATCH_GROW_NS };
        if slept <= limit {
            let streak = self.streak.get().saturating_add(1);
            self.streak.set(streak);
            if now != 0 || streak >= WATCH_STREAK {
                self.len.set(now.max(IDLE_WATCH_NS).saturating_mul(2).max(slept + slept / 4).min(IDLE_WATCH_MAX_NS));
            }
        } else {
            self.streak.set(0);
            self.len.set(Self::shrink(now));
        }
    }

    pub fn expired(&self) {
        self.streak.set(0);
        self.len.set(Self::shrink(self.len.get()));
    }
}

impl Default for Watch {
    fn default() -> Watch {
        Watch::new()
    }
}

pub(crate) const DEADLINE_CAP: u64 = ((1 << 20) * 9u64).div_ceil(10);
const MIN_PERIOD: u64 = 100_000;

#[repr(C, align(128))]
pub struct SchedCtx {
    pub(crate) class: Cell<u64>,
    pub(crate) weight: Cell<u64>,
    pub(crate) budget: Cell<u64>,
    pub(crate) period: Cell<u64>,
    pub(crate) cpu: Cell<u64>,
    pub(crate) remaining: Cell<u64>,
    pub(crate) deadline: Cell<u64>,
    pub(crate) consumed: AtomicU64,
    pub(crate) global_budget: Cell<i64>,
    pub(crate) global_at: Cell<u64>,
    pub(crate) threads: Cell<Paddr>,
    pub(crate) boost_head: Cell<Paddr>,
    pub(crate) reap_next: Cell<Paddr>,
    pub(crate) cpu_mask: Cell<u64>,
    pub(crate) share: Share,
}
impl KObj for SchedCtx {}
impl KObj for Share {}
const _: () = assert!(core::mem::size_of::<SchedCtx>() == 1 << silica_abi::SCHED_BITS && core::mem::size_of::<Share>() == 128);

fn shares_in(bits: u8) -> u32 {
    ((1u64 << bits) - core::mem::offset_of!(SchedCtx, share) as u64) as u32 / core::mem::size_of::<Share>() as u32
}

impl SchedCtx {
    #[inline(always)]
    pub(crate) fn allows_cpu(&self, cpu: usize) -> bool {
        let mask = self.cpu_mask.get();
        if mask != 0 { cpu < 64 && (mask & (1u64 << cpu)) != 0 } else { self.cpu.get() == cpu as u64 + 1 }
    }

    #[inline(always)]
    pub(crate) fn is_multi_cpu(&self) -> bool {
        self.cpu_mask.get() != 0
    }
}

#[repr(C, align(128))]
pub struct Share {
    pub(crate) links: crate::order::Links,
    pub(crate) vr: Cell<u64>,
    pub(crate) min_vr: Cell<u64>,
    pub(crate) others: Cell<u64>,
    pub(crate) top: crate::order::Root,
    pub(crate) first: Cell<Paddr>,
    pub(crate) last: Cell<Paddr>,
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn sched(&self, s: Paddr) -> &SchedCtx {
        self.phys.obj(s)
    }

    #[inline(always)]
    pub(crate) fn share_on(&self, s: Paddr, cpu: u64) -> Paddr {
        let n = if self.sched(s).is_multi_cpu() { cpu } else { 0 };
        s + core::mem::offset_of!(SchedCtx, share) as u64 + n * core::mem::size_of::<Share>() as u64
    }

    #[inline(always)]
    pub(crate) fn share(&self, id: Paddr) -> &Share {
        self.phys.obj(id)
    }

    #[inline(always)]
    fn fair_id(&self, t: Paddr) -> Paddr {
        self.thread(t).fair.get()
    }

    #[inline(never)]
    pub(crate) fn seat(&self, t: Paddr) {
        let th = self.thread(t);
        let (s, cpu) = (th.sc.get(), th.cpu.get());
        th.fair.set(if th.eff_sc.get() != 0 {
            t | 1
        } else if s == 0 {
            0
        } else {
            let id = self.share_on(s, cpu);
            let mask = self.sched(s).cpu_mask.get();
            self.share(id).others.set(if mask == 0 { 0 } else { mask & !(1 << cpu) });
            id
        });
    }

    pub(crate) fn init_sched(&self, s: Paddr) {
        self.sched(s).weight.set(SCHED_DEFAULT_WEIGHT);
    }

    #[inline(always)]
    pub(crate) fn active_sc(&self, t: Paddr) -> Paddr {
        let th = self.thread(t);
        let eff = th.eff_sc.get();
        if eff != 0 { eff } else { th.sc.get() }
    }

    pub(crate) fn more_urgent(&self, a: Paddr, b: Paddr) -> bool {
        if a == 0 || a == b {
            return false;
        }
        if b == 0 {
            return true;
        }
        let (sa, sb) = (self.sched(a), self.sched(b));
        match (sa.class.get() == SCHED_DEADLINE, sb.class.get() == SCHED_DEADLINE) {
            (true, false) => true,
            (false, true) => false,
            (true, true) => {
                let (da, db) = (sa.deadline.get(), sb.deadline.get());
                if da != 0 && db != 0 && da != db { da < db } else { sa.period.get() < sb.period.get() }
            }
            (false, false) => sa.weight.get() > sb.weight.get(),
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn set_eff_sc(&self, t: Paddr, src_sc: Paddr) {
        self.boost_lock.lock();
        self.unlink_eff_sc_locked(t);
        let th = self.thread(t);
        let sc = self.sched(src_sc);
        let head = sc.boost_head.get();
        th.eff_sc.set(src_sc);
        self.seat(t);
        th.boost_prev.set(0);
        th.boost_next.set(head);
        if head != 0 {
            self.thread(head).boost_prev.set(t);
        }
        sc.boost_head.set(t);
        self.boost_lock.unlock();
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn unlink_eff_sc(&self, t: Paddr) {
        self.boost_lock.lock();
        self.unlink_eff_sc_locked(t);
        self.boost_lock.unlock();
    }

    fn unlink_eff_sc_locked(&self, t: Paddr) {
        let th = self.thread(t);
        let s = th.eff_sc.get();
        if s == 0 {
            return;
        }
        let (p, n) = (th.boost_prev.get(), th.boost_next.get());
        if p != 0 {
            self.thread(p).boost_next.set(n);
        } else {
            self.sched(s).boost_head.set(n);
        }
        if n != 0 {
            self.thread(n).boost_prev.set(p);
        }
        th.eff_sc.set(0);
        self.seat(t);
        th.boost_prev.set(0);
        th.boost_next.set(0);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn propagate_boost(&self, caller: Paddr, mut server: Paddr) {
        let src_sc = self.active_sc(caller);
        if src_sc == 0 {
            return;
        }
        for _ in 0..8 {
            if server == 0 || server == caller {
                break;
            }
            let st = self.thread(server);
            let cpu_idx = st.cpu.get();
            if !self.holds(cpu_idx) {
                break;
            }
            let cur_sc = self.active_sc(server);
            if !self.more_urgent(src_sc, cur_sc) {
                break;
            }
            let home = self.cpus.get(cpu_idx as usize);
            let queued = st.state.get() == RUNNABLE && home.cur.get() != server && home.direct.get() != server;
            if queued {
                self.dequeue(home, server);
            }
            self.set_eff_sc(server, src_sc);
            if queued {
                let preempts = self.preempts(home, server);
                self.enqueue_at(home, server, preempts);
                if preempts {
                    home.resched.set(true);
                    home.dirty.set(true);
                    if cpu_idx as usize != self.hal.cpu() {
                        self.hal.kick(cpu_idx as usize, false);
                    }
                }
            } else if st.state.get() == RUNNABLE {
                home.dirty.set(true);
            }
            if st.state.get() == crate::thread::REPLY && st.ipc_flags.get() & crate::thread::IPC_PARKED == 0 {
                server = st.blocked_on.get();
            } else {
                break;
            }
        }
    }

    fn serves(&self, t: Paddr) -> Paddr {
        let th = self.thread(t);
        if th.state.get() == crate::thread::REPLY && th.ipc_flags.get() & crate::thread::IPC_PARKED == 0 { th.blocked_on.get() } else { 0 }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn unboost(&self, first: Paddr) {
        let lent = self.thread(first).eff_sc.get();
        if lent == 0 {
            return;
        }
        let mut t = first;
        let mut lowered = 0;
        while lowered < 8 && t != 0 && self.holds(self.thread(t).cpu.get()) && self.thread(t).eff_sc.get() == lent {
            self.clear_boost_slow(t);
            t = self.serves(t);
            lowered += 1;
        }
        t = first;
        for _ in 1..lowered {
            let next = self.serves(t);
            self.propagate_boost(t, next);
            t = next;
        }
        self.propagate_boost(t, self.serves(t));
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn take_back_boost(&self, gone: Paddr, q: &crate::thread::Queue) {
        let answered = q.pend_head.get();
        let server = if answered == 0 { 0 } else { self.serves(answered) };
        if server == 0 || !self.holds(self.thread(server).cpu.get()) || self.thread(server).eff_sc.get() != self.active_sc(gone) {
            return;
        }
        let mut waits = q.head.get();
        for _ in 0..8 {
            if waits == 0 {
                break;
            }
            waits = self.thread(waits).rq.right.get();
        }
        if waits != 0 {
            return;
        }
        self.unboost(server);
        self.propagate_boost(answered, server);
        waits = q.head.get();
        while waits != 0 {
            if self.thread(waits).ipc_flags.get() & crate::thread::IPC_CALL != 0 {
                self.propagate_boost(waits, server);
            }
            waits = self.thread(waits).rq.right.get();
        }
    }

    #[inline(always)]
    pub(crate) fn clear_boost(&self, t: Paddr) {
        if self.thread(t).eff_sc.get() != 0 {
            self.clear_boost_slow(t);
        }
    }

    #[cold]
    #[inline(never)]
    fn clear_boost_slow(&self, t: Paddr) {
        let th = self.thread(t);
        let cpu_idx = th.cpu.get();
        let home = self.cpus.get(cpu_idx as usize);
        let queued = th.state.get() == RUNNABLE && home.cur.get() != t && home.direct.get() != t;
        if queued {
            self.dequeue(home, t);
        }
        self.unlink_eff_sc(t);
        if queued {
            self.enqueue(home, t);
        }
    }

    #[inline(always)]
    pub(crate) fn dl_of(&self, t: Paddr) -> Option<&SchedCtx> {
        let s = self.active_sc(t);
        (s != 0 && self.sched(s).class.get() == SCHED_DEADLINE).then(|| self.sched(s))
    }

    #[inline(never)]
    pub(crate) fn enqueue_at(&self, cpu: &Cpu, t: Paddr, first: bool) {
        let th = self.thread(t);
        let s = self.active_sc(t);
        let sc = self.sched(s);
        if sc.class.get() == SCHED_DEADLINE || th.eff_sc.get() != 0 {
            return self.enqueue_special(cpu, t, s, first);
        }
        let id = self.fair_id(t);
        let sh = self.share(id);
        let joins = sh.first.get() == 0;
        crate::order::insert(&Members(self, sh), t, first);
        if joins {
            crate::order::insert(&Shares(self, cpu), id, first);
        }
        if sh.others.get() != 0 {
            self.offer(cpu, th.cpu.get() as usize, sh.others.get(), joins);
        }
    }

    #[cold]
    #[inline(never)]
    fn offer(&self, cpu: &Cpu, home: usize, mut mask: u64, joins: bool) {
        if joins {
            self.stealable_inc(home, cpu);
        }
        if cpu.cur.get() == 0 {
            return;
        }
        while mask != 0 {
            let target = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.cpus.get(target).idle.load(Ordering::Relaxed) {
                self.hal.kick(target, false);
                break;
            }
        }
    }

    #[cold]
    #[inline]
    fn stealable_inc(&self, cpu_idx: usize, cpu: &Cpu) {
        let prev = cpu.stealable.get();
        cpu.stealable.set(prev.wrapping_add(1));
        if prev == 0 && cpu_idx < 256 {
            self.stealable_mask[cpu_idx >> 6].fetch_or(1u64 << (cpu_idx & 63), Ordering::Release);
            self.stealable_cpus.fetch_add(1, Ordering::Release);
        }
    }

    #[inline]
    fn stealable_dec(&self, cpu_idx: usize, cpu: &Cpu) {
        let prev = cpu.stealable.get();
        debug_assert!(prev > 0);
        let next = prev.saturating_sub(1);
        cpu.stealable.set(next);
        if next == 0 && prev > 0 && cpu_idx < 256 {
            self.stealable_mask[cpu_idx >> 6].fetch_and(!(1u64 << (cpu_idx & 63)), Ordering::Relaxed);
            self.stealable_cpus.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[inline(never)]
    fn enqueue_special(&self, cpu: &Cpu, t: Paddr, s: Paddr, first: bool) {
        let th = self.thread(t);
        let sc = self.sched(s);
        if sc.class.get() == SCHED_DEADLINE {
            let now = self.hal.now();
            self.replenish_cbs(sc, now);
            if sc.remaining.get() == 0 && sc.deadline.get() > now {
                th.dl_throttled.set(true);
                self.timer_insert(t, sc.deadline.get());
                return;
            }
            th.vr.set(sc.deadline.get());
            crate::order::insert(&Deadlines(self, cpu), t, first);
            return;
        }
        crate::order::insert(&Shares(self, cpu), t | 1, first);
    }

    #[inline(never)]
    pub(crate) fn requeue_yielded(&self, cpu: &Cpu, t: Paddr) {
        let th = self.thread(t);
        let s = self.fair_id(t);
        if s & 1 != 0 {
            let last = cpu.fq_last.get();
            if last != 0 {
                let last_vr = Shares(self, cpu).key(last);
                th.vr.set(th.vr.get().max(last_vr));
            }
            crate::order::push_last(&Shares(self, cpu), s);
            return;
        }
        let sh = self.share(s);
        if sh.last.get() != 0 {
            th.vr.set(th.vr.get().max(self.thread(sh.last.get()).vr.get()));
        }
        let waiting = sh.first.get() != 0;
        crate::order::push_last(&Members(self, sh), t);
        if sh.others.get() != 0 {
            self.offer(cpu, th.cpu.get() as usize, sh.others.get(), !waiting);
        }
        let last = cpu.fq_last.get();
        if waiting && last == s && cpu.fq_first.get() == s {
            return;
        }
        if last != s && last != 0 {
            sh.vr.set(sh.vr.get().max(Shares(self, cpu).key(last)));
        }
        let shares = Shares(self, cpu);
        if waiting {
            crate::order::remove(&shares, s);
        }
        crate::order::push_last(&shares, s);
    }

    #[inline(always)]
    pub(crate) fn yield_within(&self, cpu: &Cpu, t: Paddr) -> Paddr {
        let th = self.thread(t);
        let s = self.fair_id(t);
        if cpu.dl_first.get() != 0 || cpu.fq_first.get() != s || cpu.fq_last.get() != s {
            return 0;
        }
        let sh = self.share(s);
        th.vr.set(th.vr.get().max(self.thread(sh.last.get()).vr.get()));
        let members = Members(self, sh);
        let next = crate::order::pop(&members);
        crate::order::push_last(&members, t);
        next
    }

    pub(crate) fn fair_first(&self, cpu: &Cpu) -> Paddr {
        let id = cpu.fq_first.get();
        if id == 0 {
            0
        } else if id & 1 != 0 {
            id & !1
        } else {
            self.share(id).first.get()
        }
    }

    pub(crate) fn enqueue(&self, cpu: &Cpu, t: Paddr) {
        self.enqueue_at(cpu, t, false);
    }

    #[inline(never)]
    pub(crate) fn dequeue(&self, cpu: &Cpu, t: Paddr) {
        let th = self.thread(t);
        if th.dl_throttled.replace(false) {
            self.timer_remove(t);
            return;
        }
        let s = self.active_sc(t);
        let sc = self.sched(s);
        if sc.class.get() == SCHED_DEADLINE {
            crate::order::remove(&Deadlines(self, cpu), t);
            return;
        }
        let id = self.fair_id(t);
        if id & 1 != 0 {
            crate::order::remove(&Shares(self, cpu), id);
            return;
        }
        let sh = self.share(id);
        crate::order::remove(&Members(self, sh), t);
        if sh.first.get() == 0 {
            crate::order::remove(&Shares(self, cpu), id);
            if sh.others.get() != 0 {
                self.stealable_dec(th.cpu.get() as usize, cpu);
            }
        }
    }

    pub(crate) fn place(&self, cpu: &Cpu, t: Paddr) {
        let floor = |vr: u64, min: u64| vr.max(if vr == 0 { min } else { min.saturating_sub(SLEEPER_CREDIT) }).max(1);
        let th = self.thread(t);
        let shares = Shares(self, cpu);
        let id = self.fair_id(t);
        let cur = cpu.cur.get();
        let cur_id = if cur != 0 && self.dl_of(cur).is_none() { self.fair_id(cur) } else { 0 };
        let mut own = &th.vr;
        if id & 1 == 0 {
            let sh = self.share(id);
            let mut least = if cur_id == id { self.thread(cur).vr.get() } else { u64::MAX };
            if sh.first.get() != 0 {
                least = least.min(self.thread(sh.first.get()).vr.get());
            }
            if least != u64::MAX {
                sh.min_vr.set(sh.min_vr.get().max(least));
            }
            th.vr.set(floor(th.vr.get(), sh.min_vr.get()));
            if sh.first.get() != 0 || cur_id == id {
                return;
            }
            own = &sh.vr;
        }
        let mut least = if cur_id != 0 { shares.key(cur_id) } else { u64::MAX };
        if cpu.fq_first.get() != 0 {
            least = least.min(shares.key(cpu.fq_first.get()));
        }
        if least != u64::MAX {
            cpu.min_vr.set(cpu.min_vr.get().max(least));
        }
        own.set(floor(own.get(), cpu.min_vr.get()));
    }

    pub(crate) fn preempts(&self, cpu: &Cpu, t: Paddr) -> bool {
        let cur = cpu.cur.get();
        if cur == 0 {
            return false;
        }
        self.charge(cpu, self.hal.now());
        match (self.dl_of(t), self.dl_of(cur)) {
            (Some(n), Some(c)) => n.remaining.get() > 0 && n.deadline.get() < c.deadline.get(),
            (Some(n), None) => n.remaining.get() > 0 || n.deadline.get() <= self.hal.now(),
            (None, Some(_)) => false,
            (None, None) => {
                let shares = Shares(self, cpu);
                let (it, ic) = (self.fair_id(t), self.fair_id(cur));
                let (a, b) = if it == ic { (self.thread(t).vr.get(), self.thread(cur).vr.get()) } else { (shares.key(it), shares.key(ic)) };
                a.saturating_add(WAKE_GRANULE) <= b
            }
        }
    }

    #[inline(never)]
    pub(crate) fn charge(&self, cpu: &Cpu, now: u64) {
        let ran = now.saturating_sub(cpu.since.get());
        cpu.since.set(now);
        let a = cpu.account.get();
        if a == 0 {
            return;
        }
        let th = self.thread(a);
        let s = self.active_sc(a);
        let sc = self.sched(s);
        if sc.is_multi_cpu() {
            sc.consumed.fetch_add(ran, Ordering::Relaxed);
        } else {
            sc.consumed.store(sc.consumed.load(Ordering::Relaxed).wrapping_add(ran), Ordering::Relaxed);
        }
        if sc.class.get() == SCHED_DEADLINE {
            sc.remaining.set(sc.remaining.get().saturating_sub(ran));
            return;
        }
        let id = self.fair_id(a);
        if id & 1 != 0 {
            return self.charge_slow(cpu, s, a, ran);
        }
        let sh = self.share(id);
        let solo = sh.first.get() == 0 || (cpu.fq_first.get() == id && cpu.fq_last.get() == id);
        if cpu.cur.get() != a || sc.weight.get() != SCHED_DEFAULT_WEIGHT || !solo {
            return self.charge_slow(cpu, s, a, ran);
        }
        th.vr.set(th.vr.get().wrapping_add(ran));
        sh.vr.set(sh.vr.get().wrapping_add(ran));
    }

    #[cold]
    #[inline(never)]
    fn charge_slow(&self, cpu: &Cpu, s: Paddr, a: Paddr, ran: u64) {
        let (th, sc) = (self.thread(a), self.sched(s));
        let delta = scaled(ran, sc.weight.get());
        let s = self.fair_id(a);
        if s & 1 != 0 {
            let queued = cpu.cur.get() != a && (cpu.fq_tree.top.get() == s || th.rq.up.get() != 0);
            let shares = Shares(self, cpu);
            if queued {
                crate::order::remove(&shares, s);
            }
            th.vr.set(th.vr.get().wrapping_add(delta));
            if queued {
                crate::order::insert(&shares, s, false);
            }
            return;
        }
        let sh = self.share(s);
        let on_members = cpu.cur.get() != a && (sh.top.top.get() == a || th.rq.up.get() != 0);
        let members = Members(self, sh);
        if on_members {
            crate::order::remove(&members, a);
        }
        th.vr.set(th.vr.get().wrapping_add(ran));
        if on_members {
            crate::order::insert(&members, a, false);
        }
        let move_share = sh.first.get() != 0 && !(cpu.fq_first.get() == s && cpu.fq_last.get() == s);
        let shares = Shares(self, cpu);
        if move_share {
            crate::order::remove(&shares, s);
        }
        sh.vr.set(if move_share { sh.vr.get().saturating_add(delta) } else { sh.vr.get().wrapping_add(delta) });
        if move_share {
            crate::order::insert(&shares, s, false);
        }
    }

    fn replenish_cbs(&self, sc: &SchedCtx, now: u64) {
        let dl = sc.deadline.get();
        let budget = sc.budget.get();
        let period = sc.period.get();
        if now >= dl {
            sc.remaining.set(budget);
            sc.deadline.set(now.saturating_add(period));
        } else {
            let rem = sc.remaining.get();
            if rem > 0 && (rem as u128) * (period as u128) > ((dl - now) as u128) * (budget as u128) {
                sc.remaining.set(budget);
                sc.deadline.set(now.saturating_add(period));
            }
        }
    }

    pub(crate) fn spent(&self, cpu: &Cpu, now: u64) -> bool {
        let a = cpu.account.get();
        if a == 0 {
            return false;
        }
        match self.dl_of(a) {
            Some(sc) => {
                if now >= sc.deadline.get() {
                    self.replenish_cbs(sc, now);
                }
                sc.remaining.get() == 0
            }
            None => false,
        }
    }

    #[inline]
    pub(crate) fn pick(&self, cpu: &Cpu, now: u64) -> Paddr {
        if cpu.dl_first.get() == 0 {
            return self.pick_fair(cpu);
        }
        self.pick_deadline(cpu, now)
    }

    #[inline(never)]
    fn pick_fair(&self, cpu: &Cpu) -> Paddr {
        let id = cpu.fq_first.get();
        if id == 0 {
            return 0;
        }
        if id & 1 != 0 {
            return crate::order::pop(&Shares(self, cpu)) & !1;
        }
        let sh = self.share(id);
        let t = crate::order::pop(&Members(self, sh));
        if sh.first.get() == 0 {
            crate::order::pop(&Shares(self, cpu));
            if sh.others.get() != 0 {
                self.stealable_dec(self.thread(t).cpu.get() as usize, cpu);
            }
        }
        t
    }

    #[inline(never)]
    fn pick_deadline(&self, cpu: &Cpu, now: u64) -> Paddr {
        let dl_tree = Deadlines(self, cpu);
        loop {
            let t = crate::order::pop(&dl_tree);
            if t == 0 {
                return self.pick_fair(cpu);
            }
            let Some(sc) = self.dl_of(t) else {
                continue;
            };
            if now >= sc.deadline.get() {
                self.replenish_cbs(sc, now);
            }
            if sc.remaining.get() == 0 {
                self.thread(t).dl_throttled.set(true);
                self.timer_insert(t, sc.deadline.get());
                continue;
            }
            let want_key = sc.deadline.get();
            if self.thread(t).vr.get() != want_key {
                self.thread(t).vr.set(want_key);
                crate::order::insert(&dl_tree, t, false);
                continue;
            }
            return t;
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn try_steal(&self) -> Paddr {
        let me_idx = self.hal.cpu();
        let me = self.cpus.get(me_idx);
        let my_llc = me.llc_id.get();
        let my_numa = me.numa_node.get();
        let ncpu = self.ncpu();
        let isolating = self.isolating.load(Ordering::Relaxed);
        for tier in 0..3u8 {
            for (word_idx, word_atom) in self.stealable_mask.iter().enumerate() {
                let mut mask = word_atom.load(Ordering::Acquire);
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let v = (word_idx << 6) | bit;
                    if v >= ncpu || v == me_idx {
                        continue;
                    }
                    let victim = self.cpus.get(v);
                    let same_llc = victim.llc_id.get() == my_llc;
                    let same_numa = victim.numa_node.get() == my_numa;
                    let in_tier = match tier {
                        0 => same_llc,
                        1 => !same_llc && same_numa,
                        _ => !same_llc && !same_numa,
                    };
                    if !in_tier {
                        continue;
                    }
                    self.go_pair(v);
                    let cur = me.cur.get();
                    let cur_runnable = cur != 0 && self.thread(cur).state.get() == RUNNABLE;
                    if cur_runnable || me.dispatch_pending() {
                        self.leave_pair();
                        return 0;
                    }
                    let victim = self.cpus.get(v);
                    let shares = Shares(self, victim);
                    let mut node = victim.fq_first.get();
                    let mut stolen = 0;
                    while node != 0 && stolen == 0 {
                        let mut t = if node & 1 == 0 { self.share(node).first.get() } else { 0 };
                        while t != 0 {
                            let th = self.thread(t);
                            if me_idx >= 64 || self.share(node).others.get() & 1 << me_idx == 0 {
                                break;
                            }
                            if t != victim.cur.get() && t != victim.loaded.get() && t != victim.direct.get() && t != victim.account.get() {
                                if isolating && self.smt_blocked_for(me, t) {
                                    break;
                                }
                                let next = self.share(self.share_on(th.sc.get(), me_idx as u64)).min_vr.get();
                                th.vr.set(th.vr.get().saturating_sub(self.share(node).min_vr.get()).saturating_add(next).max(1));
                                self.dequeue(victim, t);
                                let dl = th.deadline.get();
                                if dl != 0 {
                                    self.timer_remove(t);
                                    victim.dirty.set(true);
                                }
                                th.cpu.set(me_idx as u64);
                                self.seat(t);
                                if dl != 0 {
                                    self.timer_insert(t, dl);
                                }
                                self.place(me, t);
                                stolen = t;
                                break;
                            }
                            t = crate::order::next(&Members(self, self.share(node)), t);
                        }
                        if stolen == 0 {
                            node = crate::order::next(&shares, node);
                        }
                    }
                    self.leave_pair();
                    if stolen != 0 {
                        return stolen;
                    }
                }
            }
        }
        0
    }

    #[inline]
    pub(crate) fn preempt_at(&self, cpu: &Cpu, now: u64) -> u64 {
        let a = cpu.account.get();
        if cpu.dl_first.get() == 0 && cpu.cur.get() != 0 && a != 0 {
            let th = self.thread(a);
            let s = self.active_sc(a);
            let sc = self.sched(s);
            if sc.class.get() == SCHED_FAIR && sc.weight.get() == SCHED_DEFAULT_WEIGHT && th.eff_sc.get() == 0 {
                return if cpu.fq_first.get() == 0 { u64::MAX } else { now.wrapping_add(GRANULE) };
            }
        }
        self.preempt_at_exactly(cpu, now)
    }

    #[inline(never)]
    fn preempt_at_exactly(&self, cpu: &Cpu, now: u64) -> u64 {
        let cur = cpu.cur.get();
        let mut at = u64::MAX;
        if cur == 0 {
            return at;
        }
        let a = match cpu.account.get() {
            0 => cur,
            a => a,
        };
        if let Some(sc) = self.dl_of(a) {
            at = at.min(now.saturating_add(sc.remaining.get().max(1)));
            if cpu.dl_first.get() != 0 {
                at = at.min(now.saturating_add(MIN_RUN));
            }
            return at;
        }
        let sc = self.sched(self.active_sc(a));
        let s = self.fair_id(a);
        if s & 1 != 0 {
            let other = cpu.fq_first.get();
            if other != 0 {
                let other_vr = Shares(self, cpu).key(other);
                let ahead = (other_vr + GRANULE).saturating_sub(self.thread(a).vr.get());
                let real = (ahead as u128 * sc.weight.get() as u128 / SCHED_DEFAULT_WEIGHT as u128) as u64;
                at = at.min(now.saturating_add(real.max(MIN_RUN)));
            }
            return at;
        }
        let sh = self.share(s);
        let head = sh.first.get();
        if head != 0 {
            let ahead = (self.thread(head).vr.get() + GRANULE).saturating_sub(self.thread(a).vr.get());
            at = at.min(now.saturating_add(ahead.max(MIN_RUN)));
        }
        let other = if cpu.fq_first.get() == s { crate::order::next(&Shares(self, cpu), s) } else { cpu.fq_first.get() };
        if other != 0 {
            let other_vr = Shares(self, cpu).key(other);
            let ahead = (other_vr + GRANULE).saturating_sub(sh.vr.get());
            let real = (ahead as u128 * sc.weight.get() as u128 / SCHED_DEFAULT_WEIGHT as u128) as u64;
            at = at.min(now.saturating_add(real.max(MIN_RUN)));
        }
        at
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sched_configure(
        &self,
        s: Paddr,
        bits: u8,
        class: u64,
        a: u64,
        b: u64,
        cpu_arg: u64,
        time: core::ops::Range<u64>,
        parent_sc: Paddr,
    ) -> Result<(), Error> {
        let sc = self.sched(s);
        let bound = sc.threads.get() != 0;
        let ok = match class {
            SCHED_FAIR => (1..=SCHED_MAX_WEIGHT).contains(&a),
            SCHED_DEADLINE => a != 0 && b >= MIN_PERIOD && a <= b,
            _ => false,
        };
        if !ok {
            return Err(Error::BadArg);
        }
        let ncpu = self.ncpu() as u64;
        let (primary_cpu, req_mask): (u64, u64) = if cpu_arg & SCHED_CPU_MASK != 0 {
            let raw = cpu_arg & !SCHED_CPU_MASK;
            let valid_bits = if ncpu >= 63 { !SCHED_CPU_MASK } else { (1u64 << ncpu) - 1 };
            let mask = if raw == 0 {
                if parent_sc != 0 {
                    let p = self.sched(parent_sc);
                    if p.cpu_mask.get() != 0 {
                        p.cpu_mask.get() & valid_bits
                    } else if p.cpu.get() != 0 && p.cpu.get() - 1 < 63 {
                        1u64 << (p.cpu.get() - 1)
                    } else {
                        0
                    }
                } else {
                    let mut m = 0u64;
                    let end = time.end.min(ncpu).min(63);
                    for c in time.start..end {
                        m |= 1u64 << c;
                    }
                    m
                }
            } else {
                if raw & !valid_bits != 0 {
                    return Err(Error::BadArg);
                }
                raw
            };
            if mask == 0 {
                return Err(Error::NoRights);
            }
            let first = mask.trailing_zeros() as u64;
            if mask.count_ones() > 1 && (class == SCHED_DEADLINE || u64::BITS - mask.leading_zeros() > shares_in(bits)) {
                return Err(Error::BadArg);
            }
            (first, if mask.count_ones() > 1 { mask } else { 0 })
        } else {
            if cpu_arg >= ncpu {
                return Err(Error::BadArg);
            }
            (cpu_arg, 0)
        };

        if parent_sc != 0 {
            if parent_sc == s {
                return Err(Error::BadArg);
            }
            let p = self.sched(parent_sc);
            if p.cpu.get() == 0 || p.class.get() != SCHED_FAIR {
                return Err(Error::NoRights);
            }
            if class != SCHED_FAIR || a > p.weight.get() {
                return Err(Error::NoRights);
            }
            if req_mask != 0 {
                let mut rem = req_mask;
                while rem != 0 {
                    let c = rem.trailing_zeros() as usize;
                    if !p.allows_cpu(c) {
                        return Err(Error::NoRights);
                    }
                    rem &= rem - 1;
                }
            } else if !p.allows_cpu(primary_cpu as usize) {
                return Err(Error::NoRights);
            }
        } else if req_mask != 0 {
            let mut rem = req_mask;
            while rem != 0 {
                let c = rem.trailing_zeros() as u64;
                if !time.contains(&c) {
                    return Err(Error::NoRights);
                }
                rem &= rem - 1;
            }
        } else if !time.contains(&primary_cpu) {
            return Err(Error::NoRights);
        }

        if bound && (sc.class.get() != class || sc.cpu.get() != primary_cpu + 1 || sc.cpu_mask.get() != req_mask) {
            return Err(Error::InUse);
        }
        let share = |budget: u64, period: u64| ((budget as u128) << 20).div_ceil(period as u128) as u64;
        if class == SCHED_DEADLINE {
            let home = self.cpus.get(primary_cpu as usize);
            let mine = if sc.class.get() == SCHED_DEADLINE && sc.cpu.get() == primary_cpu + 1 {
                share(sc.budget.get(), sc.period.get())
            } else {
                0
            };
            if home.reserved.get() - mine + share(a, b) > DEADLINE_CAP {
                return Err(Error::Overload);
            }
            self.release_reservation(sc);
            home.reserved.set(home.reserved.get() + share(a, b));
            sc.budget.set(a);
            sc.period.set(b);
            sc.remaining.set(sc.remaining.get().min(a));
            sc.cpu_mask.set(0);
        } else {
            self.release_reservation(sc);
            sc.weight.set(a);
            sc.cpu_mask.set(req_mask);
        }
        sc.class.set(class);
        sc.cpu.set(primary_cpu + 1);
        Ok(())
    }

    fn release_reservation(&self, sc: &SchedCtx) {
        if sc.class.get() == SCHED_DEADLINE && sc.cpu.get() != 0 {
            let home = self.cpus.get(sc.cpu.get() as usize - 1);
            let share = ((sc.budget.get() as u128) << 20).div_ceil(sc.period.get() as u128) as u64;
            home.reserved.set(home.reserved.get().saturating_sub(share));
            sc.cpu.set(0);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn sched_bind(&self, t: Paddr, s: Paddr) -> Result<(), Error> {
        let sc = self.sched(s);
        if sc.cpu.get() == 0 {
            return Err(Error::NoTime);
        }
        let th = self.thread(t);
        let was = th.sc.get();
        if was == s {
            return Ok(());
        }
        let at = th.cpu.get() as usize;
        let to = if sc.is_multi_cpu() && sc.allows_cpu(at) { at } else { sc.cpu.get() as usize - 1 };
        if let Some(ac) = self.slot(crate::thread::Thread::embedded_slots(t)[1]).cap() {
            self.aspace_used_on(ac.obj, to, s);
        }
        let home = self.home(t);
        let moving = to as u64 != th.cpu.get();
        let again = if moving {
            self.depart(t)
        } else {
            if home.account.get() == t {
                self.charge(home, self.hal.now());
            }
            let queued = th.state.get() == RUNNABLE && home.cur.get() != t && home.direct.get() != t;
            if queued {
                self.dequeue(home, t);
            }
            queued
        };
        if th.eff_sc.get() != 0 {
            self.unlink_eff_sc(t);
        }
        let floor = |s: Paddr, cpu: usize| {
            if s != 0 && self.sched(s).class.get() == SCHED_FAIR { self.share(self.share_on(s, cpu as u64)).min_vr.get() } else { 0 }
        };
        let (from, onto) = (floor(was, at), floor(s, to));
        self.sched_unlink(t);
        th.sc_next.set(sc.threads.get());
        if sc.threads.get() != 0 {
            self.thread(sc.threads.get()).sc_prev.set(t);
        }
        sc.threads.set(t);
        th.sc.set(s);
        if !moving {
            self.seat(t);
        }
        if th.vr.get() != 0 {
            th.vr.set(th.vr.get().saturating_sub(from).saturating_add(onto).max(1));
        }
        if moving {
            self.arrive(t, to, again);
        } else if again {
            self.enqueue(home, t);
            if self.preempts(home, t) {
                home.resched.set(true);
            }
        }
        home.dirty.set(true);
        Ok(())
    }

    pub(crate) fn sched_unlink(&self, t: Paddr) {
        let th = self.thread(t);
        let s = th.sc.get();
        if s == 0 {
            return;
        }
        let (p, n) = (th.sc_prev.get(), th.sc_next.get());
        if p != 0 {
            self.thread(p).sc_next.set(n);
        } else {
            self.sched(s).threads.set(n);
        }
        if n != 0 {
            self.thread(n).sc_prev.set(p);
        }
        th.sc.set(0);
        self.seat(t);
        th.sc_next.set(0);
        th.sc_prev.set(0);
    }

    pub(crate) fn finalise_sched(&self, s: Paddr) {
        let sc = self.sched(s);
        if sc.threads.get() != 0 || sc.boost_head.get() != 0 {
            sc.reap_next.set(self.reap.replace(s | 4));
        } else {
            self.release_reservation(sc);
        }
    }

    pub(crate) fn drain_sched(&self, s: Paddr, steps: &mut u64) -> bool {
        let sc = self.sched(s);
        loop {
            let bt = sc.boost_head.get();
            if bt == 0 {
                break;
            }
            self.clear_boost_slow(bt);
            *steps += 1;
            if steps.is_multiple_of(crate::cap::REAP_STEP) && self.must_pause() {
                return false;
            }
        }
        loop {
            let t = sc.threads.get();
            if t == 0 {
                break;
            }
            self.cancel(t, true);
            let home = self.home(t);
            if home.account.get() == t {
                self.charge(home, self.hal.now());
                home.account.set(0);
                home.resched.set(true);
            }
            for c in [&home.cur, &home.direct] {
                if c.get() == t {
                    c.set(0);
                }
            }
            self.sched_unlink(t);
            *steps += 1;
            if steps.is_multiple_of(crate::cap::REAP_STEP) && self.must_pause() {
                return false;
            }
        }
        self.release_reservation(sc);
        true
    }
}

impl<H: Hal> Kernel<H> {
    pub fn sched_view(&self, t: Paddr) -> (u64, u64, Paddr) {
        let s = self.thread(t).sc.get();
        (
            self.thread(t).vr.get(),
            if s == 0 { 0 } else { self.share(self.share_on(s, self.thread(t).cpu.get())).vr.get() },
            self.home(t).cur.get(),
        )
    }
}

pub(crate) struct Shares<'a, H: Hal>(pub(crate) &'a Kernel<H>, pub(crate) &'a Cpu);

impl<H: Hal> crate::order::Tree for Shares<'_, H> {
    #[inline(always)]
    fn node(&self, id: Paddr) -> crate::order::Node<'_> {
        let links = if id & 1 == 0 { &self.0.share(id).links } else { &self.0.thread(id & !1).rq };
        links.as_node()
    }
    #[inline(always)]
    fn key(&self, id: Paddr) -> u64 {
        if id & 1 == 0 { self.0.share(id).vr.get() } else { self.0.thread(id & !1).vr.get() }
    }
    fn root(&self) -> &crate::order::Root {
        &self.1.fq_tree
    }
    fn first(&self) -> &Cell<Paddr> {
        &self.1.fq_first
    }
    fn last(&self) -> &Cell<Paddr> {
        &self.1.fq_last
    }
}

pub(crate) struct ThreadTree<'a, H: Hal> {
    k: &'a Kernel<H>,
    top: &'a crate::order::Root,
    first: &'a Cell<Paddr>,
    last: &'a Cell<Paddr>,
}

#[allow(non_snake_case)]
#[inline(always)]
pub(crate) fn Deadlines<'a, H: Hal>(k: &'a Kernel<H>, cpu: &'a Cpu) -> ThreadTree<'a, H> {
    ThreadTree { k, top: &cpu.dl_tree, first: &cpu.dl_first, last: &cpu.dl_last }
}

#[allow(non_snake_case)]
#[inline(always)]
pub(crate) fn Members<'a, H: Hal>(k: &'a Kernel<H>, sh: &'a Share) -> ThreadTree<'a, H> {
    ThreadTree { k, top: &sh.top, first: &sh.first, last: &sh.last }
}

impl<H: Hal> crate::order::Tree for ThreadTree<'_, H> {
    #[inline(always)]
    fn node(&self, t: Paddr) -> crate::order::Node<'_> {
        self.k.thread(t).rq.as_node()
    }
    #[inline(always)]
    fn key(&self, t: Paddr) -> u64 {
        self.k.thread(t).vr.get()
    }
    fn root(&self) -> &crate::order::Root {
        self.top
    }
    fn first(&self) -> &Cell<Paddr> {
        self.first
    }
    fn last(&self) -> &Cell<Paddr> {
        self.last
    }
}
