use crate::cap::Slot;
use crate::hal::{Hal, NREGS};
use crate::kernel::Kernel;
use crate::lock::Word;
use crate::mem::{KObj, Paddr};
use crate::smp::Cpu;
use core::cell::Cell;
use core::mem::offset_of;
use silica_abi::{Error, Syscall};

pub const FPU_OFFSET: usize = 1024;

pub const INACTIVE: u64 = 0;
pub const RUNNABLE: u64 = 1;
pub const SENDING: u64 = 2;
pub const RECEIVING: u64 = 3;
pub const REPLY: u64 = 4;
pub const THROTTLED: u64 = 5;

pub(crate) const IPC_CALL: u64 = 1;
pub(crate) const IPC_FAULT: u64 = 2;
pub(crate) const IPC_GRANT: u64 = 4;
pub(crate) const IPC_PARKED: u64 = 8;

#[repr(C, align(64))]
pub struct Thread {
    pub regs: [Cell<u64>; NREGS],
    pub(crate) cspace: Slot,
    pub(crate) aspace: Slot,
    pub(crate) fault_ep: Slot,
    pub(crate) ipcbuf: Slot,
    pub(crate) state: Cell<u64>,
    pub(crate) rq: crate::order::Links,
    pub(crate) blocked_on: Cell<Paddr>,
    pub(crate) caller: Cell<Paddr>,
    pub(crate) ipc_badge: Cell<u64>,
    pub(crate) ipc_flags: Cell<u64>,
    pub(crate) deadline: Cell<u64>,
    pub(crate) tnext: Cell<Paddr>,
    pub(crate) tprev: Cell<Paddr>,
    pub(crate) t_up: Cell<Paddr>,
    pub(crate) t_meta: Cell<u64>,
    pub(crate) fault: [Cell<u64>; 3],
    pub(crate) reap_next: Cell<u64>,
    pub(crate) cpu: Cell<u64>,
    pub(crate) via: Cell<Paddr>,
    pub(crate) via_slot: Cell<Paddr>,
    pub(crate) park: Cell<u64>,
    pub(crate) sc: Cell<Paddr>,
    pub(crate) sc_next: Cell<Paddr>,
    pub(crate) sc_prev: Cell<Paddr>,
    pub(crate) vr: Cell<u64>,
    pub(crate) fair: Cell<Paddr>,
    pub(crate) listen: Cell<Paddr>,
    pub(crate) listen_slot: Cell<Paddr>,
    pub(crate) line: [Cell<u64>; LINE_WORDS],
    pub(crate) line_len: Cell<u64>,
    pub(crate) sweep_ticket: Cell<u64>,
    pub(crate) deleted: Cell<u64>,
    pub(crate) eff_sc: Cell<Paddr>,
    pub(crate) boost_prev: Cell<Paddr>,
    pub(crate) boost_next: Cell<Paddr>,
    pub(crate) dl_throttled: Cell<bool>,
}
impl KObj for Thread {}

pub const LINE_WORDS: usize = 20;
const _: () = assert!(core::mem::size_of::<Thread>() <= FPU_OFFSET);

impl Thread {
    pub(crate) fn embedded_slots(t: Paddr) -> [Paddr; 4] {
        [
            t + offset_of!(Thread, cspace) as u64,
            t + offset_of!(Thread, aspace) as u64,
            t + offset_of!(Thread, fault_ep) as u64,
            t + offset_of!(Thread, ipcbuf) as u64,
        ]
    }
    pub fn state(&self) -> u64 {
        self.state.get()
    }
}

#[repr(C, align(64))]
pub struct Queue {
    pub(crate) head: Cell<Paddr>,
    pub(crate) tail: Cell<Paddr>,
    pub(crate) kind: Cell<u64>,
    pub(crate) word: Cell<u64>,
    pub(crate) owner: Word,
    pub(crate) pend_head: Cell<Paddr>,
    pub(crate) pend_tail: Cell<Paddr>,
    pub(crate) bound: Cell<u64>,
}

impl Queue {
    pub(crate) fn listener(&self) -> &Cell<Paddr> {
        &self.pend_tail
    }
}
impl KObj for Queue {}

impl<H: Hal> Kernel<H> {
    pub(crate) fn thread(&self, t: Paddr) -> &Thread {
        self.phys.obj(t)
    }
    pub(crate) fn queue(&self, q: Paddr) -> &Queue {
        self.phys.obj(q)
    }
    pub(crate) fn home(&self, t: Paddr) -> &Cpu {
        self.cpus.get(self.thread(t).cpu.get() as usize)
    }

    pub(crate) fn q_push(&self, head: &Cell<Paddr>, tail: &Cell<Paddr>, t: Paddr) {
        let th = self.thread(t);
        th.rq.right.set(0);
        th.rq.left.set(tail.get());
        if tail.get() != 0 {
            self.thread(tail.get()).rq.right.set(t);
        } else {
            head.set(t);
        }
        tail.set(t);
    }

    pub(crate) fn q_remove(&self, head: &Cell<Paddr>, tail: &Cell<Paddr>, t: Paddr) {
        let th = self.thread(t);
        let (p, n) = (th.rq.left.get(), th.rq.right.get());
        if p != 0 {
            self.thread(p).rq.right.set(n);
        } else {
            head.set(n);
        }
        if n != 0 {
            self.thread(n).rq.left.set(p);
        } else {
            tail.set(p);
        }
        th.rq.right.set(0);
        th.rq.left.set(0);
    }

    pub(crate) fn q_pop(&self, head: &Cell<Paddr>, tail: &Cell<Paddr>) -> Paddr {
        let t = head.get();
        if t != 0 {
            self.q_remove(head, tail, t);
        }
        t
    }

    pub(crate) fn timer_remove(&self, t: Paddr) {
        let th = self.thread(t);
        if th.deadline.get() == 0 {
            return;
        }
        crate::order::remove(&Timers(self, self.home(t)), t);
        th.deadline.set(0);
    }

    pub(crate) fn timer_insert(&self, t: Paddr, deadline: u64) {
        self.thread(t).deadline.set(deadline);
        crate::order::insert(&Timers(self, self.home(t)), t, false);
    }

    pub(crate) fn block(&self, t: Paddr, state: u64, on: Paddr, deadline: u64) {
        let th = self.thread(t);
        th.state.set(state);
        th.blocked_on.set(on);
        self.home(t).dirty.set(true);
        if deadline != 0 && deadline != u64::MAX {
            self.timer_insert(t, deadline);
        }
    }

    pub(crate) fn make_runnable(&self, t: Paddr) {
        self.timer_remove(t);
        let th = self.thread(t);
        let cpu = self.home(t);
        th.blocked_on.set(0);
        th.state.set(RUNNABLE);
        cpu.dirty.set(true);
        if t != cpu.cur.get() {
            if self.dl_of(t).is_none() {
                self.place(cpu, t);
            }
            let local = th.cpu.get() as usize == self.hal.cpu();
            let preempts = local && self.preempts(cpu, t);
            self.enqueue_at(cpu, t, preempts);
            if preempts {
                cpu.resched.set(true);
            } else {
                cpu.preempt_at.set(u64::MAX);
                if !local {
                    cpu.woken.set(true);
                }
            }
        }
        let home = th.cpu.get() as usize;
        if home != self.hal.cpu() {
            self.hal.kick(home, false);
        }
    }

    pub(crate) fn wake(&self, t: Paddr, status: Result<(), Error>) {
        self.thread(t).regs[H::SYS].set(status.map_or_else(|e| e as u64, |()| 0));
        self.make_runnable(t);
    }

    pub(crate) fn cancel(&self, t: Paddr, restart: bool) {
        let th = self.thread(t);
        let cpu = self.home(t);
        let home = th.cpu.get() as usize;
        let was_dl_throttled = th.dl_throttled.replace(false);
        self.timer_remove(t);
        let on = th.blocked_on.get();
        match th.state.get() {
            RUNNABLE if t != cpu.cur.get() => {
                if !was_dl_throttled {
                    self.dequeue(cpu, t);
                }
            }
            RUNNABLE if home != self.hal.cpu() => {
                self.hal.kick(home, true);
                if th.regs[H::BY_SYSCALL].get() != 0 {
                    th.regs[H::IP].set(th.regs[H::IP].get().wrapping_sub(H::SYSCALL_LEN));
                }
            }
            SENDING | RECEIVING => {
                let q = self.queue(on);
                self.q_remove(&q.head, &q.tail, t);
                if q.head.get() == 0 {
                    q.kind.set(0);
                }
                if th.state.get() == SENDING && th.ipc_flags.get() & IPC_CALL != 0 {
                    self.boost_again(q.pend_head.get());
                }
                if th.ipc_flags.get() & IPC_FAULT != 0 {
                } else if restart {
                    th.regs[H::IP].set(th.regs[H::IP].get().wrapping_sub(H::SYSCALL_LEN));
                    if th.regs[H::SYS].get() == Syscall::ReplyRecv as u64 {
                        th.regs[H::SYS].set(Syscall::Recv as u64);
                        th.regs[H::ARG[1]].set(0);
                        th.regs[H::ARG[2]].set(0);
                    }
                    if th.regs[H::SYS].get() == Syscall::SignalRecv as u64 {
                        th.regs[H::SYS].set(Syscall::Recv as u64);
                    }
                }
            }
            REPLY => {
                self.unanswer(t);
                if th.ipc_flags.get() & IPC_FAULT == 0 {
                    th.regs[H::SYS].set(Error::Gone as u64);
                }
            }
            _ => {}
        }
        th.ipc_flags.set(0);
        th.blocked_on.set(0);
        if th.caller.get() == 0 && th.eff_sc.get() != 0 {
            self.unlink_eff_sc(t);
        }
        th.state.set(INACTIVE);
        cpu.dirty.set(true);
    }

    pub(crate) fn depart(&self, t: Paddr) -> bool {
        let state = self.thread(t).state.get();
        let again = state != INACTIVE && state != REPLY;
        if again {
            self.cancel(t, true);
        }
        let old_idx = self.thread(t).cpu.get() as usize;
        let old = self.cpus.get(old_idx);
        if old.account.get() == t {
            self.charge(old, self.hal.now());
            old.account.set(0);
        }
        if old.loaded.get() == t {
            self.flush_loaded(old_idx, t);
        }
        for c in [&old.cur, &old.direct] {
            if c.get() == t {
                c.set(0);
            }
        }
        old.dirty.set(true);
        again
    }

    pub(crate) fn arrive(&self, t: Paddr, to: usize, again: bool) {
        let th = self.thread(t);
        let deadline = th.deadline.get();
        if deadline != 0 {
            self.timer_remove(t);
        }
        th.cpu.set(to as u64);
        self.seat(t);
        if deadline != 0 {
            self.timer_insert(t, deadline);
        }
        if again {
            self.make_runnable(t);
        }
    }

    pub(crate) fn unanswer(&self, c: Paddr) {
        let ct = self.thread(c);
        self.unpend(c);
        let on = ct.blocked_on.get();
        if ct.ipc_flags.get() & IPC_PARKED != 0 {
            let q = self.queue(on);
            q.head.set(0);
            q.tail.set(0);
            q.kind.set(0);
        } else {
            self.thread(on).caller.set(0);
            self.boost_again(c);
        }
    }

    pub(crate) fn abort_call(&self, c: Paddr) {
        self.unanswer(c);
        let ct = self.thread(c);
        if ct.ipc_flags.replace(0) & IPC_FAULT != 0 {
            ct.blocked_on.set(0);
            ct.state.set(INACTIVE);
            self.home(c).dirty.set(true);
        } else {
            self.wake(c, Err(Error::Gone));
        }
    }

    pub(crate) fn drop_caller(&self, server: Paddr) {
        let c = self.thread(server).caller.get();
        if c != 0 {
            self.abort_call(c);
        }
    }

    pub(crate) fn revoke_waiters(&self, slot: Paddr, q: Paddr) {
        let qu = self.queue(q);
        if qu.kind.get() != crate::ipc::PARKED {
            let mut t = qu.head.get();
            while t != 0 {
                let th = self.thread(t);
                let next = th.rq.right.get();
                if th.via_slot.get() == slot {
                    self.q_remove(&qu.head, &qu.tail, t);
                    if th.state.get() == SENDING && th.ipc_flags.get() & IPC_CALL != 0 {
                        self.boost_again(qu.pend_head.get());
                    }
                    th.ipc_flags.set(0);
                    self.wake(t, Err(Error::Gone));
                }
                t = next;
            }
            if qu.head.get() == 0 {
                qu.kind.set(0);
            }
        }
        let mut c = qu.pend_head.get();
        while c != 0 {
            let ct = self.thread(c);
            let next = ct.rq.right.get();
            if ct.via_slot.get() == slot {
                self.abort_call(c);
            }
            c = next;
        }
    }

    pub(crate) fn finalise_thread(&self, t: Paddr) {
        self.cancel(t, false);
        let n = self.thread(t).listen.replace(0);
        if n != 0 && self.queue(n).listener().get() == t {
            self.queue(n).listener().set(0);
        }
        self.drop_caller(t);
        self.sched_unlink(t);
        let cpu = self.home(t);
        if cpu.account.get() == t {
            cpu.account.set(0);
        }
        if cpu.loaded.get() == t {
            cpu.loaded.set(0);
        }
        if cpu.cur.get() == t {
            cpu.cur.set(0);
        }
    }

    pub(crate) fn finalise_queue(&self, q: Paddr) {
        let qu = self.queue(q);
        if qu.kind.get() == crate::ipc::PARKED {
            self.abort_call(qu.head.get());
        }
        if qu.bound.replace(0) != 0 {
            for (line, irq) in self.irqs.iter().enumerate() {
                if irq.0.get() == q {
                    self.unwatch_line(line);
                    self.irq_stat[line].held.store(false, core::sync::atomic::Ordering::Relaxed);
                    self.irq_stat[line].cpu.set(0);
                    irq.0.set(0);
                    self.hal.irq_mask(line, true);
                    if line >= self.hal.msi_first() {
                        self.hal.msi_release(line);
                    }
                }
            }
        }
        if qu.head.get() != 0 || qu.pend_head.get() != 0 {
            qu.bound.set(self.reap.replace(q | 3));
        } else {
            qu.kind.set(0);
        }
    }

    pub(crate) fn drain_queue(&self, q: Paddr, steps: &mut u64) -> bool {
        let qu = self.queue(q);
        loop {
            let t = self.q_pop(&qu.head, &qu.tail);
            if t == 0 {
                break;
            }
            let th = self.thread(t);
            if th.ipc_flags.replace(0) & IPC_FAULT != 0 {
                self.timer_remove(t);
                th.blocked_on.set(0);
                th.state.set(INACTIVE);
                self.home(t).dirty.set(true);
            } else {
                self.wake(t, Err(Error::Gone));
            }
            *steps += 1;
            if steps.is_multiple_of(crate::cap::REAP_STEP) && self.must_pause() {
                return false;
            }
        }
        loop {
            let c = qu.pend_head.get();
            if c == 0 {
                break;
            }
            self.abort_call(c);
            *steps += 1;
            if steps.is_multiple_of(crate::cap::REAP_STEP) && self.must_pause() {
                return false;
            }
        }
        qu.kind.set(0);
        true
    }

    pub fn on_timer(&self) {
        let me = self.me();
        me.timer_at.set(u64::MAX);
        me.tick.set(true);
        me.dirty.set(true);
    }

    fn expire(&self, now: u64) {
        let me = self.me();
        let mut global = false;
        let mut entered_for = 0;
        loop {
            let t = me.timers.get();
            if t == 0 || self.thread(t).deadline.get() > now {
                break;
            }
            let th = self.thread(t);
            let elsewhere = match th.state.get() {
                SENDING | RECEIVING => self.queue(th.blocked_on.get()).owner.get() != self.hal.cpu() as u64 + 1,
                REPLY => true,
                _ => false,
            };
            if self.ncpu() > 1 && elsewhere {
                if t != entered_for
                    && let Some(wait) = self.share_back_in(me, t, now)
                {
                    self.timer_remove(t);
                    self.timer_insert(t, now.saturating_add(wait));
                    continue;
                }
                if !global {
                    self.go_global();
                    global = true;
                    entered_for = t;
                    continue;
                }
                entered_for = 0;
                self.cancel(t, false);
                self.wake(t, Err(Error::Timeout));
                self.spent_global(me, t);
                continue;
            }
            if th.state.get() == RUNNABLE && th.dl_throttled.replace(false) {
                self.timer_remove(t);
                self.enqueue_at(me, t, false);
                if self.preempts(me, t) {
                    me.resched.set(true);
                }
                continue;
            }
            if th.state.get() == THROTTLED {
                self.make_runnable(t);
                continue;
            }
            self.cancel(t, false);
            self.wake(t, Err(Error::Timeout));
        }
        if global {
            self.go_local(None);
        }
        if now >= me.preempt_at.get() {
            me.resched.set(true);
        }
    }

    pub(crate) fn hand_off(&self, t: Paddr) {
        let me = self.me();
        if self.thread(t).cpu.get() as usize != self.hal.cpu() || me.direct.get() != 0 || t == me.cur.get() {
            return self.make_runnable(t);
        }
        self.timer_remove(t);
        let th = self.thread(t);
        th.blocked_on.set(0);
        th.state.set(RUNNABLE);
        me.dirty.set(true);
        me.direct.set(t);
    }

    #[inline(always)]
    pub fn schedule(&self) {
        let me = self.me();
        if !me.dirty.get() {
            debug_assert!(self.settled(), "scheduling state changed without `dirty` being set");
            return;
        }
        self.schedule_dirty();
    }

    #[inline(never)]
    fn schedule_dirty(&self) {
        let me = self.me();
        loop {
            let mut clock = 0;
            if me.tick.replace(false) {
                clock = self.hal.now();
                self.expire(clock);
            }
            let cur = me.cur.get();
            let cur_ok = cur != 0 && self.thread(cur).state.get() == RUNNABLE;
            let direct = me.direct.replace(0);
            if direct != 0 {
                if cur_ok {
                    self.enqueue(me, cur);
                }
                me.cur.set(direct);
                if me.woken.get() {
                    continue;
                }
                break;
            }
            if me.woken.get() && cur_ok {
                me.woken.set(false);
                let first = if me.dl_first.get() != 0 { me.dl_first.get() } else { self.fair_first(me) };
                if first != 0 && self.preempts(me, first) {
                    me.resched.set(true);
                }
            }
            let others = me.fq_first.get() != 0 || me.dl_first.get() != 0;
            if cur_ok && !me.resched.get() {
                if self.isolating.load(core::sync::atomic::Ordering::Relaxed) && self.smt_blocked_for(me, cur) {
                    me.resched.set(true);
                } else {
                    if others && me.preempt_at.get() == u64::MAX {
                        me.preempt_at.set(self.preempt_at(me, self.hal.now()));
                    }
                    break;
                }
            }
            let now = if clock != 0 { clock } else { self.hal.now() };
            self.charge(me, now);
            let smt_block_cur = cur_ok && self.isolating.load(core::sync::atomic::Ordering::Relaxed) && self.smt_blocked_for(me, cur);
            if cur_ok && !others && !self.spent(me, now) && !smt_block_cur {
                me.yielded.set(false);
                me.preempt_at.set(self.preempt_at(me, now));
                break;
            }
            let mut next = 0;
            if cur_ok {
                if me.yielded.replace(false) && me.fq_first.get() != 0 && self.dl_of(cur).is_none() && !smt_block_cur {
                    next = self.yield_within(me, cur);
                    if next == 0 {
                        self.requeue_yielded(me, cur);
                    }
                } else {
                    self.enqueue(me, cur);
                }
            }
            if next == 0 {
                next = self.pick(me, now);
            }
            if next == 0 && self.stealable_cpus.load(core::sync::atomic::Ordering::Relaxed) != 0 && !self.global.get() && me.pair.get() == 0
            {
                next = self.try_steal();
                if next == 0 {
                    let c = me.cur.get();
                    if (c != 0 && self.thread(c).state.get() == RUNNABLE)
                        || me.dl_first.get() != 0
                        || me.fq_first.get() != 0
                        || me.direct.get() != 0
                        || me.tick.get()
                    {
                        continue;
                    }
                }
            }
            if next != 0 && self.isolating.load(core::sync::atomic::Ordering::Relaxed) && self.smt_blocked_for(me, next) {
                self.enqueue(me, next);
                next = 0;
            }
            if next != 0 {
                me.cur.set(next);
                me.account.set(next);
                me.preempt_at.set(self.preempt_at(me, now));
                break;
            }
            me.account.set(0);
            if self.isolating.load(core::sync::atomic::Ordering::Relaxed) {
                self.clear_smt_isolated(me);
            }
            me.cur.set(0);
            let t = me.timers.get();
            let until = if t != 0 { self.thread(t).deadline.get() } else { u64::MAX };
            let until = until.min(self.preempt_at(me, now));
            me.preempt_at.set(u64::MAX);
            self.wait_idle(until);
            me.tick.set(true);
            me.timer_at.set(self.hal.timer_at());
        }
        me.resched.set(false);
        self.arm_timer();
        let cur = me.cur.get();
        let root = self.thread(cur).aspace.cap_local().map_or(0, |c| c.obj + 4096);
        let had = me.loaded_root.get();
        if me.loaded.get() != cur || had != root {
            if self.isolating.load(core::sync::atomic::Ordering::Relaxed) {
                self.isolate(me, cur, root);
            }
            me.loaded_root.set(root);
            self.hal.switch_thread(&self.phys, me.loaded.get(), cur, root, had != root);
            me.loaded.set(cur);
        } else if self.isolating.load(core::sync::atomic::Ordering::Relaxed) {
            self.sync_smt_isolated(me, cur, root);
        }
        me.dirty.set(false);
    }

    #[cold]
    #[inline(never)]
    pub fn smt_blocked_for(&self, me: &Cpu, t: Paddr) -> bool {
        let sib = me.smt_sibling.get() as usize;
        if sib >= self.ncpu() {
            return false;
        }
        let iso_root = self.cpus.get(sib).isolated_root.load(core::sync::atomic::Ordering::Acquire);
        if iso_root == 0 {
            return false;
        }
        let t_root = self.thread(t).aspace.cap_local().map_or(0, |c| c.obj + 4096);
        t_root != iso_root
    }

    #[cold]
    #[inline(never)]
    fn clear_smt_isolated(&self, me: &Cpu) {
        if me.isolated_root.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 {
            let sib = me.smt_sibling.get() as usize;
            if sib < self.ncpu() {
                self.hal.kick(sib, false);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn sync_smt_isolated(&self, me: &Cpu, cur: Paddr, root: Paddr) {
        let flags = self.thread(cur).aspace.cap_local().map_or(0, |c| c.flags) & crate::cap::FLAG_ISOLATED;
        let want = if flags != 0 { root } else { 0 };
        let prev = me.isolated_root.swap(want, core::sync::atomic::Ordering::AcqRel);
        if prev != want {
            let sib = me.smt_sibling.get() as usize;
            if sib < self.ncpu() {
                self.hal.kick(sib, false);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn isolate(&self, me: &Cpu, cur: Paddr, root: Paddr) {
        let flags = self.thread(cur).aspace.cap_local().map_or(0, |c| c.flags) & crate::cap::FLAG_ISOLATED;
        if me.loaded_root.get() != root && flags | me.isolated.get() != 0 {
            self.hal.isolate(flags != 0);
            me.isolated.set(flags);
        }
        self.sync_smt_isolated(me, cur, root);
    }

    #[cold]
    #[inline(never)]
    fn wait_idle(&self, until: u64) {
        let me = self.me();
        me.idle.store(true, core::sync::atomic::Ordering::Release);
        let mut words = [crate::hal::Watched::NONE; crate::watch::WATCHED_PER_CPU];
        let watched = if self.hal.watch_active() { self.begin_watches(&mut words) } else { 0 };
        self.hal.idle_begin();
        me.lock.unlock();
        let halted = self.hal.idle(until, Some(&words[..watched]));
        self.enter_from_idle();
        if watched == 0 {
            self.idle_over(me);
            return;
        }
        self.end_watches();
        if halted || me.dispatch_pending() || self.hal.now() >= until {
            self.idle_over(me);
            return;
        }
        self.hal.idle_begin();
        me.lock.unlock();
        self.hal.idle(until, None);
        self.enter_from_idle();
        self.idle_over(me);
    }

    fn settled(&self) -> bool {
        let me = self.me();
        let cur = me.cur.get();
        cur != 0
            && self.thread(cur).state.get() == RUNNABLE
            && !me.tick.get()
            && !me.resched.get()
            && me.direct.get() == 0
            && me.loaded.get() == cur
            && me.loaded_root.get() == self.thread(cur).aspace.cap_local().map_or(0, |c| c.obj + 4096)
            && me.timer_at.get() <= me.preempt_at.get()
            && (me.timers.get() == 0 || me.timer_at.get() <= self.thread(me.timers.get()).deadline.get())
    }

    fn arm_timer(&self) {
        let me = self.me();
        let t = me.timers.get();
        let mut want = if t != 0 { self.thread(t).deadline.get() } else { u64::MAX };
        if me.cur.get() != 0 {
            want = want.min(me.preempt_at.get());
        }
        let armed = me.timer_at.get();
        if want < armed {
            me.timer_at.set(want);
            self.hal.set_timer(want);
        }
    }
}

pub(crate) struct Timers<'a, H: Hal>(pub(crate) &'a Kernel<H>, pub(crate) &'a Cpu);

impl<H: Hal> crate::order::Tree for Timers<'_, H> {
    #[inline(always)]
    fn node(&self, t: Paddr) -> crate::order::Node<'_> {
        let th = self.0.thread(t);
        crate::order::Node { left: &th.tprev, right: &th.tnext, up: &th.t_up, meta: &th.t_meta }
    }
    #[inline(always)]
    fn key(&self, t: Paddr) -> u64 {
        self.0.thread(t).deadline.get()
    }
    fn root(&self) -> &crate::order::Root {
        &self.1.timer_tree
    }
    fn first(&self) -> &Cell<Paddr> {
        &self.1.timers
    }
    fn last(&self) -> &Cell<Paddr> {
        &self.1.timers_last
    }
}
