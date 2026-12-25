use crate::hal::Hal;
use crate::kernel::{Exit, Kernel};
use crate::mem::Paddr;
use crate::thread::{INACTIVE, IPC_CALL, IPC_FAULT, IPC_GRANT, IPC_PARKED, RECEIVING, REPLY, SENDING};
use silica_abi::{Error, FAULT_CONTINUE, FAULT_LABEL, FAULT_MAP, FAULT_RESUME, Fault, LISTEN_SHIFT, MsgInfo, ObjectType, Rights};

pub(crate) const SENDERS: u64 = 1;
pub(crate) const RECEIVERS: u64 = 2;

pub(crate) const PARKED: u64 = 3;

pub struct IrqStat {
    pub(crate) cpu: core::cell::Cell<u64>,
    pub(crate) fired: crate::tally::Tally,
    pub(crate) far: crate::tally::Tally,
    pub(crate) held: core::sync::atomic::AtomicBool,
    pub(crate) next_held: core::cell::Cell<u8>,
}

impl IrqStat {
    ctor! {
        pub(crate) fn new() -> IrqStat {
            IrqStat { cpu: core::cell::Cell::new(0), fired: crate::tally::Tally::new(), far: crate::tally::Tally::new(), held: core::sync::atomic::AtomicBool::new(false), next_held: core::cell::Cell::new(0) }
        }
    }
}

const HELD_SHIFT: u32 = 32;

impl crate::thread::Queue {
    fn held(&self) -> u64 {
        self.bound.get() >> HELD_SHIFT
    }
    fn set_held(&self, line: u64) {
        self.bound.set(self.bound.get() & ((1 << HELD_SHIFT) - 1) | line << HELD_SHIFT);
    }
}

pub(crate) fn listen_slot(a0: u64) -> u64 {
    a0 >> LISTEN_SHIFT & 0x7FFF_FFFF
}

pub(crate) fn recv_slot(a0: u64) -> u64 {
    a0 & 0xFFFF_FFFF
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn listener(&self, n: Paddr) -> Paddr {
        let l = self.queue(n).listener().get();
        if l != 0 {
            let lt = self.thread(l);
            if lt.listen.get() == n && lt.state.get() == RECEIVING && lt.blocked_on.get() != n && listen_slot(lt.regs[H::ARG[0]].get()) != 0
            {
                return l;
            }
        }
        0
    }

    fn wake_listener(&self, l: Paddr, word: u64, status: Result<(), Error>) {
        let lt = self.thread(l);
        let eq = self.queue(lt.blocked_on.get());
        self.q_remove(&eq.head, &eq.tail, l);
        if eq.head.get() == 0 {
            eq.kind.set(0);
        }
        lt.park.set(0);
        lt.regs[H::ARG[0]].set(word);
        lt.regs[H::ARG[1]].set(MsgInfo::NOTIFIED.0);
        self.wake(l, status);
    }

    pub(crate) fn unlisten(&self, n: Paddr, slot: Paddr) {
        let q = self.queue(n);
        let l = q.listener().get();
        if l == 0 {
            return;
        }
        let lt = self.thread(l);
        if slot != 0 && lt.listen_slot.get() != slot {
            return;
        }
        if self.listener(n) != 0 {
            self.wake_listener(l, 0, Err(Error::Gone));
        }
        lt.listen.set(0);
        q.listener().set(0);
    }

    pub(crate) fn ipc_buffer(&self, t: Paddr) -> Option<Paddr> {
        self.thread(t).ipcbuf.cap_local().map(|c| c.obj)
    }

    fn transfer(&self, from: Paddr, to: Paddr, badge: u64, grant: bool) {
        let (f, t) = (self.thread(from), self.thread(to));
        t.regs[H::ARG[0]].set(badge);
        if f.ipc_flags.get() & IPC_FAULT != 0 {
            t.regs[H::ARG[1]].set(MsgInfo::new(FAULT_LABEL + f.fault[0].get(), 4).0);
            t.regs[H::ARG[2]].set(f.regs[H::IP].get());
            t.regs[H::ARG[3]].set(f.fault[1].get());
            t.regs[H::ARG[4]].set(f.fault[2].get());
            t.regs[H::ARG[5]].set(f.regs[H::SP].get());
            return;
        }
        let info = MsgInfo(f.regs[H::ARG[1]].get());
        let mut words = info.words();
        for i in 2..6 {
            t.regs[H::ARG[i]].set(f.regs[H::ARG[i]].get());
        }
        let buffers = match (self.ipc_buffer(from), self.ipc_buffer(to)) {
            (Some(src), Some(dst)) => Some((src, dst)),
            _ => None,
        };
        if words > MsgInfo::REG_WORDS {
            match buffers {
                Some((src, dst)) => {
                    let o = (MsgInfo::REG_WORDS * 8) as u64;
                    self.phys.copy_words(src + o, dst + o, words - MsgInfo::REG_WORDS);
                }
                None => words = MsgInfo::REG_WORDS,
            }
        }
        let mut passed = 0;
        if grant
            && info.caps() > 0
            && let Some((src, dst)) = buffers
        {
            let lock_cdt = self.lock_cdt();
            let mut types = 0u64;
            for i in 0..info.caps() {
                let o = (i * 8) as u64;
                let named = self.phys.word(src + silica_abi::IPC_CAPS as u64 + o).get();
                let into = self.phys.word(dst + silica_abi::IPC_RECV as u64 + o).get();
                let (Ok(s), Ok(d)) = (self.cslot(from, named & silica_abi::IPC_CAP_SLOT), self.cslot(to, into)) else { break };
                let ok = match named >> 60 {
                    silica_abi::IPC_CAP_DERIVE => self.copy(s, d, Rights::ALL, 0, false).is_ok(),
                    silica_abi::IPC_CAP_DUPLICATE => self.copy(s, d, Rights::ALL, 0, true).is_ok(),
                    silica_abi::IPC_CAP_MOVE if !self.slot(s).is_empty() && self.slot(d).is_empty() && self.move_cap(s, d) => {
                        self.phys.word(src + silica_abi::IPC_CAPS as u64 + o).set(0);
                        true
                    }
                    silica_abi::IPC_CAP_MINT => {
                        let rights = Rights((named >> silica_abi::IPC_CAP_RIGHTS_SHIFT & 0xF) as u8);
                        let badge = self.phys.word(src + silica_abi::IPC_BADGES as u64 + o).get();
                        self.copy(s, d, rights, badge, true).is_ok()
                    }
                    _ => false,
                };
                if !ok {
                    break;
                }
                types |= (self.slot(d).meta.get() & 0xFF) << (passed * 8);
                passed += 1;
            }
            self.unlock_cdt(lock_cdt);
            self.phys.word(dst + silica_abi::IPC_RECV_TYPES as u64).set(types);
        }
        t.regs[H::ARG[1]].set(MsgInfo::with_caps(info.label(), words, passed).0);
    }

    fn await_reply(&self, caller: Paddr, server: Paddr, ep: Paddr, deadline: u64) {
        let q = self.queue(ep);
        self.q_push(&q.pend_head, &q.pend_tail, caller);
        let ct = self.thread(caller);
        ct.via.set(ep);
        let vs = ct.via_slot.get();
        if vs != 0 && !self.slot(vs).cap().is_some_and(|c| c.obj == ep) {
            ct.via_slot.set(0);
        }
        let park = self.thread(server).park.replace(0);
        if park != 0
            && let Some(n) = self.cslot(server, park).ok().and_then(|s| self.slot(s).cap())
            && n.ty == ObjectType::Notification
        {
            let q = self.queue(n.obj);
            let cpu = self.thread(server).cpu.get() + 1;
            if (q.owner.claim(cpu) || self.holds(q.owner.get() - 1)) && q.head.get() == 0 && q.word.get() == 0 {
                q.owner.set(cpu);
                q.kind.set(PARKED);
                q.head.set(caller);
                q.tail.set(caller);
                let ct = self.thread(caller);
                ct.ipc_flags.set(ct.ipc_flags.get() | IPC_PARKED);
                self.block(caller, REPLY, n.obj, deadline);
                return;
            }
        }
        self.drop_caller(server);
        self.thread(server).caller.set(caller);
        self.block(caller, REPLY, server, deadline);
    }

    pub(crate) fn unpend(&self, caller: Paddr) {
        let ep = self.thread(caller).via.replace(0);
        if ep != 0 {
            let q = self.queue(ep);
            self.q_remove(&q.pend_head, &q.pend_tail, caller);
        }
    }

    pub(crate) fn send(&self, t: Paddr, ep: Paddr, badge: u64, flags: u64, blocking: bool, deadline: u64) -> Result<Exit, Error> {
        let q = self.queue(ep);
        let th = self.thread(t);
        th.ipc_flags.set(flags);
        if q.kind.get() == RECEIVERS {
            let r = self.q_pop(&q.head, &q.tail);
            if q.head.get() == 0 {
                q.kind.set(0);
            }
            self.transfer(t, r, badge, flags & IPC_GRANT != 0);
            if flags & IPC_CALL != 0 {
                self.thread(r).regs[H::SYS].set(0);
                self.await_reply(t, r, ep, deadline);
                if self.more_urgent(self.active_sc(t), self.active_sc(r)) {
                    self.propagate_boost(t, r);
                }
                self.hand_off(r);
                return Ok(Exit::Blocked);
            }
            self.thread(r).park.set(0);
            self.wake(r, Ok(()));
            th.ipc_flags.set(0);
            return Ok(Exit::Done);
        }
        if !blocking {
            th.ipc_flags.set(0);
            return Err(Error::WouldBlock);
        }
        th.ipc_badge.set(badge);
        q.kind.set(SENDERS);
        self.q_push(&q.head, &q.tail, t);
        self.block(t, SENDING, ep, deadline);
        if flags & IPC_CALL != 0 {
            let p = q.pend_head.get();
            if p != 0 && self.thread(p).ipc_flags.get() & IPC_PARKED == 0 {
                let srv = self.thread(p).blocked_on.get();
                if self.more_urgent(self.active_sc(t), self.active_sc(srv)) {
                    self.propagate_boost(t, srv);
                }
            }
        }
        Ok(Exit::Blocked)
    }

    pub(crate) fn recv(&self, t: Paddr, ep: Paddr, deadline: u64, park: u64, listen: (Paddr, Paddr)) -> Result<Exit, Error> {
        let th = self.thread(t);
        if listen.1 != 0 {
            let n = self.queue(listen.1);
            let cpu = th.cpu.get() + 1;
            if !(n.owner.claim(cpu) || self.holds(n.owner.get() - 1)) {
                return Ok(Exit::Preempted);
            }
            if n.kind.get() == PARKED || n.head.get() != 0 {
                return Err(Error::InUse);
            }
            let word = n.word.replace(0);
            self.release_lines(listen.1);
            if word != 0 {
                th.regs[H::ARG[0]].set(word);
                th.regs[H::ARG[1]].set(MsgInfo::NOTIFIED.0);
                return Ok(Exit::Done);
            }
            let last = n.listener().get();
            if last != t {
                if last != 0 {
                    if !self.holds(self.thread(last).cpu.get()) {
                        return Ok(Exit::Preempted);
                    }
                    if self.listener(listen.1) != 0 {
                        return Err(Error::InUse);
                    }
                    self.thread(last).listen.set(0);
                }
                let old = th.listen.get();
                if old != 0 && old != listen.1 && self.queue(old).listener().get() == t {
                    self.queue(old).listener().set(0);
                }
                n.listener().set(t);
                th.listen.set(listen.1);
            }
            n.owner.set(cpu);
            th.listen_slot.set(listen.0);
        }
        let q = self.queue(ep);
        self.thread(t).park.set(park);
        if q.kind.get() == SENDERS {
            let s = self.q_pop(&q.head, &q.tail);
            if q.head.get() == 0 {
                q.kind.set(0);
            }
            let st = self.thread(s);
            self.transfer(s, t, st.ipc_badge.get(), st.ipc_flags.get() & IPC_GRANT != 0);
            if st.ipc_flags.get() & IPC_CALL != 0 {
                self.await_reply(s, t, ep, 0);
                if self.more_urgent(self.active_sc(s), self.active_sc(t)) {
                    self.propagate_boost(s, t);
                }
            } else {
                st.ipc_flags.set(0);
                self.wake(s, Ok(()));
            }
            self.thread(t).park.set(0);
            return Ok(Exit::Done);
        }
        let r = self.wait_on(t, ep, deadline);
        if r.is_err() {
            self.thread(t).park.set(0);
        }
        r
    }

    fn wait_on(&self, t: Paddr, q: Paddr, deadline: u64) -> Result<Exit, Error> {
        if deadline == 1 {
            return Err(Error::WouldBlock);
        }
        if deadline != 0 && deadline <= self.hal.now() {
            return Err(Error::Timeout);
        }
        let qu = self.queue(q);
        qu.owner.set(self.thread(t).cpu.get() + 1);
        qu.kind.set(RECEIVERS);
        self.q_push(&qu.head, &qu.tail, t);
        self.block(t, RECEIVING, q, deadline);
        Ok(Exit::Blocked)
    }

    pub(crate) fn notify(&self, t: Paddr, n: Paddr, badge: u64) -> Result<Exit, Error> {
        let q = self.queue(n);
        if q.kind.get() != PARKED {
            self.signal(n, badge);
            return Ok(Exit::Done);
        }
        let c = q.head.get();
        if self.answer_waits(t, c) {
            return Ok(Exit::Global);
        }
        self.answer(t, c)?;
        Ok(Exit::Done)
    }

    pub fn irq(&self, line: usize) {
        let Some(irq) = self.irqs.get(line) else { return };
        let n = irq.0.get();
        if n == 0 {
            self.hal.irq_mask(line, true);
            return;
        }
        if !self.line_news(line) {
            return;
        }
        let q = self.queue(n);
        let me = self.hal.cpu() as u64;
        let mine = |t: Paddr| t == 0 || self.thread(t).cpu.get() == me;
        let local = self.ncpu() == 1
            || (q.owner.get() == me + 1 && mine(q.head.get()) && mine(q.listener().get()) && {
                let l = self.listener(n);
                l == 0 || self.queue(self.thread(l).blocked_on.get()).owner.get() == me + 1
            });
        let stat = &self.irq_stat[line];
        stat.fired.add();
        if local {
            self.line_fired(line, n, irq.1.get());
            return;
        }
        stat.far.add();
        self.go_global();
        let n = irq.0.get();
        if n != 0 {
            let to = self.waiter_cpu(n);
            self.line_fired(line, n, irq.1.get());
            if let Some(to) = to.filter(|c| *c != me)
                && self.hal.irq_move(line, to as usize)
            {
                stat.cpu.set(to + 1);
                self.move_watch(line, to as usize);
            }
        }
        self.go_local(None);
    }

    #[inline]
    fn line_fired(&self, line: usize, n: Paddr, badge: u64) {
        let q = self.queue(n);
        if q.word.get() & badge == 0 {
            self.signal(n, badge);
        } else if !self.irq_stat[line].held.swap(true, core::sync::atomic::Ordering::Relaxed) {
            self.irq_stat[line].next_held.set(q.held() as u8);
            q.set_held(line as u64 + 1);
            self.hal.irq_hold(line, true);
        }
    }

    #[inline]
    pub(crate) fn release_lines(&self, n: Paddr) {
        let q = self.queue(n);
        if q.held() != 0 {
            self.release_lines_of(q);
        }
    }

    #[cold]
    #[inline(never)]
    fn release_lines_of(&self, q: &crate::thread::Queue) {
        let mut next = q.held() as usize;
        q.set_held(0);
        while next != 0 {
            let line = next - 1;
            let stat = &self.irq_stat[line];
            next = stat.next_held.get() as usize;
            stat.held.store(false, core::sync::atomic::Ordering::Relaxed);
            self.hal.irq_hold(line, false);
        }
    }

    pub fn line_held(&self, line: usize) -> bool {
        self.irq_stat[line].held.load(core::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn unhold_line(&self, line: usize) {
        let stat = &self.irq_stat[line];
        if !stat.held.swap(false, core::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let (q, me) = (self.queue(self.irqs[line].0.get()), line as u64 + 1);
        let mut at = q.held();
        if at == me {
            return q.set_held(stat.next_held.get() as u64);
        }
        while at != 0 {
            let link = &self.irq_stat[at as usize - 1].next_held;
            at = link.get() as u64;
            if at == me {
                return link.set(stat.next_held.get());
            }
        }
    }

    pub(crate) fn waiter_cpu(&self, n: Paddr) -> Option<u64> {
        let q = self.queue(n);
        if q.kind.get() == RECEIVERS && q.head.get() != 0 {
            return Some(self.thread(q.head.get()).cpu.get());
        }
        match q.listener().get() {
            0 => q.owner.get().checked_sub(1),
            l => Some(self.thread(l).cpu.get()),
        }
    }

    pub fn signal(&self, n: Paddr, badge: u64) {
        let q = self.queue(n);
        if q.kind.get() == PARKED {
            q.word.set(q.word.get() | badge);
            return;
        }
        let w = self.q_pop(&q.head, &q.tail);
        if w == 0 {
            let l = self.listener(n);
            if l != 0 {
                self.wake_listener(l, q.word.replace(0) | badge, Ok(()));
                return;
            }
            q.word.set(q.word.get() | badge);
            return;
        }
        if q.head.get() == 0 {
            q.kind.set(0);
        }
        let wt = self.thread(w);
        wt.regs[H::ARG[0]].set(badge);
        wt.regs[H::ARG[1]].set(0);
        self.wake(w, Ok(()));
    }

    pub(crate) fn wait(&self, t: Paddr, n: Paddr, deadline: u64) -> Result<Exit, Error> {
        let q = self.queue(n);
        if q.kind.get() == PARKED {
            return Err(Error::InUse);
        }
        let last = q.listener().get();
        if last != 0 {
            if self.listener(n) != 0 {
                return Err(Error::InUse);
            }
            self.thread(last).listen.set(0);
            q.listener().set(0);
        }
        let word = q.word.replace(0);
        self.release_lines(n);
        if word != 0 {
            let th = self.thread(t);
            th.regs[H::ARG[0]].set(word);
            th.regs[H::ARG[1]].set(0);
            return Ok(Exit::Done);
        }
        self.wait_on(t, n, deadline)
    }

    pub(crate) fn answer_waits(&self, t: Paddr, c: Paddr) -> bool {
        if H::BROADCAST_CODE || c == 0 || self.thread(c).ipc_flags.get() & IPC_FAULT == 0 {
            return false;
        }
        let word = |i: usize| self.thread(t).regs[H::ARG[2 + i]].get();
        word(0) == FAULT_MAP
            && self
                .ccap(t, word(1), ObjectType::AddressSpace, Rights::WRITE)
                .is_ok_and(|(_, asp)| self.code_waits(asp.obj, Rights(word(3) as u8 & 0xF)))
    }

    fn answer(&self, t: Paddr, c: Paddr) -> Result<(), Error> {
        let th = self.thread(t);
        let ct = self.thread(c);
        let fault = ct.ipc_flags.get() & IPC_FAULT != 0;
        let word = |i: usize| th.regs[H::ARG[2 + i]].get();
        if fault && word(0) == FAULT_MAP {
            let (_, asp) = self.ccap(t, word(1), ObjectType::AddressSpace, Rights::WRITE)?;
            let (fs, _) = self.ccap(t, word(2), ObjectType::Frame, Rights::NONE)?;
            let (at, rights) = (word(3) & !0xFFF, Rights(word(3) as u8 & 0xF));
            self.map(asp.obj, fs, at, rights)?;
            self.tell_of_code(asp.obj, fs, at, rights);
        }
        if fault && word(0) == FAULT_CONTINUE {
            if !H::user_ip_ok(word(1)) {
                return Err(Error::BadArg);
            }
            let rwords = MsgInfo(th.regs[H::ARG[1]].get()).words();
            if rwords >= 3 && word(2) != 0 && word(2) >= H::USER_TOP {
                return Err(Error::BadArg);
            }
            ct.regs[H::IP].set(word(1));
            if rwords >= 3 && word(2) != 0 {
                ct.regs[H::SP].set(word(2));
                ct.regs[H::BY_SYSCALL].set(0);
            }
            if rwords >= 4 {
                ct.regs[H::ARG[0]].set(word(3));
                ct.regs[H::BY_SYSCALL].set(0);
            }
        }
        self.unanswer(c);
        ct.ipc_flags.set(0);
        if fault {
            if matches!(word(0), FAULT_RESUME | FAULT_MAP | FAULT_CONTINUE) {
                self.make_runnable(c);
            } else {
                ct.blocked_on.set(0);
                ct.state.set(INACTIVE);
                self.home(c).dirty.set(true);
            }
            return Ok(());
        }
        self.transfer(t, c, 0, true);
        self.wake(c, Ok(()));
        Ok(())
    }

    pub(crate) fn reply(&self, t: Paddr) -> Result<bool, Error> {
        let c = self.thread(t).caller.get();
        if c == 0 {
            return Ok(false);
        }
        self.answer(t, c)?;
        Ok(true)
    }

    pub fn fault(&self, kind: Fault, addr: u64, code: u64) {
        let me = self.me();
        let t = me.cur.get();
        if t == 0 || self.thread(t).state.get() != crate::thread::RUNNABLE {
            me.dirty.set(true);
            return;
        }
        if self.fast_fault(t, kind, addr, code) {
            return;
        }
        let th = self.thread(t);
        let global = self.ncpu() > 1 && !th.fault_ep.cap().is_some_and(|c| self.queue_is_local(self.held(), t, &c, Some(0)));
        if global {
            if matches!(kind, Fault::Page | Fault::Instruction) {
                if self.throttled_fault(me, t) {
                    return;
                }
            } else {
                me.global_from.set(self.hal.now());
            }
            self.go_global();
            if me.cur.get() != t || th.state.get() != crate::thread::RUNNABLE {
                me.dirty.set(true);
                self.go_local(None);
                return;
            }
        }
        th.fault[0].set(kind as u64);
        th.fault[1].set(addr);
        th.fault[2].set(code);
        if me.loaded.get() == t {
            self.hal.flush_thread_state(&self.phys, t);
        }
        match th.fault_ep.cap() {
            Some(c) if c.ty == ObjectType::Endpoint => {
                self.thread(t).via_slot.set(0);
                let _ = self.send(t, c.obj, c.badge, IPC_CALL | IPC_FAULT, true, 0);
            }
            _ => self.fault_unheard(t, kind, addr, code),
        }
        if global {
            self.go_local(Some(t));
        }
    }
}

impl<H: Hal> Kernel<H> {
    #[cold]
    #[inline(never)]
    fn fault_unheard(&self, t: Paddr, kind: Fault, addr: u64, code: u64) {
        self.cancel(t, false);
        if t == self.root_thread.get() {
            let ip = self.thread(t).regs[H::IP].get();
            crate::klog!(
                self,
                "root task: {kind:?} fault at ip {ip:#x}, address {addr:#x}, code {code:#x}; no fault endpoint, thread stopped"
            );
        }
    }
}

impl<H: Hal> Kernel<H> {
    #[inline(always)]
    fn fast_cap(&self, t: Paddr, index: u64, ty: ObjectType, rights: Rights) -> Option<(Paddr, crate::cap::Cap)> {
        let slot = self.cslot(t, index).ok()?;
        let cap = self.slot(slot).cap()?;
        (cap.ty == ty && cap.rights.has(rights)).then_some((slot, cap))
    }

    fn fast_words_fit(&self, from: Paddr, to: Paddr, words: usize) -> bool {
        words <= MsgInfo::REG_WORDS || (self.ipc_buffer(from).is_some() && self.ipc_buffer(to).is_some())
    }

    fn fast_transfer(&self, a: &[u64; 6], from: Paddr, to: Paddr, badge: u64) {
        let info = MsgInfo(a[1]);
        let words = info.words();
        let tt = self.thread(to);
        tt.regs[H::ARG[0]].set(badge);
        tt.regs[H::ARG[1]].set(MsgInfo::with_caps(info.label(), words, 0).0);
        for i in 2..6 {
            tt.regs[H::ARG[i]].set(a[i]);
        }
        if words > MsgInfo::REG_WORDS
            && let (Some(src), Some(dst)) = (self.ipc_buffer(from), self.ipc_buffer(to))
        {
            let o = (MsgInfo::REG_WORDS * 8) as u64;
            self.phys.copy_words(src + o, dst + o, words - MsgInfo::REG_WORDS);
        }
        tt.regs[H::SYS].set(0);
    }

    fn fast_hand_off(&self, to: Paddr) {
        let th = self.thread(to);
        th.blocked_on.set(0);
        th.state.set(crate::thread::RUNNABLE);
        let me = self.me();
        me.direct.set(to);
        me.dirty.set(true);
    }

    fn fast_await(&self, t: Paddr, r: Paddr, ep: Paddr) {
        let (th, q) = (self.thread(t), self.queue(ep));
        self.fast_hand_off(r);
        self.q_push(&q.pend_head, &q.pend_tail, t);
        th.via.set(ep);
        self.thread(r).caller.set(t);
        th.state.set(REPLY);
        th.blocked_on.set(r);
        if self.more_urgent(self.active_sc(t), self.active_sc(r)) {
            self.propagate_boost(t, r);
        }
    }

    pub(crate) fn fast_call(&self, t: Paddr, a: &[u64; 6]) -> bool {
        let info = MsgInfo(a[1]);
        if info.caps() != 0 {
            return false;
        }
        let Some((slot, ep)) = self.fast_cap(t, a[0], ObjectType::Endpoint, Rights::WRITE) else { return false };
        let me = self.hal.cpu() as u64;
        let q = self.queue(ep.obj);
        if q.owner.get() != me + 1 || q.kind.get() != RECEIVERS {
            return false;
        }
        let r = q.head.get();
        let (th, rt) = (self.thread(t), self.thread(r));
        if rt.cpu.get() != me
            || rt.caller.get() != 0
            || rt.park.get() != 0
            || rt.deadline.get() != 0
            || self.me().direct.get() != 0
            || !self.fast_words_fit(t, r, info.words())
        {
            return false;
        }
        th.via_slot.set(slot);
        th.ipc_flags.set(IPC_CALL | if ep.rights.has(Rights::GRANT) { IPC_GRANT } else { 0 });
        self.q_remove(&q.head, &q.tail, r);
        if q.head.get() == 0 {
            q.kind.set(0);
        }
        self.fast_transfer(a, t, r, ep.badge);
        self.fast_await(t, r, ep.obj);
        true
    }

    pub(crate) fn fast_fault(&self, t: Paddr, kind: Fault, addr: u64, code: u64) -> bool {
        let th = self.thread(t);
        let Some(ep) = th.fault_ep.cap_local() else { return false };
        if ep.ty != ObjectType::Endpoint {
            return false;
        }
        let me = self.hal.cpu() as u64;
        let q = self.queue(ep.obj);
        if q.owner.get() != me + 1 || q.kind.get() != RECEIVERS {
            return false;
        }
        let r = q.head.get();
        let rt = self.thread(r);
        if rt.cpu.get() != me || rt.caller.get() != 0 || rt.park.get() != 0 || rt.deadline.get() != 0 || self.me().direct.get() != 0 {
            return false;
        }
        th.fault[0].set(kind as u64);
        th.fault[1].set(addr);
        th.fault[2].set(code);
        th.via_slot.set(0);
        th.ipc_flags.set(IPC_CALL | IPC_FAULT);
        self.q_remove(&q.head, &q.tail, r);
        if q.head.get() == 0 {
            q.kind.set(0);
        }
        rt.regs[H::ARG[0]].set(ep.badge);
        rt.regs[H::ARG[1]].set(MsgInfo::new(FAULT_LABEL + kind as u64, 4).0);
        rt.regs[H::ARG[2]].set(th.regs[H::IP].get());
        rt.regs[H::ARG[3]].set(addr);
        rt.regs[H::ARG[4]].set(code);
        rt.regs[H::ARG[5]].set(th.regs[H::SP].get());
        rt.regs[H::SYS].set(0);
        self.fast_await(t, r, ep.obj);
        true
    }

    #[cold]
    #[inline(never)]
    fn fast_listen(&self, t: Paddr, listen: u64) -> bool {
        let th = self.thread(t);
        let n = th.listen.get();
        let Ok(ls) = self.cslot(t, listen) else { return false };
        if n == 0
            || th.listen_slot.get() != ls
            || !self.slot(ls).cap().is_some_and(|c| c.ty == ObjectType::Notification && c.obj == n && c.rights.has(Rights::READ))
        {
            return false;
        }
        let nq = self.queue(n);
        nq.owner.get() == self.hal.cpu() as u64 + 1 && nq.word.get() == 0 && nq.kind.get() == 0 && nq.listener().get() == t
    }

    pub(crate) fn fast_reply_recv(&self, t: Paddr, a: &[u64; 6]) -> bool {
        let info = MsgInfo(a[1]);
        if info.caps() != 0 || a[0] as u32 == 0 {
            return false;
        }
        let th = self.thread(t);
        let c = th.caller.get();
        if c == 0 {
            return false;
        }
        let me = self.hal.cpu() as u64;
        let ct = self.thread(c);
        let via = ct.via.get();
        let fault = ct.ipc_flags.get() & IPC_FAULT != 0;
        if fault && a[2] != FAULT_MAP && a[2] != FAULT_RESUME {
            return false;
        }
        if ct.cpu.get() != me
            || ct.ipc_flags.get() & IPC_PARKED != 0
            || ct.deadline.get() != 0
            || (via != 0 && self.queue(via).owner.get() != me + 1)
            || self.me().direct.get() != 0
            || !self.fast_words_fit(t, c, info.words())
        {
            return false;
        }
        let Some((slot, ep)) = self.fast_cap(t, recv_slot(a[0]), ObjectType::Endpoint, Rights::READ) else { return false };
        let q = self.queue(ep.obj);
        if q.owner.get() != me + 1 || q.kind.get() == SENDERS {
            return false;
        }
        if a[0] >> LISTEN_SHIFT != 0 && !self.fast_listen(t, listen_slot(a[0])) {
            return false;
        }
        if fault && a[2] == FAULT_MAP {
            let Some((_, asp)) = self.fast_cap(t, a[3], ObjectType::AddressSpace, Rights::WRITE) else { return false };
            let Some((fs, _)) = self.fast_cap(t, a[4], ObjectType::Frame, Rights::NONE) else { return false };
            if self.map(asp.obj, fs, a[5] & !0xFFF, Rights(a[5] as u8 & 0xF)).is_err() {
                return false;
            }
        }
        self.unpend(c);
        th.caller.set(0);
        if th.eff_sc.get() != 0 {
            self.unlink_eff_sc(t);
        }
        ct.ipc_flags.set(0);
        if !fault {
            self.fast_transfer(a, t, c, 0);
        }
        self.fast_hand_off(c);
        th.park.set(0);
        th.via_slot.set(slot);
        q.kind.set(RECEIVERS);
        self.q_push(&q.head, &q.tail, t);
        th.state.set(RECEIVING);
        th.blocked_on.set(ep.obj);
        true
    }

    #[inline(never)]
    pub(crate) fn fast_signal_recv(&self, t: Paddr) -> bool {
        let r = &self.thread(t).regs;
        let a = [r[H::ARG[0]].get(), r[H::ARG[1]].get(), r[H::ARG[2]].get(), r[H::ARG[3]].get()];
        if a[2] != 0 {
            return false;
        }
        let Some((_, wake)) = self.fast_cap(t, a[3], ObjectType::Notification, Rights::WRITE) else { return false };
        let me = self.hal.cpu() as u64;
        let th = self.thread(t);
        let local = |x: Paddr| x == 0 || self.thread(x).cpu.get() == me;
        let wq = self.queue(wake.obj);
        if wq.owner.get() != me + 1 || wq.kind.get() == PARKED {
            return false;
        }
        if wq.kind.get() == RECEIVERS && !local(wq.head.get()) {
            return false;
        }
        let l = wq.listener().get();
        if l != 0 && (!local(l) || (self.listener(wake.obj) != 0 && self.queue(self.thread(l).blocked_on.get()).owner.get() != me + 1)) {
            return false;
        }
        let Ok(slot) = self.cslot(t, recv_slot(a[0])) else { return false };
        let Some(from) = self.slot(slot).cap() else { return false };
        if !from.rights.has(Rights::READ) {
            return false;
        }
        let listen = listen_slot(a[0]);
        let status = match from.ty {
            ObjectType::Notification if listen == 0 => {
                let fq = self.queue(from.obj);
                if fq.owner.get() != me + 1 || fq.kind.get() == PARKED || fq.listener().get() != 0 {
                    return false;
                }
                self.signal(wake.obj, wake.badge.max(1));
                th.via_slot.set(slot);
                let word = fq.word.replace(0);
                self.release_lines(from.obj);
                if word != 0 {
                    th.regs[H::ARG[0]].set(word);
                    th.regs[H::ARG[1]].set(0);
                    Ok(Exit::Done)
                } else {
                    self.wait_on(t, from.obj, a[1])
                }
            }
            ObjectType::Endpoint if listen != 0 => {
                let Some((ls, lc)) = self.fast_cap(t, listen, ObjectType::Notification, Rights::READ) else { return false };
                let (nq, eq) = (self.queue(lc.obj), self.queue(from.obj));
                if th.listen.get() != lc.obj
                    || th.listen_slot.get() != ls
                    || nq.listener().get() != t
                    || nq.owner.get() != me + 1
                    || nq.kind.get() != 0
                    || eq.owner.get() != me + 1
                    || eq.kind.get() != 0
                {
                    return false;
                }
                self.signal(wake.obj, wake.badge.max(1));
                th.via_slot.set(slot);
                let word = nq.word.replace(0);
                self.release_lines(lc.obj);
                if word != 0 {
                    th.regs[H::ARG[0]].set(word);
                    th.regs[H::ARG[1]].set(MsgInfo::NOTIFIED.0);
                    Ok(Exit::Done)
                } else {
                    th.park.set(0);
                    self.wait_on(t, from.obj, a[1])
                }
            }
            _ => return false,
        };
        match status {
            Ok(Exit::Blocked) => {}
            Ok(_) => th.regs[H::SYS].set(0),
            Err(e) => th.regs[H::SYS].set(e as u64),
        }
        true
    }
}
