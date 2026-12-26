use crate::cap::{Cap, FLAG_CONSOLE, FLAG_DEVICE, FLAG_DMA, FLAG_IO, FLAG_PORTS, FLAG_POWER};
use crate::hal::Hal;
use crate::mem::{Paddr, Phys};
use crate::smp::Held;
use crate::thread::{INACTIVE, IPC_CALL, IPC_GRANT, RUNNABLE, Thread};
use core::cell::Cell;
use silica_abi::{CALL_SLOT, CALL_TIMEOUT_SHIFT, Error, KEEP, MsgInfo, NONBLOCK, ObjectType, PAGE_BITS, Rights, SAME, Syscall};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Done,
    Blocked,
    Preempted,
    Global,
}

pub struct Kernel<H: Hal> {
    pub hal: H,
    pub phys: Phys,
    pub(crate) cpus: crate::smp::CpuTable,
    pub(crate) ncpu: core::sync::atomic::AtomicUsize,
    pub(crate) isolating: core::sync::atomic::AtomicBool,
    pub(crate) global: Cell<bool>,
    pub(crate) structure: crate::lock::Lock,
    pub(crate) cdt_lock: crate::lock::Lock,
    pub(crate) globals: Cell<u64>,
    pub(crate) begun: Cell<u64>,
    pub(crate) settled: Cell<u64>,
    pub(crate) ident_key: [Cell<u64>; 2],
    pub(crate) sweep_tickets: core::sync::atomic::AtomicU64,
    pub(crate) reap: Cell<u64>,
    pub(crate) reaping: Cell<u64>,
    pub(crate) irqs: [(Cell<Paddr>, Cell<u64>); silica_abi::IRQ_LINES as usize],
    pub(crate) irq_stat: [crate::ipc::IrqStat; silica_abi::IRQ_LINES as usize],
    pub(crate) watches: [crate::watch::LineWatch; silica_abi::IRQ_LINES as usize],
    pub(crate) watched: Cell<u8>,
    pub(crate) root_thread: Cell<Paddr>,
    pub klog_pa: core::sync::atomic::AtomicU64,
    pub(crate) stealable_cpus: core::sync::atomic::AtomicU32,
    pub(crate) stealable_mask: [core::sync::atomic::AtomicU64; 4],
    pub(crate) boost_lock: crate::lock::Lock,
}

impl<H: Hal> Kernel<H> {
    pub const fn new(hal: H, phys: Phys) -> Kernel<H> {
        Kernel {
            hal,
            phys,
            cpus: crate::smp::CpuTable::new(),
            ncpu: core::sync::atomic::AtomicUsize::new(1),
            isolating: core::sync::atomic::AtomicBool::new(false),
            global: Cell::new(false),
            structure: crate::lock::Lock::new(),
            cdt_lock: crate::lock::Lock::new(),
            globals: Cell::new(0),
            begun: Cell::new(0),
            settled: Cell::new(0),
            ident_key: [Cell::new(0), Cell::new(0)],
            sweep_tickets: core::sync::atomic::AtomicU64::new(0),
            reap: Cell::new(0),
            reaping: Cell::new(0),
            irqs: [const { (Cell::new(0), Cell::new(0)) }; silica_abi::IRQ_LINES as usize],
            irq_stat: [const { crate::ipc::IrqStat::new() }; silica_abi::IRQ_LINES as usize],
            watches: [const { crate::watch::LineWatch::new() }; silica_abi::IRQ_LINES as usize],
            watched: Cell::new(0),
            root_thread: Cell::new(0),
            klog_pa: core::sync::atomic::AtomicU64::new(0),
            stealable_cpus: core::sync::atomic::AtomicU32::new(0),
            stealable_mask: [const { core::sync::atomic::AtomicU64::new(0) }; 4],
            boost_lock: crate::lock::Lock::new(),
        }
    }

    pub fn current(&self) -> Paddr {
        self.me().cur.get()
    }

    pub fn regs(&self, t: Paddr) -> &[Cell<u64>; crate::hal::NREGS] {
        &self.thread(t).regs
    }

    #[inline(always)]
    pub(crate) fn cslot(&self, t: Paddr, index: u64) -> Result<Paddr, Error> {
        let cs = &self.thread(t).cspace;
        let m = cs.meta.get();
        if m & 0xFF != ObjectType::CapSpace as u64 {
            return Err(if ObjectType::from_u64(m & 0xFF).is_some() { Error::WrongType } else { Error::BadCap });
        }
        if index == 0 {
            return Err(Error::BadCap);
        }
        let bits = (m >> 16) as u8;
        debug_assert!(bits < 64);
        if (index >> (bits & 63)) != 0 {
            return self.slot_in_extended(cs.obj.get(), index);
        }
        Ok(cs.obj.get().wrapping_add(index << silica_abi::SLOT_BITS))
    }

    #[inline(always)]
    fn caps_are_local(&self, from: Paddr, to: Paddr, ncaps: usize) -> bool {
        ncaps == 0 || self.caps_are_local_slow(from, to, ncaps)
    }

    #[cold]
    #[inline(never)]
    fn caps_are_local_slow(&self, from: Paddr, to: Paddr, ncaps: usize) -> bool {
        if self.reap_pending() {
            return false;
        }
        let (Some(src), Some(dst)) = (self.ipc_buffer(from), self.ipc_buffer(to)) else { return true };
        let locked = self.lock_cdt();
        let local = (0..ncaps as u64).all(|i| {
            let named = self.phys.word(src + silica_abi::IPC_CAPS as u64 + i * 8).get();
            let into = self.phys.word(dst + silica_abi::IPC_RECV as u64 + i * 8).get();
            let stays = |s: Paddr| self.slot(s).cap().is_some_and(|c| !self.is_loose(s, &c));
            self.cslot(to, into).map_or(true, |d| !self.slot(d).is_empty() || self.may_fill(d))
                && !(named >> 60 == silica_abi::IPC_CAP_MOVE && self.cslot(from, named & silica_abi::IPC_CAP_SLOT).is_ok_and(stays))
        });
        self.unlock_cdt(locked);
        local
    }

    pub(crate) fn ccap(&self, t: Paddr, index: u64, ty: ObjectType, rights: Rights) -> Result<(Paddr, Cap), Error> {
        let s = self.cslot(t, index)?;
        let cap = self.slot(s).cap().ok_or(Error::BadCap)?;
        if cap.ty != ty {
            return Err(Error::WrongType);
        }
        if !cap.rights.has(rights) {
            return Err(Error::NoRights);
        }
        Ok((s, cap))
    }

    fn here(&self, h: Held, x: Paddr) -> bool {
        let th = self.thread(x);
        h.has(th.cpu.get()) && (th.caller.get() == 0 || h.has(self.thread(th.caller.get()).cpu.get()))
    }

    pub(crate) fn owned(&self, h: Held, q: Paddr) -> bool {
        let owner = &self.queue(q).owner;
        match owner.get() {
            0 => owner.claim(self.hal.cpu() as u64 + 1),
            o => h.has(o - 1),
        }
    }

    pub(crate) fn queue_is_local(&self, h: Held, t: Paddr, cap: &Cap, sends: Option<usize>) -> bool {
        if !matches!(cap.ty, ObjectType::Endpoint | ObjectType::Notification) {
            return true;
        }
        if !self.owned(h, cap.obj) {
            return false;
        }
        let q = self.queue(cap.obj);
        if cap.ty == ObjectType::Notification && !self.listener_is_local(h, cap.obj) {
            return false;
        }
        let head = q.head.get();
        match (q.kind.get(), sends) {
            (crate::ipc::SENDERS | 0, Some(_)) | (crate::ipc::RECEIVERS | crate::ipc::PARKED | 0, None) => true,
            (crate::ipc::RECEIVERS, Some(_)) if cap.ty == ObjectType::Notification => h.has(self.thread(head).cpu.get()),
            (crate::ipc::PARKED, Some(n)) => {
                self.here(h, head) && self.owned(h, self.thread(head).via.get()) && self.caps_are_local(t, head, n)
            }
            (_, Some(n)) => {
                self.here(h, head) && self.park_is_local(h, head, self.thread(head).park.get()) && self.caps_are_local(t, head, n)
            }
            (_, None) => {
                let ht = self.thread(head);
                h.has(ht.cpu.get()) && self.caps_are_local(head, t, MsgInfo(ht.regs[H::ARG[1]].get()).caps()) && self.here(h, t)
            }
        }
    }

    fn listener_is_local(&self, h: Held, n: Paddr) -> bool {
        let l = self.queue(n).listener().get();
        if l == 0 {
            return true;
        }
        if !h.has(self.thread(l).cpu.get()) {
            return false;
        }
        self.listener(n) == 0 || self.owned(h, self.thread(l).blocked_on.get())
    }

    fn listen_is_local(&self, h: Held, t: Paddr, a0: u64) -> bool {
        let index = crate::ipc::listen_slot(a0);
        if index == 0 {
            return true;
        }
        match self.cslot(t, index).ok().and_then(|s| self.slot(s).cap()) {
            Some(n) if n.ty == ObjectType::Notification => {
                let free = |o: u64| o == 0 || h.has(o - 1);
                let q = self.queue(n.obj);
                let (last, old) = (q.listener().get(), self.thread(t).listen.get());
                free(q.owner.get())
                    && (last == 0 || h.has(self.thread(last).cpu.get()))
                    && (old == 0 || old == n.obj || free(self.queue(old).owner.get()))
            }
            _ => true,
        }
    }

    fn park_is_local(&self, h: Held, server: Paddr, park: u64) -> bool {
        if park == 0 {
            return true;
        }
        match self.cslot(server, park).ok().and_then(|s| self.slot(s).cap()) {
            Some(n) if n.ty == ObjectType::Notification => {
                let o = self.queue(n.obj).owner.get();
                o == 0 || h.has(o - 1)
            }
            _ => true,
        }
    }

    fn is_local(&self, s: Syscall, t: Paddr, a: &[u64; 6]) -> bool {
        if self.ncpu() == 1 {
            return true;
        }
        let h = self.held();
        let queue = |index: u64, sends: Option<usize>| match self.cslot(t, index).ok().and_then(|slot| self.slot(slot).cap()) {
            Some(cap) => self.queue_is_local(h, t, &cap, sends),
            None => true,
        };
        match s {
            Syscall::Yield
            | Syscall::PortIo
            | Syscall::Map
            | Syscall::Unmap
            | Syscall::Protect
            | Syscall::Console
            | Syscall::PowerOff
            | Syscall::IrqAck => true,
            Syscall::CapCopy | Syscall::CapMove | Syscall::CapRevoke | Syscall::Retype => !self.reap_pending(),
            Syscall::ThreadRegs => match self.cslot(t, a[0]).ok().and_then(|s| self.slot(s).cap()) {
                Some(cap) if cap.ty == ObjectType::Thread => h.has(self.thread(cap.obj).cpu.get()),
                _ => true,
            },
            Syscall::Inspect => match self.cslot(t, a[0]).ok().and_then(|s| self.slot(s).cap()) {
                None => true,
                Some(cap) if !cap.rights.has(Rights::READ) => true,
                Some(cap) => match cap.ty {
                    ObjectType::CapSpace => a[2] == 0,
                    ObjectType::Notification => self.owned(h, cap.obj),
                    ObjectType::Thread => a[1] == 0 && a[2] == 0 && h.has(self.thread(cap.obj).cpu.get()),
                    ObjectType::SchedContext => {
                        let c = self.sched(cap.obj).cpu.get();
                        c != 0 && h.has(c - 1)
                    }
                    _ => false,
                },
            },
            Syscall::CapDelete => {
                !self.reap_pending()
                    && match self.cslot(t, a[0]).ok().and_then(|s| self.slot(s).cap()) {
                        Some(c) if matches!(c.ty, ObjectType::Endpoint | ObjectType::Notification) => self.owned(h, c.obj),
                        _ => true,
                    }
            }
            Syscall::Call => queue(a[0] & CALL_SLOT, Some(MsgInfo(a[1]).caps())),
            Syscall::Send => queue(a[0] & !NONBLOCK, Some(MsgInfo(a[1]).caps())),
            Syscall::Recv => queue(crate::ipc::recv_slot(a[0]), None) && self.park_is_local(h, t, a[2]) && self.listen_is_local(h, t, a[0]),
            Syscall::SignalRecv => self.signal_recv_is_local(h, t, a),
            Syscall::ReplyRecv => {
                let from = crate::ipc::recv_slot(a[0]);
                self.reply_is_local(h, t, a) && (from == 0 || (queue(from, None) && self.listen_is_local(h, t, a[0])))
            }
            _ => false,
        }
    }

    fn reply_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        let c = self.thread(t).caller.get();
        let via = c == 0 || self.owned(h, self.thread(c).via.get());
        via && self.here(h, t) && (c == 0 || self.caps_are_local(t, c, MsgInfo(a[1]).caps()))
    }

    #[inline(always)]
    fn queue_partner(&self, t: Paddr, index: u64, me: u64) -> Option<usize> {
        let other = |cpu: u64| (cpu != me).then_some(cpu as usize);
        let cap = self.cslot(t, index).ok().and_then(|slot| self.slot(slot).cap())?;
        if !matches!(cap.ty, ObjectType::Endpoint | ObjectType::Notification) {
            return None;
        }
        let q = self.queue(cap.obj);
        match q.owner.get() {
            0 => return None,
            o if o != me + 1 => return Some(o as usize - 1),
            _ => {}
        }
        let head = q.head.get();
        if head == 0 {
            return None;
        }
        let th = self.thread(head);
        if th.cpu.get() != me {
            return other(th.cpu.get());
        }
        if q.kind.get() == crate::ipc::PARKED {
            return self.queue(th.via.get()).owner.get().checked_sub(1).and_then(other);
        }
        let c = if cap.ty == ObjectType::Endpoint { th.caller.get() } else { 0 };
        if c != 0 { other(self.thread(c).cpu.get()) } else { None }
    }

    #[inline(never)]
    fn signal_recv_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        self.signal_is_local(h, t, a)
            && match self.cslot(t, crate::ipc::recv_slot(a[0])).ok().and_then(|slot| self.slot(slot).cap()) {
                Some(cap) => self.queue_is_local(h, t, &cap, None),
                None => true,
            }
            && self.park_is_local(h, t, a[2])
            && self.listen_is_local(h, t, a[0])
    }

    fn signal_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        self.cslot(t, a[3]).ok().and_then(|slot| self.slot(slot).cap()).is_none_or(|n| self.queue_is_local(h, t, &n, Some(0)))
    }

    #[inline(never)]
    fn signal_recv_partner(&self, t: Paddr, a: &[u64; 6]) -> Option<usize> {
        let me = self.hal.cpu() as u64;
        self.queue_partner(t, a[3], me).or_else(|| self.queue_partner(t, crate::ipc::recv_slot(a[0]), me))
    }

    #[inline(never)]
    fn signal_recv(&self, t: Paddr, a: &[u64; 6]) -> Result<Exit, Error> {
        let (_, n) = self.ccap(t, a[3], ObjectType::Notification, Rights::WRITE)?;
        if self.ncpu() > 1 && !self.global.get() && !self.queue_is_local(self.held(), t, &n, Some(0)) {
            return Ok(Exit::Preempted);
        }
        self.signal(n.obj, n.badge.max(1));
        let r = self.recv_any(t, a[0], a[1], a[2]);
        if r == Ok(Exit::Preempted) {
            self.thread(t).regs[H::SYS].set(Syscall::Recv as u64);
        }
        r
    }

    fn partner(&self, s: Syscall, t: Paddr, a: &[u64; 6]) -> Option<usize> {
        let me = self.hal.cpu() as u64;
        let other = |cpu: u64| (cpu != me).then_some(cpu as usize);
        let of_queue = |index: u64| self.queue_partner(t, index, me);
        match s {
            Syscall::Call => of_queue(a[0] & CALL_SLOT),
            Syscall::Send => of_queue(a[0] & !NONBLOCK),
            Syscall::Recv => of_queue(crate::ipc::recv_slot(a[0])),
            Syscall::SignalRecv => self.signal_recv_partner(t, a),
            Syscall::ReplyRecv => {
                let c = self.thread(t).caller.get();
                let of_caller = if c == 0 {
                    None
                } else {
                    other(self.thread(c).cpu.get())
                        .or_else(|| self.queue(self.thread(c).via.get()).owner.get().checked_sub(1).and_then(other))
                };
                of_caller.or_else(|| of_queue(crate::ipc::recv_slot(a[0])))
            }
            Syscall::CapDelete => self.queue_partner(t, a[0], me),
            Syscall::ThreadRegs => self
                .cslot(t, a[0])
                .ok()
                .and_then(|s| self.slot(s).cap())
                .filter(|c| c.ty == ObjectType::Thread)
                .and_then(|c| other(self.thread(c.obj).cpu.get())),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    fn try_pair(&self, s: Syscall, t: Paddr, a: &[u64; 6]) -> Option<bool> {
        let Some(other) = self.partner(s, t, a) else { return Some(true) };
        self.go_pair(other);
        let me = self.me();
        if me.cur.get() != t || self.thread(t).state.get() != RUNNABLE {
            me.dirty.set(true);
            self.leave_pair();
            return None;
        }
        let global = !(self.is_local(s, t, a)
            || match s {
                Syscall::ReplyRecv => self.reply_is_local(self.held(), t, a),
                Syscall::SignalRecv => self.signal_is_local(self.held(), t, a),
                _ => false,
            });
        if global {
            self.leave_pair();
        }
        Some(global)
    }

    #[inline(always)]
    pub fn syscall(&self) {
        let me = self.me();
        let t = me.cur.get();
        if t == 0 || self.thread(t).state.get() != RUNNABLE {
            me.dirty.set(true);
            return;
        }
        let r = &self.thread(t).regs;
        let num = r[H::SYS].get();
        if num == Syscall::Call as u64 || num == Syscall::ReplyRecv as u64 {
            let g = |i: usize| r[H::ARG[i]].get();
            let a = [g(0), g(1), g(2), g(3), g(4), g(5)];
            let s = if num == Syscall::Call as u64 { Syscall::Call } else { Syscall::ReplyRecv };
            let fast = if num == Syscall::Call as u64 { self.fast_call(t, &a) } else { self.fast_reply_recv(t, &a) };
            if !fast {
                self.syscall_general(s, t);
            }
            return;
        }
        if num == Syscall::Yield as u64 {
            me.resched.set(true);
            me.yielded.set(true);
            me.dirty.set(true);
            r[H::SYS].set(0);
            return;
        }
        let Some(s) = Syscall::from_u64(num) else {
            r[H::SYS].set(Error::BadSyscall as u64);
            return;
        };
        self.syscall_general(s, t);
    }

    #[inline(never)]
    fn syscall_general(&self, s: Syscall, t: Paddr) {
        if s == Syscall::SignalRecv && self.fast_signal_recv(t) {
            return;
        }
        let me = self.me();
        let r = &self.thread(t).regs;
        let g = |i: usize| r[H::ARG[i]].get();
        let a = [g(0), g(1), g(2), g(3), g(4), g(5)];
        if s == Syscall::Retype && self.retype_clears(t, &a) {
            r[H::IP].set(r[H::IP].get().wrapping_sub(H::SYSCALL_LEN));
            self.give_way(me);
            return;
        }
        let mut global = !self.is_local(s, t, &a);
        if global {
            match self.try_pair(s, t, &a) {
                Some(g) => global = g,
                None => return,
            }
        }
        if global && !self.take_every_lock(me, t) {
            return;
        }
        let mut result = self.dispatch(s, t, a);
        if result == Ok(Exit::Global) {
            self.leave_pair();
            if !self.take_every_lock(me, t) {
                return;
            }
            result = self.dispatch(s, t, a);
        }
        match result {
            Ok(Exit::Done) => r[H::SYS].set(0),
            Ok(Exit::Blocked) => {}
            Ok(Exit::Preempted | Exit::Global) => r[H::IP].set(r[H::IP].get().wrapping_sub(H::SYSCALL_LEN)),
            Err(e) => r[H::SYS].set(e as u64),
        }
        if self.global.get() {
            self.go_local(Some(t));
        }
        self.leave_pair();
    }

    #[inline]
    fn take_every_lock(&self, me: &crate::smp::Cpu, t: Paddr) -> bool {
        if self.throttled(me, t) {
            return false;
        }
        if me.unsettled.replace(false) {
            let r = &self.thread(t).regs[H::IP];
            r.set(r.get().wrapping_sub(H::SYSCALL_LEN));
            self.spent_looking(t);
            self.outwait(me);
            return false;
        }
        self.go_global();
        if me.cur.get() != t || self.thread(t).state.get() != RUNNABLE {
            me.dirty.set(true);
            self.go_local(None);
            return false;
        }
        true
    }

    #[inline(never)]
    fn retype_clears(&self, t: Paddr, a: &[u64; 6]) -> bool {
        let (Ok(us), Some(ty)) = (self.cslot(t, a[0]), ObjectType::from_u64(a[1])) else { return false };
        let Ok((_, dst)) = self.ccap(t, a[3], ObjectType::CapSpace, Rights::WRITE) else { return false };
        self.clear_ahead(us, ty, a[2], &dst, a[4], a[5])
    }

    #[cold]
    #[inline(never)]
    fn device_attach(&self, t: Paddr, a: [u64; 6]) -> Result<Exit, Error> {
        let id = self.device(t, a[0], a[1])?;
        let space = if a[2] == 0 {
            0
        } else {
            let (_, asp) = self.ccap(t, a[2], ObjectType::AddressSpace, Rights::WRITE)?;
            if asp.flags & FLAG_IO == 0 {
                return Err(Error::WrongType);
            }
            asp.obj
        };
        let note = if space != 0 && a[3] != 0 { Some(self.ccap(t, a[3], ObjectType::Notification, Rights::WRITE)?) } else { None };
        self.attach(id, space)?;
        if let Some((s, n)) = note {
            let embedded = crate::vm::AsHeader::fault_note_slot(space);
            self.delete(embedded);
            self.insert_sibling(s, embedded, &n);
        }
        Ok(Exit::Done)
    }

    #[cold]
    #[inline(never)]
    fn inspect_io_space(&self, a: Paddr) -> [u64; 6] {
        let h = self.aspace(a);
        if h.io.get() != 0 {
            self.hal.io_taken(&self.phys, a + (1 << PAGE_BITS));
        }
        [h.io.get(), h.attached.get(), h.faults.get(), 0, 0, 0]
    }

    #[cold]
    #[inline(never)]
    fn map_extra(&self, aspace: Paddr, fs: Paddr, vaddr: u64, flags: u64) -> Result<(), Error> {
        let allowed = Rights::ALL.0 as u64 | silica_abi::MAP_WRITE_COMBINE | silica_abi::MAP_GUARDED | silica_abi::MAP_PKEY_MASK;
        if flags & !allowed != 0 {
            return Err(Error::BadArg);
        }
        let rights = Rights((flags & Rights::ALL.0 as u64) as u8);
        let wc = flags & silica_abi::MAP_WRITE_COMBINE != 0;
        let guarded = flags & silica_abi::MAP_GUARDED != 0;
        let pkey = ((flags & silica_abi::MAP_PKEY_MASK) >> silica_abi::MAP_PKEY_SHIFT) as u8;
        self.map_with_flags(aspace, fs, vaddr, rights, wc, pkey, guarded)
    }

    #[cold]
    #[inline(never)]
    fn dispatch_protect(&self, t: Paddr, a: [u64; 6]) -> Result<Exit, Error> {
        let (_, asp) = self.ccap(t, a[0], ObjectType::AddressSpace, Rights::WRITE)?;
        let allowed = Rights::ALL.0 as u64 | silica_abi::MAP_GUARDED | silica_abi::MAP_PKEY_MASK;
        if a[3] & !allowed != 0 {
            return Err(Error::BadArg);
        }
        let rights = Rights((a[3] & Rights::ALL.0 as u64) as u8);
        let pkey = ((a[3] & silica_abi::MAP_PKEY_MASK) >> silica_abi::MAP_PKEY_SHIFT) as u8;
        let guarded = a[3] & silica_abi::MAP_GUARDED != 0;
        self.protect(t, asp.obj, a[1], a[2], rights, pkey, guarded)
    }

    #[cold]
    #[inline(never)]
    fn dispatch_grow(&self, t: Paddr, a: [u64; 6]) -> Result<Exit, Error> {
        if a[2] != 0 {
            return Err(Error::BadArg);
        }
        let target_slot = self.cslot(t, a[0])?;
        let target = self.slot(target_slot).cap().ok_or(Error::BadCap)?;
        if !target.rights.has(Rights::WRITE) {
            return Err(Error::NoRights);
        }
        let fs = self.cslot(t, a[1])?;
        match target.ty {
            ObjectType::AddressSpace => self.grow_aspace(target.obj, fs)?,
            ObjectType::CapSpace => self.grow_cspace(&target, fs)?,
            _ => return Err(Error::WrongType),
        }
        Ok(Exit::Done)
    }

    #[cold]
    #[inline(never)]
    fn dispatch_thread_regs(&self, t: Paddr, a: [u64; 6]) -> Result<Exit, Error> {
        let op = a[1] & !silica_abi::REGS_INCLUDE_FPU;
        let include_fpu = a[1] & silica_abi::REGS_INCLUDE_FPU != 0;
        let write = match op {
            silica_abi::REGS_READ => false,
            silica_abi::REGS_WRITE => true,
            _ => return Err(Error::BadArg),
        };
        let need_th = if write { Rights(Rights::READ.0 | Rights::WRITE.0) } else { Rights::READ };
        let (_, th_cap) = self.ccap(t, a[0], ObjectType::Thread, need_th)?;
        if self.ncpu() > 1 && !self.global.get() && !self.held().has(self.thread(th_cap.obj).cpu.get()) {
            return Ok(Exit::Preempted);
        }
        let need_fr = if write { Rights::READ } else { Rights::WRITE };
        let (_, fr_cap) = self.ccap(t, a[2], ObjectType::Frame, need_fr)?;
        if fr_cap.flags & FLAG_DEVICE != 0 {
            return Err(Error::BadArg);
        }
        let buf_len = core::mem::size_of::<silica_abi::ThreadRegsBuf>() as u64;
        let offset = a[3];
        if !offset.is_multiple_of(8) || offset.checked_add(buf_len).is_none_or(|end| end > (1u64 << fr_cap.bits)) {
            return Err(Error::BadArg);
        }
        let target = th_cap.obj;
        let th = self.thread(target);
        let state = th.state.get();
        let fault_blocked = state == crate::thread::REPLY && (th.ipc_flags.get() & crate::thread::IPC_FAULT != 0);
        if state != INACTIVE && !fault_blocked {
            return Err(Error::InUse);
        }
        let buf_pa = fr_cap.obj + offset;
        let fpu_pa = target + crate::thread::FPU_OFFSET as u64;
        let fpu_buf_off = core::mem::offset_of!(silica_abi::ThreadRegsBuf, fpu) as u64;
        let regs_off = core::mem::offset_of!(silica_abi::ThreadRegsBuf, regs) as u64;
        if !write {
            let home_idx = th.cpu.get() as usize;
            if self.cpus.get(home_idx).loaded.get() == target {
                self.flush_loaded(home_idx, target);
                self.cpus.get(home_idx).dirty.set(true);
            }
            let fpu_len = if include_fpu { self.hal.fpu_size().min(silica_abi::THREAD_FPU_BYTES) } else { 0 };
            let header = [
                (silica_abi::REGS_VERSION as u64) | ((H::ARCH_ID as u64) << 32),
                (if include_fpu { silica_abi::REGS_HAS_FPU as u64 } else { 0 }) | ((fpu_len as u64) << 32),
                th.fault[0].get(),
                th.fault[1].get(),
                th.fault[2].get(),
                th.regs[H::TLS_REG].get(),
            ];
            for (i, w) in header.iter().enumerate() {
                self.phys.word(buf_pa + (i as u64) * 8).set(*w);
            }
            for (i, reg) in th.regs.iter().enumerate() {
                self.phys.word(buf_pa + regs_off + (i as u64) * 8).set(reg.get());
            }
            if include_fpu {
                self.phys.copy_words(fpu_pa, buf_pa + fpu_buf_off, fpu_len / 8);
                if fpu_len < silica_abi::THREAD_FPU_BYTES {
                    self.phys.zero(buf_pa + fpu_buf_off + fpu_len as u64, (silica_abi::THREAD_FPU_BYTES - fpu_len) as u64);
                }
            }
        } else {
            let ver_arch = self.phys.word(buf_pa).get();
            let version = ver_arch as u32;
            let arch = (ver_arch >> 32) as u32;
            if version != silica_abi::REGS_VERSION || arch != H::ARCH_ID {
                return Err(Error::BadArg);
            }
            let tls_base = self.phys.word(buf_pa + 40).get();
            if tls_base >= H::USER_TOP {
                return Err(Error::BadArg);
            }
            let mut new_regs = [0u64; crate::hal::NREGS];
            for (i, slot) in new_regs.iter_mut().enumerate() {
                *slot = self.phys.word(buf_pa + regs_off + (i as u64) * 8).get();
            }
            if !H::user_ip_ok(new_regs[H::IP]) || new_regs[H::SP] >= H::USER_TOP {
                return Err(Error::BadArg);
            }
            new_regs[H::FLAGS] = H::sanitize_flags(new_regs[H::FLAGS]);
            new_regs[H::TLS_REG] = tls_base;
            new_regs[H::BY_SYSCALL] = 0;
            if include_fpu {
                let mut fpu_tmp = [0u8; silica_abi::THREAD_FPU_BYTES];
                for i in 0..(silica_abi::THREAD_FPU_BYTES / 8) {
                    let w = self.phys.word(buf_pa + fpu_buf_off + (i as u64) * 8).get().to_le_bytes();
                    fpu_tmp[i * 8..(i + 1) * 8].copy_from_slice(&w);
                }
                let active = self.hal.sanitize_fpu(&mut fpu_tmp)?;
                for i in 0..(active / 8) {
                    let w = u64::from_le_bytes(fpu_tmp[i * 8..(i + 1) * 8].try_into().unwrap());
                    self.phys.word(fpu_pa + (i as u64) * 8).set(w);
                }
            }
            for (dst, &val) in th.regs.iter().zip(new_regs.iter()) {
                dst.set(val);
            }
            let home = self.home(target);
            if home.loaded.get() == target {
                home.loaded.set(0);
                home.dirty.set(true);
            }
        }
        Ok(Exit::Done)
    }

    fn dispatch(&self, s: Syscall, t: Paddr, a: [u64; 6]) -> Result<Exit, Error> {
        let grant = |cap: &Cap| if cap.rights.has(Rights::GRANT) { IPC_GRANT } else { 0 };
        if self.reap_pending() && (self.ncpu() == 1 || self.global.get()) && !self.finish_reap() {
            return Ok(Exit::Preempted);
        }
        match s {
            Syscall::Call => {
                if a[0] & NONBLOCK != 0 {
                    return Err(Error::BadArg);
                }
                let (slot, ep) = self.ccap(t, a[0] & CALL_SLOT, ObjectType::Endpoint, Rights::WRITE)?;
                if self.ncpu() > 1 && !self.global.get() && !self.queue_is_local(self.held(), t, &ep, Some(MsgInfo(a[1]).caps())) {
                    return Ok(Exit::Preempted);
                }
                self.thread(t).via_slot.set(slot);
                let us = a[0] >> CALL_TIMEOUT_SHIFT;
                let deadline = if us == 0 { 0 } else { self.hal.now().saturating_add(us * 1000) };
                self.send(t, ep.obj, ep.badge, IPC_CALL | grant(&ep), true, deadline)
            }
            Syscall::Send => {
                let slot = self.cslot(t, a[0] & !NONBLOCK)?;
                let cap = self.slot(slot).cap().ok_or(Error::BadCap)?;
                if !cap.rights.has(Rights::WRITE) {
                    return Err(Error::NoRights);
                }
                if self.ncpu() > 1 && !self.global.get() && !self.queue_is_local(self.held(), t, &cap, Some(MsgInfo(a[1]).caps())) {
                    return Ok(Exit::Preempted);
                }
                self.thread(t).via_slot.set(slot);
                match cap.ty {
                    ObjectType::Endpoint => self.send(t, cap.obj, cap.badge, grant(&cap), a[0] & NONBLOCK == 0, 0),
                    ObjectType::Notification => self.notify(t, cap.obj, cap.badge.max(1)),
                    _ => Err(Error::WrongType),
                }
            }
            Syscall::Recv => self.recv_any(t, a[0], a[1], a[2]),
            Syscall::SignalRecv => self.signal_recv(t, &a),
            Syscall::ReplyRecv => {
                let caller = self.thread(t).caller.get();
                if self.answer_waits(t, caller) {
                    return Ok(Exit::Global);
                }
                let replied = self.reply(t)?;
                if crate::ipc::recv_slot(a[0]) == 0 {
                    return if replied { Ok(Exit::Done) } else { Err(Error::NoCaller) };
                }
                let r = self.recv_any(t, a[0], 0, 0);
                if r == Ok(Exit::Preempted) {
                    let regs = &self.thread(t).regs;
                    regs[H::SYS].set(Syscall::Recv as u64);
                    regs[H::ARG[1]].set(0);
                    regs[H::ARG[2]].set(0);
                }
                let me = self.me();
                if replied
                    && r == Ok(Exit::Blocked)
                    && caller != t
                    && self.thread(caller).state.get() == RUNNABLE
                    && self.thread(caller).cpu.get() as usize == self.hal.cpu()
                {
                    self.dequeue(me, caller);
                    self.hand_off(caller);
                }
                r
            }
            Syscall::Yield => {
                self.me().resched.set(true);
                self.me().yielded.set(true);
                self.me().dirty.set(true);
                Ok(Exit::Done)
            }
            Syscall::Retype => {
                let us = self.cslot(t, a[0])?;
                let ty = ObjectType::from_u64(a[1]).ok_or(Error::BadArg)?;
                let (_, dst) = self.ccap(t, a[3], ObjectType::CapSpace, Rights::WRITE)?;
                self.retype(us, ty, a[2], &dst, a[4], a[5])
            }
            Syscall::CapCopy => {
                if a[5] > 1 {
                    return Err(Error::BadArg);
                }
                let (_, dst) = self.ccap(t, a[0], ObjectType::CapSpace, Rights::WRITE)?;
                let d = self.slot_in(&dst, a[1])?;
                let s = self.cslot(t, a[2])?;
                let locked = self.lock_cdt();
                let r = if self.slot(d).is_empty() && !self.may_fill(d) {
                    Ok(Exit::Global)
                } else {
                    self.copy(s, d, Rights(a[3] as u8), a[4], a[5] == 1).map(|()| Exit::Done)
                };
                self.unlock_cdt(locked);
                r
            }
            Syscall::CapMove => {
                let (_, dst) = self.ccap(t, a[0], ObjectType::CapSpace, Rights::WRITE)?;
                let d = self.slot_in(&dst, a[1])?;
                let s = if a[3] == 0 {
                    self.cslot(t, a[2])?
                } else {
                    let (_, src) = self.ccap(t, a[3], ObjectType::CapSpace, Rights::WRITE)?;
                    self.slot_in(&src, a[2])?
                };
                let locked = self.lock_cdt();
                let r = if self.slot(s).is_empty() {
                    Err(Error::BadCap)
                } else if !self.slot(d).is_empty() {
                    Err(Error::SlotFull)
                } else {
                    Ok(if self.move_cap(s, d) { Exit::Done } else { Exit::Global })
                };
                self.unlock_cdt(locked);
                r
            }
            Syscall::CapDelete => {
                let s = self.cslot(t, a[0])?;
                if self.thread(t).deleted.replace(0) == s + 1 {
                    return Ok(Exit::Done);
                }
                if self.ncpu() > 1 && !self.global.get() {
                    return Ok(self.delete_or_revoke(t, s, false));
                }
                if !self.revoke(s) {
                    return Ok(Exit::Preempted);
                }
                self.delete(s);
                if self.reap_pending() {
                    self.thread(t).deleted.set(s + 1);
                    return Ok(Exit::Preempted);
                }
                Ok(Exit::Done)
            }
            Syscall::CapRevoke => {
                let s = self.cslot(t, a[0])?;
                if self.slot(s).is_empty() {
                    return Err(Error::BadCap);
                }
                if self.ncpu() > 1 && !self.global.get() {
                    return Ok(self.delete_or_revoke(t, s, true));
                }
                Ok(if self.revoke(s) { Exit::Done } else { Exit::Preempted })
            }
            Syscall::Map => {
                let (_, asp) = self.ccap(t, a[0], ObjectType::AddressSpace, Rights::WRITE)?;
                let (fs, _) = self.ccap(t, a[1], ObjectType::Frame, Rights::NONE)?;
                let rights = Rights(a[3] as u8 & Rights::ALL.0);
                if self.code_waits(asp.obj, rights) {
                    return Ok(Exit::Global);
                }
                if a[3] & !(Rights::ALL.0 as u64) == 0 {
                    self.map(asp.obj, fs, a[2], Rights(a[3] as u8))?;
                } else {
                    self.map_extra(asp.obj, fs, a[2], a[3])?;
                }
                self.tell_of_code(asp.obj, fs, a[2], rights);
                Ok(Exit::Done)
            }
            Syscall::Unmap => {
                let s = self.cslot(t, a[0])?;
                let cap = self.slot(s).cap().ok_or(Error::BadCap)?;
                match cap.ty {
                    ObjectType::Frame => Ok(self.unmap_frame(t, s)),
                    ObjectType::AddressSpace => {
                        if !cap.rights.has(Rights::WRITE) {
                            return Err(Error::NoRights);
                        }
                        let end = a[1].checked_add(a[2]).ok_or(Error::BadArg)?;
                        Ok(self.unmap_range(t, cap.obj, a[1], end))
                    }
                    _ => Err(Error::WrongType),
                }
            }
            Syscall::ThreadConfigure => {
                let (_, th) = self.ccap(t, a[0], ObjectType::Thread, Rights::WRITE)?;
                let want = [ObjectType::CapSpace, ObjectType::AddressSpace, ObjectType::Endpoint, ObjectType::Frame];
                let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
                let need = [rw, rw, Rights::WRITE, rw];
                let mut src = [0; 4];
                let mine = Thread::embedded_slots(t);
                for i in 0..4 {
                    let arg = a[i + 1];
                    if arg == KEEP || arg == 0 {
                        continue;
                    }
                    if arg == SAME {
                        src[i] = mine[i];
                        continue;
                    }
                    let (s, cap) = self.ccap(t, arg, want[i], need[i])?;
                    if i == 3 && (cap.bits != silica_abi::IPC_BUFFER_BITS || cap.flags & FLAG_DEVICE != 0) {
                        return Err(Error::BadArg);
                    }
                    if i == 1 && cap.flags & FLAG_IO != 0 {
                        return Err(Error::BadArg);
                    }
                    src[i] = s;
                }
                let home = self.thread(th.obj).cpu.get() as usize;
                self.cpus.get(home).dirty.set(true);
                if home != self.hal.cpu() && self.cpus.get(home).cur.get() == th.obj {
                    self.hal.kick(home, true);
                }
                let slots = Thread::embedded_slots(th.obj);
                for i in 0..4 {
                    if a[i + 1] == KEEP || (a[i + 1] == SAME && th.obj == t) {
                        continue;
                    }
                    self.delete(slots[i]);
                    if src[i] != 0
                        && let Some(mut cap) = self.slot(src[i]).cap()
                    {
                        if cap.ty == ObjectType::Frame {
                            cap.badge = 0;
                        }
                        if cap.ty == ObjectType::AddressSpace {
                            self.aspace_used_on(cap.obj, home, self.thread(th.obj).sc.get());
                        }
                        self.insert_sibling(src[i], slots[i], &cap);
                    }
                }
                Ok(Exit::Done)
            }
            Syscall::ThreadStart => {
                let (_, th) = self.ccap(t, a[0], ObjectType::Thread, Rights::WRITE)?;
                if !H::user_ip_ok(a[1]) {
                    return Err(Error::BadArg);
                }
                if a[4] != 0 && self.thread(th.obj).sc.get() == 0 {
                    return Err(Error::NoTime);
                }
                self.cancel(th.obj, false);
                self.fresh_extended_state(th.obj);
                self.thread(th.obj).sweep_ticket.set(0);
                self.thread(th.obj).deleted.set(0);
                let r = &self.thread(th.obj).regs;
                for c in r.iter() {
                    c.set(0);
                }
                r[H::IP].set(a[1]);
                r[H::SP].set(a[2]);
                r[H::ARG[0]].set(a[3]);
                r[H::FLAGS].set(H::FLAGS_INIT);
                if a[4] != 0 {
                    self.make_runnable(th.obj);
                }
                Ok(if th.obj == t { Exit::Blocked } else { Exit::Done })
            }
            Syscall::ThreadControl => {
                let (_, th) = self.ccap(t, a[0], ObjectType::Thread, Rights::WRITE)?;
                match a[1] {
                    0 => {
                        if th.obj == t {
                            self.thread(t).regs[H::SYS].set(0);
                        }
                        self.cancel(th.obj, true);
                        Ok(if th.obj == t { Exit::Blocked } else { Exit::Done })
                    }
                    1 => {
                        if self.thread(th.obj).sc.get() == 0 {
                            return Err(Error::NoTime);
                        }
                        if self.thread(th.obj).state.get() == INACTIVE {
                            self.make_runnable(th.obj);
                        }
                        Ok(Exit::Done)
                    }
                    2 => {
                        let s = self.ccap(t, a[2], ObjectType::SchedContext, Rights::READ)?.1.obj;
                        let was = self.thread(th.obj).cpu.get();
                        if th.obj == t {
                            self.thread(t).regs[H::SYS].set(0);
                        }
                        self.sched_bind(th.obj, s)?;
                        let home = self.thread(th.obj).cpu.get() as usize;
                        if th.obj == t && home as u64 != was {
                            return Ok(Exit::Blocked);
                        }
                        if home != self.hal.cpu() && self.cpus.get(home).cur.get() == th.obj {
                            self.hal.kick(home, false);
                        }
                        Ok(Exit::Done)
                    }
                    3 => {
                        self.propagate_boost(t, th.obj);
                        Ok(Exit::Done)
                    }
                    4 => {
                        self.clear_boost(th.obj);
                        Ok(Exit::Done)
                    }
                    _ => Err(Error::BadArg),
                }
            }
            Syscall::IrqBind | Syscall::IrqAck => {
                let (_, hw) = self.ccap(t, a[0], ObjectType::Hw, Rights::WRITE)?;
                if hw.flags & crate::cap::FLAG_IRQS == 0 {
                    return Err(Error::WrongType);
                }
                if a[1] < hw.obj || a[1] >= hw.badge || a[1] >= silica_abi::IRQ_LINES {
                    return Err(Error::BadArg);
                }
                let line = a[1] as usize;
                if s == Syscall::IrqAck {
                    if self.irqs[line].0.get() != 0 {
                        self.hal.irq_mask(line, false);
                    }
                    return Ok(Exit::Done);
                }
                let (to, badge) = if a[2] == 0 {
                    (0, 0)
                } else {
                    let (_, n) = self.ccap(t, a[2], ObjectType::Notification, Rights::WRITE)?;
                    (n.obj, n.badge.max(1))
                };
                let msi = line >= self.hal.msi_first();
                let cpu = if to == 0 { 0 } else { self.waiter_cpu(to).unwrap_or(self.hal.cpu() as u64) as usize };
                if to != 0 {
                    if msi {
                        if a[3] != silica_abi::IRQ_MSI {
                            return Err(Error::BadArg);
                        }
                        let source = self.device(t, a[4], a[5])?;
                        let (address, data) = self.hal.msi_route(line, cpu, source).ok_or(Error::Unsupported)?;
                        let r = &self.thread(t).regs;
                        r[H::ARG[0]].set(address);
                        r[H::ARG[1]].set(data);
                    } else if a[3] & silica_abi::IRQ_MSI != 0 {
                        return Err(Error::BadArg);
                    } else if !self.hal.irq_route(line, cpu, a[3] & silica_abi::IRQ_LEVEL != 0, a[3] & silica_abi::IRQ_ACTIVE_LOW != 0) {
                        return Err(Error::Unsupported);
                    }
                }
                self.unwatch_line(line);
                self.unhold_line(line);
                let old = self.irqs[line].0.replace(0);
                if old != 0 {
                    let q = self.queue(old);
                    q.bound.set(q.bound.get() - 1);
                }
                if to == 0 {
                    self.irq_stat[line].cpu.set(0);
                    self.hal.irq_mask(line, true);
                    if msi && old != 0 {
                        self.hal.msi_release(line);
                    }
                } else {
                    self.irqs[line].0.set(to);
                    let stat = &self.irq_stat[line];
                    stat.cpu.set(cpu as u64 + 1);
                    stat.fired.clear();
                    stat.far.clear();
                    self.irqs[line].1.set(badge);
                    let q = self.queue(to);
                    q.bound.set(q.bound.get() + 1);
                }
                Ok(Exit::Done)
            }
            Syscall::IrqQuiet => {
                let (_, hw) = self.ccap(t, a[0], ObjectType::Hw, Rights::WRITE)?;
                if hw.flags & crate::cap::FLAG_IRQS == 0 {
                    return Err(Error::WrongType);
                }
                if a[1] < hw.obj || a[1] >= hw.badge || a[1] >= silica_abi::IRQ_LINES {
                    return Err(Error::BadArg);
                }
                let (slot, frame) = self.ccap(t, a[2], ObjectType::Frame, Rights(Rights::READ.0 | Rights::WRITE.0))?;
                let size = 1u64 << frame.bits;
                let bits = a[4] as u32;
                if frame.flags & crate::cap::FLAG_DEVICE != 0 || !a[3].is_multiple_of(4) || a[3] >= size || bits == 0 || a[4] >> 32 != 0 {
                    return Err(Error::BadArg);
                }
                if !self.quiet_line(a[1] as usize, slot, frame.obj, a[3], bits) {
                    return Err(Error::BadArg);
                }
                Ok(Exit::Done)
            }
            Syscall::CapNotice => {
                let watched = self.cslot(t, a[0])?;
                let (n, _) = self.ccap(t, a[1], ObjectType::Notification, Rights::WRITE)?;
                let notice = self.cslot(t, a[2])?;
                self.notice(watched, n, notice, a[3])?;
                Ok(Exit::Done)
            }
            Syscall::Protect => self.dispatch_protect(t, a),
            Syscall::ThreadRegs => self.dispatch_thread_regs(t, a),
            Syscall::Grow => self.dispatch_grow(t, a),
            Syscall::IrqWatch => {
                let (_, hw) = self.ccap(t, a[0], ObjectType::Hw, Rights::WRITE)?;
                if hw.flags & crate::cap::FLAG_IRQS == 0 {
                    return Err(Error::WrongType);
                }
                if a[1] < hw.obj || a[1] >= hw.badge || a[1] >= silica_abi::IRQ_LINES {
                    return Err(Error::BadArg);
                }
                let line = a[1] as usize;
                if a[2] == 0 {
                    self.unwatch_line(line);
                    return Ok(Exit::Done);
                }
                let (slot, frame) = self.ccap(t, a[2], ObjectType::Frame, Rights::READ)?;
                let size = 1u64 << frame.bits;
                let mask = a[4] as u32;
                if line < self.hal.msi_first()
                    || self.irqs[line].0.get() == 0
                    || frame.flags & crate::cap::FLAG_DEVICE != 0
                    || !a[3].is_multiple_of(4)
                    || a[3] >= size
                    || mask == 0
                    || a[4] >> 32 != 0
                {
                    return Err(Error::BadArg);
                }
                let cpu = match self.irq_stat[line].cpu.get() {
                    0 => self.hal.cpu(),
                    c => c as usize - 1,
                };
                self.watch_line(line, cpu, slot, frame.obj, a[3], mask);
                Ok(Exit::Done)
            }
            Syscall::Inspect => {
                let slot = self.cslot(t, a[0])?;
                let cap = self.slot(slot).cap().ok_or(Error::BadCap)?;
                if !cap.rights.has(Rights::READ) {
                    return Err(Error::NoRights);
                }
                if self.ncpu() > 1 && !self.global.get() {
                    let h = self.held();
                    let local = match cap.ty {
                        ObjectType::CapSpace => a[2] == 0,
                        ObjectType::Notification => self.owned(h, cap.obj),
                        ObjectType::Thread => a[1] == 0 && a[2] == 0 && h.has(self.thread(cap.obj).cpu.get()),
                        ObjectType::SchedContext => {
                            let c = self.sched(cap.obj).cpu.get();
                            c != 0 && h.has(c - 1)
                        }
                        _ => false,
                    };
                    if !local {
                        return Ok(Exit::Preempted);
                    }
                }
                let r = &self.thread(t).regs;
                let thread = |obj: Paddr| {
                    let th = self.thread(obj);
                    [
                        th.state.get(),
                        th.cpu.get(),
                        th.regs[H::IP].get(),
                        th.regs[H::SP].get(),
                        self.identity(th.blocked_on.get()),
                        th.regs[H::FP].get(),
                    ]
                };
                let isolated = |c: &crate::cap::Cap| {
                    let yes = c.ty == ObjectType::AddressSpace && c.flags & crate::cap::FLAG_ISOLATED != 0;
                    if yes { silica_abi::INSPECT_ISOLATED } else { 0 }
                };
                let derived = |s: Paddr| if self.has_children(s) { silica_abi::INSPECT_DERIVED } else { 0 };
                let out = match cap.ty {
                    ObjectType::CapSpace if a[2] == 1 => {
                        let s = self.slot_in(&cap, a[1])?;
                        match self.slot(s).cap() {
                            Some(c) if c.ty == ObjectType::Thread => thread(c.obj),
                            Some(_) => return Err(Error::WrongType),
                            None => return Err(Error::BadCap),
                        }
                    }
                    ObjectType::CapSpace if a[2] == 0 => {
                        let s = self.slot_in(&cap, a[1])?;
                        let locked = self.lock_cdt();
                        let row = match self.view(s) {
                            Some(v) => [
                                v.cap.ty as u64,
                                v.cap.rights.0 as u64,
                                v.cap.bits as u64,
                                if v.cap.ty == ObjectType::Hw { v.cap.obj } else { self.identity(v.cap.obj) },
                                match v.cap.ty {
                                    ObjectType::Frame => v.cap.badge & 0x0000_FFFF_FFFF_FFFF,
                                    ObjectType::Untyped if !self.has_children(s) => 0,
                                    _ => v.cap.badge,
                                },
                                v.depth as u64 | isolated(&v.cap) | derived(s),
                            ],
                            None => [0; 6],
                        };
                        self.unlock_cdt(locked);
                        row
                    }
                    ObjectType::Thread if a[1] == 0 && a[2] == 0 => thread(cap.obj),
                    ObjectType::SchedContext => {
                        let sc = self.sched(cap.obj);
                        let deadline = sc.class.get() == silica_abi::SCHED_DEADLINE;
                        let size = if deadline { sc.budget.get() } else { sc.weight.get() };
                        let cpu = sc.cpu.get().saturating_sub(1);
                        [
                            sc.class.get(),
                            size,
                            sc.period.get(),
                            sc.remaining.get(),
                            sc.consumed.load(core::sync::atomic::Ordering::Relaxed),
                            cpu,
                        ]
                    }
                    ObjectType::CapSpace | ObjectType::Thread => return Err(Error::BadArg),
                    ObjectType::AddressSpace => self.inspect_io_space(cap.obj),
                    ObjectType::Notification => [(self.queue(cap.obj).kind.get() == crate::ipc::PARKED) as u64, 0, 0, 0, 0, 0],
                    ObjectType::Hw if cap.flags & crate::cap::FLAG_IRQS != 0 => {
                        if a[1] < cap.obj || a[1] >= cap.badge || a[1] >= silica_abi::IRQ_LINES {
                            return Err(Error::BadArg);
                        }
                        let s = &self.irq_stat[a[1] as usize];
                        [s.cpu.get(), s.fired.get(), s.far.get(), 0, 0, 0]
                    }
                    ObjectType::Hw if cap.flags & FLAG_DMA != 0 => {
                        let (_, frame) = self.ccap(t, a[1], ObjectType::Frame, Rights::NONE)?;
                        if self.hal.io_top() != 0 {
                            return Err(Error::Unsupported);
                        }
                        [frame.obj, 0, 0, 0, 0, 0]
                    }
                    _ => return Err(Error::WrongType),
                };
                for (i, v) in out.iter().enumerate() {
                    r[H::ARG[i]].set(*v);
                }
                Ok(Exit::Done)
            }
            Syscall::SchedConfigure => {
                let (_, sc) = self.ccap(t, a[0], ObjectType::SchedContext, Rights::WRITE)?;
                let (time, parent_sc) = if a[5] == 0 {
                    (0..0, 0)
                } else {
                    let s_auth = self.cslot(t, a[5])?;
                    let auth = self.slot(s_auth).cap().ok_or(Error::BadCap)?;
                    match auth.ty {
                        ObjectType::Hw => {
                            if !auth.rights.has(Rights::WRITE) {
                                return Err(Error::NoRights);
                            }
                            if auth.flags & crate::cap::FLAG_SCHED == 0 {
                                return Err(Error::WrongType);
                            }
                            (auth.obj..auth.badge, 0)
                        }
                        ObjectType::SchedContext => {
                            if !auth.rights.has(Rights::GRANT) {
                                return Err(Error::NoRights);
                            }
                            (0..0, auth.obj)
                        }
                        _ => return Err(Error::WrongType),
                    }
                };
                self.sched_configure(sc.obj, sc.bits, a[1], a[2], a[3], a[4], time, parent_sc)?;
                let mut b = self.sched(sc.obj).threads.get();
                while b != 0 {
                    let home = self.thread(b).cpu.get() as usize;
                    self.cpus.get(home).dirty.set(true);
                    self.cpus.get(home).resched.set(true);
                    b = self.thread(b).sc_next.get();
                }
                Ok(Exit::Done)
            }
            Syscall::DeviceAttach => self.device_attach(t, a),
            Syscall::Console => {
                let (_, cap) = self.ccap(t, a[0], ObjectType::Hw, Rights::WRITE)?;
                if cap.flags & FLAG_CONSOLE == 0 {
                    return Err(Error::WrongType);
                }
                let (n, more) = ((a[1] & !silica_abi::CONSOLE_MORE) as usize, a[1] & silica_abi::CONSOLE_MORE != 0);
                if n > 32 {
                    return Err(Error::BadArg);
                }
                let mut bytes = [0u8; 32];
                for (i, w) in a[2..6].iter().enumerate() {
                    bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                }
                let th = self.thread(t);
                let mut line = [0u8; crate::thread::LINE_WORDS * 8];
                let held = th.line_len.get() as usize;
                for (i, w) in th.line.iter().enumerate() {
                    line[i * 8..i * 8 + 8].copy_from_slice(&w.get().to_le_bytes());
                }
                let writer = t | 1;
                if more && held + n <= line.len() {
                    line[held..held + n].copy_from_slice(&bytes[..n]);
                    for (i, w) in th.line.iter().enumerate() {
                        w.set(u64::from_le_bytes(line[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])));
                    }
                    th.line_len.set((held + n) as u64);
                } else {
                    crate::log::write_parts(&self.hal, writer, &[&line[..held], &bytes[..n]]);
                    th.line_len.set(0);
                }
                Ok(Exit::Done)
            }
            Syscall::PowerOff => {
                let (_, cap) = self.ccap(t, a[0], ObjectType::Hw, Rights::WRITE)?;
                if cap.flags & FLAG_POWER == 0 {
                    return Err(Error::WrongType);
                }
                match a[2] {
                    0 => self.hal.power_off(a[1]),
                    1 => self.hal.reset(a[1]),
                    _ => return Err(Error::BadArg),
                }
                Err(Error::Unsupported)
            }
            Syscall::PortIo => {
                let (width, write) = (a[2] & 0xFF, a[2] & 0x100 != 0);
                let need = if write { Rights::WRITE } else { Rights::READ };
                let (_, cap) = self.ccap(t, a[0], ObjectType::Hw, need)?;
                if cap.flags & FLAG_PORTS == 0 {
                    return Err(Error::WrongType);
                }
                if !matches!(width, 1 | 2 | 4) || a[1] < cap.obj || a[1].checked_add(width).is_none_or(|e| e > cap.badge) {
                    return Err(Error::BadArg);
                }
                let v = self.hal.port_io(a[1] as u16, width as u8, write, a[3] as u32);
                self.thread(t).regs[H::ARG[0]].set(v as u64);
                Ok(Exit::Done)
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn finish_reap(&self) -> bool {
        self.drain_reap()
    }

    #[cold]
    #[inline(never)]
    fn fresh_extended_state(&self, t: Paddr) {
        for cpu in self.cpus.iter(self.ncpu()) {
            if cpu.loaded.get() == t {
                cpu.loaded.set(0);
                cpu.dirty.set(true);
            }
        }
        let fpu = t + crate::thread::FPU_OFFSET as u64;
        self.phys.zero(fpu, (1 << silica_abi::THREAD_BITS) - crate::thread::FPU_OFFSET as u64);
        self.hal.init_thread(&self.phys, t);
    }

    fn device(&self, t: Paddr, index: u64, id: u64) -> Result<u64, Error> {
        let (_, hw) = self.ccap(t, index, ObjectType::Hw, Rights::WRITE)?;
        if hw.flags & FLAG_DMA == 0 {
            return Err(Error::WrongType);
        }
        if id < hw.obj || id >= hw.badge {
            return Err(Error::BadArg);
        }
        Ok(id)
    }

    fn recv_any(&self, t: Paddr, a0: u64, deadline: u64, park: u64) -> Result<Exit, Error> {
        let slot = self.cslot(t, crate::ipc::recv_slot(a0))?;
        let cap = self.slot(slot).cap().ok_or(Error::BadCap)?;
        if !cap.rights.has(Rights::READ) {
            return Err(Error::NoRights);
        }
        if self.ncpu() > 1 && !self.global.get() {
            let h = self.held();
            if !self.queue_is_local(h, t, &cap, None) || !self.park_is_local(h, t, park) || !self.listen_is_local(h, t, a0) {
                return Ok(Exit::Preempted);
            }
        }
        let listen = crate::ipc::listen_slot(a0);
        match cap.ty {
            ObjectType::Endpoint => {
                let listen = if listen == 0 {
                    (0, 0)
                } else {
                    let (s, n) = self.ccap(t, listen, ObjectType::Notification, Rights::READ)?;
                    (s, n.obj)
                };
                self.thread(t).via_slot.set(slot);
                self.recv(t, cap.obj, deadline, park, listen)
            }
            ObjectType::Notification if listen != 0 => Err(Error::BadArg),
            ObjectType::Notification => {
                self.thread(t).via_slot.set(slot);
                self.wait(t, cap.obj, deadline)
            }
            _ => Err(Error::WrongType),
        }
    }

    pub(crate) fn copy(&self, s: Paddr, d: Paddr, mask: Rights, badge: u64, sibling: bool) -> Result<(), Error> {
        let mut cap = self.slot(s).cap().ok_or(Error::BadCap)?;
        if !self.slot(d).is_empty() || !self.may_fill(d) {
            return Err(Error::SlotFull);
        }
        if self.slot(s).meta.get() & crate::cap::META_NOTICE != 0 {
            return Err(Error::InUse);
        }
        cap.rights = Rights(cap.rights.0 & mask.0);
        match cap.ty {
            ObjectType::Untyped => return Err(Error::InUse),
            ObjectType::Endpoint | ObjectType::Notification if badge != 0 => {
                if cap.badge != 0 {
                    return Err(Error::BadArg);
                }
                cap.badge = badge;
            }
            ObjectType::Hw if badge != 0 => {
                let (start, end) = (badge & 0xFFFF_FFFF, badge >> 32);
                if start < cap.obj || end > cap.badge || start >= end {
                    return Err(Error::BadArg);
                }
                cap.obj = start;
                cap.badge = end;
            }
            ObjectType::Frame => cap.badge = 0,
            _ if badge != 0 => return Err(Error::BadArg),
            _ => {}
        }
        if sibling {
            self.insert_sibling(s, d, &cap);
            return Ok(());
        }
        self.insert_child(s, d, &cap)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotView {
    pub cap: Cap,
    pub depth: u16,
    pub prev: Paddr,
    pub next: Paddr,
    pub mapped: Option<(Paddr, u64)>,
    pub watermark: (u64, u64),
    pub watched_by: Paddr,
    pub notice_of: Paddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadView {
    pub state: u64,
    pub slots: [Paddr; 4],
    pub blocked_on: Paddr,
    pub caller: Paddr,
    pub cpu: usize,
    pub sched: Paddr,
}

impl<H: Hal> Kernel<H> {
    pub fn slot_addr(&self, cs: &Cap, index: u64) -> Result<Paddr, Error> {
        self.slot_in(cs, index)
    }

    pub fn view(&self, s: Paddr) -> Option<SlotView> {
        let slot = self.slot(s);
        let cap = slot.cap()?;
        let mapped = (cap.ty == ObjectType::Frame && slot.badge.get() & 1 != 0).then(|| (slot.frame_aspace(), slot.frame_vaddr()));
        let watermark = if cap.ty == ObjectType::Untyped { (slot.badge.get(), crate::untyped::cleared_to(slot.aux.get())) } else { (0, 0) };
        let m = slot.meta.get();
        let watched_by = if m & crate::cap::META_WATCHED != 0 { slot.watch_notice() } else { 0 };
        let notice_of = if m & crate::cap::META_NOTICE != 0 { slot.mprev.get() } else { 0 };
        Some(SlotView { cap, depth: slot.depth(), prev: slot.prev.get(), next: slot.next.get(), mapped, watermark, watched_by, notice_of })
    }

    pub fn thread_view(&self, t: Paddr) -> ThreadView {
        let th = self.thread(t);
        ThreadView {
            state: th.state.get(),
            slots: Thread::embedded_slots(t),
            blocked_on: th.blocked_on.get(),
            caller: th.caller.get(),
            cpu: th.cpu.get() as usize,
            sched: th.sc.get(),
        }
    }

    pub fn check_runqueues(&self) -> Result<(), &'static str> {
        use crate::order;
        use crate::sched::{Deadlines, Members, Shares};
        for (i, cpu) in self.cpus.iter(self.ncpu()).enumerate() {
            let shares = Shares(self, cpu);
            let ns = order::check(&shares, 1 << 20)?;
            let waiting = |t: Paddr, dl: bool| {
                let th = self.thread(t);
                if th.cpu.get() as usize != i || th.state.get() != RUNNABLE || t == cpu.cur.get() {
                    return Err("a run queue holds a thread that is not a waiting runnable thread of its processor");
                }
                if th.sc.get() == 0 || !self.sched(th.sc.get()).allows_cpu(i) {
                    return Err("a run queue holds a thread with no time on its processor");
                }
                if self.dl_of(t).is_some() != dl {
                    return Err("a thread is on the run queue of the wrong class");
                }
                Ok(())
            };
            let (mut s, mut seen, mut wide) = (cpu.fq_first.get(), 0usize, 0u32);
            while s != 0 {
                if s & 1 != 0 {
                    let t = s & !1;
                    waiting(t, false)?;
                } else {
                    let sh = self.share(s);
                    if sh.first.get() == 0 {
                        return Err("a context with no thread waiting is on its processor's run queue");
                    }
                    let of = self.thread(sh.first.get()).sc.get();
                    if self.sched(of).class.get() != silica_abi::SCHED_FAIR
                        || !self.sched(of).allows_cpu(i)
                        || self.share_on(of, i as u64) != s
                    {
                        return Err("a processor's run queue holds a context that is not a fair one of its own");
                    }
                    wide += self.sched(of).is_multi_cpu() as u32;
                    let members = Members(self, sh);
                    let n = order::check(&members, 1 << 20)?;
                    let (mut t, mut m) = (sh.first.get(), 0usize);
                    while t != 0 {
                        waiting(t, false)?;
                        if self.thread(t).sc.get() != of {
                            return Err("a context's run queue holds a thread bound to another");
                        }
                        m += 1;
                        t = order::next(&members, t);
                    }
                    if m != n {
                        return Err("a context's run queue's order does not reach every thread in it");
                    }
                }
                seen += 1;
                s = order::next(&shares, s);
            }
            if seen != ns {
                return Err("the fair run queue's order does not reach every context in it");
            }
            if wide != cpu.stealable.get() {
                return Err("a processor miscounts the contexts whose threads another may take");
            }
            let dls = Deadlines(self, cpu);
            let nd = order::check(&dls, 1 << 20)?;
            let (mut t, mut seen_d) = (cpu.dl_first.get(), 0usize);
            while t != 0 {
                waiting(t, true)?;
                seen_d += 1;
                t = order::next(&dls, t);
            }
            if seen_d != nd {
                return Err("the deadline run queue's order does not reach every thread in it");
            }
        }
        Ok(())
    }

    pub fn check_timers(&self) -> Result<(), &'static str> {
        use crate::order;
        for (i, cpu) in self.cpus.iter(self.ncpu()).enumerate() {
            let timers = crate::thread::Timers(self, cpu);
            order::check(&timers, 1 << 20)?;
            let mut t = cpu.timers.get();
            while t != 0 {
                let th = self.thread(t);
                if th.cpu.get() as usize != i {
                    return Err("a thread waits on the timers of a processor that is not its home");
                }
                if th.deadline.get() == 0 {
                    return Err("a processor's timers hold a thread with no deadline");
                }
                t = order::next(&timers, t);
            }
        }
        Ok(())
    }

    pub fn check_queue(&self, q: Paddr, notification: bool) -> Result<(), &'static str> {
        use crate::thread::{RECEIVING, REPLY, SENDING};
        let qu = self.queue(q);
        let through = |t: Paddr| {
            let s = self.thread(t).via_slot.get();
            s == 0 || self.slot(s).cap().is_some_and(|c| c.obj == q)
        };
        let (mut t, mut prev) = (qu.head.get(), 0);
        if qu.kind.get() == crate::ipc::PARKED {
            let th = self.thread(t);
            if t == 0 || qu.tail.get() != t || th.state.get() != REPLY || th.blocked_on.get() != q || th.via.get() == 0 {
                return Err("a notification marked as holding a parked call does not hold one");
            }
        } else {
            while t != 0 {
                let th = self.thread(t);
                if !matches!(th.state.get(), SENDING | RECEIVING) || th.blocked_on.get() != q || th.rq.left.get() != prev {
                    return Err("a queued thread does not wait on the queue it is linked in");
                }
                if !through(t) {
                    return Err("a thread waits through a slot that no longer holds the capability");
                }
                (prev, t) = (t, th.rq.right.get());
            }
            if qu.tail.get() != prev || (prev == 0) != (qu.kind.get() == 0) {
                return Err("the queue's tail or kind does not match its contents");
            }
        }
        let (mut c, mut prev) = (qu.pend_head.get(), 0);
        while c != 0 {
            let ct = self.thread(c);
            if ct.state.get() != REPLY || ct.via.get() != q || ct.rq.left.get() != prev {
                return Err("a call in progress is not linked to its endpoint");
            }
            if !through(c) {
                return Err("a call in progress came through a slot that no longer holds the capability");
            }
            (prev, c) = (c, ct.rq.right.get());
        }
        if notification {
            let l = qu.listener().get();
            if l != 0 && self.thread(l).listen.get() != q {
                return Err("a notification names a listener that does not listen on it");
            }
        } else if qu.pend_tail.get() != prev {
            return Err("the list of calls in progress has the wrong tail");
        }
        Ok(())
    }

    pub fn can_run(&self) -> bool {
        let me = self.me();
        let c = me.cur.get();
        (c != 0 && self.thread(c).state.get() == RUNNABLE) || me.dispatch_pending() || me.timers.get() != 0
    }
}
