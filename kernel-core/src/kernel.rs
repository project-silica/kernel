//! The kernel state for one processor and the syscall dispatcher.

use crate::cap::{Cap, FLAG_CONSOLE, FLAG_DEVICE, FLAG_DMA, FLAG_IO, FLAG_PORTS, FLAG_POWER};
use crate::hal::Hal;
use crate::mem::{Paddr, Phys};
use crate::smp::Held;
use crate::thread::{INACTIVE, IPC_CALL, IPC_GRANT, RUNNABLE, Thread};
use core::cell::Cell;
use silica_abi::{CALL_SLOT, CALL_TIMEOUT_SHIFT, Error, KEEP, MsgInfo, NONBLOCK, ObjectType, PAGE_BITS, Rights, SAME, Syscall};

/// How a syscall handler finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Complete; the status register is set to success.
    Done,
    /// The thread is blocked; whoever wakes it sets its status.
    Blocked,
    /// An interrupt is pending; the syscall runs again from the start.
    Preempted,
    /// Nothing is done yet, and it takes every lock to do it.
    Global,
}

/// The kernel: one instance for the machine, entered by every processor.
pub struct Kernel<H: Hal> {
    /// The architecture.
    pub hal: H,
    /// Physical memory.
    pub phys: Phys,
    pub(crate) cpus: crate::smp::CpuTable,
    pub(crate) ncpu: core::sync::atomic::AtomicUsize,
    /// An address space isolated against speculation (`ASPACE_ISOLATED`)
    /// has been made since boot: only then does a switch look at whether it
    /// enters or leaves one (`Kernel::isolate`), so a machine without one
    /// pays a load and a branch for it.
    pub(crate) isolating: core::sync::atomic::AtomicBool,
    /// This processor holds every lock (see `smp.rs`).
    pub(crate) global: Cell<bool>,
    /// Held, with the holder's own processor lock, while detaching dead mappings.
    pub(crate) structure: crate::lock::Lock,
    /// Held, with the holder's processor lock(s), for non-destructive
    /// capability-tree insertions (`CapCopy`, `Retype`, cap-passing IPC) so
    /// they never stop unrelated processors via `go_global()`.
    pub(crate) cdt_lock: crate::lock::Lock,
    pub(crate) globals: Cell<u64>,
    /// How many times it was begun to see every processor out of the kernel
    /// ([`Kernel::outwait`]; taking every lock does), and the last of those
    /// that is done. Changed under `cdt_lock` or every lock.
    pub(crate) begun: Cell<u64>,
    pub(crate) settled: Cell<u64>,
    /// The key of the identities `Inspect` shows (`ident.rs`), set at boot.
    pub(crate) ident_key: [Cell<u64>; 2],
    /// The last ticket given to an Unmap of a range that stopped part way
    /// (`vm::Sweep`): every one different, so none is taken for another.
    pub(crate) sweep_tickets: core::sync::atomic::AtomicU64,
    /// Objects waiting to be emptied (only used holding every lock).
    pub(crate) reap: Cell<u64>,
    /// The CapSpace being emptied, part done (0: none; `cap::drain_reap`).
    pub(crate) reaping: Cell<u64>,
    /// The notification and badge each interrupt line signals (changed
    /// only by a holder of every lock).
    pub(crate) irqs: [(Cell<Paddr>, Cell<u64>); silica_abi::IRQ_LINES as usize],
    /// Where each line is routed and how its deliveries went.
    pub(crate) irq_stat: [crate::ipc::IrqStat; silica_abi::IRQ_LINES as usize],
    /// Each line's watch (`watch.rs`), and the first watched line plus one
    /// (0: none): the watched lines are a list through their entries.
    pub(crate) watches: [crate::watch::LineWatch; silica_abi::IRQ_LINES as usize],
    pub(crate) watched: Cell<u8>,
    /// The root task's first thread: the one thread nobody holds, whose
    /// stopping the kernel says itself (`fault_unheard`).
    pub(crate) root_thread: Cell<Paddr>,
    /// Physical address of the read-only kernel log ring (`SLOT_KLOG`), 0 until
    /// `boot_root` creates it.
    pub klog_pa: core::sync::atomic::AtomicU64,
    /// Number of processors that currently have at least one stealable
    /// multi-CPU fair thread queued: stays 0 (read-only L1 hit, zero bus
    /// traffic) whenever no multi-CPU queue has stealable work.
    pub(crate) stealable_cpus: core::sync::atomic::AtomicU32,
    /// Per-CPU bitmask (`0..256`) of processors with `stealable > 0`, mutated
    /// only on 0<->1 transitions of a CPU's stealable count.
    pub(crate) stealable_mask: [core::sync::atomic::AtomicU64; 4],
    /// Leaf lock protecting `SchedCtx::boost_head` and `Thread::boost_{prev,next}`
    /// on cold priority-inheritance boost/clear transitions (never taken on fast paths).
    pub(crate) boost_lock: crate::lock::Lock,
}

impl<H: Hal> Kernel<H> {
    /// A kernel with no threads, for a machine with one processor until
    /// [`Kernel::set_cpu_count`] says otherwise.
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

    /// The thread this processor is running (0 while idle).
    pub fn current(&self) -> Paddr {
        self.me().cur.get()
    }

    /// The saved registers of thread `t`.
    pub fn regs(&self, t: Paddr) -> &[Cell<u64>; crate::hal::NREGS] {
        &self.thread(t).regs
    }

    /// The slot `index` of the current thread's CapSpace.
    /// On every system call: the CapSpace capability's type and size are
    /// read straight from its slot, with the results of `slot_in`.
    #[inline(always)]
    pub(crate) fn cslot(&self, t: Paddr, index: u64) -> Result<Paddr, Error> {
        let cs = &self.thread(t).cspace;
        // `Thread::cspace` is only mutated by `ThreadConfigure` under `go_global()`.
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

    /// Whether the `ncaps` capabilities of a message from `from` can pass to
    /// `to` without `go_global()` (under `cdt_lock`): none is moved, which
    /// empties a live slot, each slot `to` names may be filled, and no reap
    /// is pending.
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
            self.cslot(to, into).map_or(true, |d| self.may_fill(d))
                && !(named >> 60 == silica_abi::IPC_CAP_MOVE && self.cslot(from, named & silica_abi::IPC_CAP_SLOT).is_ok_and(stays))
        });
        self.unlock_cdt(locked);
        local
    }

    /// The capability at `index`, which must be of type `ty` and carry `rights`.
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

    /// Whether thread `x` and the thread waiting for its reply, if any,
    /// belong to processors whose locks this entry holds. `x` itself must
    /// be readable under those locks: a thread of one of them, or one found
    /// in a queue one of them owns.
    fn here(&self, h: Held, x: Paddr) -> bool {
        let th = self.thread(x);
        h.has(th.cpu.get()) && (th.caller.get() == 0 || h.has(self.thread(th.caller.get()).cpu.get()))
    }

    /// Whether the queue's owner is a processor whose lock this entry holds.
    /// One that nobody has used is from now on this processor's.
    pub(crate) fn owned(&self, h: Held, q: Paddr) -> bool {
        let owner = &self.queue(q).owner;
        match owner.get() {
            0 => owner.claim(self.hal.cpu() as u64 + 1),
            o => h.has(o - 1),
        }
    }

    /// Whether an IPC operation of thread `t` on the queue behind `cap`
    /// touches only what the locks this entry holds protect: a message (or
    /// a signal) that carries `sends` capabilities, or a receive. The
    /// queue's owner protects its links too, whichever processors its
    /// threads are on.
    pub(crate) fn queue_is_local(&self, h: Held, t: Paddr, cap: &Cap, sends: Option<usize>) -> bool {
        if !matches!(cap.ty, ObjectType::Endpoint | ObjectType::Notification) {
            return true; // an error, reported without touching anything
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
            // Behind those that wait to send, or to receive, already.
            (crate::ipc::SENDERS | 0, Some(_)) | (crate::ipc::RECEIVERS | crate::ipc::PARKED | 0, None) => true,
            // A signal wakes the first of those that wait, and leaves the
            // call that one has not answered alone.
            (crate::ipc::RECEIVERS, Some(_)) if cap.ty == ObjectType::Notification => h.has(self.thread(head).cpu.get()),
            // The call parked here is answered, and leaves the list of the
            // endpoint it came through.
            (crate::ipc::PARKED, Some(n)) => {
                self.here(h, head) && self.owned(h, self.thread(head).via.get()) && self.caps_are_local(t, head, n)
            }
            // The first of those that wait gets the message, and drops the
            // call it has not answered. It may have asked for the call it
            // gets to be parked on a notification of its own.
            (_, Some(n)) => {
                self.here(h, head) && self.park_is_local(h, head, self.thread(head).park.get()) && self.caps_are_local(t, head, n)
            }
            // The first message is taken, and its sender runs, or waits for
            // the answer: what that one owes another is not touched. The
            // receiver drops the call it has not answered.
            (_, None) => {
                let ht = self.thread(head);
                h.has(ht.cpu.get()) && self.caps_are_local(head, t, MsgInfo(ht.regs[H::ARG[1]].get()).caps()) && self.here(h, t)
            }
        }
    }

    /// Whether what a signal to notification `n` (whose owner's lock is
    /// held), or a wait on it, may touch of its listener is under the locks
    /// this entry holds: the thread it names, and when that thread is
    /// listening now, the endpoint it waits on.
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

    /// Whether the notification a receive of thread `t` listens on (named
    /// in its first argument `a0`) can be made this thread's under the
    /// locks this entry holds: nobody owns it, or a held lock's processor
    /// does, and its last listener and the notification this thread
    /// listened on before are under held locks too.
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
            _ => true, // an error, reported without touching anything
        }
    }

    /// Whether the notification in slot `park` of thread `server`, on which
    /// the server wants its next call parked, can be used under the locks
    /// this entry holds: nobody owns it yet, or a processor whose lock is
    /// held does.
    fn park_is_local(&self, h: Held, server: Paddr, park: u64) -> bool {
        if park == 0 {
            return true;
        }
        match self.cslot(server, park).ok().and_then(|s| self.slot(s).cap()) {
            Some(n) if n.ty == ObjectType::Notification => {
                let o = self.queue(n.obj).owner.get();
                o == 0 || h.has(o - 1)
            }
            _ => true, // not parked at all
        }
    }

    /// Whether syscall `s` can run holding only the locks this entry holds:
    /// this processor's, and after [`Kernel::go_pair`] one other's.
    fn is_local(&self, s: Syscall, t: Paddr, a: &[u64; 6]) -> bool {
        if self.ncpu() == 1 {
            return true;
        }
        let h = self.held();
        let queue = |index: u64, sends: Option<usize>| match self.cslot(t, index).ok().and_then(|slot| self.slot(slot).cap()) {
            Some(cap) => self.queue_is_local(h, t, &cap, sends),
            None => true, // BadCap, reported without touching anything
        };
        match s {
            // `Map`, `Unmap` and `Protect` take only `AsHeader::lock`, and
            // ask the processors running in the space to forget what they
            // removed (`Kernel::shoot_down`). `IrqAck` reads the line's
            // binding and unmasks under the interrupt controller's lock.
            Syscall::Yield
            | Syscall::PortIo
            | Syscall::Map
            | Syscall::Unmap
            | Syscall::Protect
            | Syscall::Console
            | Syscall::PowerOff
            | Syscall::IrqAck => true,
            // Non-destructive capability creation runs under `Kernel::cdt_lock`
            // without stopping unrelated processors when no reap is pending.
            Syscall::CapCopy | Syscall::CapMove | Syscall::CapRevoke | Syscall::Retype => !self.reap_pending(),
            // `ThreadRegs` touches only the target thread (and caller's RAM
            // frame), running locally/under pair lock when its home CPU is held.
            Syscall::ThreadRegs => match self.cslot(t, a[0]).ok().and_then(|s| self.slot(s).cap()) {
                Some(cap) if cap.ty == ObjectType::Thread => h.has(self.thread(cap.obj).cpu.get()),
                _ => true,
            },
            // Read-only `Inspect` of CapSpace slots (`a[2] == 0`) reads only
            // atomic `Word`s and excludes mutations by holding `me.lock`.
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
            // What `delete_beside` can do, and it says if this is not that.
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

    /// [`Kernel::is_local`] of the first half of `ReplyRecv` alone.
    fn reply_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        // The reply unlinks the caller from the endpoint its call came through.
        let c = self.thread(t).caller.get();
        let via = c == 0 || self.owned(h, self.thread(c).via.get());
        via && self.here(h, t) && (c == 0 || self.caps_are_local(t, c, MsgInfo(a[1]).caps()))
    }

    /// For [`Kernel::partner`], of the queue in slot `index`: its owner, or
    /// (the queue being this processor's) the home of the thread at its head
    /// or of that thread's caller.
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
        // A call would end the one the thread at the head has not answered.
        let c = if cap.ty == ObjectType::Endpoint { th.caller.get() } else { 0 };
        if c != 0 { other(self.thread(c).cpu.get()) } else { None }
    }

    // `SignalRecv`, out of line in each of the three places it is decided
    // and made: inlined, the dispatch's code around it cost every path
    // through it for the registers it took (16 instructions a page fault).

    /// [`Kernel::is_local`] of `SignalRecv`: `Recv`'s, and the
    /// notification it signals.
    #[inline(never)]
    fn signal_recv_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        self.signal_is_local(h, t, a)
            && match self.cslot(t, crate::ipc::recv_slot(a[0])).ok().and_then(|slot| self.slot(slot).cap()) {
                Some(cap) => self.queue_is_local(h, t, &cap, None),
                None => true, // BadCap, reported without touching anything
            }
            && self.park_is_local(h, t, a[2])
            && self.listen_is_local(h, t, a[0])
    }

    /// [`Kernel::is_local`] of the first half of `SignalRecv` alone.
    fn signal_is_local(&self, h: Held, t: Paddr, a: &[u64; 6]) -> bool {
        self.cslot(t, a[3]).ok().and_then(|slot| self.slot(slot).cap()).is_none_or(|n| self.queue_is_local(h, t, &n, Some(0)))
    }

    /// [`Kernel::partner`] of `SignalRecv`.
    #[inline(never)]
    fn signal_recv_partner(&self, t: Paddr, a: &[u64; 6]) -> Option<usize> {
        let me = self.hal.cpu() as u64;
        self.queue_partner(t, a[3], me).or_else(|| self.queue_partner(t, crate::ipc::recv_slot(a[0]), me))
    }

    /// `SignalRecv`: the signal, then the receive. The wake-up a waiter
    /// gives before it waits, in the same kernel entry, so the thread it
    /// wakes on this processor finds it gone, not still running.
    #[inline(never)]
    fn signal_recv(&self, t: Paddr, a: &[u64; 6]) -> Result<Exit, Error> {
        let (_, n) = self.ccap(t, a[3], ObjectType::Notification, Rights::WRITE)?;
        // A concurrent `CapCopy`/`Retype` under `cdt_lock` may have populated
        // slot `a[3]` after `is_local` saw it empty: restart so the caller
        // acquires the notification owner's lock before signalling it.
        if self.ncpu() > 1 && !self.global.get() && !self.queue_is_local(self.held(), t, &n, Some(0)) {
            return Ok(Exit::Preempted);
        }
        // A signal, never a message: a call parked on the notification is
        // not answered by it (this call's registers hold a deadline, not a
        // message), and the bits accumulate for whoever answers it.
        self.signal(n.obj, n.badge.max(1));
        let r = self.recv_any(t, a[0], a[1], a[2]);
        if r == Ok(Exit::Preempted) {
            // The signal is made; what runs again is the receive alone.
            self.thread(t).regs[H::SYS].set(Syscall::Recv as u64);
        }
        r
    }

    /// For a syscall that is not local: the one other processor whose lock
    /// would make it so, if what can be read under this processor's lock
    /// names one. A guess, checked by `is_local` once both locks are held.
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

    /// A syscall `s` of thread `t` that is not local: if it involves one
    /// other processor, take that one's lock as well and look again.
    /// Returns whether the syscall still needs every lock, or `None` when
    /// the thread no longer runs (it was stopped while the locks were taken).
    /// Out of line: the path between threads of one processor is the hot
    /// one and must not pay for this one's registers.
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
        // A reply (or a signal) concerns one other processor, and what the
        // thread then receives perhaps a third: with the first one's lock
        // it replies, and receives in an entry of its own.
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

    /// Handle the syscall the current thread just made. In line in the
    /// architecture's system-call entry, which never returns: then nothing
    /// saves registers for a caller on the way.
    #[inline(always)]
    pub fn syscall(&self) {
        let me = self.me();
        let t = me.cur.get();
        // While this processor waited for its lock another one may have
        // stopped or destroyed the thread that made the call.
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

    /// Any syscall, under whatever locks it needs. Out of line: the paths
    /// above must not pay for this one's registers and stack.
    #[inline(never)]
    fn syscall_general(&self, s: Syscall, t: Paddr) {
        // A hand-off through notifications first (`fast_signal_recv`):
        // tried here, not beside the IPC fast paths in `syscall`, which
        // any further arm there made the compiler lay out worse.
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

    /// Take every lock for a call of thread `t`, on its context's share of
    /// such time: whether the call is to be made now.
    #[inline]
    fn take_every_lock(&self, me: &crate::smp::Cpu, t: Paddr) -> bool {
        // Before any other processor's lock is taken: a processor that
        // has used its share of that time takes none of them.
        if self.throttled(me, t) {
            return false;
        }
        if me.unsettled.replace(false) {
            // It needs no more than that nobody is in the kernel since.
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

    /// The part of `Retype` that stops no other processor
    /// (`Kernel::clear_ahead`): whether the call is to be made again for
    /// more of it.
    #[inline(never)]
    fn retype_clears(&self, t: Paddr, a: &[u64; 6]) -> bool {
        let (Ok(us), Some(ty)) = (self.cslot(t, a[0]), ObjectType::from_u64(a[1])) else { return false };
        let Ok((_, dst)) = self.ccap(t, a[3], ObjectType::CapSpace, Rights::WRITE) else { return false };
        self.clear_ahead(us, ty, a[2], &dst, a[4], a[5])
    }

    /// `DeviceAttach`. Out of line, as are the other calls a driver makes
    /// once: inside `dispatch` its code changed how the compiler laid out
    /// the calls made thousands of times a second (a page fault took 30
    /// instructions more with it there).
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
        // The notification told of the space's devices' refused accesses
        // (`a3`; write; 0: none, or keep the one given before).
        let note = if space != 0 && a[3] != 0 { Some(self.ccap(t, a[3], ObjectType::Notification, Rights::WRITE)?) } else { None };
        self.attach(id, space)?;
        if let Some((s, n)) = note {
            let embedded = crate::vm::AsHeader::fault_note_slot(space);
            self.delete(embedded);
            self.insert_sibling(s, embedded, &n);
        }
        Ok(Exit::Done)
    }

    /// `Inspect` of a device address space: the devices attached, and how
    /// many reports of refused accesses there were. Reading it takes the
    /// report: a device is reported once and then held quiet until its
    /// space's holder has looked (`Hal::io_taken`), so one refused without
    /// end costs one interrupt per look. Out of line as
    /// [`Kernel::device_attach`] is.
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
            // Force full register restore (IRETQ/ERET) rather than SYSRET.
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
        // Emptying left over from an earlier entry (a large CapSpace,
        // `drain_reap`) is finished before any system call that holds every
        // lock does anything: its memory is reused only once it is done.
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
                    // A capability without a badge signals bit 0.
                    ObjectType::Notification => self.notify(t, cap.obj, cap.badge.max(1)),
                    _ => Err(Error::WrongType),
                }
            }
            Syscall::Recv => self.recv_any(t, a[0], a[1], a[2]),
            Syscall::SignalRecv => self.signal_recv(t, &a),
            Syscall::ReplyRecv => {
                let caller = self.thread(t).caller.get();
                let replied = self.reply(t)?;
                if crate::ipc::recv_slot(a[0]) == 0 {
                    return if replied { Ok(Exit::Done) } else { Err(Error::NoCaller) };
                }
                let r = self.recv_any(t, a[0], 0, 0);
                if r == Ok(Exit::Preempted) {
                    // The reply is made; what runs again is the receive
                    // alone (with no deadline and nothing to park on).
                    let regs = &self.thread(t).regs;
                    regs[H::SYS].set(Syscall::Recv as u64);
                    regs[H::ARG[1]].set(0);
                    regs[H::ARG[2]].set(0);
                }
                // The server now waits: the caller it answered runs next.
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
                // From the caller's own CapSpace, or (a[3]) from slot a[2]
                // of another it may write: how a parent takes back what it
                // gave a child before the child goes.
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
                // Made again only to finish emptying what it destroyed
                // (done by now: dispatch finishes the emptying first): the
                // slot it emptied may hold something else by now, which is
                // not this call's to delete (the review of
                // audit-kernel-stalls).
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
                // Made again until what it destroyed is emptied: the
                // deleter pays for it, not the next caller.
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
                if a[3] & !(Rights::ALL.0 as u64) == 0 {
                    self.map(asp.obj, fs, a[2], Rights(a[3] as u8))?;
                } else {
                    self.map_extra(asp.obj, fs, a[2], a[3])?;
                }
                Ok(Exit::Done)
            }
            Syscall::Unmap => {
                // One lookup: a frame's own mapping, or a range of a space.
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
                // What the thread does with each is a use of it the
                // capability must allow: running in a CapSpace or an
                // address space is full use of its slots or mappings (read
                // and write), a fault is sent through the endpoint, the IPC
                // buffer is read and written.
                let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
                let need = [rw, rw, Rights::WRITE, rw];
                // Validate everything before changing anything.
                let mut src = [0; 4];
                let mine = Thread::embedded_slots(t);
                for i in 0..4 {
                    let arg = a[i + 1];
                    if arg == KEEP || arg == 0 {
                        continue;
                    }
                    // The caller's own: allowed for what it is, as it was
                    // when the caller was given it.
                    if arg == SAME {
                        src[i] = mine[i];
                        continue;
                    }
                    let (s, cap) = self.ccap(t, arg, want[i], need[i])?;
                    if i == 3 && (cap.bits != silica_abi::IPC_BUFFER_BITS || cap.flags & FLAG_DEVICE != 0) {
                        return Err(Error::BadArg);
                    }
                    // No thread runs in an address space made for devices.
                    if i == 1 && cap.flags & FLAG_IO != 0 {
                        return Err(Error::BadArg);
                    }
                    src[i] = s;
                }
                // The thread may be running on another processor with the
                // CapSpace and address space it is about to lose.
                let home = self.thread(th.obj).cpu.get() as usize;
                self.cpus.get(home).dirty.set(true);
                if home != self.hal.cpu() && self.cpus.get(home).cur.get() == th.obj {
                    self.hal.kick(home, true);
                }
                let slots = Thread::embedded_slots(th.obj);
                for i in 0..4 {
                    // A thread given its own keeps it.
                    if a[i + 1] == KEEP || (a[i + 1] == SAME && th.obj == t) {
                        continue;
                    }
                    self.delete(slots[i]);
                    // The thread's capability is a sibling of the source: it
                    // does not go away when the caller deletes its own.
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
                // Nothing runs on time nobody granted: a thread bound to no
                // scheduling context is refused, as it is.
                if a[4] != 0 && self.thread(th.obj).sc.get() == 0 {
                    return Err(Error::NoTime);
                }
                self.cancel(th.obj, false);
                self.fresh_extended_state(th.obj);
                // A new program: no Unmap of the last one is gone on with.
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
                        // The caller's own status must be written before it stops.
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
                        // A context on another processor takes the thread
                        // there: the caller's own status is written before
                        // it goes.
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
                // Everything is checked, and the line routed anew (which
                // changes nothing when it fails), before the old binding is
                // touched: a bind that fails leaves the line as it was.
                let msi = line >= self.hal.msi_first();
                // To the processor of whoever waits on the notification (a
                // driver binds its lines before its thread is placed, or
                // from another thread), else the binder's.
                let cpu = if to == 0 { 0 } else { self.waiter_cpu(to).unwrap_or(self.hal.cpu() as u64) as usize };
                if to != 0 {
                    if msi {
                        // A message, raised by one device.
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
                // Whatever the line signalled before no longer hears from it,
                // and its news is no longer known; a hold on it ends (the new
                // route, or the mask below, sets what the hardware does).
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
                    // A message line unbound: no device may raise it.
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
                // A message line, bound: a wire may be shared, and its
                // interrupt held off until acknowledged.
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
                // Looking is a use: it needs the read right.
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
                    // What it waits on, by identity (`ident.rs`).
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
                        // The thread in that slot of the CapSpace.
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
                                // An identity, not the physical address
                                // (`ident.rs`); a hardware capability's
                                // range is its holder's to know.
                                if v.cap.ty == ObjectType::Hw { v.cap.obj } else { self.identity(v.cap.obj) },
                                // Never expose packed `CapNotice` bits on Frame slots.
                                match v.cap.ty {
                                    ObjectType::Frame => v.cap.badge & 0x0000_FFFF_FFFF_FFFF,
                                    // With nothing made from it left, it begins afresh.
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
                    // A device address space: the devices attached, and how
                    // many of their accesses the IOMMU refused.
                    ObjectType::AddressSpace => self.inspect_io_space(cap.obj),
                    // Whether a call is parked on the notification, its
                    // caller still waiting for the answer: how a server
                    // tells a parked caller from one that has gone.
                    ObjectType::Notification => [(self.queue(cap.obj).kind.get() == crate::ipc::PARKED) as u64, 0, 0, 0, 0, 0],
                    // An interrupt line: the processor it is routed to plus one
                    // (0: not bound). A test image's kernel also says how many
                    // interrupts it delivered and how many of them took every
                    // lock to reach a waiter elsewhere (0 and 0 otherwise).
                    ObjectType::Hw if cap.flags & crate::cap::FLAG_IRQS != 0 => {
                        if a[1] < cap.obj || a[1] >= cap.badge || a[1] >= silica_abi::IRQ_LINES {
                            return Err(Error::BadArg);
                        }
                        let s = &self.irq_stat[a[1] as usize];
                        [s.cpu.get(), s.fired.get(), s.far.get(), 0, 0, 0]
                    }
                    // Where a device reaches a frame on a machine that
                    // cannot confine DMA: its physical address.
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
                // Authority (`a5`): either `Hw(FLAG_SCHED)` with WRITE (CPU range
                // authority for root/init), or a parent fair `SchedContext` with
                // GRANT (attenuated child minting for sessiond / browser sandboxes).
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
                // Its threads' processors look at their queues again.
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
                // A thread object is aligned: its address with the low bit
                // set is never 0 nor the kernel.
                let writer = t | 1;
                if more && held + n <= line.len() {
                    // Held until the last piece, so the whole reaches the
                    // console together.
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

    /// Finish emptying what an earlier entry left (`drain_reap`); false
    /// when an interrupt stops it again. Holding every lock.
    #[cold]
    #[inline(never)]
    fn finish_reap(&self) -> bool {
        self.drain_reap()
    }

    /// `ThreadStart`: thread `t` starts a new program, and none of the
    /// previous one's vector and x87 state goes with the thread object. That
    /// state may still be live in a processor's registers (the thread was
    /// running, or that processor went idle with it loaded); that processor
    /// forgets it is loaded, so it is never saved over the initial image put
    /// in the save area now. Out of line: in line, the dispatch around it
    /// cost the page fault 32 instructions (`bench.sh --only insns`). The
    /// caller holds every lock.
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

    /// The device identity `id`, which the device-identity capability at
    /// `index` must cover.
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
            // A notification is waited on by itself.
            ObjectType::Notification if listen != 0 => Err(Error::BadArg),
            ObjectType::Notification => {
                self.thread(t).via_slot.set(slot);
                self.wait(t, cap.obj, deadline)
            }
            _ => Err(Error::WrongType),
        }
    }

    /// Copy the capability in slot `s` into the empty slot `d`: as a child of
    /// `s`, or with `sibling` as an independent capability beside it.
    pub(crate) fn copy(&self, s: Paddr, d: Paddr, mask: Rights, badge: u64, sibling: bool) -> Result<(), Error> {
        let mut cap = self.slot(s).cap().ok_or(Error::BadCap)?;
        if !self.slot(d).is_empty() || !self.may_fill(d) {
            return Err(Error::SlotFull);
        }
        // A notice is never copied: it stays a leaf (`CapNotice`).
        if self.slot(s).meta.get() & crate::cap::META_NOTICE != 0 {
            return Err(Error::InUse);
        }
        cap.rights = Rights(cap.rights.0 & mask.0);
        match cap.ty {
            // An Untyped has one owner; split it by retyping.
            ObjectType::Untyped => return Err(Error::InUse),
            ObjectType::Endpoint | ObjectType::Notification if badge != 0 => {
                if cap.badge != 0 {
                    return Err(Error::BadArg);
                }
                cap.badge = badge;
            }
            ObjectType::Hw if badge != 0 => {
                // Narrow the range: low 32 bits the new start, high 32 bits the new end.
                let (start, end) = (badge & 0xFFFF_FFFF, badge >> 32);
                if start < cap.obj || end > cap.badge || start >= end {
                    return Err(Error::BadArg);
                }
                cap.obj = start;
                cap.badge = end;
            }
            ObjectType::Frame => cap.badge = 0, // a copy starts unmapped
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

/// A slot as an inspector sees it (the debug console, the tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotView {
    /// The capability.
    pub cap: Cap,
    /// Generations between this capability and its root ancestor.
    pub depth: u16,
    /// Neighbours in the derivation list (0: none).
    pub prev: Paddr,
    /// See `prev`.
    pub next: Paddr,
    /// For a mapped Frame: the address space and virtual address.
    pub mapped: Option<(Paddr, u64)>,
    /// For an Untyped: bytes used, and bytes known to be zero from the start.
    pub watermark: (u64, u64),
    /// `CapNotice`: the slot of this capability's notice (0: not watched).
    pub watched_by: Paddr,
    /// `CapNotice`: for a notice, the slot it watches (0: not a notice).
    pub notice_of: Paddr,
}

/// A thread as an inspector sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadView {
    /// One of the state constants of [`crate::thread`].
    pub state: u64,
    /// The thread's embedded slots: CapSpace, address space, fault endpoint, IPC buffer.
    pub slots: [Paddr; 4],
    /// What it is blocked on (0: nothing).
    pub blocked_on: Paddr,
    /// The thread it owes a reply (0: none).
    pub caller: Paddr,
    /// The processor it runs on.
    pub cpu: usize,
    /// The scheduling context it is bound to (0: none).
    pub sched: Paddr,
}

impl<H: Hal> Kernel<H> {
    /// Address of slot `index` in the CapSpace `cs` names.
    pub fn slot_addr(&self, cs: &Cap, index: u64) -> Result<Paddr, Error> {
        self.slot_in(cs, index)
    }

    /// What slot `s` holds. `s` must be a slot address obtained from
    /// [`Kernel::slot_addr`], a [`ThreadView`] or a [`SlotView`] link.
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

    /// The state of the thread object at `t` (from a Thread capability).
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

    /// Whether every processor's run queues are well formed: the fair
    /// queue a balanced tree of the processor's fair contexts with threads
    /// waiting, in order of the context's virtual runtime, each a balanced
    /// tree of its own waiting threads in order of theirs; the deadline
    /// queue a list linked both ways; each ending and holding only runnable
    /// threads of that processor that are not running, bound to a context
    /// of the queue's class on that processor. For tests and fuzzing.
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

    /// Whether every processor's timers are well formed: a balanced tree
    /// in deadline order holding only threads of that processor that have
    /// a deadline. For tests and fuzzing.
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

    /// Check the waiting lists of the endpoint or notification at `q`
    /// (from a capability to it) for consistency: every thread queued
    /// there waits on it, every delivered call is linked to it, and each
    /// of them came through a slot that still holds a capability to it.
    /// For tests and fuzzing; says what is wrong.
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
            // Where an endpoint keeps that list's tail, a notification
            // names its last listener, which names it back.
            let l = qu.listener().get();
            if l != 0 && self.thread(l).listen.get() != q {
                return Err("a notification names a listener that does not listen on it");
            }
        } else if qu.pend_tail.get() != prev {
            return Err("the list of calls in progress has the wrong tail");
        }
        Ok(())
    }

    /// Whether any thread of this processor can run now or will be woken by a deadline.
    pub fn can_run(&self) -> bool {
        let me = self.me();
        let c = me.cur.get();
        (c != 0 && self.thread(c).state.get() == RUNNABLE) || me.dispatch_pending() || me.timers.get() != 0
    }
}
