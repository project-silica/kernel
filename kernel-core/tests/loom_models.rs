//! The lock protocol of `src/smp.rs` under every interleaving (loom).
//!
//! `src/lock.rs` is compiled here against loom's atomics, so these models
//! run the kernel's own lock, global-acquisition and presence code. What a
//! model adds is the surrounding order of operations, written as the
//! architecture's entry and exit code performs it; `loom::cell::UnsafeCell`
//! stands for the memory the protocol protects and fails the model on any
//! concurrent access.
//!
//! Run by `tools/test.sh --full` (suite kernel.loom), or:
//!     RUSTFLAGS="--cfg loom" cargo test --release -p kernel-core --test loom_models
#![cfg(loom)]

/// Defines a constructor for `lock.rs`: a plain function here.
macro_rules! ctor {
    ($(#[$m:meta])* $v:vis fn $name:ident() -> $t:ty $body:block) => {
        $(#[$m])* $v fn $name() -> $t $body
    };
}

mod sync {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
    pub(crate) use loom::thread::yield_now as spin;
}
#[allow(dead_code)]
#[path = "../src/lock.rs"]
mod lock;

use lock::{Leave, Lock, Presence, Shoot, Word, go_global, go_local, go_pair, outwait};
use loom::cell::UnsafeCell;
use loom::sync::atomic::{AtomicBool, Ordering, fence};
use loom::sync::{Arc, Notify};
use loom::thread;

struct Machine {
    locks: [Lock; 2],
    /// Each processor's own scheduling state.
    cpu: [UnsafeCell<u32>; 2],
    /// State only a holder of every lock may touch (capability slots).
    shared: UnsafeCell<u32>,
}

fn machine() -> Arc<Machine> {
    Arc::new(Machine { locks: [Lock::new(), Lock::new()], cpu: [UnsafeCell::new(0), UnsafeCell::new(0)], shared: UnsafeCell::new(0) })
}

impl Machine {
    /// A kernel entry that stays local: only this processor's state.
    fn local(&self, me: usize) {
        self.locks[me].lock();
        self.cpu[me].with_mut(|p| unsafe { *p += 1 });
        self.locks[me].unlock();
    }
    /// A kernel entry that goes global: everybody's state.
    fn global(&self, me: usize) {
        self.locks[me].lock();
        go_global(&self.locks[me], self.locks.iter(), Lock::lock);
        self.shared.with_mut(|p| unsafe { *p += 1 });
        for c in &self.cpu {
            c.with_mut(|p| unsafe { *p += 10 });
        }
        go_local(me, self.locks.iter());
        self.cpu[me].with_mut(|p| unsafe { *p += 1 });
        self.locks[me].unlock();
    }
}

#[test]
fn a_local_entry_and_a_global_entry_never_touch_the_same_state_at_once() {
    loom::model(|| {
        let m = machine();
        let a = {
            let m = m.clone();
            thread::spawn(move || {
                m.local(0);
                m.local(0);
            })
        };
        m.global(1);
        a.join().unwrap();
        assert_eq!(m.cpu[0].with(|p| unsafe { *p }), 12);
        assert_eq!(m.cpu[1].with(|p| unsafe { *p }), 11);
    });
}

#[test]
fn two_global_entries_exclude_each_other_and_do_not_deadlock() {
    loom::model(|| {
        let m = machine();
        let a = {
            let m = m.clone();
            thread::spawn(move || m.global(0))
        };
        m.global(1);
        a.join().unwrap();
        assert_eq!(m.shared.with(|p| unsafe { *p }), 2);
        assert_eq!(m.cpu[0].with(|p| unsafe { *p }), 21);
    });
}

/// Three processors. A kernel entry of processor `me` that takes processor
/// `other`'s lock as well (a message between the two) changes the state of
/// both and of nobody else.
struct Three {
    locks: [Lock; 3],
    cpu: [UnsafeCell<u32>; 3],
}

impl Three {
    fn new() -> Arc<Three> {
        Arc::new(Three {
            locks: [Lock::new(), Lock::new(), Lock::new()],
            cpu: [UnsafeCell::new(0), UnsafeCell::new(0), UnsafeCell::new(0)],
        })
    }
    fn pair(&self, me: usize, other: usize) {
        self.locks[me].lock();
        go_pair(&self.locks[me], &self.locks[other], other < me, Lock::lock);
        for c in [me, other] {
            self.cpu[c].with_mut(|p| unsafe { *p += 1 });
        }
        self.locks[other].unlock();
        self.locks[me].unlock();
    }
    fn global(&self, me: usize) {
        self.locks[me].lock();
        go_global(&self.locks[me], self.locks.iter(), Lock::lock);
        for c in &self.cpu {
            c.with_mut(|p| unsafe { *p += 10 });
        }
        go_local(me, self.locks.iter());
        self.locks[me].unlock();
    }
}

#[test]
fn two_processors_taking_each_others_locks_do_not_deadlock_or_overlap() {
    loom::model(|| {
        let m = Three::new();
        let a = {
            let m = m.clone();
            thread::spawn(move || m.pair(0, 1))
        };
        m.pair(1, 0);
        a.join().unwrap();
        assert_eq!((m.cpu[0].with(|p| unsafe { *p }), m.cpu[1].with(|p| unsafe { *p })), (2, 2));
    });
}

#[test]
fn a_pair_entry_and_a_global_entry_exclude_each_other() {
    loom::model(|| {
        let m = Three::new();
        let a = {
            let m = m.clone();
            thread::spawn(move || m.pair(2, 1))
        };
        m.global(0);
        a.join().unwrap();
        assert_eq!((m.cpu[0].with(|p| unsafe { *p }), m.cpu[1].with(|p| unsafe { *p }), m.cpu[2].with(|p| unsafe { *p })), (10, 11, 11));
    });
}

/// A queue is protected by the lock of the processor that owns it, and its
/// owner changes only while the old owner's lock is held. Processor 0,
/// holding both locks, takes the queue over from processor 1; processor 1,
/// holding its own lock, uses the queue only if it still owns it. Neither
/// ever uses it while the other does.
#[test]
fn a_queue_changing_owner_is_never_used_under_the_old_owners_lock_alone() {
    loom::model(|| {
        struct S {
            locks: [Lock; 2],
            /// The owning processor plus one, as in a queue's `owner` word.
            owner: loom::sync::atomic::AtomicU64,
            queue: UnsafeCell<u32>,
        }
        let s = Arc::new(S { locks: [Lock::new(), Lock::new()], owner: loom::sync::atomic::AtomicU64::new(2), queue: UnsafeCell::new(0) });
        let old_owner = {
            let s = s.clone();
            thread::spawn(move || {
                for _ in 0..2 {
                    s.locks[1].lock();
                    if s.owner.load(Ordering::Relaxed) == 2 {
                        s.queue.with_mut(|p| unsafe { *p += 1 });
                    }
                    s.locks[1].unlock();
                }
            })
        };
        // Processor 0: a receive on a queue processor 1 owns.
        s.locks[0].lock();
        if s.owner.load(Ordering::Relaxed) == 2 {
            go_pair(&s.locks[0], &s.locks[1], false, Lock::lock);
            // Looked at again with both locks held.
            if s.owner.load(Ordering::Relaxed) == 2 {
                s.queue.with_mut(|p| unsafe { *p += 10 });
                s.owner.store(1, Ordering::Relaxed);
            }
            s.locks[1].unlock();
        }
        // From here on the queue is processor 0's alone.
        if s.owner.load(Ordering::Relaxed) == 1 {
            s.queue.with_mut(|p| unsafe { *p += 10 });
        }
        s.locks[0].unlock();
        old_owner.join().unwrap();
        assert!(s.queue.with(|p| unsafe { *p }) >= 20);
    });
}

/// Processor 0 runs a thread; processor 1, holding processor 0's lock,
/// stops that thread and changes its saved registers (ThreadStart, or
/// destroying it and reusing its memory). The registers are written by
/// processor 0's entry code without any lock, so processor 1 may touch them
/// only once processor 0 is known to be past that point: it interrupts it
/// and waits until its presence is no longer "user".
#[test]
fn another_processors_thread_is_changed_only_after_that_processor_left_user_mode() {
    loom::model(|| {
        struct S {
            lock: Lock,
            presence: Presence,
            regs: UnsafeCell<u32>,
            stopped: AtomicBool,
        }
        let s = Arc::new(S { lock: Lock::new(), presence: Presence::new(), regs: UnsafeCell::new(0), stopped: AtomicBool::new(false) });

        // Processor 0: the first exit to user mode, then kernel entries (a
        // system call, then the interrupt that the kick guarantees).
        let owner = {
            let s = s.clone();
            thread::spawn(move || {
                // The scheduler, on every exit, runs a thread only if it has
                // not been stopped.
                s.lock.lock();
                let mut in_user = !s.stopped.load(Ordering::SeqCst);
                if in_user {
                    s.regs.with(|r| unsafe { *r });
                    s.presence.leave_to_user();
                }
                s.lock.unlock();
                for _ in 0..2 {
                    if !in_user {
                        break;
                    }
                    // Entry stub: save the registers, then announce, then lock.
                    s.regs.with_mut(|r| unsafe { *r += 1 });
                    s.presence.enter_kernel();
                    s.lock.lock();
                    if s.stopped.load(Ordering::SeqCst) {
                        // The thread was stopped while this processor waited:
                        // its syscall is dropped and it does not return to it.
                        in_user = false;
                    } else {
                        // Exit: restore the registers, announce, unlock.
                        s.regs.with(|r| unsafe { *r });
                        s.presence.leave_to_user();
                    }
                    s.lock.unlock();
                }
                // However it got here, an interrupt eventually brings a
                // processor in user mode into the kernel.
                if in_user {
                    s.regs.with_mut(|r| unsafe { *r += 1 });
                    s.presence.enter_kernel();
                }
            })
        };

        // Processor 1, holding processor 0's lock as part of holding all.
        s.lock.lock();
        while s.presence.is_user() {
            thread::yield_now(); // the kick has been sent; wait for it to land
        }
        s.stopped.store(true, Ordering::SeqCst);
        s.regs.with_mut(|r| unsafe { *r = 1000 });
        s.lock.unlock();

        owner.join().unwrap();
        // Nothing processor 0 did after being stopped overwrote the new registers.
        assert_eq!(s.regs.with(|r| unsafe { *r }), 1000);
    });
}

/// The system-call entry first tries its own lock, before saving anything:
/// when that works, nobody can look at the registers while they are saved,
/// so they may be saved before "kernel" is announced; when another processor
/// holds the lock, the entry falls back to saving, announcing, then waiting.
/// Either way processor 1, holding the lock and waiting for processor 0 to
/// leave user mode, never meets a half-saved frame.
#[test]
fn a_system_call_that_takes_its_lock_first_is_never_seen_half_saved() {
    loom::model(|| {
        struct S {
            lock: Lock,
            presence: Presence,
            regs: UnsafeCell<u32>,
            stopped: AtomicBool,
        }
        let s = Arc::new(S { lock: Lock::new(), presence: Presence::new(), regs: UnsafeCell::new(0), stopped: AtomicBool::new(false) });

        let owner = {
            let s = s.clone();
            thread::spawn(move || {
                s.lock.lock();
                let mut in_user = !s.stopped.load(Ordering::SeqCst);
                if in_user {
                    s.regs.with(|r| unsafe { *r });
                    s.presence.leave_to_user();
                }
                s.lock.unlock();
                for _ in 0..2 {
                    if !in_user {
                        break;
                    }
                    if s.lock.try_lock() {
                        // Entry stub, lock first: save, then announce.
                        s.regs.with_mut(|r| unsafe { *r += 1 });
                        s.presence.enter_kernel();
                    } else {
                        s.regs.with_mut(|r| unsafe { *r += 1 });
                        s.presence.enter_kernel();
                        s.lock.lock();
                    }
                    if s.stopped.load(Ordering::SeqCst) {
                        in_user = false;
                    } else {
                        s.regs.with(|r| unsafe { *r });
                        s.presence.leave_to_user();
                    }
                    s.lock.unlock();
                }
                if in_user {
                    s.regs.with_mut(|r| unsafe { *r += 1 });
                    s.presence.enter_kernel();
                }
            })
        };

        s.lock.lock();
        while s.presence.is_user() {
            thread::yield_now();
        }
        s.stopped.store(true, Ordering::SeqCst);
        s.regs.with_mut(|r| unsafe { *r = 1000 });
        s.lock.unlock();

        owner.join().unwrap();
        assert_eq!(s.regs.with(|r| unsafe { *r }), 1000);
    });
}

/// A processor about to idle announces it before letting go of its lock, so
/// a processor that queues work for it and finds it "idle" interrupts it,
/// and one that finds it "in the kernel" knows it will see the work.
#[test]
fn work_queued_for_an_idling_processor_is_never_missed() {
    loom::model(|| {
        struct S {
            lock: Lock,
            presence: Presence,
            queue: UnsafeCell<u32>,
            /// The interrupt line: a notification stays pending until taken,
            /// as an interrupt does until the processor enables interrupts.
            interrupt: loom::sync::Notify,
        }
        let s =
            Arc::new(S { lock: Lock::new(), presence: Presence::new(), queue: UnsafeCell::new(0), interrupt: loom::sync::Notify::new() });
        let idler = {
            let s = s.clone();
            thread::spawn(move || {
                // In the scheduler, holding the lock: nothing to run.
                s.lock.lock();
                let mut ran = 0;
                loop {
                    ran += s.queue.with_mut(|q| unsafe { core::mem::take(&mut *q) });
                    if ran > 0 {
                        break;
                    }
                    s.presence.idle();
                    s.lock.unlock();
                    // Halt until an interrupt (one already pending ends it at once).
                    s.interrupt.wait();
                    s.presence.enter_kernel();
                    s.lock.lock();
                }
                s.lock.unlock();
                ran
            })
        };
        // Another processor makes a thread of the idler runnable.
        s.lock.lock();
        s.queue.with_mut(|q| unsafe { *q += 1 });
        if !s.presence.in_kernel() {
            s.interrupt.notify();
        }
        s.lock.unlock();
        assert_eq!(idler.join().unwrap(), 1);
    });
}

/// The same with a processor that watches before it halts: whoever queues
/// work for it pokes its presence word, and interrupts it only when the
/// poke comes too late. The watch opens a window for interrupts on every
/// turn, and an interrupt taken there is gone: it does not end a later
/// halt. So the processor must never be seen as "idle, interrupt me"
/// before it has stopped watching; it says "watching" while it still holds
/// its lock. The watcher halts only if it stopped watching before any poke,
/// and then the interrupt is still to come: the work is never missed.
#[test]
fn work_queued_for_a_watching_processor_is_never_missed() {
    loom::model(|| {
        struct S {
            lock: Lock,
            presence: Presence,
            queue: UnsafeCell<u32>,
            /// An interrupt has been sent and not yet taken.
            pending: AtomicBool,
            interrupt: loom::sync::Notify,
        }
        let s = Arc::new(S {
            lock: Lock::new(),
            presence: Presence::new(),
            queue: UnsafeCell::new(0),
            pending: AtomicBool::new(false),
            interrupt: loom::sync::Notify::new(),
        });
        let idler = {
            let s = s.clone();
            thread::spawn(move || {
                s.lock.lock();
                let mut ran = 0;
                loop {
                    ran += s.queue.with_mut(|q| unsafe { core::mem::take(&mut *q) });
                    if ran > 0 {
                        break;
                    }
                    s.presence.watch();
                    s.lock.unlock();
                    // One turn of the watch (a real one takes many; the
                    // model needs only the ways it can end): the window, in
                    // which a pending interrupt is taken and forgotten,
                    // then a look at the word.
                    s.pending.swap(false, Ordering::AcqRel);
                    if s.presence.watching() {
                        thread::yield_now();
                    }
                    if s.presence.stop_watching() {
                        // Halt until an interrupt (any interrupt: a halt
                        // may end for one that has nothing to do with
                        // this work, and the processor then watches again).
                        while !s.pending.swap(false, Ordering::AcqRel) {
                            s.interrupt.wait();
                        }
                    }
                    s.presence.enter_kernel();
                    s.lock.lock();
                }
                s.lock.unlock();
                ran
            })
        };
        s.lock.lock();
        s.queue.with_mut(|q| unsafe { *q += 1 });
        if !s.presence.in_kernel() && !s.presence.poke() {
            // (A swap, not a store: the model checker orders a plain store
            // against the idler's swaps more loosely than any machine does.)
            s.pending.swap(true, Ordering::AcqRel);
            s.interrupt.notify();
        }
        s.lock.unlock();
        // A wake that was lost would leave the idler halted for ever: the
        // model would report a deadlock.
        assert_eq!(idler.join().unwrap(), 1);
    });
}

/// Processor 0 has address-space root R loaded and runs through it (where
/// a root maps the kernel, in user mode and in the kernel alike: each walk
/// of its tables reads R's memory). Processor 1, a global entry holding
/// processor 0's lock, destroys R and reuses its memory. It asks processor
/// 0 to leave R, kicks it, and waits for the answer, which processor 0 gives
/// while it waits for that lock: the memory is written only after the last
/// walk, whichever of the two takes the lock first, and neither waits for
/// the other for ever.
#[test]
fn a_root_is_reused_only_after_the_processor_on_it_has_left_it() {
    loom::model(|| {
        struct S {
            lock: Lock,
            leave: Leave,
            /// R's memory: read by every walk, written by its reuse.
            root: UnsafeCell<u32>,
            kicked: AtomicBool,
        }
        let s = Arc::new(S { lock: Lock::new(), leave: Leave::new(), root: UnsafeCell::new(0), kicked: AtomicBool::new(false) });
        let on_root = {
            let s = s.clone();
            thread::spawn(move || {
                let mut on = true;
                let walk = |on: bool| {
                    if on {
                        s.root.with(|p| unsafe { *p });
                    }
                };
                // As `Kernel::enter`: wait for the lock, answering meanwhile.
                let answer = |on: &mut bool| {
                    if s.leave.asked() != 0 {
                        *on = false; // the kernel's root loaded
                        s.leave.answer();
                    }
                    walk(*on);
                };
                s.lock.lock_while(|_| answer(&mut on));
                walk(on);
                s.lock.unlock();
                walk(on); // back in user mode
                if on {
                    // Not asked yet: the kick brings it into the kernel.
                    while !s.kicked.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    s.lock.lock_while(|_| answer(&mut on));
                    assert!(!on, "the request is answered before the lock is had");
                    s.lock.unlock();
                }
            })
        };
        // Processor 1: the global entry.
        s.lock.lock();
        s.leave.ask(1);
        s.kicked.store(true, Ordering::Release);
        while !s.leave.answered() {
            thread::yield_now();
        }
        s.root.with_mut(|p| unsafe { *p = 1 }); // the memory reused
        s.lock.unlock();
        on_root.join().unwrap();
    });
}

/// Memory is zeroed holding one lock only (`Kernel::clear_ahead`): two
/// processors asking for objects of one Untyped never zero the same piece at
/// once, nor one that the other, holding every lock, has made an object of;
/// and the object is zero, whoever zeroed it.
#[test]
fn memory_is_zeroed_by_one_processor_at_a_time_and_never_once_it_is_an_object() {
    const PIECES: u64 = 2;
    const ZEROING: u64 = 1;
    struct S {
        locks: [Lock; 2],
        /// How far it is zero, times two (`aux`; bit 0: being zeroed).
        aux: Word,
        memory: [UnsafeCell<u32>; PIECES as usize],
        /// Changed holding every lock only.
        made: UnsafeCell<bool>,
    }
    let request = |s: &S, me: usize| {
        loop {
            s.locks[me].lock();
            let made = s.made.with(|p| unsafe { *p });
            let aux = s.aux.get();
            if !made && aux != PIECES * 2 {
                // One piece, then the call is made again.
                if aux & ZEROING == 0 && s.aux.swap_if(aux, aux | ZEROING) {
                    s.memory[aux as usize / 2].with_mut(|p| unsafe { *p = 0 });
                    s.aux.publish(aux + 2);
                }
                s.locks[me].unlock();
                thread::yield_now();
                continue;
            }
            go_global(&s.locks[me], s.locks.iter(), Lock::lock);
            s.made.with_mut(|made| unsafe {
                if !*made {
                    assert_eq!(s.aux.get(), PIECES * 2);
                    for m in &s.memory {
                        m.with_mut(|p| assert_eq!(core::mem::replace(&mut *p, 7), 0, "an object of memory not zeroed"));
                    }
                    *made = true;
                }
            });
            go_local(me, s.locks.iter());
            s.locks[me].unlock();
            return;
        }
    };
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(move || {
        let s = Arc::new(S {
            locks: [Lock::new(), Lock::new()],
            aux: Word::new(),
            memory: [UnsafeCell::new(5), UnsafeCell::new(5)],
            made: UnsafeCell::new(false),
        });
        let other = {
            let s = s.clone();
            thread::spawn(move || request(&s, 0))
        };
        request(&s, 1);
        other.join().unwrap();
        assert!(s.made.with(|p| unsafe { *p }));
    });
}

/// Wave 1: `Slot::set` under `cdt_lock` publishes `obj`/`badge` before `meta`
/// with Release, so a concurrent lock-free reader (`Slot::cap` with Acquire)
/// either sees an empty slot or the complete capability — never a torn half.
#[test]
fn cdt_lock_publishes_slot_cleanly_to_concurrent_reader() {
    struct S {
        cpu_locks: [Lock; 2],
        cdt_lock: Lock,
        obj: Word,
        badge: Word,
        meta: Word,
    }
    loom::model(|| {
        let s = Arc::new(S {
            cpu_locks: [Lock::new(), Lock::new()],
            cdt_lock: Lock::new(),
            obj: Word::new(),
            badge: Word::new(),
            meta: Word::new(),
        });
        let writer = {
            let s = s.clone();
            thread::spawn(move || {
                s.cpu_locks[0].lock();
                s.cdt_lock.lock();
                s.obj.set(0x1234_0000);
                s.badge.set(0xBEEF);
                s.meta.publish(5); // Frame type tag
                s.cdt_lock.unlock();
                s.cpu_locks[0].unlock();
            })
        };
        s.cpu_locks[1].lock();
        if s.meta.load_acquire() != 0 {
            assert_eq!(s.obj.get(), 0x1234_0000);
            assert_eq!(s.badge.get(), 0xBEEF);
        }
        s.cpu_locks[1].unlock();
        writer.join().unwrap();
    });
}

/// What tells a processor that all others have left the kernel since it let
/// go of something (`Kernel::stamp`, `Kernel::is_settled`,
/// `Kernel::outwait`, `Kernel::go_global`).
struct Settling<const N: usize> {
    locks: [Lock; N],
    cdt_lock: Lock,
    begun: Word,
    settled: Word,
}

impl<const N: usize> Settling<N> {
    fn new() -> Settling<N> {
        Settling { locks: std::array::from_fn(|_| Lock::new()), cdt_lock: Lock::new(), begun: Word::new(), settled: Word::new() }
    }
    /// The stamp of what `me` lets go of now, holding the tree's lock.
    fn stamp(&self) -> u64 {
        self.begun.get() + 1
    }
    fn is_settled(&self, stamp: u64) -> bool {
        stamp <= self.settled.get()
    }
    fn with_tree<R>(&self, f: impl FnOnce() -> R) -> R {
        self.cdt_lock.lock();
        let r = f();
        self.cdt_lock.unlock();
        r
    }
    /// Holding `me`'s lock, which is let go of meanwhile.
    fn outwait(&self, me: usize) {
        let pass = self.with_tree(|| {
            self.begun.set(self.begun.get() + 1);
            self.begun.get()
        });
        outwait(&self.locks[me], self.locks.iter().enumerate().filter(|(i, _)| *i != me).map(|(_, l)| l), Lock::lock);
        self.with_tree(|| self.settled.set(self.settled.get().max(pass)));
    }
    fn global(&self, me: usize) {
        go_global(&self.locks[me], self.locks.iter(), Lock::lock);
        self.begun.set(self.begun.get() + 1);
        self.settled.set(self.begun.get());
        go_local(me, self.locks.iter());
    }
}

/// `Kernel::empty` empties a slot, and `Kernel::may_fill` decides whether it
/// is filled again, while another processor reads it holding its own lock
/// alone: the reader finds the old capability, the new one or none, and
/// never the type of one with the object of the other. The slot is filled
/// once every processor has left the kernel, whichever of them saw to it.
#[test]
fn a_slot_emptied_and_filled_again_is_never_read_half_and_half() {
    struct S {
        k: Settling<2>,
        obj: Word,
        meta: Word,
    }
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(|| {
        let s = Arc::new(S { k: Settling::new(), obj: Word::new(), meta: Word::new() });
        s.obj.set(1);
        s.meta.publish(1);
        let other = {
            let s = s.clone();
            thread::spawn(move || {
                s.k.locks[0].lock();
                s.k.with_tree(|| s.meta.publish(s.k.stamp() << 8));
                s.k.locks[0].unlock();

                s.k.locks[0].lock();
                let fill = || {
                    s.k.with_tree(|| {
                        let settled = s.k.is_settled(s.meta.get() >> 8);
                        if settled {
                            s.obj.set(2);
                            s.meta.publish(2);
                        }
                        settled
                    })
                };
                if !fill() {
                    s.k.outwait(0);
                    assert!(fill(), "waiting once is enough");
                }
                s.k.locks[0].unlock();
            })
        };
        s.k.locks[1].lock();
        let ty = s.meta.load_acquire() & 0xFF;
        if ty != 0 {
            assert_eq!(s.obj.get(), ty, "the type of one capability with the object of another");
        }
        s.k.locks[1].unlock();
        s.k.locks[1].lock();
        s.k.global(1);
        s.k.locks[1].unlock();
        other.join().unwrap();
    });
}

/// The last capability to a piece of memory is deleted under the tree's lock
/// alone (`Kernel::delete_beside`) while another processor may just have
/// looked it up and be using the memory: the memory is used again only once
/// that one has left the kernel. Both do as much at once, each with a
/// capability of its own, and neither waits for the other for ever.
#[test]
fn memory_let_go_of_is_reused_only_after_whoever_found_it_has_left() {
    struct S {
        k: Settling<2>,
        metas: [Word; 2],
        memory: [UnsafeCell<u32>; 2],
    }
    let one = |s: &S, me: usize| {
        // Uses the other's memory, if there is a capability to it.
        s.k.locks[me].lock();
        if s.metas[1 - me].load_acquire() & 0xFF != 0 {
            s.memory[1 - me].with(|p| assert_eq!(unsafe { *p }, 1, "memory used for something else"));
        }
        s.k.locks[me].unlock();
        // Deletes the capability to its own, and makes something of it.
        s.k.locks[me].lock();
        let stamp = s.k.with_tree(|| {
            s.metas[me].publish(s.k.stamp() << 8);
            s.k.stamp()
        });
        if !s.k.with_tree(|| s.k.is_settled(stamp)) {
            s.k.outwait(me);
            assert!(s.k.with_tree(|| s.k.is_settled(stamp)));
        }
        s.memory[me].with_mut(|p| unsafe { *p = 2 });
        s.k.locks[me].unlock();
    };
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(move || {
        let s = Arc::new(S { k: Settling::new(), metas: [Word::new(), Word::new()], memory: [UnsafeCell::new(1), UnsafeCell::new(1)] });
        s.metas.iter().for_each(|m| m.publish(1));
        let other = {
            let s = s.clone();
            thread::spawn(move || one(&s, 0))
        };
        one(&s, 1);
        other.join().unwrap();
    });
}

/// One processor waits for the others while a second deletes a capability
/// that a third has found after the first had looked at it: the wait began
/// before the deletion, so it does not count for it.
#[test]
fn a_wait_under_way_does_not_settle_what_is_let_go_of_meanwhile() {
    struct S {
        k: Settling<3>,
        meta: Word,
        memory: UnsafeCell<u32>,
    }
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(2);
    b.check(|| {
        let s = Arc::new(S { k: Settling::new(), meta: Word::new(), memory: UnsafeCell::new(1) });
        s.meta.publish(1);
        let waiter = {
            let s = s.clone();
            thread::spawn(move || {
                s.k.locks[0].lock();
                s.k.outwait(0);
                s.k.locks[0].unlock();
            })
        };
        let reader = {
            let s = s.clone();
            thread::spawn(move || {
                s.k.locks[1].lock();
                if s.meta.load_acquire() & 0xFF != 0 {
                    s.memory.with(|p| assert_eq!(unsafe { *p }, 1, "memory used for something else"));
                }
                s.k.locks[1].unlock();
            })
        };
        s.k.locks[2].lock();
        let stamp = s.k.with_tree(|| {
            s.meta.publish(s.k.stamp() << 8);
            s.k.stamp()
        });
        s.k.locks[2].unlock();
        thread::yield_now();
        s.k.locks[2].lock();
        if s.k.with_tree(|| s.k.is_settled(stamp)) {
            s.memory.with_mut(|p| unsafe { *p = 2 });
        }
        s.k.locks[2].unlock();
        waiter.join().unwrap();
        reader.join().unwrap();
    });
}

/// A mapped frame's capability is moved to another slot (`Kernel::move_cap`)
/// while another processor unmaps it through the old one
/// (`Kernel::unmap_frame`): the address space's list names the slot that
/// holds the mapped capability, or nothing when nothing is mapped.
#[test]
fn a_mapped_frame_is_moved_or_unmapped_and_its_list_agrees() {
    const MAPPED: u64 = 1;
    const BUSY: u64 = 1 << 3;
    struct S {
        cpu_locks: [Lock; 2],
        cdt_lock: Lock,
        as_lock: Lock,
        /// Slots 0 and 1: whether they hold it, and how it is mapped.
        meta: [Word; 2],
        badge: [Word; 2],
        /// The list's only frame: its slot plus one (0: none).
        head: Word,
        /// The page table's entry.
        entry: Word,
    }
    loom::model(|| {
        let s = Arc::new(S {
            cpu_locks: [Lock::new(), Lock::new()],
            cdt_lock: Lock::new(),
            as_lock: Lock::new(),
            meta: [Word::new(), Word::new()],
            badge: [Word::new(), Word::new()],
            head: Word::new(),
            entry: Word::new(),
        });
        s.meta[0].publish(1);
        s.badge[0].publish(MAPPED);
        s.head.set(1);
        s.entry.set(1);
        let mover = {
            let s = s.clone();
            thread::spawn(move || {
                s.cpu_locks[0].lock();
                s.cdt_lock.lock();
                let mapped = s.badge[0].load_acquire() & MAPPED != 0;
                if mapped {
                    s.as_lock.lock();
                }
                let b = s.badge[0].load_acquire();
                let claimed = b & BUSY == 0 && (b & MAPPED != 0) == mapped && s.badge[0].swap_if(b, b | BUSY);
                if claimed {
                    s.badge[1].set(b);
                    s.meta[1].publish(1);
                    if mapped {
                        s.head.set(2);
                    }
                    s.badge[0].publish(BUSY);
                    s.meta[0].publish(0);
                }
                if mapped {
                    s.as_lock.unlock();
                }
                s.cdt_lock.unlock();
                s.cpu_locks[0].unlock();
                claimed
            })
        };
        s.cpu_locks[1].lock();
        let mut unmapped = false;
        if s.meta[0].load_acquire() != 0 && s.badge[0].load_acquire() & MAPPED != 0 {
            s.as_lock.lock();
            // Moved meanwhile: the call is made again.
            if s.badge[0].load_acquire() & MAPPED != 0 {
                s.entry.set(0);
                s.head.set(0);
                s.badge[0].set(0);
                unmapped = true;
            }
            s.as_lock.unlock();
        }
        s.cpu_locks[1].unlock();
        let moved = mover.join().unwrap();
        let at = moved as usize;
        assert_eq!((s.meta[0].get(), s.meta[1].get()), (!moved as u64, moved as u64), "the capability is in one slot");
        assert_eq!(s.badge[at].get(), if unmapped { 0 } else { MAPPED });
        assert_eq!((s.head.get(), s.entry.get()), if unmapped { (0, 0) } else { (at as u64 + 1, 1) });
    });
}

/// Wave 1: Two processors concurrently mapping the same `Frame` slot into two
/// distinct `AddressSpace`s under per-`AddressSpace` locks (`AsHeader::lock`)
/// + atomic `MAPPING_BUSY` claim on `Slot::badge`: exactly one succeeds and
/// publishes `(aspace, vaddr | MAPPED)`, and the other fails with `Mapped`.
#[test]
fn per_aspace_lock_and_frame_claim_prevent_double_map() {
    const MAPPED: u64 = 1;
    struct S {
        cpu_locks: [Lock; 2],
        as_locks: [Lock; 2],
        badge: Word,
        aux: Word,
    }
    fn try_map(s: &S, cpu: usize, as_id: u64) -> bool {
        const MAPPED: u64 = 1;
        const BUSY: u64 = 1 << 3;
        s.cpu_locks[cpu].lock();
        s.as_locks[cpu].lock();
        let cur = s.badge.load_acquire();
        let ok = if cur & (MAPPED | BUSY) == 0 && s.badge.swap_if(cur, cur | BUSY) {
            s.aux.set(as_id);
            s.badge.publish((as_id << 12) | MAPPED);
            true
        } else {
            false
        };
        s.as_locks[cpu].unlock();
        s.cpu_locks[cpu].unlock();
        ok
    }
    loom::model(|| {
        let s = Arc::new(S {
            cpu_locks: [Lock::new(), Lock::new()],
            as_locks: [Lock::new(), Lock::new()],
            badge: Word::new(),
            aux: Word::new(),
        });
        let t0 = {
            let s = s.clone();
            thread::spawn(move || try_map(&s, 0, 1))
        };
        let r1 = try_map(&s, 1, 2);
        let r0 = t0.join().unwrap();
        assert_ne!(r0, r1, "exactly one CPU must win mapping the same Frame slot");
        let winner = if r0 { 1 } else { 2 };
        assert_eq!(s.badge.load_acquire(), (winner << 12) | MAPPED);
        assert_eq!(s.aux.get(), winner);
    });
}

/// Wave 1 TOCTOU regression: processor 0 concurrently populates an empty slot
/// via `CapCopy` (holding only `cpu[0].lock` + `cdt_lock`) with an endpoint
/// owned by processor 1, while processor 2 executes `Call` through that slot.
/// Even if `is_local` on processor 2 observed the slot empty (`None`), the
/// re-check in `dispatch` observes `!queue_is_local` and returns `Preempted`
/// instead of mutating processor 1's queue without `cpu[1].lock`.
#[test]
fn concurrent_capcopy_cannot_cause_unlocked_remote_queue_access() {
    struct S {
        cpu_locks: [Lock; 3],
        cdt_lock: Lock,
        slot_meta: Word,
        slot_owner: Word,
        ep1_queue: UnsafeCell<u64>,
    }
    loom::model(|| {
        let s = Arc::new(S {
            cpu_locks: [Lock::new(), Lock::new(), Lock::new()],
            cdt_lock: Lock::new(),
            slot_meta: Word::new(),
            slot_owner: Word::new(),
            ep1_queue: UnsafeCell::new(0),
        });
        // CPU 0: CapCopy populates the slot with CPU 1's endpoint.
        let copier = {
            let s = s.clone();
            thread::spawn(move || {
                s.cpu_locks[0].lock();
                s.cdt_lock.lock();
                s.slot_owner.set(1);
                s.slot_meta.publish(1);
                s.cdt_lock.unlock();
                s.cpu_locks[0].unlock();
            })
        };
        // CPU 1: server mutates its own endpoint queue under `cpu_locks[1]`.
        let server = {
            let s = s.clone();
            thread::spawn(move || {
                s.cpu_locks[1].lock();
                s.ep1_queue.with_mut(|q| unsafe { *q += 1 });
                s.cpu_locks[1].unlock();
            })
        };
        // CPU 2: Call through the slot — first `is_local`, then `dispatch` re-check.
        s.cpu_locks[2].lock();
        let seen_local = s.slot_meta.load_acquire() == 0;
        let mut held_cpu1 = false;
        if !seen_local {
            go_pair(&s.cpu_locks[2], &s.cpu_locks[1], true, Lock::lock);
            held_cpu1 = true;
        }
        // `dispatch`: reads slot again; only touches `ep1_queue` if `cpu[1]` is held!
        if s.slot_meta.load_acquire() != 0 {
            let owner = s.slot_owner.get();
            if owner == 1 && held_cpu1 {
                s.ep1_queue.with_mut(|q| unsafe { *q += 10 });
            } else {
                // Otherwise returns `Exit::Preempted` without touching `ep1_queue`.
                assert!(!held_cpu1);
            }
        }
        if held_cpu1 {
            s.cpu_locks[1].unlock();
        }
        s.cpu_locks[2].unlock();
        copier.join().unwrap();
        server.join().unwrap();
        let final_q = s.ep1_queue.with(|q| unsafe { *q });
        assert!(final_q == 1 || final_q == 11);
    });
}

/// Wave 2 pair-locked idle-pull work stealing: CPU 0 has one stealable thread
/// queued; CPU 1 (idle) reads the relaxed `stealable` hint and attempts
/// `try_steal` from CPU 0 using `go_pair` while CPU 0 concurrently tries to
/// pick from its own queue. The thread is picked by exactly one CPU (never
/// double-run, never lost) and `stealable` reaches 0.
#[test]
fn idle_work_stealing_under_pair_lock_never_double_runs_or_deadlocks() {
    use loom::sync::atomic::AtomicUsize;
    struct S {
        cpu_locks: [Lock; 2],
        stealable0: AtomicUsize,
        q0_has_thread: UnsafeCell<bool>,
        thread_owner: UnsafeCell<usize>,
        runs: AtomicUsize,
    }
    loom::model(|| {
        let s = Arc::new(S {
            cpu_locks: [Lock::new(), Lock::new()],
            stealable0: AtomicUsize::new(1),
            q0_has_thread: UnsafeCell::new(true),
            thread_owner: UnsafeCell::new(0),
            runs: AtomicUsize::new(0),
        });

        // CPU 0: tries to pick the queued thread locally under `cpu_locks[0]`.
        let cpu0 = {
            let s = s.clone();
            thread::spawn(move || {
                s.cpu_locks[0].lock();
                let taken = s.q0_has_thread.with_mut(|q| unsafe {
                    if *q {
                        *q = false;
                        true
                    } else {
                        false
                    }
                });
                if taken {
                    s.stealable0.fetch_sub(1, Ordering::Relaxed);
                    s.runs.fetch_add(1, Ordering::SeqCst);
                }
                s.cpu_locks[0].unlock();
            })
        };

        // CPU 1 (idle): checks relaxed `stealable0` hint, then acquires pair
        // lock `(0, 1)` via `go_pair(..., other < me = true)` and steals if still queued.
        s.cpu_locks[1].lock();
        if s.stealable0.load(Ordering::Relaxed) != 0 {
            go_pair(&s.cpu_locks[1], &s.cpu_locks[0], true, Lock::lock);
            let stolen = s.q0_has_thread.with_mut(|q| unsafe {
                if *q {
                    *q = false;
                    true
                } else {
                    false
                }
            });
            if stolen {
                s.stealable0.fetch_sub(1, Ordering::Relaxed);
                s.thread_owner.with_mut(|o| unsafe { *o = 1 });
                s.runs.fetch_add(1, Ordering::SeqCst);
            }
            s.cpu_locks[0].unlock();
        }
        s.cpu_locks[1].unlock();

        cpu0.join().unwrap();
        assert_eq!(s.runs.load(Ordering::SeqCst), 1, "thread must run on exactly one CPU");
        assert_eq!(s.stealable0.load(Ordering::SeqCst), 0);
        let owner = s.thread_owner.with(|o| unsafe { *o });
        assert!(owner == 0 || owner == 1);
    });
}

/// A page one processor unmaps while another uses it. The user's side of the
/// mapping is a cached translation (`tlb`), as the hardware keeps it: it is
/// filled from the page table entry, kept, and dropped only when the
/// processor is told to.
struct Unmap {
    entry: Word,
    page: UnsafeCell<u32>,
    shoot: Shoot,
    /// The asked processor's interrupt. It comes once: at the end if nothing
    /// was asked, so that the processor's program ends.
    irq: Notify,
    done: Notify,
    /// Nothing will be asked.
    over: Word,
    /// The root it says it has loaded, and its cached identifier for the
    /// root (0: none, so nothing it cached before is used).
    loaded: Word,
    id: Word,
}

const ROOT: u64 = 0x1000;

impl Unmap {
    fn new(loaded: u64) -> Arc<Unmap> {
        let u = Unmap {
            entry: Word::new(),
            page: UnsafeCell::new(0),
            shoot: Shoot::new(),
            irq: Notify::new(),
            done: Notify::new(),
            over: Word::new(),
            loaded: Word::new(),
            id: Word::new(),
        };
        u.entry.set(1);
        u.loaded.set(loaded);
        u.id.set(1);
        Arc::new(u)
    }
    /// The unmapping processor (`Kernel::shoot_down`), then the page's reuse.
    fn unmap_and_reuse(&self) {
        self.entry.set(0);
        fence(Ordering::SeqCst);
        let mut on = self.loaded.get() == ROOT;
        if !on {
            self.id.set(0);
            fence(Ordering::SeqCst);
            on = self.loaded.get() == ROOT;
        }
        if on {
            assert!(self.shoot.ask(ROOT, 0, 4096, 65536));
            self.irq.notify();
            let ticket = self.shoot.last();
            // Its arrival is told by `done`, so that the wait is one step to
            // the checker; what the asker goes by is still the answer.
            while !self.shoot.answered(ticket) {
                self.done.wait();
            }
        }
        self.page.with_mut(|p| unsafe { *p = 7 });
        if !on {
            self.over.publish(1);
            self.irq.notify();
        }
    }
    /// The interrupt comes: drop what is asked and answer.
    fn interrupt(&self, tlb: &mut bool) {
        loop {
            // (The checker's wait may end for nothing.)
            self.irq.wait();
            if let Some(shot) = self.shoot.take() {
                assert_eq!((shot.root, shot.lo, shot.hi), (ROOT, 0, 4096));
                *tlb = false;
                self.shoot.answer(shot);
                self.done.notify();
                return;
            }
            if self.over.load_acquire() == 1 {
                return;
            }
        }
    }
    /// User code reads the page if a translation lets it.
    fn user(&self, tlb: &mut bool) {
        *tlb |= self.entry.get() == 1;
        if *tlb {
            self.page.with(|p| unsafe { assert_eq!(*p, 0, "a page read after it was reused") });
        }
    }
}

/// Taken from a processor in user mode, the page is reused only after that
/// processor has dropped its translation.
#[test]
fn an_unmapped_page_is_reused_only_after_the_other_processor_forgot_it() {
    loom::model(|| {
        let u = Unmap::new(ROOT);
        let them = u.clone();
        let t = thread::spawn(move || {
            let mut tlb = false;
            them.user(&mut tlb);
            them.user(&mut tlb);
            them.interrupt(&mut tlb);
            // The entry it would fill the translation from again is seen
            // cleared: what the asker wrote came before its request.
            them.user(&mut tlb);
        });
        u.unmap_and_reuse();
        t.join().unwrap();
    });
}

/// The other processor is just loading the root, with translations it cached
/// when it last ran there: it says what it loads before it loads it, and
/// looks again at its identifier afterwards (`Hal::switch_thread`; loading
/// a root orders everything before it, the fence here).
#[test]
fn a_processor_loading_the_root_meanwhile_does_not_keep_the_page() {
    loom::model(|| {
        let u = Unmap::new(0);
        let them = u.clone();
        let t = thread::spawn(move || {
            them.loaded.set(ROOT);
            // The identifier still named: its cached translations are used.
            let mut tlb = them.id.get() != 0;
            fence(Ordering::SeqCst);
            tlb &= them.id.get() != 0;
            them.user(&mut tlb);
            them.interrupt(&mut tlb);
        });
        u.unmap_and_reuse();
        t.join().unwrap();
    });
}

/// Two processors ask each other at once, each with interrupts off until it
/// has its answer: both finish, because each answers while it waits.
#[test]
fn two_processors_asking_each_other_both_get_their_answers() {
    loom::model(|| {
        let s = Arc::new([(Shoot::new(), Notify::new()), (Shoot::new(), Notify::new())]);
        let run = |s: &[(Shoot, Notify); 2], me: usize| {
            let (mine, theirs) = (&s[me], &s[1 - me]);
            assert!(theirs.0.ask(ROOT, 0, 4096, 65536));
            theirs.1.notify();
            let ticket = theirs.0.last();
            let mut served = false;
            while !theirs.0.answered(ticket) {
                if mine.0.pending()
                    && let Some(shot) = mine.0.take()
                {
                    mine.0.answer(shot);
                    served = true;
                }
                thread::yield_now();
            }
            // Out of the kernel, the interrupt is taken.
            while !served {
                mine.1.wait();
                if let Some(shot) = mine.0.take() {
                    mine.0.answer(shot);
                    served = true;
                }
            }
        };
        let other = s.clone();
        let t = thread::spawn(move || run(&other, 1));
        run(&s, 0);
        t.join().unwrap();
    });
}

/// Requests of two askers for one processor are both carried out before
/// either has its answer, with an interrupt for each that finds none waiting.
/// The askers post one after the other here, as the mailbox's own lock makes
/// them; what varies is when the asked processor takes what is there.
#[test]
fn two_requests_to_one_processor_are_both_carried_out() {
    loom::model(|| {
        let s = Arc::new((Shoot::new(), [Word::new(), Word::new()], Notify::new(), Notify::new()));
        let them = s.clone();
        let t = thread::spawn(move || {
            let (shoot, dropped, irq, done) = &*them;
            while dropped.iter().any(|d| d.get() == 0) {
                irq.wait();
                if let Some(shot) = shoot.take() {
                    for i in (0..2).filter(|i| shot.lo <= i * 4096 && (i + 1) * 4096 <= shot.hi) {
                        dropped[i as usize].set(1);
                    }
                    shoot.answer(shot);
                    done.notify();
                }
            }
        });
        let (shoot, dropped, irq, done) = &*s;
        let tickets = [0, 1].map(|i| {
            if shoot.ask(ROOT, i * 4096, (i + 1) * 4096, 65536) {
                irq.notify();
            }
            shoot.last()
        });
        for (i, ticket) in tickets.into_iter().enumerate() {
            while !shoot.answered(ticket) {
                done.wait();
            }
            assert_eq!(dropped[i].get(), 1, "answered before it was dropped");
        }
        t.join().unwrap();
    });
}

/// An idle processor is asked and neither interrupted nor waited for: it
/// says it idles no longer and then looks for requests before it runs the
/// thread it had, so either the asker sees it awake, and has it answer, or
/// it sees the request first. What orders the two is the mailbox's lock,
/// which both take: only peeking (`Shoot::pending`) would not do.
#[test]
fn a_page_unmapped_while_its_processor_idles_is_forgotten_before_it_runs() {
    loom::model(|| {
        let u = Unmap::new(ROOT);
        let idle = Arc::new(Word::new());
        idle.set(1);
        let (them, awake) = (u.clone(), idle.clone());
        let t = thread::spawn(move || {
            // Cached before it went idle.
            let mut tlb = true;
            awake.set(0);
            if let Some(shot) = them.shoot.take() {
                tlb = false;
                them.shoot.answer(shot);
                them.done.notify();
            }
            them.user(&mut tlb);
            if them.shoot.answered(1) {
                return;
            }
            // Asked since: interrupted, having been seen awake.
            them.interrupt(&mut tlb);
        });
        u.entry.set(0);
        assert!(u.shoot.ask(ROOT, 0, 4096, 65536));
        if idle.load_acquire() == 0 {
            u.irq.notify();
            while !u.shoot.answered(1) {
                u.done.wait();
            }
        }
        u.page.with_mut(|p| unsafe { *p = 7 });
        u.over.publish(1);
        u.irq.notify();
        t.join().unwrap();
    });
}
