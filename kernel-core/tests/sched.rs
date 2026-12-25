mod support;

use kernel_core::hal::Hal;
use silica_abi::root::{SLOT_CAPSPACE, SLOT_SCHED, SLOT_THREAD};
use silica_abi::{Error, ObjectType as T, SCHED_DEADLINE, SCHED_FAIR, Syscall as S};
use std::cell::Cell;
use std::collections::HashMap;
use support::*;

const FREE: u64 = 2000;
const MS: u64 = 1_000_000;

fn machine() -> (Machine, u64) {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    (m, ut)
}

fn sched(m: &Machine, ut: u64, slot: u64, class: u64, a: u64, b: u64) {
    m.ok(S::Retype, [ut, T::SchedContext as u64, 0, SLOT_CAPSPACE, slot, 1]);
    m.ok(S::SchedConfigure, [slot, class, a, b, 0, SLOT_SCHED]);
}

fn next_timer(m: &Machine) -> u64 {
    let t = m.k.hal.timer();
    if m.k.hal.armed[0].get() && t > m.k.hal.now.get() { t } else { u64::MAX }
}

fn run(m: &Machine, until: u64) -> HashMap<u64, u64> {
    let mut ran = HashMap::new();
    let mut steps = 0;
    while m.k.hal.now.get() < until {
        let now = m.k.hal.now.get();
        let next = next_timer(m).min(until);
        assert!(next > now || next == until, "the timer is armed in the past: {next} at {now}");
        *ran.entry(m.k.current()).or_insert(0) += next - now;
        m.k.hal.now.set(next);
        m.tick();
        steps += 1;
        assert!(steps < 100_000, "the scheduler never stops interrupting itself");
    }
    ran
}

fn suspend_root(m: &Machine) {
    let r = m.sys(S::ThreadControl, [SLOT_THREAD, 0, 0, 0, 0, 0]);
    assert!(r.blocked, "the root task suspending itself must stop it");
}

#[test]
fn weights_share_the_processor_in_proportion() {
    let (m, ut) = machine();
    let a = m.spawn(ut, FREE);
    let b = m.spawn(ut, FREE + 1);
    sched(&m, ut, FREE + 2, SCHED_FAIR, 3072, 0);
    m.ok(S::ThreadControl, [FREE + 1, 2, FREE + 2, 0, 0, 0]);
    suspend_root(&m);
    let ms = if cfg!(miri) { 120 } else { 600 };
    let ran = run(&m, ms * MS);
    let (ta, tb) = (ran[&a] as f64, ran[&b] as f64);
    let ratio = tb / ta;
    assert!((2.7..=3.3).contains(&ratio), "weights 1024 and 3072 got {ta} and {tb} ns (ratio {ratio:.2})");
    let r = m.sys_as(a, S::Inspect, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let regs = m.k.regs(a);
    let (class, weight, consumed) = (regs[TestHal::ARG[0]].get(), regs[TestHal::ARG[1]].get(), regs[TestHal::ARG[4]].get());
    assert_eq!((class, weight), (SCHED_FAIR, 3072));
    assert!(consumed.abs_diff(ran[&b]) < 4 * MS, "the context was charged {consumed} ns for {} ns", ran[&b]);
}

#[test]
fn equal_threads_take_turns_promptly() {
    let (m, ut) = machine();
    let a = m.spawn(ut, FREE);
    let b = m.spawn(ut, FREE + 1);
    suspend_root(&m);
    let mut last_run = HashMap::from([(a, 0u64), (b, 0u64)]);
    let mut worst = 0;
    let mut steps = 0;
    let until = if cfg!(miri) { 40 * MS } else { 200 * MS };
    while m.k.hal.now.get() < until {
        let cur = m.k.current();
        let now = m.k.hal.now.get();
        for (&t, &since) in &last_run {
            if t != cur {
                worst = worst.max(now - since);
            }
        }
        let next = next_timer(&m).min(until);
        last_run.insert(cur, next);
        m.k.hal.now.set(next);
        m.tick();
        steps += 1;
        assert!(steps < 100_000);
    }
    assert!(worst <= 7 * MS, "a runnable thread waited {worst} ns for its turn");
}

#[test]
fn yields_rotate_through_every_waiting_thread_in_order() {
    let (m, ut) = machine();
    let threads: Vec<u64> = (0..3).map(|i| m.spawn(ut, FREE + i)).collect();
    let mut order = Vec::new();
    for round in 0..if cfg!(miri) { 2 } else { 8 } {
        for _ in 0..4 {
            let cur = m.k.current();
            order.push(cur);
            m.k.hal.now.set(m.k.hal.now.get() + 10_000 + round * 1000);
            m.sys_as(cur, S::Yield, [0; 6]);
            m.k.check_runqueues().unwrap();
        }
    }
    let first: Vec<u64> = order[..4].to_vec();
    let mut all = first.clone();
    all.sort_unstable();
    let mut want: Vec<u64> = threads.clone();
    want.push(m.root);
    want.sort_unstable();
    assert_eq!(all, want, "every thread runs once in a round: {order:x?}");
    for (i, t) in order.iter().enumerate() {
        assert_eq!(*t, first[i % 4], "round {} breaks the order: {order:x?}", i / 4);
    }
}

#[test]
fn a_deadline_reservation_gets_its_budget_and_no_more() {
    let (m, ut) = machine();
    let hogs = [m.spawn(ut, FREE), m.spawn(ut, FREE + 1), m.spawn(ut, FREE + 2)];
    let dl = m.spawn(ut, FREE + 3);
    sched(&m, ut, FREE + 4, SCHED_DEADLINE, 2 * MS, 10 * MS);
    m.ok(S::ThreadControl, [FREE + 3, 2, FREE + 4, 0, 0, 0]);
    assert_eq!(m.k.current(), dl);
    let r = m.sys_as(dl, S::ThreadControl, [SLOT_THREAD, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let ms = if cfg!(miri) { 100 } else { 1000 };
    let ran = run(&m, ms * MS);
    let share = ran[&dl] as f64 / (ms * MS) as f64;
    assert!((0.19..=0.21).contains(&share), "a 2 ms in 10 ms reservation ran {:.1}% of the time", share * 100.0);
    for h in hogs {
        let s = ran[&h] as f64 / (ms * MS) as f64;
        assert!((0.24..=0.29).contains(&s), "a fair hog ran {:.1}% beside the reservation", s * 100.0);
    }
}

#[test]
fn admission_control_refuses_to_promise_more_than_the_processor_has() {
    let (m, ut) = machine();
    sched(&m, ut, FREE, SCHED_DEADLINE, 5 * MS, 10 * MS);
    m.ok(S::Retype, [ut, T::SchedContext as u64, 0, SLOT_CAPSPACE, FREE + 1, 1]);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 5 * MS, 10 * MS, 0, SLOT_SCHED]), Error::Overload, "100% promised");
    m.ok(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 4 * MS, 10 * MS, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 3 * MS, 10 * MS, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, 1024, 0, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 8 * MS, 10 * MS, 0, SLOT_SCHED]);
    m.ok(S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]);
    sched(&m, ut, FREE + 2, SCHED_DEADLINE, 9 * MS, 10 * MS);
    m.ok(S::Retype, [ut, T::SchedContext as u64, 0, SLOT_CAPSPACE, FREE + 3, 1]);
    for a in [
        [FREE + 3, SCHED_FAIR, 0, 0, 0, 0],
        [FREE + 3, SCHED_FAIR, (1 << 20) + 1, 0, 0, 0],
        [FREE + 3, SCHED_DEADLINE, 0, 10 * MS, 0, SLOT_SCHED],
        [FREE + 3, SCHED_DEADLINE, 11 * MS, 10 * MS, 0, SLOT_SCHED],
        [FREE + 3, SCHED_DEADLINE, 1000, 50_000, 0, SLOT_SCHED],
        [FREE + 3, SCHED_DEADLINE, MS, 10 * MS, 1, SLOT_SCHED],
        [FREE + 3, 7, 1, 1, 0, 0],
    ] {
        assert_eq!(m.err(S::SchedConfigure, a), Error::BadArg, "{a:?}");
    }
    assert_eq!(m.err(S::SchedConfigure, [SLOT_THREAD, SCHED_FAIR, 1, 0, 0, 0]), Error::WrongType);
}

#[test]
fn bindings_follow_what_happens_to_contexts_and_threads() {
    use silica_abi::root::SLOT_CONTEXT;
    let (m, ut) = machine();
    let t = m.spawn(ut, FREE);
    sched(&m, ut, FREE + 1, SCHED_DEADLINE, MS, 10 * MS);
    m.ok(S::ThreadControl, [FREE, 2, FREE + 1, 0, 0, 0]);
    assert_eq!(m.k.current(), t);
    m.k.hal.now.set(m.k.hal.now.get() + MS);
    m.tick();
    assert_eq!(m.k.current(), m.root);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, SCHED_FAIR, 1024, 0, 0, SLOT_SCHED]), Error::InUse);
    assert_eq!(m.err(S::ThreadControl, [FREE, 2, SLOT_THREAD, 0, 0, 0]), Error::WrongType);
    assert_eq!(m.err(S::ThreadControl, [FREE, 2, 0, 0, 0, 0]), Error::BadCap);
    m.ok(S::Retype, [ut, T::SchedContext as u64, 0, SLOT_CAPSPACE, FREE + 3, 1]);
    assert_eq!(m.err(S::ThreadControl, [FREE, 2, FREE + 3, 0, 0, 0]), Error::NoTime, "a context made from memory alone is no time");
    m.ok(S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, 0, "a thread whose time is gone still runs");
    assert_eq!(m.err(S::ThreadControl, [FREE, 1, 0, 0, 0, 0]), Error::NoTime);
    assert_eq!(m.err(S::ThreadStart, [FREE, 0x40_0000, 0, 0, 1, 0]), Error::NoTime);
    sched(&m, ut, FREE + 2, SCHED_DEADLINE, 9 * MS, 10 * MS);
    m.k.check_runqueues().unwrap();
    m.ok(S::ThreadControl, [FREE, 2, SLOT_CONTEXT, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE, 1, 0, 0, 0, 0]);
    suspend_root(&m);
    let until = m.k.hal.now.get() + 50 * MS;
    let ran = run(&m, until);
    assert!(ran.get(&t).copied().unwrap_or(0) >= 49 * MS, "the thread did not run on the time it was bound to");
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_thread_waking_beside_busy_ones_runs_at_once() {
    let (m, ut) = machine();
    let a = m.spawn(ut, FREE);
    let b = m.spawn(ut, FREE + 1);
    let s = m.spawn(ut, FREE + 2);
    m.retype(ut, T::Notification, 0, FREE + 3, 1);
    suspend_root(&m);
    let mut worst = 0;
    for round in 0..if cfg!(miri) { 6 } else { 50 } {
        let at = m.k.hal.now.get() + MS;
        let r = m.sys_as(s, S::Recv, [FREE + 3, at, 0, 0, 0, 0]);
        assert!(r.blocked, "round {round}: the sleeper did not wait");
        while m.k.current() != s {
            let now = m.k.hal.now.get();
            let next = next_timer(&m);
            assert!(next != u64::MAX, "round {round}: nothing will wake the sleeper");
            m.k.hal.now.set(next.max(now));
            m.tick();
            assert!(m.k.hal.now.get() < at + 50 * MS, "round {round}: the sleeper never ran");
        }
        worst = worst.max(m.k.hal.now.get() - at);
        let _ = (a, b);
    }
    assert!(worst <= MS / 10, "a waking thread ran {worst} ns after its deadline beside two busy ones");
}

#[test]
fn the_idle_watch_learns_how_long_to_watch() {
    use kernel_core::sched::{IDLE_WATCH_GROW_NS, IDLE_WATCH_MAX_NS, IDLE_WATCH_NS, Watch};
    let w = Watch::new();
    assert_eq!(w.length(), IDLE_WATCH_NS);
    w.woken_after(8_000);
    assert_eq!(w.length(), 10_000);
    for _ in 0..20 {
        w.woken_after(IDLE_WATCH_GROW_NS);
    }
    assert_eq!(w.length(), IDLE_WATCH_MAX_NS);
    for _ in 0..8 {
        w.woken_after(10_000_000);
    }
    assert_eq!(w.length(), 0);
    w.woken_after(1_000);
    assert_eq!(w.length(), 0);
    w.woken_after(10_000_000);
    assert_eq!(w.length(), 0);
    for _ in 0..3 {
        w.woken_after(1_000);
    }
    assert_eq!(w.length(), 2 * IDLE_WATCH_NS);
    for _ in 0..8 {
        w.expired();
    }
    assert_eq!(w.length(), 0);
}

#[test]
fn thread_control_pi_donate_preempts_medium_and_clears_on_destroy() {
    let (m, ut) = machine();
    let low_sc = FREE;
    let med_sc = FREE + 1;
    let dl_sc = FREE + 2;
    let low_t = FREE + 3;
    let med_t = FREE + 4;
    let dl_t = FREE + 5;
    m.retype(ut, T::SchedContext, 0, low_sc, 3);
    m.ok(S::SchedConfigure, [low_sc, SCHED_FAIR, 10, 0, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [med_sc, SCHED_FAIR, 1000, 0, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [dl_sc, SCHED_DEADLINE, 2 * MS, 10 * MS, 0, SLOT_SCHED]);
    let low = m.spawn(ut, low_t);
    let med = m.spawn(ut, med_t);
    let dl = m.spawn(ut, dl_t);
    m.ok(S::ThreadControl, [low_t, 2, low_sc, 0, 0, 0]);
    m.ok(S::ThreadControl, [med_t, 2, med_sc, 0, 0, 0]);
    m.ok(S::ThreadControl, [dl_t, 2, dl_sc, 0, 0, 0]);
    let r = m.sys_as(dl, S::ThreadControl, [SLOT_THREAD, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let r = m.sys_as(dl, S::ThreadControl, [low_t, 3, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let r = m.sys_as(dl, S::ThreadControl, [dl_t, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);

    let until = m.k.hal.now.get() + MS;
    let ran = run(&m, until);
    assert!(
        ran.get(&low).copied().unwrap_or(0) > ran.get(&med).copied().unwrap_or(0),
        "boosted low thread ({:?}) must outrun medium thread ({:?})",
        ran.get(&low),
        ran.get(&med)
    );
    m.k.check_runqueues().unwrap();

    let r = m.sys_as(low, S::ThreadControl, [low_t, 4, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let until2 = m.k.hal.now.get() + 20 * MS;
    let ran2 = run(&m, until2);
    assert!(
        ran2.get(&med).copied().unwrap_or(0) > ran2.get(&low).copied().unwrap_or(0) * 5,
        "after clear_boost, medium ({:?}) must dominate low ({:?})",
        ran2.get(&med),
        ran2.get(&low)
    );
    m.k.check_runqueues().unwrap();

    let r = m.sys_as(med, S::ThreadControl, [dl_t, 1, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    let r2 = m.sys_as(dl, S::ThreadControl, [low_t, 3, 0, 0, 0, 0]);
    assert_eq!(r2.status, 0);
    let r = m.sys_as(dl, S::CapDelete, [dl_sc, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    m.k.check_runqueues().unwrap();
    let until3 = m.k.hal.now.get() + 5 * MS;
    let _ = run(&m, until3);
    m.k.check_runqueues().unwrap();
}

struct Weighted {
    m: Machine,
    ut: u64,
    slot: Cell<u64>,
}

impl Weighted {
    fn new() -> Weighted {
        let (m, ut) = machine();
        Weighted { m, ut, slot: Cell::new(FREE + 1) }
    }

    fn thread(&self, class: u64, a: u64, b: u64) -> (u64, u64) {
        let at = self.slot.replace(self.slot.get() + 2);
        self.m.retype(self.ut, T::SchedContext, 0, at, 1);
        self.m.ok(S::SchedConfigure, [at, class, a, b, 0, SLOT_SCHED]);
        let t = self.m.spawn(self.ut, at + 1);
        self.m.ok(S::ThreadControl, [at + 1, 2, at, 0, 0, 0]);
        (t, at + 1)
    }

    fn endpoint(&self) -> u64 {
        let at = self.slot.replace(self.slot.get() + 1);
        self.m.retype(self.ut, T::Endpoint, 0, at, 1);
        at
    }

    fn ran(&self, ns: u64) -> HashMap<u64, u64> {
        run(&self.m, self.m.k.hal.now.get() + ns)
    }
}

#[test]
fn a_server_that_sleeps_wakes_as_urgent_as_its_caller() {
    let w = Weighted::new();
    let (ep, bell) = (w.endpoint(), w.slot.replace(w.slot.get() + 1));
    w.m.retype(w.ut, T::Notification, 0, bell, 1);
    let (server, _) = w.thread(SCHED_FAIR, 10, 0);
    assert!(w.m.sys_as(server, S::Recv, [ep, 0, 0, 0, 0, 0]).blocked);
    let (between, _) = w.thread(SCHED_FAIR, 1000, 0);
    let (caller, _) = w.thread(SCHED_DEADLINE, 4 * MS, 10 * MS);
    assert!(w.m.sys_as(caller, S::Call, [ep, 0, 0, 0, 0, 0]).blocked);
    let wakes = w.m.k.hal.now.get() + MS / 5;
    assert!(w.m.sys_as(server, S::Recv, [bell, wakes, 0, 0, 0, 0]).blocked);
    let ran = w.ran(3 * MS);
    let of = |t: u64| ran.get(&t).copied().unwrap_or(0);
    assert!(of(server) > 2 * MS, "the server ran {} ns, one less urgent than its caller {} ns", of(server), of(between));
    w.m.k.check_runqueues().unwrap();
}

#[test]
fn a_caller_that_ends_takes_its_urgency_from_the_whole_chain() {
    let w = Weighted::new();
    let (first, second) = (w.endpoint(), w.endpoint());
    let (middle, _) = w.thread(SCHED_FAIR, 10, 0);
    assert!(w.m.sys_as(middle, S::Recv, [first, 0, 0, 0, 0, 0]).blocked);
    let (last, _) = w.thread(SCHED_FAIR, 10, 0);
    assert!(w.m.sys_as(last, S::Recv, [second, 0, 0, 0, 0, 0]).blocked);
    let (other, _) = w.thread(SCHED_FAIR, 1000, 0);
    let (caller, caller_slot) = w.thread(SCHED_DEADLINE, 4 * MS, 10 * MS);
    let second_long = 1_000_000 << silica_abi::CALL_TIMEOUT_SHIFT;
    assert!(w.m.sys_as(caller, S::Call, [first | second_long, 0, 0, 0, 0, 0]).blocked);
    assert!(w.m.sys_as(middle, S::Call, [second | second_long, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(w.m.sys_as(last, S::CapDelete, [caller_slot, 0, 0, 0, 0, 0]).status, 0);
    let ran = w.ran(20 * MS);
    let of = |t: u64| ran.get(&t).copied().unwrap_or(0);
    assert!(of(other) > of(last) * 5, "the last server ran {} ns, a weightier thread {} ns", of(last), of(other));
    w.m.k.check_runqueues().unwrap();
}

#[test]
fn a_caller_that_gives_up_waiting_takes_its_urgency_back() {
    let w = Weighted::new();
    let ep = w.endpoint();
    let (server, _) = w.thread(SCHED_FAIR, 10, 0);
    assert!(w.m.sys_as(server, S::Recv, [ep, 0, 0, 0, 0, 0]).blocked);
    let (plain, _) = w.thread(SCHED_FAIR, 10, 0);
    assert!(w.m.sys_as(plain, S::Call, [ep, 0, 0, 0, 0, 0]).blocked);
    let (other, _) = w.thread(SCHED_FAIR, 1000, 0);
    let (caller, caller_slot) = w.thread(SCHED_DEADLINE, 4 * MS, 10 * MS);
    let timeout = 100 << silica_abi::CALL_TIMEOUT_SHIFT;
    assert!(w.m.sys_as(caller, S::Call, [ep | timeout, 0, 0, 0, 0, 0]).blocked);
    w.ran(MS / 5);
    assert_eq!(w.m.status(caller), Error::Timeout as u64);
    assert!(w.m.sys_as(caller, S::ThreadControl, [caller_slot, 0, 0, 0, 0, 0]).blocked);
    let ran = w.ran(20 * MS);
    let of = |t: u64| ran.get(&t).copied().unwrap_or(0);
    assert!(of(other) > of(server) * 5, "the server ran {} ns, a weightier thread {} ns", of(server), of(other));
    w.m.k.check_runqueues().unwrap();
}

struct Busy<'a> {
    m: &'a Machine,
    cpus: usize,
    does: HashMap<u64, (u64, u64)>,
    ran: HashMap<u64, (u64, u64)>,
    wakes: HashMap<u64, u64>,
    late: HashMap<u64, u64>,
    never: u64,
}

impl Busy<'_> {
    fn kicked(&self) {
        while let Some((cpu, _)) = self.m.k.hal.kicks.borrow_mut().pop() {
            if cpu < self.cpus && self.current(cpu) != 0 {
                self.m.settle(cpu);
            }
        }
    }

    fn current(&self, cpu: usize) -> u64 {
        self.m.on(cpu);
        self.m.k.current()
    }

    fn run(&mut self, until: u64) {
        let hal = &self.m.k.hal;
        while hal.now.get() < until {
            let now = hal.now.get();
            let mut next = until;
            for cpu in 0..self.cpus {
                let t = self.current(cpu);
                if hal.armed[cpu].get() {
                    next = next.min(hal.timers[cpu].get());
                }
                if let Some(&(burst, _)) = self.does.get(&t)
                    && burst != u64::MAX
                {
                    next = next.min(now + burst - self.ran.get(&t).map_or(0, |r| r.1));
                }
            }
            let next = next.max(now + 1);
            for cpu in 0..self.cpus {
                let ran = self.ran.entry(self.current(cpu)).or_default();
                *ran = (ran.0 + next - now, ran.1 + next - now);
            }
            hal.now.set(next);
            for cpu in 0..self.cpus {
                let t = self.current(cpu);
                if hal.armed[cpu].get() && hal.timers[cpu].get() <= next {
                    hal.armed[cpu].set(false);
                    self.m.tick();
                } else if let Some(&(burst, sleep)) = self.does.get(&t)
                    && self.ran[&t].1 >= burst
                {
                    self.ran.get_mut(&t).unwrap().1 = 0;
                    self.wakes.insert(t, next + sleep);
                    assert!(self.m.raw(S::Recv as u64, [self.never, next + sleep, 0, 0, 0, 0]).blocked);
                }
                self.kicked();
                self.m.k.check_runqueues().unwrap();
            }
            for cpu in 0..self.cpus {
                if let Some(at) = self.wakes.remove(&self.current(cpu)) {
                    let late = self.late.entry(self.m.k.current()).or_default();
                    *late = (*late).max(next.saturating_sub(at));
                }
            }
        }
    }
}

fn programs<'a>(m: &'a Machine, cpus: usize, programs: &[(u64, &[(u64, u64)])]) -> (Busy<'a>, Vec<Vec<u64>>) {
    let (ut, _) = m.big_untyped();
    let mut slot = FREE;
    let mut take = || {
        slot += 1;
        slot
    };
    let never = take();
    m.retype(ut, T::Notification, 0, never, 1);
    let mut does = HashMap::new();
    let mut threads = Vec::new();
    for &(mask, what) in programs {
        let time = take();
        m.retype(ut, T::SchedContext, silica_abi::sched_bits(cpus) as u64, time, 1);
        m.ok(S::SchedConfigure, [time, SCHED_FAIR, 100, 0, silica_abi::SCHED_CPU_MASK | mask, SLOT_SCHED]);
        let made = what.iter().map(|&what| {
            let to = take();
            let t = m.spawn(ut, to);
            m.ok(S::ThreadControl, [to, 2, time, 0, 0, 0]);
            m.ok(S::ThreadControl, [to, 1, 0, 0, 0, 0]);
            does.insert(t, what);
            t
        });
        threads.push(made.collect());
    }
    suspend_root(m);
    for cpu in 1..cpus {
        m.settle(cpu);
    }
    m.k.hal.kicks.borrow_mut().clear();
    (Busy { m, cpus, does, ran: HashMap::new(), wakes: HashMap::new(), late: HashMap::new(), never }, threads)
}

const SPINS: (u64, u64) = (u64::MAX, 0);
const WARM: u64 = if cfg!(miri) { MS } else { 20 * MS };
const LONG: u64 = if cfg!(miri) { MS } else { 300 * MS };

#[test]
fn a_thread_waking_beside_its_programs_busy_ones_runs_at_once() {
    let m = Machine::with_cpus(16, 2);
    let (mut busy, t) = programs(&m, 2, &[(0b11, &[SPINS, SPINS, SPINS, (5_000, 20_000)])]);
    busy.run(WARM);
    busy.late.clear();
    busy.run(WARM + LONG);
    let late = busy.late.get(&t[0][3]).copied().unwrap_or(u64::MAX);
    assert!(late <= MS / 10 || cfg!(miri), "it ran {late} ns after what it waited for");
}

#[test]
fn threads_that_take_turns_to_sleep_share_what_one_would_have() {
    let m = Machine::with_cpus(16, 2);
    let turns = [(300_000, 2 * MS); 24];
    let (mut busy, t) = programs(&m, 2, &[(0b01, &[SPINS]), (0b10, &[SPINS]), (0b11, &turns)]);
    busy.run(WARM);
    let before = busy.ran[&t[0][0]].0;
    let from = m.k.hal.now.get();
    busy.run(from + LONG);
    let share = (busy.ran[&t[0][0]].0 - before) * 100 / (m.k.hal.now.get() - from);
    assert!(share >= 45 || cfg!(miri), "the program with one thread had {share}% of its processor");
}
