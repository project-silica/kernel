use crate::sync::{AtomicBool, AtomicU8, AtomicU64, Ordering, spin};

#[repr(transparent)]
pub struct Lock(AtomicBool);

impl Lock {
    ctor! {
        pub fn new() -> Lock {
            Lock(AtomicBool::new(false))
        }
    }
    pub fn lock(&self) {
        self.lock_while(|_| {});
    }
    pub fn lock_while(&self, mut waiting: impl FnMut(bool)) {
        while self.0.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            let mut began = true;
            while self.0.load(Ordering::Relaxed) {
                waiting(core::mem::take(&mut began));
                spin();
            }
        }
    }
    pub fn try_lock(&self) -> bool {
        !self.0.swap(true, Ordering::Acquire)
    }
    pub fn unlock(&self) {
        self.0.store(false, Ordering::Release);
    }
    pub fn give_way(&self, take: impl FnOnce(&Lock)) {
        self.unlock();
        for _ in 0..GIVE_WAY {
            if self.0.load(Ordering::Relaxed) {
                break;
            }
            spin();
        }
        take(self);
    }
}

const GIVE_WAY: usize = 32;

pub fn go_global<'a>(mine: &Lock, all: impl Iterator<Item = &'a Lock>, take: impl FnMut(&'a Lock)) {
    mine.unlock();
    all.for_each(take);
}

pub fn outwait<'a>(mine: &'a Lock, others: impl Iterator<Item = &'a Lock>, mut take: impl FnMut(&'a Lock)) {
    mine.unlock();
    for l in others {
        take(l);
        l.unlock();
    }
    take(mine);
}

pub fn go_pair(mine: &Lock, other: &Lock, other_first: bool, take: impl Fn(&Lock)) {
    if other_first {
        mine.unlock();
        take(other);
        take(mine);
    } else {
        take(other);
    }
}

pub struct Leave(AtomicU64);

impl Leave {
    ctor! {
        pub fn new() -> Leave {
            Leave(AtomicU64::new(0))
        }
    }
    pub fn ask(&self, root: u64) {
        self.0.store(root, Ordering::Release);
    }
    pub fn asked(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
    pub fn answer(&self) {
        self.0.store(0, Ordering::Release);
    }
    pub fn answered(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

impl Default for Leave {
    fn default() -> Leave {
        Leave::new()
    }
}

#[repr(align(64))]
pub struct Shoot {
    lock: Lock,
    root: Word,
    lo: Word,
    hi: Word,
    asked: AtomicU64,
    answered: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shot {
    pub root: u64,
    pub lo: u64,
    pub hi: u64,
    ticket: u64,
}

impl Shoot {
    ctor! {
        pub fn new() -> Shoot {
            Shoot { lock: Lock::new(), root: Word::new(), lo: Word::new(), hi: Word::new(), asked: AtomicU64::new(0), answered: AtomicU64::new(0) }
        }
    }
    pub fn ask(&self, root: u64, lo: u64, hi: u64, most: u64) -> bool {
        self.lock.lock();
        self.asked.store(self.asked.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
        let first = self.hi.get() == 0;
        let (mut r, mut l, mut h) = (root, lo, hi);
        if !first {
            (l, h) = (self.lo.get().min(lo), self.hi.get().max(hi));
            if self.root.get() != root {
                (r, h) = (0, u64::MAX);
            }
        }
        if h - l > most {
            (l, h) = (0, u64::MAX);
        }
        self.root.set(r);
        self.lo.set(l);
        self.hi.set(h);
        self.lock.unlock();
        first
    }
    pub fn last(&self) -> u64 {
        self.asked.load(Ordering::Relaxed)
    }
    #[inline(always)]
    pub fn pending(&self) -> bool {
        self.hi.get() != 0
    }
    pub fn take(&self) -> Option<Shot> {
        self.lock.lock();
        let shot = Shot { root: self.root.get(), lo: self.lo.get(), hi: self.hi.get(), ticket: self.asked.load(Ordering::Relaxed) };
        self.hi.set(0);
        self.lock.unlock();
        (shot.hi != 0).then_some(shot)
    }
    pub fn answer(&self, shot: Shot) {
        self.answered.store(shot.ticket, Ordering::Release);
    }
    pub fn answered(&self, ticket: u64) -> bool {
        self.answered.load(Ordering::Acquire) >= ticket
    }
}

impl Default for Shoot {
    fn default() -> Shoot {
        Shoot::new()
    }
}

pub fn go_local<'a>(mine: usize, all: impl Iterator<Item = &'a Lock>) {
    for (i, l) in all.enumerate() {
        if i != mine {
            l.unlock();
        }
    }
}

#[repr(transparent)]
pub struct Word(AtomicU64);

impl Word {
    ctor! {
        pub fn new() -> Word {
            Word(AtomicU64::new(0))
        }
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    pub fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
    pub fn set(&self, v: u64) {
        self.0.store(v, Ordering::Relaxed);
    }
    pub fn swap_if(&self, old: u64, v: u64) -> bool {
        self.0.compare_exchange(old, v, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }
    pub fn publish(&self, v: u64) {
        self.0.store(v, Ordering::Release);
    }
    pub fn claim(&self, v: u64) -> bool {
        match self.0.compare_exchange(0, v, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(now) => now == v,
        }
    }
}

impl Default for Word {
    fn default() -> Word {
        Word::new()
    }
}

pub struct Presence(AtomicU8);

const USER: u8 = 0;
const KERNEL: u8 = 1;
const IDLE: u8 = 2;
const WATCH: u8 = 3;
const POKED: u8 = 4;

impl Presence {
    ctor! {
        pub fn new() -> Presence {
            Presence(AtomicU8::new(KERNEL))
        }
    }

    pub fn enter_kernel(&self) {
        self.0.store(KERNEL, Ordering::Release);
    }
    pub fn leave_to_user(&self) {
        self.0.store(USER, Ordering::Release);
    }
    pub fn idle(&self) {
        self.0.store(IDLE, Ordering::Release);
    }
    pub fn watch(&self) {
        self.0.store(WATCH, Ordering::Release);
    }
    pub fn watching(&self) -> bool {
        self.0.load(Ordering::Acquire) == WATCH
    }
    pub fn stop_watching(&self) -> bool {
        self.0.compare_exchange(WATCH, IDLE, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }
    pub fn poke(&self) -> bool {
        match self.0.compare_exchange(WATCH, POKED, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(now) => now == POKED,
        }
    }
    pub fn is_user(&self) -> bool {
        self.0.load(Ordering::Acquire) == USER
    }
    pub fn in_kernel(&self) -> bool {
        self.0.load(Ordering::Acquire) == KERNEL
    }
    #[cfg(not(loom))]
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }
}

impl Default for Lock {
    fn default() -> Lock {
        Lock::new()
    }
}

impl Default for Presence {
    fn default() -> Presence {
        Presence::new()
    }
}
