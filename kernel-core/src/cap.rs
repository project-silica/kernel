use crate::hal::Hal;
use crate::kernel::{Exit, Kernel};
use crate::mem::{KObj, Paddr};
use crate::smp::{Cpu, Word};
use crate::vm::MAPPING_BUSY;
use silica_abi::{Error, ObjectType, Rights, SLOT_BITS};

#[cfg(not(miri))]
pub(crate) const REAP_STEP: u64 = 256;
#[cfg(miri)]
pub(crate) const REAP_STEP: u64 = 16;

pub const FLAG_DEVICE: u8 = 1;
pub const FLAG_CACHED: u8 = 2;
pub const FLAG_PORTS: u8 = 2;
pub const FLAG_IRQS: u8 = 4;
pub const FLAG_CONSOLE: u8 = 8;
pub const FLAG_POWER: u8 = 16;
pub const FLAG_KEPT: u8 = 32;
pub const FLAG_ISOLATED: u8 = 2;
pub const FLAG_IO: u8 = 64;
pub const FLAG_SCHED: u8 = 1;
pub const FLAG_DMA: u8 = 128;

pub(crate) const META_WATCHED: u64 = 1 << 48;
pub(crate) const META_NOTICE: u64 = 1 << 49;

pub(crate) const FRAME_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
pub(crate) const GROW_ASPACE: u64 = 1 << 1;
pub(crate) const GROW_CSPACE: u64 = 1 << 2;
pub(crate) const REAP_CS_CHUNK: u64 = 5;

const REVOKE_BESIDE: usize = 8;

#[repr(C, align(64))]
pub struct Slot {
    pub(crate) obj: Word,
    pub(crate) meta: Word,
    pub(crate) badge: Word,
    pub(crate) aux: Word,
    pub(crate) prev: Word,
    pub(crate) next: Word,
    pub(crate) mprev: Word,
    pub(crate) mnext: Word,
}
impl KObj for Slot {}

pub(crate) const MAPPED: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    pub ty: ObjectType,
    pub rights: Rights,
    pub bits: u8,
    pub flags: u8,
    pub obj: Paddr,
    pub badge: u64,
}

impl Slot {
    pub fn cap(&self) -> Option<Cap> {
        let m = self.meta.load_acquire();
        Some(Cap {
            ty: ObjectType::from_u64(m & 0xFF)?,
            rights: Rights((m >> 8) as u8),
            bits: (m >> 16) as u8,
            flags: (m >> 24) as u8,
            obj: self.obj.get(),
            badge: self.badge.get(),
        })
    }
    #[inline(always)]
    pub(crate) fn cap_local(&self) -> Option<Cap> {
        let m = self.meta.get();
        Some(Cap {
            ty: ObjectType::from_u64(m & 0xFF)?,
            rights: Rights((m >> 8) as u8),
            bits: (m >> 16) as u8,
            flags: (m >> 24) as u8,
            obj: self.obj.get(),
            badge: self.badge.get(),
        })
    }
    #[inline(always)]
    pub(crate) fn frame_vaddr(&self) -> u64 {
        self.badge.get() & FRAME_ADDR_MASK
    }
    #[inline(always)]
    pub(crate) fn frame_aspace(&self) -> Paddr {
        self.aux.get() & FRAME_ADDR_MASK
    }
    #[inline(always)]
    pub(crate) fn frame_set_mapping(&self, a: Paddr, vaddr: u64, publish: bool) {
        debug_assert_eq!(a & !FRAME_ADDR_MASK, 0);
        debug_assert_eq!(vaddr & !FRAME_ADDR_MASK, 0);
        let ax = self.aux.get();
        self.aux.set((ax & !FRAME_ADDR_MASK) | a);
        let b = self.badge.get();
        let val = (b & !0x0000_FFFF_FFFF_FFFF) | vaddr | MAPPED;
        if publish {
            self.badge.publish(val);
        } else {
            self.badge.set(val);
        }
    }
    #[inline(always)]
    pub(crate) fn frame_clear_mapping(&self) {
        let b = self.badge.get();
        self.badge.set(b & !0x0000_FFFF_FFFF_FFFF);
        let ax = self.aux.get();
        self.aux.set(ax & !FRAME_ADDR_MASK);
    }
    pub(crate) fn watch_notice(&self) -> Paddr {
        let ty = self.meta.get() & 0xFF;
        if ty == ObjectType::Frame as u64 {
            let b = self.badge.get();
            let ax = self.aux.get();
            let lo = b >> 48;
            let mid = ax >> 48;
            let hi = ax & 0x3FF;
            (lo | (mid << 16) | (hi << 32)) << 6
        } else {
            self.mnext.get()
        }
    }
    pub(crate) fn set_watch_notice(&self, ty: ObjectType, notice: Paddr) {
        if ty == ObjectType::Frame {
            debug_assert_eq!(notice & 63, 0);
            let val = notice >> 6;
            debug_assert!(val < (1u64 << 42));
            let lo = val & 0xFFFF;
            let mid = (val >> 16) & 0xFFFF;
            let hi = (val >> 32) & 0x3FF;
            let b = self.badge.get();
            self.badge.set((b & 0x0000_FFFF_FFFF_FFFF) | (lo << 48));
            let ax = self.aux.get();
            self.aux.set((ax & FRAME_ADDR_MASK) | (mid << 48) | hi);
        } else {
            self.mnext.set(notice);
        }
    }
    fn memory_let_go(&self, stamp: u64) {
        if self.meta.get() & 0xFF == ObjectType::Untyped as u64 {
            self.mprev.set(stamp);
        }
    }
    pub(crate) fn memory_stamp(&self) -> u64 {
        self.mprev.get()
    }
    pub fn is_empty(&self) -> bool {
        self.meta.load_acquire() & 0xFF == 0
    }
    pub(crate) fn depth(&self) -> u16 {
        (self.meta.get() >> 32) as u16
    }
    pub(crate) fn set(&self, cap: &Cap, depth: u16) {
        self.obj.set(cap.obj);
        self.badge.set(cap.badge);
        self.aux.set(0);
        self.meta.publish(
            cap.ty as u64 | (cap.rights.0 as u64) << 8 | (cap.bits as u64) << 16 | (cap.flags as u64) << 24 | (depth as u64) << 32,
        );
    }
    fn wipe(&self) {
        for c in [&self.obj, &self.meta, &self.badge, &self.aux, &self.prev, &self.next, &self.mprev, &self.mnext] {
            c.set(0);
        }
    }
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn slot(&self, p: Paddr) -> &Slot {
        self.phys.obj(p)
    }

    #[inline(always)]
    pub(crate) fn slot_in(&self, cs: &Cap, index: u64) -> Result<Paddr, Error> {
        if cs.ty != ObjectType::CapSpace {
            return Err(Error::WrongType);
        }
        if index == 0 {
            return Err(Error::BadCap);
        }
        let base_n = 1u64 << cs.bits;
        if index < base_n {
            return Ok(cs.obj + (index << SLOT_BITS));
        }
        self.slot_in_extended(cs.obj, index)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn slot_in_extended(&self, cs_obj: Paddr, index: u64) -> Result<Paddr, Error> {
        let mut chunk = self.slot(cs_obj).mnext.load_acquire();
        while chunk != 0 {
            let s0 = self.slot(chunk);
            let start = s0.mprev.get();
            let cbits = ((s0.meta.get() >> 16) as u8) - SLOT_BITS;
            let count = (1u64 << cbits) - 1;
            if index >= start && index < start + count {
                return Ok(chunk + ((index - start + 1) << SLOT_BITS));
            }
            chunk = s0.mnext.load_acquire();
        }
        Err(Error::BadCap)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn grow_cspace(&self, cs: &Cap, fs: Paddr) -> Result<(), Error> {
        let fslot = self.slot(fs);
        let fcap = fslot.cap().ok_or(Error::BadCap)?;
        if fcap.ty != ObjectType::Frame {
            return Err(Error::WrongType);
        }
        if !fcap.rights.has(Rights(Rights::READ.0 | Rights::WRITE.0)) {
            return Err(Error::NoRights);
        }
        if fcap.bits < 13
            || fcap.flags & (FLAG_DEVICE | FLAG_KEPT) != 0
            || fslot.badge.get() & (MAPPED | GROW_ASPACE | GROW_CSPACE) != 0
            || fslot.meta.get() & (META_WATCHED | META_NOTICE) != 0
        {
            return Err(Error::BadArg);
        }
        if self.same_obj(fslot.prev.get(), &fcap) || self.same_obj(fslot.next.get(), &fcap) {
            return Err(Error::InUse);
        }
        self.phys.zero(fcap.obj, 1u64 << fcap.bits);
        let base_s0 = self.slot(cs.obj);
        let mut next_idx = 1u64 << cs.bits;
        let mut tail = cs.obj;
        loop {
            let nxt = self.slot(tail).mnext.get();
            if nxt == 0 {
                break;
            }
            let s0 = self.slot(nxt);
            let start = s0.mprev.get();
            let cbits = ((s0.meta.get() >> 16) as u8) - SLOT_BITS;
            let count = (1u64 << cbits) - 1;
            let end = start.checked_add(count).ok_or(Error::NoMemory)?;
            if end > next_idx {
                next_idx = end;
            }
            tail = nxt;
        }
        let chunk_slots = (1u64 << (fcap.bits - SLOT_BITS)) - 1;
        if next_idx.checked_add(chunk_slots).is_none() {
            return Err(Error::NoMemory);
        }
        let chunk = fcap.obj;
        self.move_slot(fs, chunk);
        let s0 = self.slot(chunk);
        s0.badge.set(GROW_CSPACE);
        s0.aux.set(cs.obj);
        s0.mprev.set(next_idx);
        s0.mnext.set(0);
        if tail == cs.obj {
            base_s0.mnext.publish(chunk);
        } else {
            self.slot(tail).mnext.publish(chunk);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn unlink_cspace_chunk(&self, cs_obj: Paddr, chunk: Paddr) {
        let mut prev = cs_obj;
        loop {
            let nxt = self.slot(prev).mnext.get();
            if nxt == 0 {
                break;
            }
            if nxt == chunk {
                self.slot(prev).mnext.set(self.slot(chunk).mnext.get());
                break;
            }
            prev = nxt;
        }
    }

    pub(crate) fn has_children(&self, s: Paddr) -> bool {
        let n = self.slot(s).next.get();
        n != 0 && self.slot(n).depth() > self.slot(s).depth()
    }

    pub(crate) fn insert_child(&self, parent: Paddr, child: Paddr, cap: &Cap) -> Result<(), Error> {
        let (p, c) = (self.slot(parent), self.slot(child));
        let depth = p.depth().checked_add(1).ok_or(Error::TooDeep)?;
        c.set(cap, depth);
        c.prev.set(parent);
        c.next.set(p.next.get());
        if p.next.get() != 0 {
            self.slot(p.next.get()).prev.set(child);
        }
        p.next.set(child);
        Ok(())
    }

    pub(crate) fn insert_sibling(&self, of: Paddr, new: Paddr, cap: &Cap) {
        let (o, n) = (self.slot(of), self.slot(new));
        n.set(cap, o.depth());
        n.prev.set(o.prev.get());
        n.next.set(of);
        if o.prev.get() != 0 {
            self.slot(o.prev.get()).next.set(new);
        }
        o.prev.set(new);
    }

    pub(crate) fn insert_root(&self, s: Paddr, cap: &Cap) {
        self.slot(s).set(cap, 0);
    }

    pub(crate) fn same_obj(&self, s: Paddr, cap: &Cap) -> bool {
        s != 0 && self.slot(s).cap().is_some_and(|c| c.ty == cap.ty && c.obj == cap.obj && c.ty != ObjectType::Hw)
    }

    fn clear_slot(&self, s: Paddr) {
        let slot = self.slot(s);
        let Some(cap) = slot.cap() else { return };
        if slot.meta.get() & (META_WATCHED | META_NOTICE) != 0 {
            self.end_watch(s);
        }
        if cap.ty == ObjectType::Frame {
            let b = slot.badge.get();
            if b & GROW_ASPACE != 0 {
                let a = slot.aux.get();
                self.detach_grow_aspace_chunk(a, cap.obj);
            } else if b & GROW_CSPACE != 0 {
                let cs_obj = slot.aux.get();
                if cs_obj != 0 {
                    self.unlink_cspace_chunk(cs_obj, cap.obj);
                }
                let chunk_cbits = (cap.bits - SLOT_BITS) as u64;
                let (p, n) = (slot.prev.get(), slot.next.get());
                if p != 0 {
                    self.slot(p).next.set(n);
                }
                if n != 0 {
                    self.slot(n).prev.set(p);
                }
                slot.wipe();
                slot.next.set(self.reap.get());
                slot.badge.set(chunk_cbits);
                self.reap.set(cap.obj | REAP_CS_CHUNK);
                if self.watched.get() != 0 {
                    self.unwatch_space(cap.obj, cap.obj + (1u64 << cap.bits));
                }
                return;
            } else {
                self.unmap_slot(s);
            }
        }
        if cap.ty == ObjectType::AddressSpace && cap.flags & FLAG_IO == 0 {
            self.me().dirty.set(true);
            self.me().reload.set(true);
        }
        let last = !self.same_obj(slot.prev.get(), &cap) && !self.same_obj(slot.next.get(), &cap);
        let (p, n) = (slot.prev.get(), slot.next.get());
        if p != 0 {
            self.slot(p).next.set(n);
        }
        if n != 0 {
            self.slot(n).prev.set(p);
        }
        slot.wipe();
        if cap.ty == ObjectType::Notification {
            self.unlisten(cap.obj, if last { 0 } else { s });
        }
        if !last {
            if matches!(cap.ty, ObjectType::Endpoint | ObjectType::Notification) {
                self.revoke_waiters(s, cap.obj);
            }
            return;
        }
        match cap.ty {
            ObjectType::CapSpace => {
                let s0 = self.slot(cap.obj);
                s0.next.set(self.reap.get());
                s0.badge.set(cap.bits as u64);
                self.reap.set(cap.obj);
                if self.watched.get() != 0 {
                    self.unwatch_space(cap.obj, cap.obj + ((1u64 << cap.bits) << silica_abi::SLOT_BITS));
                }
            }
            ObjectType::Thread => {
                self.finalise_thread(cap.obj);
                self.thread(cap.obj).reap_next.set(self.reap.get());
                self.reap.set(cap.obj | 1);
            }
            ObjectType::AddressSpace => self.finalise_aspace(cap.obj),
            ObjectType::Endpoint | ObjectType::Notification => self.finalise_queue(cap.obj),
            ObjectType::SchedContext => self.finalise_sched(cap.obj),
            _ => {}
        }
    }

    pub(crate) fn notice(&self, watched: Paddr, n: Paddr, notice: Paddr, bits: u64) -> Result<(), Error> {
        let w = self.slot(watched);
        let cap = w.cap().ok_or(Error::BadCap)?;
        if cap.ty == ObjectType::Frame && w.badge.get() & (GROW_ASPACE | GROW_CSPACE) != 0 {
            return Err(Error::InUse);
        }
        if bits == 0 || watched == notice || n == notice {
            return Err(Error::BadArg);
        }
        if w.meta.get() & (META_WATCHED | META_NOTICE) != 0 {
            return Err(Error::InUse);
        }
        self.copy(n, notice, Rights::WRITE, bits, false)?;
        let ns = self.slot(notice);
        ns.meta.set(ns.meta.get() | META_NOTICE);
        ns.mprev.set(watched);
        w.set_watch_notice(cap.ty, notice);
        w.meta.set(w.meta.get() | META_WATCHED);
        Ok(())
    }

    fn end_watch(&self, s: Paddr) {
        let slot = self.slot(s);
        let m = slot.meta.get();
        let ty = ObjectType::from_u64(m & 0xFF);
        slot.meta.set(m & !(META_WATCHED | META_NOTICE));
        if m & META_NOTICE != 0 {
            let wp = slot.mprev.get();
            let w = self.slot(wp);
            let wm = w.meta.get();
            w.meta.set(wm & !META_WATCHED);
            if let Some(wty) = ObjectType::from_u64(wm & 0xFF) {
                w.set_watch_notice(wty, 0);
            }
            slot.mprev.set(0);
        }
        if m & META_WATCHED != 0 {
            let at = slot.watch_notice();
            if let Some(t) = ty {
                slot.set_watch_notice(t, 0);
            }
            let ns = self.slot(at);
            ns.meta.set(ns.meta.get() & !META_NOTICE);
            ns.mprev.set(0);
            if let Some(nc) = ns.cap() {
                self.signal(nc.obj, nc.badge);
            }
            self.clear_slot(at);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn drain_reap(&self) -> bool {
        let mut steps = 0u64;
        loop {
            let e = self.reaping.get();
            if e != 0 {
                let s0 = self.slot(e);
                let n = 1u64 << s0.badge.get();
                let mut i = s0.aux.get().max(1);
                while i < n {
                    if !self.delete_counted(e + (i << SLOT_BITS), &mut steps) {
                        s0.aux.set(i);
                        return false;
                    }
                    i += 1;
                    if steps.is_multiple_of(REAP_STEP) && i < n && self.must_pause() {
                        s0.aux.set(i);
                        return false;
                    }
                }
                let mut chunk = s0.mnext.get();
                s0.mnext.set(0);
                while chunk != 0 {
                    let next = self.slot(chunk).mnext.get();
                    self.slot(chunk).aux.set(0);
                    self.slot(chunk).mnext.set(0);
                    self.clear_slot(chunk);
                    chunk = next;
                }
                s0.wipe();
                self.reaping.set(0);
                continue;
            }
            let e = self.reap.get();
            if e == 0 {
                return true;
            }
            match e & 7 {
                2 => {
                    let a = e & !7;
                    if !self.forget_maps(a, &mut steps) {
                        return false;
                    }
                    self.reap.set(self.aspace(a).reap_next.get());
                }
                3 => {
                    let q = e & !7;
                    if !self.drain_queue(q, &mut steps) {
                        return false;
                    }
                    self.reap.set(self.queue(q).bound.replace(0));
                }
                4 => {
                    let s = e & !7;
                    if !self.drain_sched(s, &mut steps) {
                        return false;
                    }
                    self.reap.set(self.sched(s).reap_next.replace(0));
                }
                1 => {
                    let t = e & !7;
                    self.reap.set(self.thread(t).reap_next.get());
                    for s in crate::thread::Thread::embedded_slots(t) {
                        self.delete_shallow(s);
                    }
                }
                5 => {
                    let chunk = e & !7;
                    let s0 = self.slot(chunk);
                    self.reap.set(s0.next.get());
                    s0.next.set(0);
                    s0.aux.set(1);
                    self.reaping.set(chunk);
                }
                _ => {
                    let s0 = self.slot(e);
                    self.reap.set(s0.next.get());
                    s0.next.set(0);
                    s0.aux.set(1);
                    self.reaping.set(e);
                }
            }
        }
    }

    #[inline(always)]
    pub(crate) fn reap_pending(&self) -> bool {
        self.reaping.get() != 0 || self.reap.get() != 0
    }

    pub(crate) fn delete_slot_shallow(&self, s: Paddr) {
        self.delete_shallow(s);
    }

    fn delete_counted(&self, s: Paddr, steps: &mut u64) -> bool {
        while self.has_children(s) {
            self.clear_slot(self.slot(s).next.get());
            *steps += 1;
            if steps.is_multiple_of(REAP_STEP) && self.must_pause() {
                return false;
            }
        }
        self.clear_slot(s);
        *steps += 1;
        true
    }

    fn delete_shallow(&self, s: Paddr) {
        while self.has_children(s) {
            self.clear_slot(self.slot(s).next.get());
        }
        self.clear_slot(s);
    }

    #[inline(never)]
    pub(crate) fn lock_cdt(&self) -> bool {
        let lock = self.ncpu() > 1 && !self.global.get();
        if lock {
            self.take(&self.cdt_lock);
        }
        lock
    }

    #[inline]
    pub(crate) fn unlock_cdt(&self, locked: bool) {
        if locked {
            self.cdt_lock.unlock();
        }
    }

    fn shares(&self) -> bool {
        self.ncpu() > 1 && !self.global.get()
    }

    fn stamp(&self) -> u64 {
        self.begun.get() + self.shares() as u64
    }

    pub(crate) fn is_settled(&self, stamp: u64) -> bool {
        let settled = stamp <= self.settled.get();
        if !settled {
            self.me().unsettled.set(true);
        }
        settled
    }

    pub(crate) fn may_fill(&self, s: Paddr) -> bool {
        self.is_settled(self.slot(s).meta.get() >> 8)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn outwait(&self, me: &Cpu) {
        let begin = || {
            self.begun.set(self.begun.get() + 1);
            self.begun.get()
        };
        let with_tree = |f: &dyn Fn() -> u64| {
            let locked = self.lock_cdt();
            let n = f();
            self.unlock_cdt(locked);
            n
        };
        let pass = with_tree(&begin);
        let others = self.cpus.iter(self.ncpu()).map(|c| &c.lock).filter(|l| !core::ptr::eq(*l, &me.lock));
        crate::lock::outwait(&me.lock, others, |l| self.take(l));
        with_tree(&|| self.settled.replace(self.settled.get().max(pass)));
        me.dirty.set(true);
    }

    fn empty(&self, s: Paddr) {
        let slot = self.slot(s);
        for link in [&slot.prev, &slot.next, &slot.mprev, &slot.mnext] {
            link.set(0);
        }
        slot.meta.publish(self.stamp() << 8);
    }

    pub(crate) fn is_loose(&self, s: Paddr, cap: &Cap) -> bool {
        let slot = self.slot(s);
        slot.meta.get() & (META_WATCHED | META_NOTICE) == 0
            && match cap.ty {
                ObjectType::Frame => slot.badge.get() & (MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) == 0,
                ObjectType::Untyped => !crate::untyped::is_zeroing(slot.aux.load_acquire()),
                ObjectType::Endpoint | ObjectType::Notification => self.owned(self.held(), cap.obj) && !self.is_waited_through(s, cap),
                _ => false,
            }
    }

    fn claim(&self, s: Paddr, cap: &Cap, space: Paddr) -> bool {
        let slot = self.slot(s);
        let b = slot.badge.load_acquire();
        self.is_loose(s, cap)
            && (cap.ty != ObjectType::Frame
                || (space == if b & MAPPED != 0 { slot.frame_aspace() } else { 0 }) && slot.badge.swap_if(b, b | MAPPING_BUSY))
    }

    fn delete_beside(&self, t: Paddr, s: Paddr) -> Exit {
        let slot = self.slot(s);
        let Some(cap) = slot.cap() else { return Exit::Done };
        if self.has_children(s) {
            return Exit::Global;
        }
        if cap.ty == ObjectType::Frame && slot.badge.get() & MAPPED != 0 {
            let exit = self.unmap_frame(t, s);
            if exit != Exit::Done {
                return exit;
            }
        }
        let (p, n) = (slot.prev.get(), slot.next.get());
        let memory = matches!(cap.ty, ObjectType::Frame | ObjectType::Untyped);
        if !(memory || self.same_obj(p, &cap) || self.same_obj(n, &cap)) || !self.claim(s, &cap, 0) {
            return Exit::Global;
        }
        if p != 0 {
            self.slot(p).next.set(n);
            if memory {
                self.slot(p).memory_let_go(self.stamp());
            }
        }
        if n != 0 {
            self.slot(n).prev.set(p);
        }
        self.empty(s);
        Exit::Done
    }

    #[inline(never)]
    pub(crate) fn delete_or_revoke(&self, t: Paddr, s: Paddr, below: bool) -> Exit {
        for _ in 0..REVOKE_BESIDE {
            let locked = self.lock_cdt();
            let children = self.has_children(s);
            let exit = match (below, children) {
                (true, true) => self.delete_beside(t, self.slot(s).next.get()),
                (true, false) if self.slot(s).is_empty() => Exit::Preempted,
                (true, false) => Exit::Done,
                (false, _) => self.delete_beside(t, s),
            };
            self.unlock_cdt(locked);
            if !(below && children) || exit != Exit::Done {
                return exit;
            }
        }
        Exit::Global
    }

    fn is_waited_through(&self, s: Paddr, cap: &Cap) -> bool {
        let q = self.queue(cap.obj);
        if cap.ty == ObjectType::Notification {
            let l = q.listener().get();
            if l != 0 && self.thread(l).listen_slot.get() == s {
                return true;
            }
        }
        let waiting = if q.kind.get() == crate::ipc::PARKED { 0 } else { q.head.get() };
        [waiting, q.pend_head.get()].into_iter().any(|first| {
            let mut t = first;
            while t != 0 && self.thread(t).via_slot.get() != s {
                t = self.thread(t).rq.right.get();
            }
            t != 0
        })
    }

    pub(crate) fn delete(&self, s: Paddr) {
        self.delete_shallow(s);
        self.drain_reap();
    }

    pub(crate) fn revoke(&self, s: Paddr) -> bool {
        let mut steps = 0u64;
        while self.has_children(s) {
            self.clear_slot(self.slot(s).next.get());
            steps += 1;
            if !self.drain_reap()
                || (self.has_children(s) && (self.hal.irq_pending() || (steps.is_multiple_of(REAP_STEP) && self.must_pause())))
            {
                return false;
            }
        }
        let slot = self.slot(s);
        if slot.cap().is_some_and(|c| c.ty == ObjectType::Untyped) {
            slot.badge.set(0);
            slot.aux.set(0);
        }
        true
    }

    pub(crate) fn move_cap(&self, s: Paddr, d: Paddr) -> bool {
        if !self.shares() {
            self.move_slot(s, d);
            return true;
        }
        let slot = self.slot(s);
        let Some(cap) = slot.cap() else { return false };
        if !self.may_fill(d) {
            return false;
        }
        let mapped = cap.ty == ObjectType::Frame && slot.badge.load_acquire() & MAPPED != 0;
        let space = if mapped { slot.frame_aspace() } else { 0 };
        if mapped {
            self.take(&self.aspace(space).lock);
        }
        let claimed = self.claim(s, &cap, space);
        if claimed {
            self.move_slot(s, d);
        }
        if mapped {
            self.aspace(space).lock.unlock();
        }
        claimed
    }

    pub(crate) fn move_slot(&self, src: Paddr, dst: Paddr) {
        let (s, d) = (self.slot(src), self.slot(dst));
        let (m, frame) = (s.meta.get(), s.meta.get() & 0xFF == ObjectType::Frame as u64);
        let badge = s.badge.get() & !if frame { MAPPING_BUSY } else { 0 };
        d.obj.set(s.obj.get());
        d.badge.set(badge);
        d.aux.set(s.aux.get());
        let (p, n, mp, mn) = (s.prev.get(), s.next.get(), s.mprev.get(), s.mnext.get());
        d.prev.set(p);
        d.next.set(n);
        d.mprev.set(mp);
        d.mnext.set(mn);
        d.meta.publish(m);
        if p != 0 {
            self.slot(p).next.set(dst);
        }
        if n != 0 {
            self.slot(n).prev.set(dst);
        }
        if m & META_WATCHED != 0 {
            let notice = s.watch_notice();
            self.slot(notice).mprev.set(dst);
        }
        if m & META_NOTICE != 0 {
            let w = self.slot(mp);
            if let Some(wty) = ObjectType::from_u64(w.meta.get() & 0xFF) {
                w.set_watch_notice(wty, dst);
            }
        }
        if let Some(c) = s.cap().filter(|c| c.ty == ObjectType::Frame)
            && badge & MAPPED != 0
        {
            if mp != 0 {
                self.slot(mp).mnext.set(dst);
            } else {
                let vaddr = s.frame_vaddr();
                self.aspace_replace_head(s.frame_aspace(), vaddr, c.bits, dst);
            }
            if mn != 0 {
                self.slot(mn).mprev.set(dst);
            }
        }
        if let Some(c) = s.cap().filter(|c| matches!(c.ty, ObjectType::Endpoint | ObjectType::Notification)) {
            if c.ty == ObjectType::Notification {
                self.unlisten(c.obj, src);
            }
            self.revoke_waiters(src, c.obj);
        }
        if frame {
            s.badge.publish(MAPPING_BUSY);
        }
        self.empty(src);
    }
}
