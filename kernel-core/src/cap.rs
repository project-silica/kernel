//! Capability slots, the derivation tree and object destruction.
//!
//! Every capability lives in a 64-byte [`Slot`], either in a CapSpace or
//! inside a Thread object. Slots that derive from one another form a doubly
//! linked list in which a capability's descendants follow it directly and
//! carry a greater depth, so "everything derived from this" is the run of
//! following slots with greater depth. All capabilities to one object are
//! adjacent in that list, which makes "is this the last capability to the
//! object" a look at the two neighbours.
//!
//! A capability never outlives what it was derived from: deleting one
//! deletes its descendants first. That keeps every step O(1) and the tree
//! exact (no descendant is ever re-parented). A holder who wants a second
//! capability that does not depend on the first makes a duplicate, which is
//! a sibling in the tree, or moves the capability.

use crate::hal::Hal;
use crate::kernel::{Exit, Kernel};
use crate::mem::{KObj, Paddr};
use crate::smp::{Cpu, Word};
use crate::vm::MAPPING_BUSY;
use silica_abi::{Error, ObjectType, Rights, SLOT_BITS};

/// Slots a CapSpace being emptied gives up between looks for a pending
/// interrupt (`drain_reap`). Smaller under Miri so preemption tests hit the
/// pause boundary without allocating thousands of objects.
#[cfg(not(miri))]
pub(crate) const REAP_STEP: u64 = 256;
#[cfg(miri)]
pub(crate) const REAP_STEP: u64 = 16;

/// Capability flag: device memory, mapped with device attributes
/// (uncached; on Arm also no unaligned access). Always also [`FLAG_KEPT`].
pub const FLAG_DEVICE: u8 = 1;
/// Frame flag, with [`FLAG_DEVICE`]: the device's memory is cacheable
/// (`FRAME_CACHED`). On the capability, and so on every copy of it: all
/// mappings of the frame are alike.
/// (Bit 1 means a port range on a Hw capability; a Frame is never one.)
pub const FLAG_CACHED: u8 = 2;
/// Hw capability flag: a range of I/O ports.
pub const FLAG_PORTS: u8 = 2;
/// Hw capability flag: a range of interrupt lines.
pub const FLAG_IRQS: u8 = 4;
/// Hw capability flag: the kernel's console.
pub const FLAG_CONSOLE: u8 = 8;
/// Hw capability flag: turning the machine off.
pub const FLAG_POWER: u8 = 16;
/// Untyped and Frame flag: memory whose contents are kept (device memory,
/// firmware tables, the ramdisk). It is never zeroed, so it becomes only
/// frames and smaller Untyped, never kernel objects.
pub const FLAG_KEPT: u8 = 32;
/// AddressSpace flag: isolated against speculative execution
/// (`ASPACE_ISOLATED`): switching into or out of it flushes the branch
/// predictors (`Hal::isolate`). On the capability, which the scheduler
/// reads anyway on a switch, so other address spaces pay nothing to look.
/// (Bit 1 means a port range on a Hw capability; an AddressSpace is never one.)
pub const FLAG_ISOLATED: u8 = 2;
/// AddressSpace flag: an address space for devices (`ASPACE_IO`). Its
/// tables are the IOMMU's, and no thread runs in it.
pub const FLAG_IO: u8 = 64;
/// Hw capability flag: a range of processors, by index: the authority to
/// give threads more than the default share of them (`SchedConfigure`).
/// (Bit 0 means device memory on a Frame or Untyped; a Hw capability is
/// never memory.)
pub const FLAG_SCHED: u8 = 1;
/// Hw capability flag: a range of device identities (PCI segment, bus,
/// device, function), the authority to say what those devices reach by DMA
/// and which message interrupts they raise.
pub const FLAG_DMA: u8 = 128;

/// `meta` bits above the depth, for `CapNotice`: the capability is watched
/// (non-Frame: `mnext` is the slot of its notice; Frame: packed into the
/// unused high bits of `badge`/`aux` so mapped Frames remain watchable), or
/// the slot is a notice (`mprev` is the slot it watches). A notice is never
/// copied or watched itself, so ending a watch deletes a leaf and never
/// recurses further.
pub(crate) const META_WATCHED: u64 = 1 << 48;
pub(crate) const META_NOTICE: u64 = 1 << 49;

/// Mask for 4 KiB-aligned 48-bit virtual or physical addresses stored in a
/// Frame slot's `badge` / `aux` (bits 12..48).
pub(crate) const FRAME_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
/// Low bits of a Frame slot's `badge` when donated via `Syscall::Grow`.
pub(crate) const GROW_ASPACE: u64 = 1 << 1;
pub(crate) const GROW_CSPACE: u64 = 1 << 2;
/// `reap` tag for an extended `CapSpace` chunk whose slots are being emptied
/// after its parent `Untyped` was revoked.
pub(crate) const REAP_CS_CHUNK: u64 = 5;

/// Capabilities one `CapRevoke` deletes beside other processors before it
/// takes every lock for the rest: a block of memory has one object or a few.
const REVOKE_BESIDE: usize = 8;

/// One capability slot.
///
/// Field use by type: `badge` is the endpoint or notification badge, the
/// free offset of an Untyped, the end of a Hw range, or the mapped address
/// (plus `MAPPED` and rights) of a Frame; `aux` is the cleared offset of an
/// Untyped or the address space a Frame is mapped in.
#[repr(C, align(64))]
pub struct Slot {
    pub(crate) obj: Word,
    /// Bits 0..8 type (0: empty), 8..16 rights, 16..24 size bits, 24..32 flags, 32..48 depth.
    /// Of an empty slot, the rest says since when ([`Kernel::may_fill`]).
    pub(crate) meta: Word,
    pub(crate) badge: Word,
    pub(crate) aux: Word,
    pub(crate) prev: Word,
    pub(crate) next: Word,
    /// Links in the list of frames mapped into one address space. Of an
    /// Untyped, `mprev` says since when its memory is free
    /// ([`Slot::memory_stamp`]).
    pub(crate) mprev: Word,
    pub(crate) mnext: Word,
}
impl KObj for Slot {}

/// Low bit of a Frame slot's `badge`: the frame is mapped.
pub(crate) const MAPPED: u64 = 1;

/// A decoded capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    /// What it refers to.
    pub ty: ObjectType,
    /// What it permits.
    pub rights: Rights,
    /// Size of the object in bits; for a CapSpace, the number of slots in bits.
    pub bits: u8,
    /// `FLAG_` bits.
    pub flags: u8,
    /// Address of the object (start of the range for Hw).
    pub obj: Paddr,
    /// Type-specific word, see [`Slot`].
    pub badge: u64,
}

impl Slot {
    /// The capability in this slot. Uses Acquire on `meta` so concurrent
    /// insertions under `Kernel::cdt_lock` (`Slot::set` with Release) publish
    /// `obj` and `badge` cleanly on weak-memory architectures and under Miri.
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
    /// The capability in an embedded Thread slot (`aspace`, `ipcbuf`,
    /// `fault_ep`), filled only under `go_global()` and emptied with what it
    /// held left in it ([`Kernel::empty`]), so plain relaxed loads suffice
    /// without inhibiting compiler optimizations on hot paths.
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
    /// AddressSpace physical address of a mapped Frame slot (bits 12..48 of `aux`).
    #[inline(always)]
    pub(crate) fn frame_aspace(&self) -> Paddr {
        self.aux.get() & FRAME_ADDR_MASK
    }
    /// Record mapping `(a, vaddr)` in a Frame slot while preserving any
    /// packed `CapNotice` pointer in the unused upper/lower bits.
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
    /// Clear a Frame slot's mapping fields while preserving any packed
    /// `CapNotice` pointer.
    #[inline(always)]
    pub(crate) fn frame_clear_mapping(&self) {
        let b = self.badge.get();
        self.badge.set(b & !0x0000_FFFF_FFFF_FFFF);
        let ax = self.aux.get();
        self.aux.set(ax & !FRAME_ADDR_MASK);
    }
    /// Notice slot address watching this slot (`META_WATCHED` must be set).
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
    /// Store or clear (`notice == 0`) the notice slot address watching this slot.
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
    /// Memory made from the capability in this slot was let go of beside
    /// other processors, if it is an Untyped's: `stamp` ([`Kernel::stamp`]).
    /// What was let go of last is what its reuse waits for, the first of its
    /// children then, which follows it in the tree.
    fn memory_let_go(&self, stamp: u64) {
        if self.meta.get() & 0xFF == ObjectType::Untyped as u64 {
            self.mprev.set(stamp);
        }
    }
    /// The last such stamp of an Untyped's slot (0: none).
    pub(crate) fn memory_stamp(&self) -> u64 {
        self.mprev.get()
    }
    /// Whether the slot holds no capability.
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

    /// The address of slot `index` of the CapSpace `cs` refers to. Inlined:
    /// a few instructions, on every capability operation (out of line it
    /// cost the page fault 16). Indices beyond the base table fall through
    /// to the cold extension-chunk lookup (`Syscall::Grow`).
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

    /// Donate an unmapped normal RAM `Frame` (`bits >= 13`, sole capability,
    /// `READ|WRITE`) to expand `CapSpace` `cs`'s slot range dynamically.
    /// Slot 0 of the chunk Frame holds the moved Frame capability (with
    /// `GROW_CSPACE` in `badge` and `cs.obj` in `aux`), keeping it in its
    /// ancestor Untyped's CDT so revoking either `cs` or the Untyped cleans
    /// up every slot in the chunk with zero UAF.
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
        // Zero the donated frame so all new slots start empty.
        self.phys.zero(fcap.obj, 1u64 << fcap.bits);
        // Compute the next contiguous slot index across base + existing chunks.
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
        // Move the Frame capability into slot 0 of the chunk itself.
        let chunk = fcap.obj;
        self.move_slot(fs, chunk);
        let s0 = self.slot(chunk);
        s0.badge.set(GROW_CSPACE);
        s0.aux.set(cs.obj);
        s0.mprev.set(next_idx);
        s0.mnext.set(0);
        // Link chunk at tail of CapSpace's extension list (Release publish).
        if tail == cs.obj {
            base_s0.mnext.publish(chunk);
        } else {
            self.slot(tail).mnext.publish(chunk);
        }
        Ok(())
    }

    /// Unlink an extension chunk from its parent `CapSpace` when the chunk's
    /// ancestor `Untyped` is revoked before the `CapSpace` is destroyed.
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

    /// Whether any capability derives from the one in slot `s`.
    pub(crate) fn has_children(&self, s: Paddr) -> bool {
        let n = self.slot(s).next.get();
        n != 0 && self.slot(n).depth() > self.slot(s).depth()
    }

    /// Put `cap` into the empty slot `child` as a child of the capability in `parent`.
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

    /// Put `cap` into the empty slot `new` as a sibling of the capability in
    /// `of`: same parent, same depth, placed just before it.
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

    /// Put `cap` into the empty slot `s` with no ancestor (boot only).
    pub(crate) fn insert_root(&self, s: Paddr, cap: &Cap) {
        self.slot(s).set(cap, 0);
    }

    pub(crate) fn same_obj(&self, s: Paddr, cap: &Cap) -> bool {
        s != 0 && self.slot(s).cap().is_some_and(|c| c.ty == cap.ty && c.obj == cap.obj && c.ty != ObjectType::Hw)
    }

    /// Empty slot `s`. Destroys the object when this was its last
    /// capability; objects that hold slots of their own are queued on the
    /// reap list instead of being emptied here, so this never recurses.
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
                // Queue the chunk's remaining slots to be emptied before its
                // Untyped memory can be reused (`REAP_CS_CHUNK`).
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
            // It may be a running thread's own, on any processor: each
            // looks again at what it should have loaded, told once when
            // this entry lets go of every lock (`shoot_pending`), not once
            // a capability (deleting many kicked every processor as often).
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
            // Whoever listens through this capability (through any, when
            // the notification itself goes) stops waiting.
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
                // Slot 0 of a CapSpace is never used for a capability: it
                // carries the reap link and the size while the space is emptied.
                let s0 = self.slot(cap.obj);
                s0.next.set(self.reap.get());
                s0.badge.set(cap.bits as u64);
                self.reap.set(cap.obj);
                // A watch names its frames by slots of a CapSpace (`watch.rs`).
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

    /// `CapNotice`: watch the capability in slot `watched`, signalling the
    /// notification in slot `n` with `bits` when it is deleted; the notice,
    /// a capability derived from `n` whose badge is `bits`, goes in the
    /// empty slot `notice`.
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
        // A real capability: it goes when the notification does, which
        // ends the watch (`end_watch`) and never leaves it pointing nowhere.
        self.copy(n, notice, Rights::WRITE, bits, false)?;
        let ns = self.slot(notice);
        ns.meta.set(ns.meta.get() | META_NOTICE);
        ns.mprev.set(watched);
        w.set_watch_notice(cap.ty, notice);
        w.meta.set(w.meta.get() | META_WATCHED);
        Ok(())
    }

    /// Slot `s`, about to be emptied, is watched or a notice. A notice ends
    /// its watch; a watched capability's notification is signalled and its
    /// notice deleted (a leaf: never copied, so without children, and never
    /// watched, so this goes no deeper).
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

    /// Empty what is waiting to be emptied. A CapSpace has up to 2^32
    /// slots, and this runs holding every lock: it stops when an interrupt
    /// is pending, every [`REAP_STEP`] slots, and goes on where it stopped
    /// the next time (the CapSpace being emptied and the next slot are kept
    /// in `reaping`, its slot 0). Returns whether nothing is left. What is
    /// left is unreachable (no capability names it) but its memory is not
    /// free: every system call that could reuse memory takes every lock and
    /// finishes this first ([`Kernel::reap_pending`]).
    #[cold]
    #[inline(never)]
    pub(crate) fn drain_reap(&self) -> bool {
        let mut steps = 0u64;
        loop {
            let e = self.reaping.get();
            if e != 0 {
                // A CapSpace part emptied: its size in slot 0's badge, the
                // next slot in its aux.
                let s0 = self.slot(e);
                let n = 1u64 << s0.badge.get();
                let mut i = s0.aux.get().max(1);
                while i < n {
                    // A slot's capability and everything derived from it,
                    // a step a capability: where it stops, the slot's
                    // children that are left are where it goes on.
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
                // Before wiping base slot 0, detach and delete any extension
                // chunks donated via `Syscall::Grow` (each chunk's `clear_slot`
                // queues its slots on `reap` via `REAP_CS_CHUNK`).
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
                    // A destroyed address space's frames (`finalise_aspace`):
                    // it stays first on the list until they are all let go of.
                    let a = e & !7;
                    if !self.forget_maps(a, &mut steps) {
                        return false;
                    }
                    self.reap.set(self.aspace(a).reap_next.get());
                }
                3 => {
                    // A destroyed endpoint/notification's waiters (`finalise_queue`).
                    let q = e & !7;
                    if !self.drain_queue(q, &mut steps) {
                        return false;
                    }
                    self.reap.set(self.queue(q).bound.replace(0));
                }
                4 => {
                    // A destroyed scheduling context's bound threads (`finalise_sched`).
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
                    // An extended CapSpace chunk being emptied (`REAP_CS_CHUNK`).
                    let chunk = e & !7;
                    let s0 = self.slot(chunk);
                    self.reap.set(s0.next.get());
                    s0.next.set(0);
                    s0.aux.set(1);
                    self.reaping.set(chunk);
                }
                _ => {
                    // Off the list before it is emptied: what it holds may put
                    // more on the list.
                    let s0 = self.slot(e);
                    self.reap.set(s0.next.get());
                    s0.next.set(0);
                    s0.aux.set(1);
                    self.reaping.set(e);
                }
            }
        }
    }

    /// Whether emptying is left over from an earlier entry: the caller
    /// (holding every lock) finishes it before anything that could reuse
    /// memory, and is made again when it cannot yet.
    #[inline(always)]
    pub(crate) fn reap_pending(&self) -> bool {
        self.reaping.get() != 0 || self.reap.get() != 0
    }

    /// [`Kernel::delete_shallow`], for an object's embedded slot.
    pub(crate) fn delete_slot_shallow(&self, s: Paddr) {
        self.delete_shallow(s);
    }

    /// Delete the capability in `s` and everything derived from it, a
    /// capability at a time, counting each in `steps`: every [`REAP_STEP`]
    /// of them it asks whether to stop ([`Kernel::must_pause`]), and returns
    /// `false` with what is left of the subtree still in place, to go on
    /// from there. A capability may have as many descendants as there is
    /// memory for slots (64 bytes each): one slot's, emptied in one go
    /// holding every lock, was a stall of the whole machine as long as a
    /// program cared to make it (the 2026-11-27 audit: N1).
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

    /// Delete the capability in `s` and everything derived from it.
    fn delete_shallow(&self, s: Paddr) {
        while self.has_children(s) {
            self.clear_slot(self.slot(s).next.get());
        }
        self.clear_slot(s);
    }

    /// Take the capability tree's lock, unless this entry excludes every
    /// other: whether to let it go ([`Kernel::unlock_cdt`]).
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

    /// Whether this entry shares the machine with others: it holds its
    /// processor's lock, maybe one more, not every one.
    fn shares(&self) -> bool {
        self.ncpu() > 1 && !self.global.get()
    }

    /// When what is let go of in this entry, holding the capability tree's
    /// lock, is settled ([`Kernel::settled`]): slots emptied, and memory
    /// nothing names any more.
    fn stamp(&self) -> u64 {
        self.begun.get() + self.shares() as u64
    }

    /// Whether every processor has left the kernel since what `stamp` says
    /// ([`Kernel::stamp`]): others read slots under their own lock alone, a
    /// word at a time, and use what they find until they leave. If not, the
    /// call that asks is to take every lock, and waits for that instead
    /// ([`Kernel::outwait`]).
    pub(crate) fn is_settled(&self, stamp: u64) -> bool {
        let settled = stamp <= self.settled.get();
        if !settled {
            self.me().unsettled.set(true);
        }
        settled
    }

    /// Whether the empty slot `s` may be filled in this entry, which holds
    /// the capability tree's lock. One emptied beside other processors
    /// ([`Kernel::empty`]) may be half read: what it held is left in it, for
    /// that reader to find whole, until it is settled.
    pub(crate) fn may_fill(&self, s: Paddr) -> bool {
        self.is_settled(self.slot(s).meta.get() >> 8)
    }

    /// Wait until every other processor has been out of the kernel, holding
    /// no lock meanwhile: whoever is in it holds its own, so each is taken
    /// once and let go. All that was let go of before is settled then. Stops
    /// nobody; the caller looks everything up again.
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

    /// Slot `s`, unlinked, holds nothing any more.
    fn empty(&self, s: Paddr) {
        let slot = self.slot(s);
        for link in [&slot.prev, &slot.next, &slot.mprev, &slot.mnext] {
            link.set(0);
        }
        slot.meta.publish(self.stamp() << 8);
    }

    /// Whether the capability `cap` in `s` can be taken out of its slot
    /// beside other processors, holding the capability tree's lock: nothing
    /// watches it, and it is no part of what another processor is doing.
    pub(crate) fn is_loose(&self, s: Paddr, cap: &Cap) -> bool {
        let slot = self.slot(s);
        slot.meta.get() & (META_WATCHED | META_NOTICE) == 0
            && match cap.ty {
                ObjectType::Frame => slot.badge.get() & (MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) == 0,
                // Zeroing its memory needs no lock but the processor's.
                ObjectType::Untyped => !crate::untyped::is_zeroing(slot.aux.load_acquire()),
                // Whoever begins to wait looks its capability up under the
                // queue's owner's lock.
                ObjectType::Endpoint | ObjectType::Notification => self.owned(self.held(), cap.obj) && !self.is_waited_through(s, cap),
                _ => false,
            }
    }

    /// [`Kernel::is_loose`], and so it stays: a frame is claimed as `Map`
    /// claims it, mapped in the address space `space` (0: in none).
    fn claim(&self, s: Paddr, cap: &Cap, space: Paddr) -> bool {
        let slot = self.slot(s);
        let b = slot.badge.load_acquire();
        self.is_loose(s, cap)
            && (cap.ty != ObjectType::Frame
                || (space == if b & MAPPED != 0 { slot.frame_aspace() } else { 0 }) && slot.badge.swap_if(b, b | MAPPING_BUSY))
    }

    /// Delete the capability in `s` for thread `t` beside other processors,
    /// holding the capability tree's lock, if nothing derives from it, it
    /// [is loose](Kernel::is_loose), and it is a frame's or an Untyped's or
    /// not the last to its object: a frame is unmapped first, as `Unmap`
    /// does it. An object that lives on is used by whoever has just looked
    /// the capability up as if before the deletion. Memory that nothing
    /// names any more is not used again before every processor has left the
    /// kernel ([`Slot::memory_stamp`]). `Global` when it takes every lock.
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

    /// `CapDelete` of slot `s`, or `CapRevoke` (`below`) of what derives from
    /// it, for thread `t` beside other processors, as far as
    /// [`Kernel::delete_beside`] goes. `Global`: the rest takes every lock.
    #[inline(never)]
    pub(crate) fn delete_or_revoke(&self, t: Paddr, s: Paddr, below: bool) -> Exit {
        for _ in 0..REVOKE_BESIDE {
            let locked = self.lock_cdt();
            let children = self.has_children(s);
            let exit = match (below, children) {
                (true, true) => self.delete_beside(t, self.slot(s).next.get()),
                // Moved away meanwhile: made again, which finds that.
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

    /// Whether a thread waits, or listens, through slot `s` on the endpoint
    /// or notification `cap` names: what `CapDelete` ends
    /// ([`Kernel::revoke_waiters`], [`Kernel::unlisten`]).
    fn is_waited_through(&self, s: Paddr, cap: &Cap) -> bool {
        let q = self.queue(cap.obj);
        if cap.ty == ObjectType::Notification {
            let l = q.listener().get();
            if l != 0 && self.thread(l).listen_slot.get() == s {
                return true;
            }
        }
        // A parked call came through an endpoint, and is in its list.
        let waiting = if q.kind.get() == crate::ipc::PARKED { 0 } else { q.head.get() };
        [waiting, q.pend_head.get()].into_iter().any(|first| {
            let mut t = first;
            while t != 0 && self.thread(t).via_slot.get() != s {
                t = self.thread(t).rq.right.get();
            }
            t != 0
        })
    }

    /// Delete the capability in slot `s` (no effect on an empty slot).
    /// What that leaves to empty (a large CapSpace) may be left for later
    /// ([`Kernel::drain_reap`]).
    pub(crate) fn delete(&self, s: Paddr) {
        self.delete_shallow(s);
        self.drain_reap();
    }

    /// Delete every capability derived from the one in `s`. Returns `false`
    /// when an interrupt is pending and work remains; the caller restarts.
    pub(crate) fn revoke(&self, s: Paddr) -> bool {
        let mut steps = 0u64;
        while self.has_children(s) {
            self.clear_slot(self.slot(s).next.get());
            steps += 1;
            // Every REAP_STEP capabilities, whether to stop for an
            // interrupt or a processor waiting for a lock (`must_pause`):
            // the interrupt alone left a processor with none pending
            // revoking for as long as the subtree lasted.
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

    /// Move the capability in `s` to the empty slot `d`, holding the
    /// capability tree's lock or every one. `false`, and nothing is changed,
    /// when it takes every one.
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
        // A mapped frame is on its address space's list, by its slot.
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

    /// Move the capability in `src` to the empty slot `dst`, keeping its
    /// place in the derivation tree and its mapping.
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
        // A watch follows its slots (`CapNotice`): each names the other.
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
        // Whoever waits through the capability waits through this slot,
        // which no longer holds it.
        if let Some(c) = s.cap().filter(|c| matches!(c.ty, ObjectType::Endpoint | ObjectType::Notification)) {
            if c.ty == ObjectType::Notification {
                self.unlisten(c.obj, src);
            }
            self.revoke_waiters(src, c.obj);
        }
        if frame {
            // Whoever reads it finds it mapped nowhere, and not to be mapped.
            s.badge.publish(MAPPING_BUSY);
        }
        self.empty(src);
    }
}
