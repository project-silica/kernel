//! Turning Untyped memory into objects.
//!
//! An Untyped is a power-of-two range with a watermark: objects are carved
//! upward from it and the range is reused only after every object made from
//! it is gone (`CapRevoke` on the Untyped). Memory is zeroed before it
//! becomes an object, and how far is remembered: in an Untyped's slot,
//! `badge` is the watermark and `aux` how far it is zero, so that everything
//! from the watermark up to `aux` is zero, always.
//!
//! An object is made holding every processor's lock, but more than a page is
//! zeroed before, holding this processor's alone (`Kernel::clear_ahead`):
//! what could take the memory away (a revocation, another object) needs
//! every lock, this one too. So a program clears the memory it asks for on
//! its own time, and nobody else waits for it. It is done in pieces and
//! stops for an interrupt; made again, the call goes on where it stopped.

use crate::cap::{Cap, FLAG_CACHED, FLAG_DEVICE, FLAG_IO, FLAG_ISOLATED, FLAG_KEPT};
use crate::hal::Hal;
use crate::kernel::{Exit, Kernel};
use crate::mem::Paddr;
use crate::vm::AsHeader;
use silica_abi::{ASPACE_IO, ASPACE_ISOLATED, ASPACE_MIN_BITS, Error, FRAME_CACHED, ObjectType, PAGE_BITS, RETYPE_MAX, Rights};

/// Bytes zeroed between checks for a pending interrupt. Smaller under Miri so
/// preemption tests hit the pause boundary without zeroing 4 MiB in Miri.
#[cfg(not(miri))]
const ZERO_CHUNK: u64 = 1 << 18;
#[cfg(miri)]
const ZERO_CHUNK: u64 = 1 << 12;
/// The most zeroed while every lock is held.
const ZERO_HELD: u64 = 1 << PAGE_BITS;
/// In an Untyped's `aux` (a multiple of the smallest object otherwise): a
/// processor is zeroing beyond it.
const ZEROING: u64 = 1;

/// What a `Retype` makes and of which part of its Untyped.
struct Carve {
    ut: Cap,
    /// Size of each object in bits, as memory and as its capability says.
    obits: u64,
    cbits: u64,
    /// The objects' range in the Untyped.
    start: u64,
    end: u64,
    /// Its memory is to be zero.
    zeroed: bool,
    cached: bool,
    io: bool,
    isolated: bool,
    /// A slot for them may not be filled yet (`Kernel::may_fill`).
    unsettled: bool,
}

/// Whether a processor is zeroing memory of the Untyped whose slot holds
/// `aux`: the slot stays as it is.
pub(crate) fn is_zeroing(aux: u64) -> bool {
    aux & ZEROING != 0
}

/// How far the Untyped whose slot holds `aux` is zero.
pub(crate) fn cleared_to(aux: u64) -> u64 {
    aux & !ZEROING
}

impl<H: Hal> Kernel<H> {
    /// What `retype` with these arguments is to do, checked: nothing is
    /// changed.
    fn carve(&self, us: Paddr, ty: ObjectType, bits: u64, dst: &Cap, index: u64, count: u64) -> Result<Carve, Error> {
        let uslot = self.slot(us);
        let ut = uslot.cap().ok_or(Error::BadCap)?;
        if ut.ty != ObjectType::Untyped {
            return Err(Error::WrongType);
        }
        let kept = ut.flags & FLAG_KEPT != 0;
        let obits = ty.storage_bits(bits)? as u64;
        let cbits = if ty == ObjectType::CapSpace { bits } else { obits };
        if kept && !matches!(ty, ObjectType::Untyped | ObjectType::Frame) {
            return Err(Error::BadArg);
        }
        if count == 0 || count > RETYPE_MAX {
            return Err(Error::BadArg);
        }
        // Only a device's memory has a choice of how it is cached.
        let cached = ty == ObjectType::Frame && bits & FRAME_CACHED != 0;
        if cached && ut.flags & FLAG_DEVICE == 0 {
            return Err(Error::BadArg);
        }
        // An address space for devices: one more page than the smallest,
        // for the table it starts with, and only where an IOMMU exists.
        let io = ty == ObjectType::AddressSpace && bits & ASPACE_IO != 0;
        // Isolated against speculation (`ASPACE_ISOLATED`): threads run in
        // it, so never one for devices.
        let isolated = ty == ObjectType::AddressSpace && bits & ASPACE_ISOLATED != 0;
        if isolated && io {
            return Err(Error::BadArg);
        }
        if io && self.hal.io_top() == 0 {
            return Err(Error::Unsupported);
        }
        if io && obits == ASPACE_MIN_BITS as u64 {
            return Err(Error::BadArg);
        }
        // A child Untyped is strictly smaller than its parent, which bounds
        // how deeply Untypeds nest.
        if obits > ut.bits as u64 || (ty == ObjectType::Untyped && obits == ut.bits as u64) {
            return Err(Error::NoMemory);
        }
        let mut unsettled = false;
        for i in 0..count {
            let s = self.slot_in(dst, index.checked_add(i).ok_or(Error::BadCap)?)?;
            if !self.slot(s).is_empty() {
                return Err(Error::SlotFull);
            }
            unsettled = unsettled || !self.may_fill(s);
        }
        // With nothing made from it left, it begins afresh.
        let used = if self.has_children(us) { uslot.badge.get() } else { 0 };
        let size = 1u64 << obits;
        let start = (used + size - 1) & !(size - 1);
        let end = start.checked_add(count << obits).ok_or(Error::NoMemory)?;
        if end > 1u64 << ut.bits {
            return Err(Error::NoMemory);
        }
        // AddressSpace table pages past header+root are zeroed lazily when
        // first taken (`vm::take_table`), so creating a space pays for 8 KiB
        // (12 KiB for IO) instead of zeroing the entire table pool up front.
        let zeroed = ty != ObjectType::Untyped && ty != ObjectType::AddressSpace && !kept;
        Ok(Carve { ut, obits, cbits, start, end, zeroed, cached, io, isolated, unsettled })
    }

    /// Zero the memory `retype` with these arguments is to use, as far as
    /// more than a page of it is not zero yet, holding at least this
    /// processor's lock. Returns whether to make the call again: an
    /// interrupt or another processor waits, or another processor is zeroing
    /// memory of the same Untyped. What is wrong with the arguments is left
    /// for `retype` to tell.
    pub(crate) fn clear_ahead(&self, us: Paddr, ty: ObjectType, bits: u64, dst: &Cap, index: u64, count: u64) -> bool {
        if self.reap_pending() {
            return false;
        }
        let locked = self.lock_cdt();
        let claimed = (|| -> Option<(Paddr, u64, u64)> {
            let c = self.carve(us, ty, bits, dst, index, count).ok()?;
            let uslot = self.slot(us);
            let used = uslot.badge.get();
            if !c.zeroed || (used != 0 && !self.has_children(us)) {
                return None;
            }
            let aux = uslot.aux.get();
            let at = cleared_to(aux).max(c.start);
            if at >= c.end || c.end - at <= ZERO_HELD {
                return None;
            }
            if is_zeroing(aux) || !uslot.aux.swap_if(aux, aux | ZEROING) {
                return Some((0, 0, 0)); // Contended: retry
            }
            uslot.badge.set(c.start.max(used));
            Some((c.ut.obj, at, c.end))
        })();
        self.unlock_cdt(locked);
        let Some((base, mut at, end)) = claimed else { return false };
        if base == 0 {
            return true;
        }
        let uslot = self.slot(us);
        let turns = self.turns_waited();
        let again = loop {
            let n = ZERO_CHUNK.min(end - at);
            self.phys.zero(base + at, n);
            at += n;
            if at == end {
                break false;
            }
            if self.hal.irq_pending() || self.turns_waited() != turns {
                break true;
            }
        };
        uslot.aux.publish(at);
        again
    }

    /// Create `count` objects of type `ty` from the Untyped in slot `us`,
    /// placing their capabilities in `dst` slots `index..index + count`.
    /// Made again after [`Kernel::clear_ahead`] when it answers `Preempted`.
    pub(crate) fn retype(&self, us: Paddr, ty: ObjectType, bits: u64, dst: &Cap, index: u64, count: u64) -> Result<Exit, Error> {
        let locked = self.lock_cdt();
        if !locked {
            self.shoot_pending();
        }
        let r = self.retype_locked(us, ty, bits, dst, index, count);
        self.unlock_cdt(locked);
        r
    }

    fn retype_locked(&self, us: Paddr, ty: ObjectType, bits: u64, dst: &Cap, index: u64, count: u64) -> Result<Exit, Error> {
        let uslot = self.slot(us);
        if is_zeroing(uslot.aux.load_acquire()) {
            return Ok(Exit::Preempted);
        }
        let Carve { ut, obits, cbits, start, end, zeroed, cached, io, isolated, unsettled } =
            self.carve(us, ty, bits, dst, index, count)?;
        if unsettled {
            return Ok(Exit::Global);
        }
        let size = 1u64 << obits;
        // Nothing made from it is left, and something was: it is all to be
        // zeroed again. (Nothing was: what is zeroed stays so.) Another
        // processor may still be at what the last one named.
        if uslot.badge.get() != 0 && !self.has_children(us) {
            if !self.is_settled(uslot.memory_stamp()) {
                return Ok(Exit::Global);
            }
            uslot.badge.set(0);
            uslot.aux.set(0);
        }
        if zeroed {
            let at = uslot.aux.get().max(start);
            if at < end {
                if end - at > ZERO_HELD {
                    return Ok(Exit::Preempted);
                }
                self.phys.zero(ut.obj + at, end - at);
                uslot.aux.set(end);
            }
        }
        // Used from here on, whatever becomes of the objects.
        uslot.badge.set(end);
        let cleared = uslot.aux.get();
        for i in 0..count {
            let obj = ut.obj + start + (i << obits);
            let mut cap = Cap { ty, rights: Rights::ALL, bits: cbits as u8, flags: ut.flags, obj, badge: 0 };
            match ty {
                ObjectType::Thread => {
                    self.hal.init_thread(&self.phys, obj);
                    // No time yet: it runs once its maker binds it to a
                    // scheduling context, on that context's processor
                    // (until then it is nowhere in particular: here).
                    self.thread(obj).cpu.set(self.hal.cpu() as u64);
                }
                ObjectType::SchedContext => self.init_sched(obj),
                ObjectType::AddressSpace => {
                    self.phys.zero(obj, if io { 3 } else { 2 } << PAGE_BITS);
                    self.phys.obj::<AsHeader>(obj).bits.set(obits);
                    if io {
                        cap.flags |= FLAG_IO;
                        self.init_io_space(obj);
                    } else {
                        self.hal.init_root(&self.phys, obj + (1 << PAGE_BITS));
                        if isolated {
                            cap.flags |= FLAG_ISOLATED;
                            // Before any thread can run in it: switches look from now on.
                            self.isolating.store(true, core::sync::atomic::Ordering::Release);
                        }
                    }
                }
                _ => {}
            }
            if ty == ObjectType::Frame {
                cap.rights = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::EXEC.0);
                if cached {
                    cap.flags |= FLAG_CACHED;
                    cap.rights = Rights(Rights::READ.0 | Rights::WRITE.0);
                }
            }
            let s = self.slot_in(dst, index + i)?;
            self.insert_child(us, s, &cap)?;
            if ty == ObjectType::Untyped {
                // The part of the child the parent had already zeroed.
                let off = start + (i << obits);
                self.slot(s).aux.set(cleared.saturating_sub(off).min(size));
            }
        }
        Ok(Exit::Done)
    }
}
