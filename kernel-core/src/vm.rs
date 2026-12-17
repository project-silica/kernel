//! Address spaces: four-level page tables whose table pages come from the
//! AddressSpace object itself, and the list of frames mapped into each.
//!
//! An AddressSpace object of `2^bits` bytes is a header page, the root
//! table, and `2^(bits-12) - 2` pages that become page tables on demand.
//! When they run out, `Map` fails with `NoMemory`.
//!
//! An address space made for devices (`ASPACE_IO`) is the same object with
//! tables in the IOMMU's format: the frames mapped in it are what the
//! devices attached to it reach by DMA, at the addresses they are mapped
//! at. Its first table page is put under the root's entry 0 when it is
//! made, so an IOMMU that walks one level less can be pointed at it.

use crate::cap::{FLAG_CACHED, FLAG_DEVICE, MAPPED, REAP_STEP};
use crate::hal::{Cache, Hal};
use crate::kernel::Kernel;
use crate::mem::{KObj, Paddr};
use core::cell::Cell;
use silica_abi::{Error, LARGE_BITS, PAGE_BITS, Rights};

/// Number of VA-hashed mapping buckets in [`AsHeader::maps`] (slot
/// `MAP_BUCKETS` holds frames that straddle a 2 MiB boundary).
pub(crate) const MAP_BUCKETS: usize = 64;

/// Header page of an AddressSpace object.
/// Hot fields (`bits`, `used`, `io`, `free`, `nfree`, `dead`, `only_cpu`)
/// stay in the first cache line for `Map`/`Unmap` fast paths.
#[repr(C, align(64))]
pub struct AsHeader {
    /// Size of the whole object in bits.
    pub(crate) bits: Cell<u64>,
    /// Table pages handed out so far.
    pub(crate) used: Cell<u64>,
    /// Not 0: an address space for devices.
    pub(crate) io: Cell<u64>,
    /// Devices attached to it (a device address space).
    pub(crate) attached: Cell<u64>,
    /// Table pages given back (their mappings all gone), linked through
    /// their first word, and how many: taken before new ones.
    pub(crate) free: Cell<Paddr>,
    pub(crate) nfree: Cell<u64>,
    /// Not 0: its last capability is gone, and its frames' slots are let
    /// go of a part at a time from the reap list (`drain_reap`), linked
    /// through `reap_next`, while nothing can reuse its memory
    /// ([`Kernel::reap_pending`]). A frame mapped in it is free to map
    /// again meanwhile (`map_locked` lets go of it there).
    pub(crate) dead: Cell<u64>,
    /// Processor affinity of threads ever configured/bound to this space:
    /// `0` = none yet, `cpu + 1` = only `cpu`, `u64::MAX` = more than one CPU.
    /// Updated only under `go_global()` so local `Unmap` can prove no other
    /// CPU caches or runs in this space.
    pub(crate) only_cpu: Cell<u64>,
    /// Mapped frame capabilities bucketed by `(vaddr >> LARGE_BITS) & 63`.
    pub(crate) maps: [Cell<Paddr>; MAP_BUCKETS],
    /// A device address space: accesses its devices were refused (by the
    /// IOMMU), and a capability to the notification told of each, given
    /// by whoever attached a device (`DeviceAttach`).
    pub(crate) faults: Cell<u64>,
    pub(crate) fault_note: crate::cap::Slot,
    pub(crate) reap_next: Cell<Paddr>,
    /// The unmaps of a range that stopped part way (`unmap_range`), one a
    /// thread, and how many are in use.
    pub(crate) sweeps: [Sweep; SWEEPS],
    pub(crate) nsweeps: Cell<u64>,
}
impl KObj for AsHeader {}

/// Unmaps of a range stopped part way kept at once in one address space:
/// a seventeenth, made beside sixteen others stopped in the same space,
/// takes the oldest one's place (that call starts over), so only so many
/// holders of the space's write right at once can hold one another back.
pub(crate) const SWEEPS: usize = 16;

/// An unmap of a range that stopped part way (`unmap_range`): the ticket
/// of the thread making it (`Thread::sweep_ticket`; 0: unused), its range,
/// the virtual address cursor it goes on from, and how many it unmapped.
/// Because the cursor is a virtual address rather than a slot pointer,
/// concurrent unmaps or `CapMove`s never invalidate a paused sweep.
#[repr(C)]
pub(crate) struct Sweep {
    pub(crate) ticket: Cell<u64>,
    pub(crate) start: Cell<u64>,
    pub(crate) end: Cell<u64>,
    pub(crate) at: Cell<u64>,
    pub(crate) n: Cell<u64>,
}
// The page's upper half is the architecture's (processors' identifiers, the
// IOMMU's domain).
const _: () = assert!(core::mem::size_of::<AsHeader>() <= 2048);

impl AsHeader {
    /// Where its fault notification's slot is, in the object at `a`.
    pub(crate) fn fault_note_slot(a: Paddr) -> Paddr {
        a + core::mem::offset_of!(AsHeader, fault_note) as u64
    }
}

const PAGE: u64 = 1 << PAGE_BITS;

#[inline(always)]
fn va_bucket(va: u64) -> usize {
    ((va >> LARGE_BITS) as usize) & (MAP_BUCKETS - 1)
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn aspace_replace_head(&self, a: Paddr, vaddr: u64, _bits: u8, dst: Paddr) {
        self.aspace(a).maps[va_bucket(vaddr)].set(dst);
    }

    #[inline(always)]
    fn unlink_mapping(&self, h: &AsHeader, fs: Paddr, vaddr: u64) {
        let slot = self.slot(fs);
        let (p, n) = (slot.mprev.get(), slot.mnext.get());
        if p != 0 {
            self.slot(p).mnext.set(n);
        } else {
            h.maps[va_bucket(vaddr)].set(n);
        }
        if n != 0 {
            self.slot(n).mprev.set(p);
        }
        slot.badge.set(0);
        slot.aux.set(0);
        slot.mprev.set(0);
        slot.mnext.set(0);
    }

    #[cold]
    fn find_slot_in_list(&self, mut s: Paddr, va: u64) -> Option<(Paddr, u64)> {
        while s != 0 {
            let slot = self.slot(s);
            let fva = slot.badge.get() & !(PAGE - 1);
            let bits = slot.cap().map_or(PAGE_BITS, |c| c.bits);
            let fend = fva.saturating_add(1u64 << bits);
            if va >= fva && va < fend {
                return Some((s, fend));
            }
            s = slot.mnext.get();
        }
        None
    }

    #[cold]
    fn find_mapped_slot(&self, h: &AsHeader, va: u64) -> Option<(Paddr, u64)> {
        let b = va_bucket(va);
        if let Some(found) = self.find_slot_in_list(h.maps[b].get(), va) {
            return Some(found);
        }
        // Only reached when a present leaf belongs to a frame whose start lies
        // in an earlier 2 MiB window (straddling or > 2 MiB frame).
        for step in 1..MAP_BUCKETS {
            let idx = b.wrapping_sub(step) & (MAP_BUCKETS - 1);
            if let Some(found) = self.find_slot_in_list(h.maps[idx].get(), va) {
                return Some(found);
            }
        }
        None
    }
    pub(crate) fn aspace(&self, a: Paddr) -> &AsHeader {
        self.phys.obj(a)
    }

    /// Make the new AddressSpace object at `a` one for devices.
    pub(crate) fn init_io_space(&self, a: Paddr) {
        let h = self.aspace(a);
        h.io.set(1);
        h.used.set(1);
        self.phys.word(a + PAGE).set(H::io_pte_table(a + 2 * PAGE));
        self.hal.io_clean(&self.phys, a + PAGE, (2 * PAGE) as usize);
    }

    /// The level frames of `2^bits` bytes are mapped at in an address
    /// space (`io`: one for devices), and the bytes one entry there maps (a
    /// power of two). Inlined: out of line, the page fault paid for a
    /// division by the step its caller could no longer see.
    #[inline(always)]
    fn leaf(&self, bits: u8, io: bool) -> (u8, u64) {
        if bits >= LARGE_BITS && (!io || self.hal.io_large()) { (1, 1 << LARGE_BITS) } else { (0, PAGE) }
    }

    /// The device with identity `id` reaches memory through the device
    /// address space `a` from now on (0: reaches nothing).
    pub(crate) fn attach(&self, id: u64, a: Paddr) -> Result<(), Error> {
        let old = self.hal.io_attach(&self.phys, id, if a == 0 { 0 } else { a + PAGE })?;
        if old != 0 {
            let h = self.aspace(old - PAGE);
            h.attached.set(h.attached.get() - 1);
        }
        if a != 0 {
            let h = self.aspace(a);
            h.attached.set(h.attached.get() + 1);
        }
        Ok(())
    }

    /// Walk to the requested level, stopping at a missing entry or a leaf.
    fn walk(&self, a: Paddr, va: u64, level: u8) -> (&Cell<u64>, u8) {
        let (p, at) = self.walk_to(a, va, level);
        (self.phys.word(p), at)
    }

    /// [`Kernel::walk`], giving where the entry is.
    #[inline(always)]
    fn walk_to(&self, a: Paddr, va: u64, level: u8) -> (Paddr, u8) {
        let mut table = a + PAGE;
        let mut at = 3;
        loop {
            let p = table + ((va >> (PAGE_BITS + 9 * at)) & 511) * 8;
            let value = self.phys.word(p).get();
            if at == level || !H::pte_present(value) || H::pte_is_leaf(value, at) {
                return (p, at);
            }
            table = H::pte_addr(value);
            at -= 1;
        }
    }

    /// Check both overlap and table capacity without changing the address
    /// space. Each missing subtree is counted once, even for a frame that
    /// crosses several table boundaries. Inlined into `map`, its one
    /// caller: the call measured 23 instructions on the page fault's path.
    /// Returns the walk to `va` (where its entry is, and at what level the
    /// walk stopped), which nothing changes before `map` uses it: `map`
    /// does not walk to its first address twice. `va < end` (a frame is
    /// never empty).
    #[inline(always)]
    fn check_map(&self, a: Paddr, mut va: u64, end: u64, level: u8) -> Result<(Paddr, u8), Error> {
        let h = self.aspace(a);
        let mut available = (1 << (h.bits.get() - PAGE_BITS as u64)) - 2 - h.used.get() + h.nfree.get();
        let first = self.walk_to(a, va, level);
        let (mut p, mut at) = first;
        loop {
            if H::pte_present(self.phys.word(p).get()) {
                return Err(Error::Overlap);
            }
            let span = 1 << (PAGE_BITS + 9 * at);
            let stop = end.min((va | (span - 1)) + 1);
            for parent in level + 1..=at {
                let shift = PAGE_BITS + 9 * parent;
                let tables = ((stop - 1) >> shift) - (va >> shift) + 1;
                available = available.checked_sub(tables).ok_or(Error::NoMemory)?;
            }
            va = stop;
            if va >= end {
                return Ok(first);
            }
            (p, at) = self.walk_to(a, va, level);
        }
    }

    /// Map the frame in slot `fs` at `vaddr` in address space `a`.
    /// Holds the structure lock unless the caller holds every lock or
    /// there is one processor (see `smp.rs`).
    pub(crate) fn map(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        // Mapping for a device is a copy of its own, reached by a tail call
        // before anything else is live: a page fault's cure pays one test
        // for it (measured: dispatching after taking the lock kept values
        // alive across the call, 20 instructions a fault).
        if self.aspace(a).io.get() != 0 {
            return self.map_io(a, fs, vaddr, rights);
        }
        self.map_with_lock::<false, false>(a, fs, vaddr, rights)
    }

    /// Map a non-executable device frame write-combining (`MAP_WRITE_COMBINE`).
    #[cold]
    #[inline(never)]
    pub(crate) fn map_wc(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        if self.aspace(a).io.get() != 0 {
            return Err(Error::BadArg);
        }
        self.map_with_lock::<false, true>(a, fs, vaddr, rights)
    }

    #[cold]
    #[inline(never)]
    fn map_io(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        self.map_with_lock::<true, false>(a, fs, vaddr, rights)
    }

    /// Record that a thread on `cpu` uses address space `a` (under `go_global()` or boot).
    pub(crate) fn aspace_used_on(&self, a: Paddr, cpu: usize) {
        let h = self.aspace(a);
        let tag = cpu as u64 + 1;
        let cur = h.only_cpu.get();
        if cur == 0 {
            h.only_cpu.set(tag);
        } else if cur != tag {
            h.only_cpu.set(u64::MAX);
        }
    }

    #[inline(always)]
    fn map_with_lock<const IO: bool, const WC: bool>(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        let shared = self.ncpu() > 1 && !self.global.get();
        if shared {
            let me = self.me();
            self.structure.lock_while(|began| self.lock_wait_turn(me, &self.structure, began));
        } else {
            // In a global entry that removed mappings (`shoot_later`), the
            // others are told before a table page or a frame given back
            // can be used again: one of them may still cache a table at
            // the level it was, and walk it as whatever it becomes (the
            // review of audit-kernel-stalls). (A local entry has nothing
            // to tell: it is told when every lock goes.)
            self.shoot_pending();
        }
        let r = self.map_locked::<IO, WC>(a, fs, vaddr, rights);
        if shared {
            self.structure.unlock();
        }
        r
    }

    #[inline(always)]
    fn map_locked<const IO: bool, const WC: bool>(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        let slot = self.slot(fs);
        let cap = slot.cap().ok_or(Error::BadCap)?;
        if slot.badge.get() & MAPPED != 0 {
            // Still listed in an address space that is gone, whose frames
            // are let go of a part at a time (`finalise_aspace`): it is
            // not mapped anywhere, and is taken off that list here. (The
            // list is changed only holding this lock or every lock.)
            let was = self.aspace(slot.aux.get());
            if was.dead.get() == 0 {
                return Err(Error::Mapped);
            }
            self.forget_mapping(was, fs);
        }
        if !cap.rights.has(rights) || !rights.has(Rights::READ) || rights.has(Rights(Rights::WRITE.0 | Rights::EXEC.0)) {
            // W^X: no mapping is both writable and executable.
            return Err(if cap.rights.has(rights) { Error::BadArg } else { Error::NoRights });
        }
        let device = cap.flags & (FLAG_DEVICE | FLAG_CACHED) == FLAG_DEVICE;
        if WC && (IO || !device || rights.has(Rights::EXEC)) {
            return Err(Error::BadArg);
        }
        let (level, step) = self.leaf(cap.bits, IO);
        let size = 1u64 << cap.bits;
        let top = if IO { self.hal.io_top() } else { H::USER_TOP };
        // Executing means nothing to a device. No mapping writes more
        // than MAP_MAX_ENTRIES entries (nor its unmapping clears more).
        // Smaller under Miri so boundary tests fit in 16 MiB instead of 1 GiB.
        #[cfg(not(miri))]
        const MAP_MAX: u64 = silica_abi::MAP_MAX_ENTRIES;
        #[cfg(miri)]
        const MAP_MAX: u64 = 512;
        if vaddr & (step - 1) != 0 || vaddr >= top || size > top - vaddr || (IO && rights.has(Rights::EXEC)) || size / step > MAP_MAX {
            return Err(Error::BadArg);
        }
        let first = self.check_map(a, vaddr, vaddr + size, level)?;
        let cache = if WC {
            Cache::WriteCombine
        } else if device {
            Cache::Device
        } else {
            Cache::Normal
        };
        // Taken only now: live across the check, it cost the page fault
        // spills (measured).
        let h = self.aspace(a);
        if !IO && size == step {
            let (mut entry_pa, at) = first;
            let mut entry = self.phys.word(entry_pa);
            for child in (level..at).rev() {
                let page = self.take_table(a, h);
                entry.set(H::pte_table(page));
                entry_pa = page + ((vaddr >> (PAGE_BITS + 9 * child)) & 511) * 8;
                entry = self.phys.word(entry_pa);
            }
            entry.set(H::pte_leaf(cap.obj, rights, level, cache));
        } else {
            let (mut clean_lo, mut clean_hi) = (0u64, 0u64);
            for i in 0..size / step {
                let va = vaddr + i * step;
                // The first entry's walk was made by the check: not again.
                let (mut entry_pa, at) = if i == 0 { first } else { self.walk_to(a, va, level) };
                let mut entry = self.phys.word(entry_pa);
                for child in (level..at).rev() {
                    // Zero already: a new one was zeroed with the object (Retype),
                    // one given back was empty but for its link (`take_table`).
                    let page = self.take_table(a, h);
                    if IO {
                        self.hal.io_clean(&self.phys, page, PAGE as usize);
                    }
                    entry.set(if IO { H::io_pte_table(page) } else { H::pte_table(page) });
                    if IO {
                        self.hal.io_clean(&self.phys, entry_pa, 8);
                    }
                    entry_pa = page + ((va >> (PAGE_BITS + 9 * child)) & 511) * 8;
                    entry = self.phys.word(entry_pa);
                }
                let frame = cap.obj + i * step;
                entry.set(if IO { H::io_pte_leaf(frame, rights, level) } else { H::pte_leaf(frame, rights, level, cache) });
                if IO {
                    if entry_pa == clean_hi {
                        clean_hi += 8;
                    } else {
                        if clean_hi > clean_lo {
                            self.hal.io_clean(&self.phys, clean_lo, (clean_hi - clean_lo) as usize);
                        }
                        clean_lo = entry_pa;
                        clean_hi = entry_pa + 8;
                    }
                }
            }
            if IO && clean_hi > clean_lo {
                self.hal.io_clean(&self.phys, clean_lo, (clean_hi - clean_lo) as usize);
            }
            if IO && h.attached.get() != 0 {
                self.hal.io_mapped(&self.phys, a + PAGE);
            }
        }
        if !IO && rights.has(Rights::EXEC) {
            self.hal.sync_icache(&self.phys, cap.obj, size as usize);
        }
        slot.badge.set(vaddr | MAPPED);
        slot.aux.set(a);
        let head = &h.maps[va_bucket(vaddr)];
        let old = head.get();
        debug_assert_eq!(slot.mprev.get(), 0);
        slot.mnext.set(old);
        if old != 0 {
            self.slot(old).mprev.set(fs);
        }
        head.set(fs);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn unmap_slot_io(&self, fs: Paddr, a: Paddr, vaddr: u64, bits: u8) {
        let h = self.aspace(a);
        let (level, step) = self.leaf(bits, true);
        let size = 1u64 << bits;
        let n = size / step;
        let mut last = 0;
        let (mut clean_lo, mut clean_hi) = (0u64, 0u64);
        for i in 0..n {
            let (p, at) = self.walk_to(a, vaddr + i * step, level);
            debug_assert_eq!(at, level);
            self.phys.word(p).set(0);
            if p == clean_hi {
                clean_hi += 8;
            } else {
                if clean_hi > clean_lo {
                    self.hal.io_clean(&self.phys, clean_lo, (clean_hi - clean_lo) as usize);
                }
                clean_lo = p;
                clean_hi = p + 8;
            }
            last = p;
        }
        if clean_hi > clean_lo {
            self.hal.io_clean(&self.phys, clean_lo, (clean_hi - clean_lo) as usize);
        }
        let in_table = last & (PAGE - 1);
        let still_used = if (n - 1) * 8 <= in_table {
            let table = last - in_table;
            let first = last - (n - 1) * 8;
            let live = |p: Paddr| self.phys.word(p).get() != 0;
            (in_table != PAGE - 8 && live(last + 8)) || (first != table && live(first - 8)) || !self.page_zero(table)
        } else {
            false
        };
        if !still_used {
            self.prune(a, vaddr, vaddr + size, level, true);
        }
        // Nothing is cached of an address space no device uses.
        if h.attached.get() != 0 {
            self.hal.io_flush(&self.phys, a + PAGE);
        }
        self.unlink_mapping(h, fs, vaddr);
    }

    /// Unmap a single frame slot `fs`, running under `structure.lock()` when
    /// invoked from a local SMP entry (avoiding `go_global()` for private or
    /// device address spaces). Returns `false` only if a concurrent `Map`
    /// moved `fs` into a multi-CPU space between `is_local` and taking
    /// `structure.lock()`, signalling the caller to retry globally.
    pub(crate) fn unmap_slot_with_lock(&self, fs: Paddr) -> bool {
        if self.ncpu() == 1 || self.global.get() {
            self.unmap_slot(fs);
            return true;
        }
        let me = self.me();
        self.structure.lock_while(|began| self.lock_wait_turn(me, &self.structure, began));
        let done = self.unmap_slot_local(fs);
        self.structure.unlock();
        done
    }

    fn unmap_slot_local(&self, fs: Paddr) -> bool {
        let slot = self.slot(fs);
        let Some(cap) = slot.cap() else { return true };
        if slot.badge.get() & MAPPED == 0 {
            return true;
        }
        let (a, vaddr) = (slot.aux.get(), slot.badge.get() & !(PAGE - 1));
        let h = self.aspace(a);
        if h.dead.get() != 0 {
            self.forget_mapping(h, fs);
            return true;
        }
        if h.io.get() != 0 {
            self.unmap_slot_io(fs, a, vaddr, cap.bits);
            return true;
        }
        let only = h.only_cpu.get();
        if only != 0 && only != self.hal.cpu() as u64 + 1 {
            return false;
        }
        let (level, step) = self.leaf(cap.bits, false);
        let size = 1u64 << cap.bits;
        let n = size / step;
        let mut last = 0;
        for i in 0..n {
            let (p, at) = self.walk_to(a, vaddr + i * step, level);
            debug_assert_eq!(at, level);
            self.phys.word(p).set(0);
            last = p;
        }
        let in_table = last & (PAGE - 1);
        let still_used = if (n - 1) * 8 <= in_table {
            let table = last - in_table;
            let first = last - (n - 1) * 8;
            let live = |p: Paddr| self.phys.word(p).get() != 0;
            (in_table != PAGE - 8 && live(last + 8)) || (first != table && live(first - 8)) || !self.page_zero(table)
        } else {
            false
        };
        if !still_used {
            self.prune(a, vaddr, vaddr + size, level, false);
        }
        self.hal.tlb_flush(a + PAGE, vaddr, size);
        self.unlink_mapping(h, fs, vaddr);
        true
    }

    /// Remove the mapping made through the frame capability in slot `fs`.
    pub(crate) fn unmap_slot(&self, fs: Paddr) {
        let slot = self.slot(fs);
        let Some(cap) = slot.cap() else { return };
        if slot.badge.get() & MAPPED == 0 {
            return;
        }
        let (a, vaddr) = (slot.aux.get(), slot.badge.get() & !(PAGE - 1));
        let h = self.aspace(a);
        if h.io.get() != 0 {
            self.unmap_slot_io(fs, a, vaddr, cap.bits);
            return;
        }
        let (level, step) = self.leaf(cap.bits, false);
        let size = 1u64 << cap.bits;
        let still_used = if size == step {
            let (p, at) = self.walk_to(a, vaddr, level);
            debug_assert_eq!(at, level);
            self.phys.word(p).set(0);
            let in_table = p & (PAGE - 1);
            let table = p - in_table;
            let live = |q: Paddr| self.phys.word(q).get() != 0;
            (in_table != PAGE - 8 && live(p + 8)) || (in_table != 0 && live(p - 8)) || !self.page_zero(table)
        } else {
            let n = size / step;
            let mut last = 0;
            for i in 0..n {
                let (p, at) = self.walk_to(a, vaddr + i * step, level);
                debug_assert_eq!(at, level);
                self.phys.word(p).set(0);
                last = p;
            }
            let in_table = last & (PAGE - 1);
            if (n - 1) * 8 <= in_table {
                let table = last - in_table;
                let first = last - (n - 1) * 8;
                let live = |p: Paddr| self.phys.word(p).get() != 0;
                (in_table != PAGE - 8 && live(last + 8)) || (first != table && live(first - 8)) || !self.page_zero(table)
            } else {
                false
            }
        };
        if !still_used {
            self.prune(a, vaddr, vaddr + size, level, false);
        }
        self.hal.tlb_flush(a + PAGE, vaddr, size);
        self.shoot_later(a + PAGE, vaddr, size);
        self.unlink_mapping(h, fs, vaddr);
    }

    /// The IOMMU refused accesses of the devices named by `sids` (source
    /// identifiers): each one's device address space counts it (`Inspect`)
    /// and its fault notification, if its attacher gave one, is signalled.
    /// Called by the architecture's fault interrupt holding this
    /// processor's lock; `space_of` finds a device's space as
    /// [`Hal::io_attach`] named it, looked up again holding every lock (it
    /// may have been destroyed since the fault was recorded).
    pub fn device_faults(&self, sids: &[u16], space_of: impl Fn(u16) -> Paddr) {
        if sids.is_empty() {
            return;
        }
        let global = self.ncpu() > 1;
        if global {
            self.go_global();
        }
        for &sid in sids {
            let root = space_of(sid);
            if root == 0 {
                continue;
            }
            let a = root - PAGE;
            let h = self.aspace(a);
            h.faults.set(h.faults.get() + 1);
            if let Some(n) = self.slot(AsHeader::fault_note_slot(a)).cap() {
                self.signal(n.obj, n.badge.max(1));
            }
        }
        if global {
            self.go_local();
        }
    }

    /// Remove every mapping of address space `a` that overlaps `start` to
    /// `end`, each whole, whoever holds its frame; returns how many.
    ///
    /// Page-table-directed (`SPEC.md` §5.1): walks the 4-level page table
    /// across `[start, end)`, skipping unmapped subtrees in O(1) at the
    /// highest empty level and looking up each present leaf's frame slot in
    /// its 2 MiB VA bucket (`AsHeader::maps`) or `large_maps` without ever
    /// scanning unrelated mappings. Every [`REAP_STEP`] steps it checks
    /// [`Kernel::must_pause`] and saves its VA cursor in [`Sweep`].
    #[cold]
    pub(crate) fn unmap_range(&self, t: Paddr, a: Paddr, start: u64, end: u64) -> Option<u64> {
        let h = self.aspace(a);
        let th = self.thread(t);
        let ticket = th.sweep_ticket.replace(0);
        let mut from = None;
        if ticket != 0 && h.nsweeps.get() != 0 {
            for w in &h.sweeps {
                if w.ticket.get() == ticket {
                    if (w.start.get(), w.end.get()) == (start, end) {
                        from = Some((w.at.get(), w.n.get()));
                    }
                    w.ticket.set(0);
                    h.nsweeps.set(h.nsweeps.get() - 1);
                    break;
                }
            }
        }
        let top = if h.io.get() != 0 { self.hal.io_top() } else { H::USER_TOP };
        let limit = end.min(top);
        let first_va = start & !(PAGE - 1);
        if start >= top {
            return Some(from.map_or(0, |(_, n)| n));
        }
        if start == end {
            // Match the half-open overlap predicate `fva < end && fend > start`
            // for a zero-length point strictly inside an existing mapping.
            let (p, _) = self.walk_to(a, first_va, 0);
            if H::pte_present(self.phys.word(p).get())
                && let Some((fs, fend)) = self.find_mapped_slot(h, first_va)
            {
                let fva = self.slot(fs).badge.get() & !(PAGE - 1);
                if fva < end && fend > start {
                    self.unmap_slot(fs);
                    return Some(1);
                }
            }
            return Some(0);
        }
        if start > limit {
            return Some(from.map_or(0, |(_, n)| n));
        }
        let (mut va, mut n) = from.unwrap_or((first_va, 0));
        if va < first_va {
            va = first_va;
        }
        let mut steps = 0u64;
        while va < limit {
            let (p, at) = self.walk_to(a, va, 0);
            let val = self.phys.word(p).get();
            let span = 1u64 << (PAGE_BITS as u32 + 9 * at as u32);
            if !H::pte_present(val) {
                let Some(next) = (va & !(span - 1)).checked_add(span) else { break };
                va = next;
            } else if let Some((fs, fend)) = self.find_mapped_slot(h, va) {
                self.unmap_slot(fs);
                n += 1;
                va = fend.max(va.saturating_add(span));
            } else {
                let Some(next) = va.checked_add(span) else { break };
                va = next;
            }
            steps += 1;
            if va < limit && steps.is_multiple_of(REAP_STEP) && self.must_pause() {
                self.keep_sweep(h, th, start, end, va, n);
                return None;
            }
        }
        Some(n)
    }

    /// Keep where thread `th`'s unmap of `start` to `end` stopped: at virtual
    /// address `at`, `n` unmapped so far. In a free place of the space's,
    /// else the oldest one's (that call starts over).
    fn keep_sweep(&self, h: &AsHeader, th: &crate::thread::Thread, start: u64, end: u64, at: u64, n: u64) {
        let ticket = self.sweep_tickets.get() + 1;
        self.sweep_tickets.set(ticket);
        let w = match h.sweeps.iter().find(|w| w.ticket.get() == 0) {
            Some(w) => {
                h.nsweeps.set(h.nsweeps.get() + 1);
                w
            }
            None => h.sweeps.iter().min_by_key(|w| w.ticket.get()).unwrap_or(&h.sweeps[0]),
        };
        w.ticket.set(ticket);
        w.start.set(start);
        w.end.set(end);
        w.at.set(at);
        w.n.set(n);
        th.sweep_ticket.set(ticket);
    }

    /// A table page for address space `a`: one given back, else a new one
    /// from its pool (the caller has checked there is one, `check_map`).
    #[inline(always)]
    fn take_table(&self, a: Paddr, h: &AsHeader) -> Paddr {
        let f = h.free.get();
        if f != 0 {
            // A table page given back may still be cached by another
            // processor at whatever level it was: it is reused only once
            // they have been told (`map_with_lock` sees to it).
            debug_assert!(self.me().shoot.get() != a + PAGE, "a table page is reused before the others are told it was given back");
            h.free.set(self.phys.word(f).get());
            self.phys.word(f).set(0);
            h.nfree.set(h.nfree.get() - 1);
            return f;
        }
        let used = h.used.get();
        h.used.set(used + 1);
        let page = a + (used + 2) * PAGE;
        // Fresh table pages past header+root are zeroed on first allocation
        // rather than during AddressSpace Retype.
        self.phys.zero(page, PAGE);
        page
    }

    /// Entries of `level` in `[start, end)` of address space `a` were just
    /// cleared: each table on their walks below the root that holds nothing
    /// any more is unlinked from its parent and given back, lowest first so
    /// that its parent may be empty in turn. A device space's first table,
    /// under the root's entry 0 from its making, stays (`init_io_space`).
    #[cold]
    #[inline(never)]
    fn prune(&self, a: Paddr, start: u64, end: u64, level: u8, io: bool) {
        let h = self.aspace(a);
        // One table of leaves at a time: the walk to it gives every table
        // above it, and the first that still holds something ends the look
        // upward (nothing above a live table is empty).
        let span = 1u64 << (PAGE_BITS as u32 + 9 * (level as u32 + 1));
        let mut v = start;
        while v < end {
            let chunk_end = end.min((v & !(span - 1)).saturating_add(span));
            // The entries naming each table on the walk, root down: at
            // levels 3, 2 and 1 (only those above the leaves are used).
            let mut parents = [None; 4];
            let mut table = a + PAGE;
            for at in (level + 1..=3).rev() {
                let ep = table + ((v >> (PAGE_BITS as u32 + 9 * at as u32)) & 511) * 8;
                let ev = self.phys.word(ep).get();
                if !H::pte_present(ev) || H::pte_is_leaf(ev, at) {
                    break;
                }
                parents[at as usize] = Some(ep);
                table = H::pte_addr(ev);
            }
            for l in level..3 {
                let Some(parent_pa) = parents[l as usize + 1] else { break };
                let parent = self.phys.word(parent_pa);
                let table = H::pte_addr(parent.get());
                // The entries of this table in the range: cleared at the
                // leaves' level, maybe not above it.
                let shift = PAGE_BITS as u32 + 9 * l as u32;
                let (lo, hi) = ((v >> shift) & 511, ((chunk_end - 1) >> shift) & 511);
                if (io && table == a + 2 * PAGE) || !self.table_empty(table, lo, hi, l == level) {
                    break;
                }
                parent.set(0);
                if io {
                    self.hal.io_clean(&self.phys, parent_pa, 8);
                }
                // The link is written into the freed table, which a
                // processor of this space running in user mode may still
                // walk until the flush that follows (a device until its
                // invalidation): it reads as an entry that is not there in
                // every format (a page's address: bit 0, present or valid,
                // clear), so it can only fault, as the empty entry would.
                let link = h.free.get();
                debug_assert!(!H::pte_present(link) && link & (PAGE - 1) == 0);
                self.phys.word(table).set(link);
                h.free.set(table);
                h.nfree.set(h.nfree.get() + 1);
            }
            v = chunk_end;
        }
    }

    /// Whether the page at `p` is all zero: eight words at a time, so a
    /// table that empties costs a pass of plain loads, once per table.
    #[cold]
    #[inline(never)]
    fn page_zero(&self, p: Paddr) -> bool {
        (0..PAGE / 64).all(|c| (0..8).fold(0, |acc, i| acc | self.phys.word(p + c * 64 + i * 8).get()) == 0)
    }

    /// Whether the table at `table` holds no entry, its entries `lo..=hi`
    /// being the ones just looked at (`cleared`: known to be 0). Looked at
    /// outward from those, alternately above and below: a table being
    /// unmapped in order, either way, has a live entry beside the cleared
    /// ones until it is empty, so this costs a read or two per unmapping
    /// and a whole table only when it really is empty.
    fn table_empty(&self, table: Paddr, lo: u64, hi: u64, cleared: bool) -> bool {
        let live = |i: u64| self.phys.word(table + i * 8).get() != 0;
        if !cleared && (lo..=hi).any(live) {
            return false;
        }
        for d in 1..512 {
            let (up, down) = (hi + d, lo.checked_sub(d));
            if up < 512 && live(up) {
                return false;
            }
            if let Some(i) = down
                && live(i)
            {
                return false;
            }
            if up >= 512 && down.is_none() {
                break;
            }
        }
        true
    }

    /// Let go of the frames still mapped in the destroyed address space `a`
    /// (`dead`), counting each in `steps`: every [`REAP_STEP`] of them it
    /// asks whether to stop ([`Kernel::must_pause`]) and returns `false`,
    /// the rest still listed in the space. Its tables are not touched: no
    /// processor runs on them any more (`finalise_aspace`).
    pub(crate) fn forget_maps(&self, a: Paddr, steps: &mut u64) -> bool {
        let h = self.aspace(a);
        for b in &h.maps {
            loop {
                let s = b.get();
                if s == 0 {
                    break;
                }
                self.forget_mapping(h, s);
                *steps += 1;
                if steps.is_multiple_of(REAP_STEP) && h.maps.iter().any(|x| x.get() != 0) && self.must_pause() {
                    return false;
                }
            }
        }
        true
    }

    /// Take frame slot `s` off the list of address space `h` (destroyed) and
    /// make it unmapped.
    fn forget_mapping(&self, h: &AsHeader, s: Paddr) {
        let vaddr = self.slot(s).badge.get() & !(PAGE - 1);
        self.unlink_mapping(h, s, vaddr);
    }

    /// The last capability to address space `a` is gone: its frames become unmapped.
    ///
    /// Its frames' slots, as many as there was memory for frames, are let
    /// go of from the reap list a part at a time ([`Kernel::forget_maps`]):
    /// in one pass here, holding every lock, they held the machine as long
    /// as the list was (the 2026-11-27 audit, H4). Nothing reuses its
    /// memory until they are ([`Kernel::reap_pending`]).
    pub(crate) fn finalise_aspace(&self, a: Paddr) {
        let h = self.aspace(a);
        h.dead.set(1);
        if h.maps.iter().any(|b| b.get() != 0) {
            h.reap_next.set(self.reap.get());
            self.reap.set(a | 2);
        }
        if h.io.get() != 0 {
            // Whoever was told of its devices' faults is not any more.
            self.delete_slot_shallow(AsHeader::fault_note_slot(a));
            // Its devices reach nothing from here on: the memory of its
            // tables and of the frames that were mapped can be reused.
            if h.attached.replace(0) != 0 {
                self.hal.io_release(&self.phys, a + PAGE);
            }
            return;
        }
        self.hal.leave_aspace(a + PAGE);
        let me = self.me();
        if me.runs_on(a + PAGE) {
            me.forget_root();
            me.dirty.set(true);
        }
        self.evict(a + PAGE);
    }

    /// Address space `root` is destroyed and its memory may be reused as
    /// soon as this returns: no other processor may still run on it. Where a
    /// root maps the kernel too ([`Hal::KERNEL_IN_ROOT`]), one that has it
    /// loaded runs the kernel through it out of user mode as well (idle, or
    /// waiting for its lock, which this entry holds), so each such processor
    /// is asked to leave it, kicked (out of user mode, out of a halt, out of
    /// its watch: into waiting for its lock), and answers there; this waits
    /// for every answer. Elsewhere the shoot-down is enough.
    fn evict(&self, root: Paddr) {
        // This covers anything left to tell of that root (`shoot_later`).
        if self.me().shoot.get() == root {
            self.me().shoot.set(0);
            self.me().shoot_lo.set(0);
            self.me().shoot_hi.set(0);
        }
        if !H::KERNEL_IN_ROOT || self.ncpu() == 1 {
            self.shoot_down(root, 0, u64::MAX);
            return;
        }
        for (i, cpu) in self.others() {
            if cpu.runs_on(root) {
                cpu.flush_hi.set(u64::MAX);
                cpu.flush.set(true);
                cpu.dirty.set(true);
                cpu.leave.ask(root);
                self.hal.kick(i, false);
            } else {
                self.hal.tlb_forget(root, i);
            }
        }
        // All asked before any is waited for: they leave at once.
        for (i, cpu) in self.others() {
            if cpu.runs_on(root) {
                self.hal.wait_left(i, &cpu.leave);
                cpu.forget_root();
            }
        }
    }

    #[inline(always)]
    fn shoot_later(&self, root: Paddr, vaddr: u64, size: u64) {
        debug_assert!(self.global.get() || self.ncpu() == 1, "a mapping removed without every lock");
        let me = self.me();
        let end = vaddr.saturating_add(size);
        let was = me.shoot.get();
        if was == root {
            let hi = me.shoot_hi.get();
            if hi != u64::MAX {
                let lo = me.shoot_lo.get().min(vaddr);
                let nh = hi.max(end);
                if nh.saturating_sub(lo) <= 16 * PAGE {
                    me.shoot_lo.set(lo);
                    me.shoot_hi.set(nh);
                } else {
                    me.shoot_hi.set(u64::MAX);
                }
            }
            return;
        }
        if was != 0 {
            self.shoot_down(was, me.shoot_lo.get(), me.shoot_hi.get());
        }
        me.shoot.set(root);
        me.shoot_lo.set(vaddr);
        me.shoot_hi.set(if size <= 16 * PAGE { end } else { u64::MAX });
    }

    /// Tell the other processors of what this global entry unmapped
    /// ([`Kernel::shoot_later`]). Called holding every lock.
    #[inline(always)]
    pub(crate) fn shoot_pending(&self) {
        let me = self.me();
        let r = me.shoot.replace(0);
        if r != 0 {
            let (lo, hi) = (me.shoot_lo.replace(0), me.shoot_hi.replace(0));
            self.shoot_down(r, lo, hi);
        }
        if me.reload.replace(false) {
            self.reload_others();
        }
    }

    /// Capabilities to address spaces went (`clear_slot`): each other
    /// processor looks again at what it should have loaded.
    #[cold]
    #[inline(never)]
    fn reload_others(&self) {
        if self.ncpu() > 1 {
            for (i, cpu) in self.others() {
                cpu.dirty.set(true);
                self.hal.kick(i, true);
            }
        }
    }

    /// Mappings `[lo, hi)` of address space `root` were removed: no other
    /// processor may go on using a cached translation. Small ranges (`<= 16`
    /// pages) flush selectively via `tlb_flush` without dropping unrelated
    /// TLB entries; larger ranges or evictions (`hi == u64::MAX`) do a full reset.
    fn shoot_down(&self, root: Paddr, lo: u64, hi: u64) {
        if self.ncpu() == 1 {
            return;
        }
        let selective = hi != u64::MAX && hi > lo && hi.saturating_sub(lo) <= 16 * PAGE;
        for (i, cpu) in self.others() {
            if cpu.runs_on(root) {
                if selective && (!cpu.flush.get() || (cpu.flush_root.get() == root && cpu.flush_hi.get() != u64::MAX)) {
                    let (nlo, nhi) = if cpu.flush.get() { (cpu.flush_lo.get().min(lo), cpu.flush_hi.get().max(hi)) } else { (lo, hi) };
                    if nhi.saturating_sub(nlo) <= 16 * PAGE {
                        cpu.flush_root.set(root);
                        cpu.flush_lo.set(nlo);
                        cpu.flush_hi.set(nhi);
                    } else {
                        cpu.flush_hi.set(u64::MAX);
                        cpu.dirty.set(true);
                    }
                } else {
                    cpu.flush_hi.set(u64::MAX);
                    cpu.dirty.set(true);
                }
                cpu.flush.set(true);
                self.hal.kick(i, true);
            } else {
                self.hal.tlb_forget(root, i);
            }
        }
    }

    /// How many devices are attached to the device address space `a`, for tests.
    pub fn attached_to(&self, a: Paddr) -> u64 {
        self.aspace(a).attached.get()
    }

    /// The physical address `vaddr` maps to in `a`, for tests and the loader of the root task.
    pub fn translate(&self, a: Paddr, vaddr: u64) -> Option<Paddr> {
        let (entry, level) = self.walk(a, vaddr, 0);
        let value = entry.get();
        if H::pte_present(value) && H::pte_is_leaf(value, level) {
            let mask = (1u64 << (PAGE_BITS + 9 * level)) - 1;
            Some(H::pte_addr(value) + (vaddr & mask))
        } else {
            None
        }
    }
}
