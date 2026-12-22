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

use crate::cap::{FLAG_CACHED, FLAG_DEVICE, FLAG_KEPT, GROW_ASPACE, GROW_CSPACE, MAPPED, META_NOTICE, META_WATCHED, REAP_STEP};
use crate::hal::{Cache, Hal};
use crate::kernel::Kernel;
use crate::mem::{KObj, Paddr};
use core::cell::Cell;
use silica_abi::{Error, GIGA_BITS, LARGE_BITS, ObjectType, PAGE_BITS, Rights};

/// Temporary claim bit in a Frame slot's `badge` while `Map` holds a
/// per-`AddressSpace` lock so two CPUs cannot map the same Frame slot into
/// two different address spaces concurrently.
const MAPPING_BUSY: u64 = 1 << 3;

/// Number of VA-hashed 4 KiB mapping buckets in [`AsHeader::maps`].
pub(crate) const MAP_BUCKETS: usize = 64;

/// Header page of a Frame donated to expand an `AddressSpace` page-table pool
/// (`Syscall::Grow`). Page 0 holds this header; pages `1..=pages` become page
/// tables on demand.
#[repr(C, align(64))]
pub(crate) struct GrowAsChunk {
    pub(crate) slot: crate::cap::Slot,
    pub(crate) next: Cell<Paddr>,
    pub(crate) used: Cell<u64>,
    pub(crate) pages: Cell<u64>,
}
impl KObj for GrowAsChunk {}

/// Header page of an AddressSpace object.
/// Hot fields (`bits`, `used`, `io`, `free`, `nfree`, `dead`, `only_cpu`)
/// stay in the first cache line for `Map`/`Unmap` fast paths.
#[repr(C, align(64))]
pub struct AsHeader {
    /// Size of the whole object in bits.
    pub(crate) bits: Cell<u64>,
    /// Table pages handed out so far from the built-in pool.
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
    /// Updated only under `go_global()` so local `Unmap`/`Protect` can prove
    /// no other CPU caches or runs in this space.
    pub(crate) only_cpu: Cell<u64>,
    /// Per-address-space lock replacing global `Kernel::structure` for `Map`,
    /// single-CPU `Unmap`, and `Protect`.
    pub(crate) lock: crate::lock::Lock,
    /// List of mapped frames larger than 4 KiB (`bits > PAGE_BITS`).
    pub(crate) large_maps: Cell<Paddr>,
    /// Linked list of [`GrowAsChunk`] frames donated via `Syscall::Grow`,
    /// and total unused table pages available across those chunks.
    pub(crate) grow_head: Cell<Paddr>,
    pub(crate) grow_pages: Cell<u64>,
    /// Mapped 4 KiB frame capabilities hashed by page address.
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
    (((va >> PAGE_BITS) ^ (va >> (PAGE_BITS + 6))) as usize) & (MAP_BUCKETS - 1)
}

#[inline(always)]
fn map_head(h: &AsHeader, vaddr: u64, bits: u8) -> &Cell<Paddr> {
    if bits == PAGE_BITS { &h.maps[va_bucket(vaddr)] } else { &h.large_maps }
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn aspace_replace_head(&self, a: Paddr, vaddr: u64, bits: u8, dst: Paddr) {
        map_head(self.aspace(a), vaddr, bits).set(dst);
    }

    #[inline(always)]
    fn unlink_mapping(&self, h: &AsHeader, fs: Paddr, vaddr: u64, bits: u8) {
        let slot = self.slot(fs);
        let (p, n) = (slot.mprev.get(), slot.mnext.get());
        if p != 0 {
            self.slot(p).mnext.set(n);
        } else {
            map_head(h, vaddr, bits).set(n);
        }
        if n != 0 {
            self.slot(n).mprev.set(p);
        }
        slot.frame_clear_mapping();
        slot.mprev.set(0);
        slot.mnext.set(0);
    }

    #[cold]
    fn find_slot_in_list(&self, mut s: Paddr, va: u64) -> Option<(Paddr, u64)> {
        while s != 0 {
            let slot = self.slot(s);
            let fva = slot.frame_vaddr();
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
        if let Some(found) = self.find_slot_in_list(h.maps[va_bucket(va)].get(), va) {
            return Some(found);
        }
        self.find_slot_in_list(h.large_maps.get(), va)
    }
    pub(crate) fn aspace(&self, a: Paddr) -> &AsHeader {
        self.phys.obj(a)
    }

    #[inline(always)]
    fn available_tables(h: &AsHeader) -> u64 {
        let built_in = (1u64 << (h.bits.get() - PAGE_BITS as u64)) - 2;
        built_in - h.used.get() + h.nfree.get() + h.grow_pages.get()
    }

    /// Make the new AddressSpace object at `a` one for devices.
    pub(crate) fn init_io_space(&self, a: Paddr) {
        let h = self.aspace(a);
        h.io.set(1);
        h.used.set(1);
        self.phys.word(a + PAGE).set(self.hal.io_pte_table(a + 2 * PAGE, 2));
        self.hal.io_clean(&self.phys, a + PAGE, (2 * PAGE) as usize);
    }

    /// The level frames of `2^bits` bytes are mapped at in an address
    /// space (`io`: one for devices), and the bytes one entry there maps (a
    /// power of two). Inlined: out of line, the page fault paid for a
    /// division by the step its caller could no longer see.
    #[inline(always)]
    fn leaf(&self, bits: u8, io: bool) -> (u8, u64) {
        if bits < LARGE_BITS {
            (0, PAGE)
        } else if !io && bits >= GIGA_BITS && self.hal.has_1g() {
            (2, 1 << GIGA_BITS)
        } else if !io || self.hal.io_large() {
            (1, 1 << LARGE_BITS)
        } else {
            (0, PAGE)
        }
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
        let mut available = Self::available_tables(h);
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
    /// Holds only `AsHeader::lock` unless the caller already holds every lock
    /// or there is one processor (no global `Kernel::structure` bottleneck).
    pub(crate) fn map(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        if self.aspace(a).io.get() != 0 {
            return self.map_slow(a, fs, vaddr, rights, true, false, 0, false);
        }
        self.map_fast(a, fs, vaddr, rights)
    }

    /// Map a user frame with extended flags (`MAP_WRITE_COMBINE`, `MAP_PKEY_*`, `MAP_GUARDED`).
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn map_with_flags(
        &self,
        a: Paddr,
        fs: Paddr,
        vaddr: u64,
        rights: Rights,
        wc: bool,
        pkey: u8,
        guarded: bool,
    ) -> Result<(), Error> {
        if self.aspace(a).io.get() != 0 {
            return Err(Error::BadArg);
        }
        if pkey != 0 {
            if !self.hal.has_pke() {
                return Err(Error::Unsupported);
            }
            self.hal.enable_pke();
        }
        if guarded {
            if !self.hal.has_bti() {
                return Err(Error::Unsupported);
            }
            if !rights.has(Rights::EXEC) {
                return Err(Error::BadArg);
            }
        }
        self.map_slow(a, fs, vaddr, rights, false, wc, pkey, guarded)
    }

    /// Record that a thread uses address space `a`: on its processor `cpu`,
    /// or on any its scheduling context `sc` (0: none yet) lets an idle one
    /// take it to (`try_steal`, which records nothing). Called wherever a
    /// thread gets a space, a processor or a context (under `go_global()`
    /// or boot).
    pub(crate) fn aspace_used_on(&self, a: Paddr, cpu: usize, sc: Paddr) {
        let h = self.aspace(a);
        if sc != 0 && self.sched(sc).is_multi_cpu() {
            h.only_cpu.set(u64::MAX);
            return;
        }
        let tag = cpu as u64 + 1;
        let cur = h.only_cpu.get();
        if cur == 0 {
            h.only_cpu.set(tag);
        } else if cur != tag {
            h.only_cpu.set(u64::MAX);
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn map_slow(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights, io: bool, wc: bool, pkey: u8, guarded: bool) -> Result<(), Error> {
        let h = self.aspace(a);
        let shared = self.ncpu() > 1 && !self.global.get();
        if shared {
            let me = self.me();
            h.lock.lock_while(|began| self.lock_wait_turn(me, &h.lock, began));
        } else {
            self.shoot_pending();
        }
        let r = self.map_locked(a, fs, vaddr, rights, io, wc, pkey, guarded, shared);
        if shared {
            h.lock.unlock();
        }
        r
    }

    #[inline(always)]
    fn lock_aspace(&self, h: &AsHeader) {
        if !h.lock.try_lock() {
            self.lock_aspace_slow(h);
        }
    }

    #[cold]
    #[inline(never)]
    fn lock_aspace_slow(&self, h: &AsHeader) {
        let me = self.me();
        h.lock.lock_while(|began| self.lock_wait_turn(me, &h.lock, began));
    }

    #[inline(always)]
    fn map_fast(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        let h = self.aspace(a);
        if self.ncpu() > 1 && !self.global.get() {
            return self.map_fast_shared(a, h, fs, vaddr, rights);
        }
        self.shoot_pending();
        self.map_locked_ram::<false>(a, fs, vaddr, rights)
    }

    #[cold]
    #[inline(never)]
    fn map_fast_shared(&self, a: Paddr, h: &AsHeader, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        self.lock_aspace(h);
        let r = self.map_locked_ram::<true>(a, fs, vaddr, rights);
        h.lock.unlock();
        r
    }

    /// Cold error/dead-detach handling for a Frame slot that already has a
    /// status bit set in `badge`.
    #[cold]
    #[inline(never)]
    fn map_check_busy_or_dead(&self, fs: Paddr, raw_badge: u64, shared: bool) -> Result<(), Error> {
        if raw_badge & (GROW_ASPACE | GROW_CSPACE) != 0 {
            return Err(Error::InUse);
        }
        if raw_badge & MAPPING_BUSY != 0 {
            return Err(Error::Mapped);
        }
        let slot = self.slot(fs);
        let was_addr = slot.frame_aspace();
        let was = self.aspace(was_addr);
        if was.dead.get() == 0 {
            return Err(Error::Mapped);
        }
        if shared {
            let me = self.me();
            self.structure.lock_while(|began| self.lock_wait_turn(me, &self.structure, began));
            if slot.badge.get() & MAPPED != 0 && self.aspace(slot.frame_aspace()).dead.get() != 0 {
                self.forget_mapping(was, fs);
            }
            self.structure.unlock();
        } else {
            self.forget_mapping(was, fs);
        }
        Ok(())
    }

    /// Fast path for normal 4 KiB user RAM mappings (`!IO && !WC`), keeping the
    /// page fault path tight with zero multi-page / `IO` / `WC` register pressure.
    #[inline(always)]
    fn map_locked_ram<const SHARED: bool>(&self, a: Paddr, fs: Paddr, vaddr: u64, rights: Rights) -> Result<(), Error> {
        let slot = self.slot(fs);
        let cap = if SHARED { slot.cap() } else { slot.cap_local() }.ok_or(Error::BadCap)?;
        if cap.bits != PAGE_BITS {
            return self.map_locked(a, fs, vaddr, rights, false, false, 0, false, SHARED);
        }
        let raw_badge = if SHARED { slot.badge.load_acquire() } else { slot.badge.get() };
        if raw_badge & (MAPPED | MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) != 0 {
            self.map_check_busy_or_dead(fs, raw_badge, SHARED)?;
        }
        if !cap.rights.has(rights) || !rights.has(Rights::READ) || rights.has(Rights(Rights::WRITE.0 | Rights::EXEC.0)) {
            return Err(if cap.rights.has(rights) { Error::BadArg } else { Error::NoRights });
        }
        if vaddr & (PAGE - 1) != 0 || vaddr >= H::USER_TOP {
            return Err(Error::BadArg);
        }
        let claimed = if SHARED {
            let cur = slot.badge.load_acquire();
            if cur & (MAPPED | MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) != 0 || !slot.badge.swap_if(cur, cur | MAPPING_BUSY) {
                return Err(Error::Mapped);
            }
            cur
        } else {
            0
        };
        let h = self.aspace(a);
        let (mut entry_pa, at) = self.walk_to(a, vaddr, 0);
        if H::pte_present(self.phys.word(entry_pa).get()) {
            if SHARED {
                slot.badge.publish(claimed);
            }
            return Err(Error::Overlap);
        }
        if at as u64 > Self::available_tables(h) {
            if SHARED {
                slot.badge.publish(claimed);
            }
            return Err(Error::NoMemory);
        }
        let mut entry = self.phys.word(entry_pa);
        for child in (0..at).rev() {
            let page = self.take_table(a, h);
            entry.set(H::pte_table(page));
            entry_pa = page + ((vaddr >> (PAGE_BITS + 9 * child)) & 511) * 8;
            entry = self.phys.word(entry_pa);
        }
        let device = cap.flags & (FLAG_DEVICE | FLAG_CACHED) == FLAG_DEVICE;
        let cache = if device { Cache::Device } else { Cache::Normal };
        let max_rights = if device { Rights(cap.rights.0 & !Rights::EXEC.0) } else { cap.rights };
        entry.set(H::pte_leaf_max(cap.obj, rights, max_rights, 0, cache));
        if rights.has(Rights::EXEC) {
            self.hal.sync_icache(&self.phys, cap.obj, PAGE as usize);
        }
        let head = &h.maps[va_bucket(vaddr)];
        let old = head.get();
        debug_assert_eq!(slot.mprev.get(), 0);
        slot.mnext.set(old);
        if old != 0 {
            self.slot(old).mprev.set(fs);
        }
        head.set(fs);
        if !SHARED && raw_badge == 0 && slot.meta.get() & META_WATCHED == 0 {
            slot.aux.set(a);
            slot.badge.set(vaddr | MAPPED);
        } else {
            slot.frame_set_mapping(a, vaddr, SHARED);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn map_locked(
        &self,
        a: Paddr,
        fs: Paddr,
        vaddr: u64,
        rights: Rights,
        io: bool,
        wc: bool,
        pkey: u8,
        guarded: bool,
        shared: bool,
    ) -> Result<(), Error> {
        let slot = self.slot(fs);
        let cap = slot.cap().ok_or(Error::BadCap)?;
        let raw_badge = if shared { slot.badge.load_acquire() } else { slot.badge.get() };
        if raw_badge & (MAPPED | MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) != 0 {
            self.map_check_busy_or_dead(fs, raw_badge, shared)?;
        }
        if !cap.rights.has(rights) || !rights.has(Rights::READ) || rights.has(Rights(Rights::WRITE.0 | Rights::EXEC.0)) {
            return Err(if cap.rights.has(rights) { Error::BadArg } else { Error::NoRights });
        }
        let device = cap.flags & (FLAG_DEVICE | FLAG_CACHED) == FLAG_DEVICE;
        if wc && (io || !device || rights.has(Rights::EXEC)) {
            return Err(Error::BadArg);
        }
        let (level, step) = self.leaf(cap.bits, io);
        let size = 1u64 << cap.bits;
        let top = if io { self.hal.io_top() } else { H::USER_TOP };
        #[cfg(not(miri))]
        const MAP_MAX: u64 = silica_abi::MAP_MAX_ENTRIES;
        #[cfg(miri)]
        const MAP_MAX: u64 = 512;
        if vaddr & (step - 1) != 0 || vaddr >= top || size > top - vaddr || (io && rights.has(Rights::EXEC)) || size / step > MAP_MAX {
            return Err(Error::BadArg);
        }
        let claimed = if shared {
            let cur = slot.badge.load_acquire();
            if cur & (MAPPED | MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) != 0 || !slot.badge.swap_if(cur, cur | MAPPING_BUSY) {
                return Err(Error::Mapped);
            }
            Some(cur)
        } else {
            None
        };
        let first = match self.check_map(a, vaddr, vaddr + size, level) {
            Ok(f) => f,
            Err(e) => {
                if let Some(old) = claimed {
                    slot.badge.publish(old);
                }
                return Err(e);
            }
        };
        let cache = if wc {
            Cache::WriteCombine
        } else if device {
            Cache::Device
        } else {
            Cache::Normal
        };
        let max_rights = if device { Rights(cap.rights.0 & !Rights::EXEC.0) } else { cap.rights };
        let h = self.aspace(a);
        let (mut clean_lo, mut clean_hi) = (0u64, 0u64);
        for i in 0..size / step {
            let va = vaddr + i * step;
            let (mut entry_pa, at) = if i == 0 { first } else { self.walk_to(a, va, level) };
            let mut entry = self.phys.word(entry_pa);
            for child in (level..at).rev() {
                let page = self.take_table(a, h);
                if io {
                    self.hal.io_clean(&self.phys, page, PAGE as usize);
                }
                entry.set(if io { self.hal.io_pte_table(page, child) } else { H::pte_table(page) });
                if io {
                    self.hal.io_clean(&self.phys, entry_pa, 8);
                }
                entry_pa = page + ((va >> (PAGE_BITS + 9 * child)) & 511) * 8;
                entry = self.phys.word(entry_pa);
            }
            let frame = cap.obj + i * step;
            let leaf_pte = if io {
                self.hal.io_pte_leaf(frame, rights, level)
            } else {
                H::pte_with_attrs(H::pte_leaf_max(frame, rights, max_rights, level, cache), pkey, guarded)
            };
            entry.set(leaf_pte);
            if io {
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
        if io && clean_hi > clean_lo {
            self.hal.io_clean(&self.phys, clean_lo, (clean_hi - clean_lo) as usize);
        }
        if io && h.attached.get() != 0 {
            self.hal.io_mapped_range(&self.phys, a + PAGE, vaddr, cap.bits);
        }
        if !io && rights.has(Rights::EXEC) {
            self.hal.sync_icache(&self.phys, cap.obj, size as usize);
        }
        let head = map_head(h, vaddr, cap.bits);
        let old = head.get();
        debug_assert_eq!(slot.mprev.get(), 0);
        slot.mnext.set(old);
        if old != 0 {
            self.slot(old).mprev.set(fs);
        }
        head.set(fs);
        slot.frame_set_mapping(a, vaddr, shared);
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
            self.hal.io_flush_range(&self.phys, a + PAGE, vaddr, bits);
        }
        self.unlink_mapping(h, fs, vaddr, bits);
    }

    /// Return a split large-leaf subtree below `table` (at `level`, `0` or `1`)
    /// to `h.free` after clearing its entries. Only called when `Protect`
    /// previously split a 2 MiB or 1 GiB leaf into child page tables.
    #[cold]
    #[inline(never)]
    fn free_subtree(&self, h: &AsHeader, table: Paddr, level: u8) {
        for i in 0..512u64 {
            let ep = table + i * 8;
            let val = self.phys.word(ep).get();
            if H::pte_present(val) {
                if level > 0 && !H::pte_is_leaf(val, level) {
                    self.free_subtree(h, H::pte_addr(val), level - 1);
                }
                self.phys.word(ep).set(0);
            }
        }
        let link = h.free.get();
        debug_assert!(!H::pte_present(link) && link & (PAGE - 1) == 0);
        self.phys.word(table).set(link);
        h.free.set(table);
        h.nfree.set(h.nfree.get() + 1);
    }

    #[inline(always)]
    fn clear_entry(&self, h: &AsHeader, p: Paddr, level: u8) {
        let val = self.phys.word(p).get();
        if level > 0 && H::pte_present(val) && !H::pte_is_leaf(val, level) {
            self.free_subtree(h, H::pte_addr(val), level - 1);
        }
        self.phys.word(p).set(0);
    }

    /// Unmap a single frame slot `fs`, running under `AsHeader::lock` when
    /// invoked from a local SMP entry (avoiding `go_global()` for private or
    /// device address spaces). Returns `false` only if `fs` is mapped in a
    /// multi-CPU space that requires remote shootdown under `go_global()`.
    pub(crate) fn unmap_slot_with_lock(&self, fs: Paddr) -> bool {
        if self.ncpu() == 1 || self.global.get() {
            self.unmap_slot(fs);
            return true;
        }
        let slot = self.slot(fs);
        let b = slot.badge.load_acquire();
        if b & MAPPED == 0 {
            return true;
        }
        let a = slot.frame_aspace();
        let h = self.aspace(a);
        let me = self.me();
        h.lock.lock_while(|began| self.lock_wait_turn(me, &h.lock, began));
        let done = self.unmap_slot_local(fs, a);
        h.lock.unlock();
        done
    }

    fn unmap_slot_local(&self, fs: Paddr, locked_a: Paddr) -> bool {
        let slot = self.slot(fs);
        let Some(cap) = slot.cap() else { return true };
        if slot.badge.load_acquire() & MAPPED == 0 {
            return true;
        }
        let (a, vaddr) = (slot.frame_aspace(), slot.frame_vaddr());
        if a != locked_a {
            return false;
        }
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
            self.clear_entry(h, p, level);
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
        self.unlink_mapping(h, fs, vaddr, cap.bits);
        true
    }

    /// Remove the mapping made through the frame capability in slot `fs`.
    pub(crate) fn unmap_slot(&self, fs: Paddr) {
        let slot = self.slot(fs);
        let Some(cap) = slot.cap() else { return };
        if slot.badge.get() & MAPPED == 0 {
            return;
        }
        let (a, vaddr) = (slot.frame_aspace(), slot.frame_vaddr());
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
            self.clear_entry(h, p, level);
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
                self.clear_entry(h, p, level);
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
        self.unlink_mapping(h, fs, vaddr, cap.bits);
    }

    /// Atomically update PTE permissions for `[vaddr, vaddr + len)` in user
    /// address space `a` without unmapping (`Syscall::Protect`).
    ///
    /// Returns `Ok(true)` when completed, or `Ok(false)` when a multi-CPU
    /// non-broadcast architecture requires `go_global()` for permission
    /// tightening (caller promotes to `go_global()` and retries).
    #[cold]
    #[inline(never)]
    pub(crate) fn protect_with_lock(
        &self,
        a: Paddr,
        vaddr: u64,
        len: u64,
        new_rights: Rights,
        pkey: u8,
        guarded: bool,
    ) -> Result<bool, Error> {
        // Validate rights: NONE (PROT_NONE), READ, READ|WRITE, or READ|EXEC (W^X).
        if new_rights.0 & !Rights::ALL.0 != 0
            || new_rights.has(Rights(Rights::WRITE.0 | Rights::EXEC.0))
            || (new_rights.0 != 0 && !new_rights.has(Rights::READ))
            || new_rights.has(Rights::GRANT)
        {
            return Err(Error::BadArg);
        }
        if pkey != 0 {
            if !self.hal.has_pke() {
                return Err(Error::Unsupported);
            }
            self.hal.enable_pke();
        }
        if guarded {
            if !self.hal.has_bti() {
                return Err(Error::Unsupported);
            }
            if !new_rights.has(Rights::EXEC) {
                return Err(Error::BadArg);
            }
        }
        #[cfg(not(miri))]
        const MAX_PAGES: u64 = silica_abi::MAP_MAX_ENTRIES;
        #[cfg(miri)]
        const MAX_PAGES: u64 = 512;
        if len == 0
            || vaddr & (PAGE - 1) != 0
            || len & (PAGE - 1) != 0
            || vaddr >= H::USER_TOP
            || len > H::USER_TOP - vaddr
            || len / PAGE > MAX_PAGES
        {
            return Err(Error::BadArg);
        }
        let h = self.aspace(a);
        if h.io.get() != 0 {
            return Err(Error::WrongType);
        }
        let shared = self.ncpu() > 1 && !self.global.get();
        if shared {
            let me = self.me();
            h.lock.lock_while(|began| self.lock_wait_turn(me, &h.lock, began));
        } else {
            self.shoot_pending();
        }
        let r = self.protect_locked(a, vaddr, vaddr + len, new_rights, pkey, guarded, shared);
        if shared {
            h.lock.unlock();
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn protect_locked(
        &self,
        a: Paddr,
        start: u64,
        end: u64,
        new_rights: Rights,
        pkey: u8,
        guarded: bool,
        shared: bool,
    ) -> Result<bool, Error> {
        let h = self.aspace(a);
        // Pass 1: validate every page is mapped, frame capability rights subsume
        // `new_rights`, and enough table pages exist for any partial large-leaf splits.
        let mut needed_tables = 0u64;
        let mut tightened = false;
        let mut va = start;
        while va < end {
            let (p, at) = self.walk_to(a, va, 0);
            let pte = self.phys.word(p).get();
            if !H::pte_present(pte) {
                return Err(Error::BadArg);
            }
            debug_assert!(H::pte_is_leaf(pte, at));
            let (cur_rights, max_rights, _cache) = H::pte_meta(pte);
            let (cur_pkey, cur_guarded) = H::pte_attrs(pte);
            if !max_rights.has(new_rights) {
                return Err(Error::NoRights);
            }
            // Removing any granted right or changing pkey / BTI guard requires TLB flush.
            if (cur_rights.0 & !new_rights.0) != 0 || cur_pkey != pkey || cur_guarded != guarded {
                tightened = true;
            }
            let span = 1u64 << (PAGE_BITS as u32 + 9 * at as u32);
            let leaf_start = va & !(span - 1);
            let leaf_end = leaf_start + span;
            if at > 0 && (va > leaf_start || end < leaf_end) {
                // Splitting this large leaf: need 1 table for 2 MiB; for 1 GiB
                // need 1 L1 table plus 1 L0 table per partially covered 2 MiB slice.
                if at == 1 {
                    needed_tables += 1;
                } else {
                    needed_tables += 1;
                    let sub_start = va.max(leaf_start);
                    let sub_end = end.min(leaf_end);
                    let l1_span = 1u64 << LARGE_BITS;
                    let first_2m = sub_start & !(l1_span - 1);
                    let last_2m = (sub_end - 1) & !(l1_span - 1);
                    if sub_start > first_2m {
                        needed_tables += 1;
                    }
                    if sub_end < last_2m + l1_span && (first_2m != last_2m || sub_start == first_2m) {
                        needed_tables += 1;
                    }
                }
            }
            va = leaf_end.min(end);
        }
        if needed_tables > Self::available_tables(h) {
            return Err(Error::NoMemory);
        }
        // On non-broadcast multi-CPU spaces, permission tightening (or splitting)
        // needs remote shootdown; promote cleanly to `go_global()` (which uses
        // parallel 2-pass `shoot_down()`).
        let only = h.only_cpu.get();
        let multi_cpu = only != 0 && only != self.hal.cpu() as u64 + 1;
        if shared && multi_cpu && !H::BROADCAST_TLB && (tightened || needed_tables > 0) {
            return Ok(false);
        }
        // Pass 2: atomically update PTEs (splitting partial large leaves first).
        va = start;
        while va < end {
            let (p, at) = self.walk_to(a, va, 0);
            let pte = self.phys.word(p).get();
            let (cur_rights, max_rights, cache) = H::pte_meta(pte);
            let (cur_pkey, cur_guarded) = H::pte_attrs(pte);
            let pa = H::pte_addr(pte);
            let span = 1u64 << (PAGE_BITS as u32 + 9 * at as u32);
            let leaf_start = va & !(span - 1);
            let leaf_end = leaf_start + span;
            if at > 0 && (va > leaf_start || end < leaf_end) {
                self.split_leaf(a, h, p, at, pa, cur_rights, max_rights, cache, cur_pkey, cur_guarded);
                // Re-walk the newly split level on the next iteration.
                continue;
            }
            if cur_rights != new_rights || cur_pkey != pkey || cur_guarded != guarded {
                if new_rights.has(Rights::EXEC) && !cur_rights.has(Rights::EXEC) {
                    self.hal.sync_icache(&self.phys, pa, span as usize);
                }
                let updated = H::pte_with_attrs(H::pte_leaf_max(pa, new_rights, max_rights, at, cache), pkey, guarded);
                self.phys.word(p).set(updated);
            }
            va = leaf_end;
        }
        let len = end - start;
        if tightened || needed_tables > 0 {
            if H::BROADCAST_TLB && multi_cpu {
                self.hal.tlb_flush_all(a + PAGE, start, len);
            } else {
                self.hal.tlb_flush(a + PAGE, start, len);
                if self.global.get() && multi_cpu {
                    self.shoot_later(a + PAGE, start, len);
                }
            }
        }
        Ok(true)
    }

    /// Split a level-`at` (`1`: 2 MiB, `2`: 1 GiB) leaf PTE at `p` into 512
    /// level-`at - 1` leaves preserving its existing rights, max_rights, cache, pkey, and BTI guard.
    #[allow(clippy::too_many_arguments)]
    fn split_leaf(
        &self,
        a: Paddr,
        h: &AsHeader,
        p: Paddr,
        at: u8,
        pa: Paddr,
        rights: Rights,
        max_rights: Rights,
        cache: Cache,
        pkey: u8,
        guarded: bool,
    ) {
        let child_level = at - 1;
        let child_step = 1u64 << (PAGE_BITS as u32 + 9 * child_level as u32);
        let table = self.take_table(a, h);
        for i in 0..512u64 {
            let entry = H::pte_with_attrs(H::pte_leaf_max(pa + i * child_step, rights, max_rights, child_level, cache), pkey, guarded);
            self.phys.word(table + i * 8).set(entry);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.phys.word(p).set(H::pte_table(table));
    }

    /// Donate an unmapped normal RAM Frame (`bits >= 13`, sole cap, `READ|WRITE`)
    /// to expand `AddressSpace` `a`'s page-table pool (`Syscall::Grow`).
    #[cold]
    #[inline(never)]
    pub(crate) fn grow_aspace(&self, a: Paddr, fs: Paddr) -> Result<(), Error> {
        let h = self.aspace(a);
        if h.dead.get() != 0 {
            return Err(Error::Gone);
        }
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
            || fslot.badge.get() & (MAPPED | MAPPING_BUSY | GROW_ASPACE | GROW_CSPACE) != 0
            || fslot.meta.get() & (META_WATCHED | META_NOTICE) != 0
        {
            return Err(Error::BadArg);
        }
        if self.same_obj(fslot.prev.get(), &fcap) || self.same_obj(fslot.next.get(), &fcap) {
            return Err(Error::InUse);
        }
        let chunk_pa = fcap.obj;
        self.phys.zero(chunk_pa, PAGE);
        // Move the Frame capability into the chunk's embedded slot 0.
        self.move_slot(fs, chunk_pa);
        let chunk = self.phys.obj::<GrowAsChunk>(chunk_pa);
        chunk.slot.badge.set(GROW_ASPACE);
        chunk.slot.aux.set(a);
        let pages = (1u64 << (fcap.bits - PAGE_BITS)) - 1;
        chunk.used.set(0);
        chunk.pages.set(pages);
        chunk.next.set(h.grow_head.get());
        h.grow_head.set(chunk_pa);
        h.grow_pages.set(h.grow_pages.get() + pages);
        Ok(())
    }

    /// Called from `clear_slot` when a `GROW_ASPACE` chunk's ancestor Untyped
    /// is revoked while its `AddressSpace` is still alive: safely tears down
    /// `a`'s user mappings and evicts `a` before releasing the chunk's memory
    /// so no dangling page-table pointers can ever survive.
    #[cold]
    #[inline(never)]
    pub(crate) fn detach_grow_aspace_chunk(&self, a: Paddr, chunk_pa: Paddr) {
        if a == 0 {
            return;
        }
        let h = self.aspace(a);
        if h.dead.get() != 0 {
            return;
        }
        // Unlink `chunk_pa` from `h.grow_head`.
        let mut prev = 0u64;
        let mut cur = h.grow_head.get();
        while cur != 0 {
            let nxt = self.phys.obj::<GrowAsChunk>(cur).next.get();
            if cur == chunk_pa {
                if prev == 0 {
                    h.grow_head.set(nxt);
                } else {
                    self.phys.obj::<GrowAsChunk>(prev).next.set(nxt);
                }
                break;
            }
            prev = cur;
            cur = nxt;
        }
        // Evict `a` from all CPUs / IOMMU, forget all mappings, and reset root
        // page tables so no PTE references any table page from `chunk_pa`.
        if h.io.get() != 0 {
            if h.attached.get() != 0 {
                self.hal.io_flush(&self.phys, a + PAGE);
            }
            self.phys.zero(a + PAGE, 2 * PAGE);
            h.used.set(1);
            self.phys.word(a + PAGE).set(self.hal.io_pte_table(a + 2 * PAGE, 2));
            self.hal.io_clean(&self.phys, a + PAGE, (2 * PAGE) as usize);
        } else {
            self.hal.leave_aspace(a + PAGE);
            let me = self.me();
            if me.runs_on(a + PAGE) {
                me.forget_root();
                me.dirty.set(true);
            }
            self.evict(a + PAGE);
            // Clear user half of root table (entries 0..256); kernel half stays.
            self.phys.zero(a + PAGE, 256 * 8);
            h.used.set(0);
        }
        h.free.set(0);
        h.nfree.set(0);
        // Forget all mapped Frame slots cleanly.
        let mut dummy = 0u64;
        for b in &h.maps {
            while b.get() != 0 {
                self.forget_mapping(h, b.get());
                dummy += 1;
            }
        }
        while h.large_maps.get() != 0 {
            self.forget_mapping(h, h.large_maps.get());
            dummy += 1;
        }
        let _ = dummy;
        // Reset remaining grow chunks' usage counters and recompute `grow_pages`.
        let mut total = 0u64;
        let mut c = h.grow_head.get();
        while c != 0 {
            let ch = self.phys.obj::<GrowAsChunk>(c);
            ch.used.set(0);
            total += ch.pages.get();
            c = ch.next.get();
        }
        h.grow_pages.set(total);
    }

    /// The IOMMU refused accesses of the devices named by `sids` (source
    /// identifiers): each one's device address space counts it (`Inspect`)
    /// and its fault notification, if its attacher gave one, is signalled.
    /// Called by the architecture's fault interrupt holding this
    /// processor's lock; `space_of` finds a device's space as
    /// [`Hal::io_attach`] named it, looked up again holding every lock (it
    /// may have been destroyed since the fault was recorded).
    pub fn device_faults(&self, sids: &[u32], space_of: impl Fn(u32) -> Paddr) {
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
            self.go_local(None);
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
                let fva = self.slot(fs).frame_vaddr();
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
            debug_assert!(self.me().shoot.get() != a + PAGE, "a table page is reused before the others are told it was given back");
            h.free.set(self.phys.word(f).get());
            self.phys.word(f).set(0);
            h.nfree.set(h.nfree.get() - 1);
            return f;
        }
        let built_in = (1u64 << (h.bits.get() - PAGE_BITS as u64)) - 2;
        let used = h.used.get();
        if used < built_in {
            h.used.set(used + 1);
            let page = a + (used + 2) * PAGE;
            self.phys.zero(page, PAGE);
            return page;
        }
        self.take_table_grown(h)
    }

    #[cold]
    #[inline(never)]
    fn take_table_grown(&self, h: &AsHeader) -> Paddr {
        let mut c = h.grow_head.get();
        while c != 0 {
            let ch = self.phys.obj::<GrowAsChunk>(c);
            let u = ch.used.get();
            if u < ch.pages.get() {
                ch.used.set(u + 1);
                h.grow_pages.set(h.grow_pages.get() - 1);
                let page = c + (u + 1) * PAGE;
                self.phys.zero(page, PAGE);
                return page;
            }
            c = ch.next.get();
        }
        unreachable!("check_map/protect verified available_tables before take_table")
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
                if steps.is_multiple_of(REAP_STEP) && (h.large_maps.get() != 0 || h.maps.iter().any(|x| x.get() != 0)) && self.must_pause()
                {
                    return false;
                }
            }
        }
        while h.large_maps.get() != 0 {
            self.forget_mapping(h, h.large_maps.get());
            *steps += 1;
            if steps.is_multiple_of(REAP_STEP) && h.large_maps.get() != 0 && self.must_pause() {
                return false;
            }
        }
        true
    }

    /// Take frame slot `s` off the list of address space `h` (destroyed) and
    /// make it unmapped.
    fn forget_mapping(&self, h: &AsHeader, s: Paddr) {
        let slot = self.slot(s);
        let vaddr = slot.frame_vaddr();
        let bits = slot.cap().map_or(PAGE_BITS, |c| c.bits);
        self.unlink_mapping(h, s, vaddr, bits);
    }

    /// The last capability to address space `a` is gone: its frames become unmapped.
    pub(crate) fn finalise_aspace(&self, a: Paddr) {
        let h = self.aspace(a);
        h.dead.set(1);
        if h.large_maps.get() != 0 || h.maps.iter().any(|b| b.get() != 0) {
            h.reap_next.set(self.reap.get());
            self.reap.set(a | 2);
        }
        if h.io.get() != 0 {
            self.delete_slot_shallow(AsHeader::fault_note_slot(a));
            if h.attached.replace(0) != 0 {
                self.hal.io_release(&self.phys, a + PAGE);
            }
        } else {
            self.hal.leave_aspace(a + PAGE);
            let me = self.me();
            if me.runs_on(a + PAGE) {
                me.forget_root();
                me.dirty.set(true);
            }
            self.evict(a + PAGE);
        }
        // Release all page-table frames donated via `Syscall::Grow` now that
        // no CPU or IOMMU can walk these tables.
        let mut c = h.grow_head.replace(0);
        h.grow_pages.set(0);
        while c != 0 {
            let ch = self.phys.obj::<GrowAsChunk>(c);
            let next = ch.next.replace(0);
            ch.slot.aux.set(0);
            self.delete_slot_shallow(c);
            c = next;
        }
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

    /// Mappings `[lo, hi)` of address space `root` were removed or tightened:
    /// no other processor may go on using a cached translation. Uses a 2-pass
    /// parallel fanout (Pass 1 sends all IPIs with `wait = false`; Pass 2 waits
    /// for every kicked CPU to enter the kernel) instead of sequential O(N) waits.
    fn shoot_down(&self, root: Paddr, lo: u64, hi: u64) {
        if self.ncpu() == 1 {
            return;
        }
        let selective = hi != u64::MAX && hi > lo && hi.saturating_sub(lo) <= 16 * PAGE;
        let mut kicked = [0u64; 4];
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
                self.hal.kick(i, false);
                kicked[i / 64] |= 1u64 << (i & 63);
            } else {
                self.hal.tlb_forget(root, i);
            }
        }
        // Pass 2: wait in parallel for every kicked processor to leave user mode.
        for (w, &mask) in kicked.iter().enumerate() {
            let mut m = mask;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                self.hal.wait_in_kernel(w * 64 + bit);
                m &= m - 1;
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
