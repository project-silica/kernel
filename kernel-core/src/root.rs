//! Creating the root task: the one thread the kernel starts itself, holding
//! a capability to everything (component D01's kernel half).
//!
//! The root task's objects are made the way any others are, by retyping an
//! Untyped, so it owns and is accounted for its own memory.

use crate::boot::{Region, RegionKind};
use crate::cap::{Cap, FLAG_CONSOLE, FLAG_DEVICE, FLAG_DMA, FLAG_IRQS, FLAG_KEPT, FLAG_PORTS, FLAG_POWER, FLAG_SCHED};
use crate::elf::{Elf, ElfError, PF_W, PF_X};
use crate::hal::Hal;
use crate::kernel::{Exit, Kernel};
use crate::mem::Paddr;
use crate::thread::Thread;
use core::mem::{offset_of, size_of};
use silica_abi::root::*;
use silica_abi::{Error, ObjectType, PAGE_BITS, Rights, SLOT_BITS};

const CS_BITS: u8 = 12;
const AS_BITS: u8 = 18;
const STACK_BITS: u8 = 16;
const INFO_BITS: u8 = 15;
const _: () = assert!(size_of::<RootInfo>() <= 1 << INFO_BITS);

/// Where the kernel maps the [`RootInfo`].
pub const INFO_VADDR: u64 = 0x7F00_0000_0000;
/// Where the kernel maps the root thread's IPC buffer.
pub const IPCBUF_VADDR: u64 = 0x7F00_0001_0000;
/// Lowest address of the root thread's stack.
pub const STACK_VADDR: u64 = 0x7F00_0010_0000;

/// What the architecture knows that the root task needs.
pub struct RootSpec<'a> {
    /// Physical memory, sorted by base, not overlapping.
    pub regions: &'a [Region],
    /// The root task's ELF image.
    pub elf: &'a [u8],
    /// `e_machine` the image must have.
    pub machine: u16,
    /// Device ranges the kernel keeps. Firmware may describe them in any order.
    pub reserved: &'a [(u64, u64)],
    /// Device memory is handed out up to this address.
    pub device_top: u64,
    /// Whether the machine has I/O ports.
    pub ports: bool,
    /// Ramdisk archive address and length.
    pub ramdisk: [u64; 2],
    /// ACPI RSDP.
    pub rsdp: u64,
    /// Framebuffer, as in [`RootInfo::framebuffer`].
    pub framebuffer: [u64; 5],
    /// As in [`RootInfo::clock`].
    pub clock: [u64; 3],
    /// Wall-clock time, as in [`RootInfo::wall_clock`].
    pub wall_clock: [u64; 2],
    /// The boot secret, given to the root thread in its start registers
    /// (`silica_abi::root::secret`); never written to a frame.
    pub entropy: [u8; 32],
    /// As in [`RootInfo::entropy_sources`].
    pub entropy_sources: u64,
    /// Kernel command line.
    pub cmdline: &'a [u8],
    /// Number of processors.
    pub cpus: u64,
    /// Last-level cache / cluster domain ID per logical processor (`0..cpus`).
    pub cpu_llc: &'a [u16],
    /// SMT sibling logical processor index per processor (`SMT_NONE` if none).
    pub cpu_smt_sibling: &'a [u16],
    /// NUMA proximity domain ID per logical processor (`0` on UMA).
    pub cpu_numa: &'a [u8],
    /// Core performance class per logical processor (`CPU_KIND_STANDARD` or `CPU_KIND_EFFICIENCY`).
    pub cpu_kind: &'a [u8],
    /// Physical memory NUMA proximity ranges `(base, end, numa_node)` from ACPI SRAT / FDT.
    pub numa_ranges: &'a [(u64, u64, u8)],
    /// Sanitized CPU ISA feature block intersected across all online processors.
    pub cpu_features: [u64; 4],
    /// The last boot's crash record, as the kernel found it (empty: none).
    pub last_panic: &'a [u8],
}

/// Why the root task could not be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootError {
    /// No free region is large enough for the root task's objects.
    NoMemory,
    /// The root image is not a loadable ELF file.
    Image(ElfError),
    /// A segment is writable and executable, overlaps another or lies outside user space.
    Segment,
    /// A kernel operation failed while building the task.
    Kernel(Error),
}

impl From<Error> for BootError {
    fn from(e: Error) -> BootError {
        BootError::Kernel(e)
    }
}

impl<H: Hal> Kernel<H> {
    fn boot_retype(&self, us: Paddr, ty: ObjectType, bits: u8, cs: &Cap, index: u64, count: u64) -> Result<(), Error> {
        while self.retype(us, ty, bits as u64, cs, index, count)? != Exit::Done {
            while self.clear_ahead(us, ty, bits as u64, cs, index, count) {}
        }
        Ok(())
    }

    /// Create the root task and make its thread runnable. Returns the thread.
    #[cold]
    #[inline(never)]
    pub fn boot_root(&self, spec: &RootSpec<'_>) -> Result<Paddr, BootError> {
        let elf = Elf::parse(spec.elf, spec.machine).map_err(BootError::Image)?;
        let (_, hi) = elf.span().ok_or(BootError::Image(ElfError::BadSegment))?;
        if hi > INFO_VADDR {
            return Err(BootError::Segment);
        }
        // An Untyped twice the size of what the task needs to start, at least 4 MiB.
        let image: u64 = elf.segments().map(|s| (s.vaddr + s.memsz).div_ceil(4096) - s.vaddr / 4096).sum::<u64>() << PAGE_BITS;
        let need = (1u64 << (CS_BITS + SLOT_BITS)) + (1 << AS_BITS) + image + (1 << STACK_BITS) + (1 << INFO_BITS) + (4 << PAGE_BITS);
        let bits = (64 - (2 * need - 1).leading_zeros()).max(22) as u8;
        let size = 1u64 << bits;
        // Where it costs least: usable memory cut into the largest aligned
        // blocks (as the root task's Untypeds are cut below), and the
        // smallest of them that holds it taken, the highest of equals. A
        // larger block, the only kind a big service's memory can come from
        // on a small machine, stays whole (taking the region's lowest
        // aligned address once split the one 64 MiB block of a 256 MB
        // aarch64 machine, and its device manager could not start).
        let mut base = None::<(u8, u64)>;
        for r in spec.regions.iter().filter(|r| r.kind == RegionKind::Usable as u32) {
            let (mut a, end) = (r.base.max(1 << 20), r.base.saturating_add(r.len));
            while a < end {
                let b = (a.trailing_zeros().min(63 - (end - a).leading_zeros()) as u8).min(silica_abi::UNTYPED_MAX_BITS);
                if b >= bits && base.is_none_or(|(best, _)| b <= best) {
                    base = Some((b, a));
                }
                a += 1 << b;
            }
        }
        let base = base.ok_or(BootError::NoMemory)?.1;

        // The CapSpace comes first, by hand: until it exists there is no slot
        // to hold the Untyped it is made from.
        let cs_size = 1u64 << (CS_BITS + SLOT_BITS);
        self.phys.zero(base, cs_size);
        let cs = Cap { ty: ObjectType::CapSpace, rights: Rights::ALL, bits: CS_BITS, flags: 0, obj: base, badge: 0 };
        let slot = |i: u64| base + (i << SLOT_BITS);
        let us = slot(SLOT_BOOT_UNTYPED);
        self.insert_root(us, &Cap { ty: ObjectType::Untyped, rights: Rights::ALL, bits, flags: 0, obj: base, badge: cs_size });
        self.slot(us).aux.set(cs_size);
        self.insert_child(us, slot(SLOT_CAPSPACE), &cs)?;

        self.boot_retype(us, ObjectType::Thread, 0, &cs, SLOT_THREAD, 1)?;
        self.boot_retype(us, ObjectType::AddressSpace, AS_BITS, &cs, SLOT_ASPACE, 1)?;
        self.boot_retype(us, ObjectType::Frame, silica_abi::IPC_BUFFER_BITS, &cs, SLOT_IPCBUF, 1)?;
        self.boot_retype(us, ObjectType::SchedContext, 0, &cs, SLOT_CONTEXT, 1)?;
        let hw = |flags, end| Cap { ty: ObjectType::Hw, rights: Rights::ALL, bits: 0, flags, obj: 0, badge: end };
        if spec.ports {
            self.insert_root(slot(SLOT_PORTS), &hw(FLAG_PORTS, 1 << 16));
        }
        self.insert_root(slot(SLOT_IRQS), &hw(FLAG_IRQS, 256));
        self.insert_root(slot(SLOT_CONSOLE), &hw(FLAG_CONSOLE, 1));
        self.insert_root(slot(SLOT_POWER), &hw(FLAG_POWER, 1));
        self.insert_root(slot(SLOT_DEVICES), &hw(FLAG_DMA, u32::MAX as u64));
        self.insert_root(slot(SLOT_SCHED), &hw(FLAG_SCHED, spec.cpus.max(1)));
        let asp = self.slot(slot(SLOT_ASPACE)).obj.get();

        // Read-only kernel log ring frame (C30) in SLOT_KLOG, narrowed to READ|GRANT
        // so the root task can lend it read-only to `logd` but never write to it.
        self.boot_retype(us, ObjectType::Frame, KLOG_BITS, &cs, SLOT_KLOG, 1)?;
        let klog_slot = slot(SLOT_KLOG);
        let klog_pa = self.slot(klog_slot).obj.get();
        if let Some(mut cap) = self.slot(klog_slot).cap() {
            cap.rights = Rights(Rights::READ.0 | Rights::GRANT.0);
            let depth = self.slot(klog_slot).depth();
            self.slot(klog_slot).set(&cap, depth);
        }
        crate::log::init_klog_ring(&self.phys, klog_pa);
        self.klog_pa.store(klog_pa, core::sync::atomic::Ordering::Release);

        // Every other piece of memory, as Untyped capabilities.
        let info_slot = SLOT_INFO;
        self.boot_retype(us, ObjectType::Frame, INFO_BITS, &cs, info_slot, 1)?;
        let info = self.slot(slot(info_slot)).obj.get();
        let mut count = 0u64;
        let mut emit = |mut a: u64, b: u64, kind: u8| {
            while a < b && count < MAX_UNTYPED as u64 {
                let bits = (a.trailing_zeros().min(63 - (b - a).leading_zeros()) as u8).min(silica_abi::UNTYPED_MAX_BITS);
                // The ramdisk is ordinary memory whose contents are kept: it
                // maps as memory, not as a device.
                let flags = match kind {
                    KIND_RAM => 0,
                    KIND_RAMDISK | KIND_FIRMWARE => FLAG_KEPT,
                    _ => FLAG_DEVICE | FLAG_KEPT,
                };
                let cap = Cap { ty: ObjectType::Untyped, rights: Rights::ALL, bits, flags, obj: a, badge: 0 };
                self.insert_root(slot(SLOT_FIRST_UNTYPED + count), &cap);
                let numa_node = if kind == KIND_RAM {
                    spec.numa_ranges.iter().find(|&&(lo, hi, _)| a >= lo && a < hi).map_or(0, |&(_, _, n)| n)
                } else {
                    0
                };
                let d = UntypedDesc { base: a, bits, kind, numa_node, reserved: [0; 5] };
                self.phys.write_val(info + (offset_of!(RootInfo, untyped) + count as usize * size_of::<UntypedDesc>()) as u64, &d);
                count += 1;
                a += 1u64 << bits;
            }
        };
        let unreserved = |mut a: u64, b: u64, kind: u8, emit: &mut dyn FnMut(u64, u64, u8)| {
            while let Some(&(start, end)) = spec.reserved.iter().filter(|&&(lo, hi)| lo < hi && hi > a && lo < b).min_by_key(|r| r.0) {
                emit(a, start, kind);
                a = end.min(b);
                if a == b {
                    return;
                }
            }
            emit(a, b, kind);
        };
        let mut cursor = 0u64;
        for r in spec.regions {
            let (a, b) = (r.base, r.base.saturating_add(r.len));
            if a > cursor {
                unreserved(cursor, a, KIND_DEVICE, &mut emit);
            }
            cursor = b;
            if r.kind == RegionKind::Usable as u32 || r.kind == RegionKind::Loader as u32 {
                // Page 0 is never ordinary memory: address 0 means "none" in the kernel.
                let a = if a == 0 {
                    unreserved(0, 4096.min(b), KIND_DEVICE, &mut emit);
                    4096.min(b)
                } else {
                    a
                };
                unreserved(a, base.clamp(a, b), KIND_RAM, &mut emit);
                unreserved((base + size).clamp(a, b), b, KIND_RAM, &mut emit);
            } else if r.kind == RegionKind::Ramdisk as u32 {
                emit(a, b, KIND_RAMDISK);
            } else if r.kind == RegionKind::Firmware as u32 {
                unreserved(a, b, KIND_DEVICE, &mut emit);
            } else if r.kind == RegionKind::FirmwareMemory as u32 {
                emit(a, b, KIND_FIRMWARE);
            }
            // RegionKind::Withheld (the firmware's runtime I/O: its flash,
            // the machine's secret in it), like the kernel's own memory:
            // nothing is made of it, and it is no gap to fill with device
            // memory either.
        }
        if spec.device_top > cursor {
            unreserved(cursor, spec.device_top, KIND_DEVICE, &mut emit);
        }
        if count == MAX_UNTYPED as u64 {
            crate::klog!(self, "boot: more than {} memory ranges; the rest are not handed to the root task", MAX_UNTYPED);
        }

        // The image, one frame per page.
        let mut next = SLOT_FIRST_UNTYPED + count;
        for seg in elf.segments() {
            if seg.flags & PF_W != 0 && seg.flags & PF_X != 0 {
                return Err(BootError::Segment);
            }
            let rights = Rights(Rights::READ.0 | if seg.flags & PF_W != 0 { 2 } else { 0 } | if seg.flags & PF_X != 0 { 4 } else { 0 });
            let first = seg.vaddr & !0xFFF;
            let pages = (seg.vaddr + seg.memsz - first).div_ceil(4096);
            for p in 0..pages {
                let s = self.slot_in(&cs, next)?;
                self.boot_retype(us, ObjectType::Frame, PAGE_BITS, &cs, next, 1)?;
                next += 1;
                let frame = self.slot(s).obj.get();
                let page = first + p * 4096;
                // The part of the segment's file data that falls in this page.
                let from = page.max(seg.vaddr);
                let off = (from - seg.vaddr) as usize;
                if off < seg.data.len() {
                    let n = (seg.data.len() - off).min((page + 4096 - from) as usize);
                    self.phys.write_bytes(frame + (from - page), &seg.data[off..off + n]);
                }
                if rights.has(Rights::EXEC) {
                    self.hal.sync_icache(&self.phys, frame, 4096);
                }
                self.map(asp, s, page, rights).map_err(|_| BootError::Segment)?;
            }
        }
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let stack = self.slot_in(&cs, next)?;
        self.boot_retype(us, ObjectType::Frame, STACK_BITS, &cs, next, 1)?;
        next += 1;
        self.map(asp, stack, STACK_VADDR, rw)?;
        self.map(asp, slot(SLOT_IPCBUF), IPCBUF_VADDR, rw)?;
        self.map(asp, slot(info_slot), INFO_VADDR, Rights::READ)?;

        let put = |off: usize, v: &[u64]| {
            for (i, w) in v.iter().enumerate() {
                self.phys.write_val(info + (off + i * 8) as u64, w);
            }
        };
        put(offset_of!(RootInfo, magic), &[ROOT_MAGIC, 1 << CS_BITS, next, count, IPCBUF_VADDR]);
        put(offset_of!(RootInfo, ramdisk), &spec.ramdisk);
        put(offset_of!(RootInfo, rsdp), &[spec.rsdp]);
        put(offset_of!(RootInfo, framebuffer), &spec.framebuffer);
        put(offset_of!(RootInfo, clock), &spec.clock);
        put(offset_of!(RootInfo, wall_clock), &spec.wall_clock);
        put(offset_of!(RootInfo, entropy_sources), &[spec.entropy_sources]);
        let cmd = &spec.cmdline[..spec.cmdline.len().min(256)];
        put(offset_of!(RootInfo, cmdline_len), &[cmd.len() as u64]);
        put(offset_of!(RootInfo, cpus), &[spec.cpus, self.hal.io_top(), (self.hal.msi_first() as u64).min(silica_abi::IRQ_LINES)]);
        self.phys.write_bytes(info + offset_of!(RootInfo, cmdline) as u64, cmd);
        let last = &spec.last_panic[..spec.last_panic.len().min(silica_abi::root::LAST_PANIC)];
        put(offset_of!(RootInfo, last_panic_len), &[last.len() as u64]);
        self.phys.write_bytes(info + offset_of!(RootInfo, last_panic) as u64, last);
        let llc_off = offset_of!(RootInfo, cpu_llc) as u64;
        let smt_off = offset_of!(RootInfo, cpu_smt_sibling) as u64;
        let numa_off = offset_of!(RootInfo, cpu_numa) as u64;
        let kind_off = offset_of!(RootInfo, cpu_kind) as u64;
        let ncpus = (spec.cpus as usize).min(silica_abi::root::MAX_CPUS);
        for i in 0..silica_abi::root::MAX_CPUS {
            let llc = spec.cpu_llc.get(i).copied().unwrap_or(0);
            let smt = spec.cpu_smt_sibling.get(i).copied().unwrap_or(silica_abi::root::SMT_NONE);
            let numa = spec.cpu_numa.get(i).copied().unwrap_or(0);
            let kind = spec.cpu_kind.get(i).copied().unwrap_or(silica_abi::root::CPU_KIND_STANDARD);
            self.phys.write_bytes(info + llc_off + (i * 2) as u64, &llc.to_le_bytes());
            self.phys.write_bytes(info + smt_off + (i * 2) as u64, &smt.to_le_bytes());
            self.phys.write_bytes(info + numa_off + i as u64, &[numa]);
            self.phys.write_bytes(info + kind_off + i as u64, &[kind]);
            if i < ncpus {
                self.set_cpu_topology(i, llc, smt, numa, kind);
            }
        }
        put(offset_of!(RootInfo, cpu_features), &spec.cpu_features);

        // The thread: its CapSpace, address space and IPC buffer, then go.
        let t = self.slot(slot(SLOT_THREAD)).obj.get();
        let emb = Thread::embedded_slots(t);
        for (src, dst) in [(SLOT_CAPSPACE, emb[0]), (SLOT_ASPACE, emb[1]), (SLOT_IPCBUF, emb[3])] {
            let mut cap = self.slot(slot(src)).cap().ok_or(Error::BadCap)?;
            if cap.ty == ObjectType::Frame {
                cap.badge = 0;
            }
            if cap.ty == ObjectType::AddressSpace {
                self.aspace_used_on(cap.obj, 0, 0);
            }
            self.insert_sibling(slot(src), dst, &cap);
        }
        let r = &self.thread(t).regs;
        r[H::IP].set(elf.entry);
        r[H::SP].set(STACK_VADDR + (1 << STACK_BITS));
        r[H::ARG[0]].set(INFO_VADDR);
        // The identities Inspect shows are keyed from it (`ident.rs`).
        let key = crate::ident::key_from(&spec.entropy);
        self.ident_key[0].set(key[0]);
        self.ident_key[1].set(key[1]);
        // The boot secret, in registers only (`silica_abi::root::secret`):
        // derived from the boot's entropy under a label of its own, so the
        // identities' key above is not to be worked out from it.
        for (i, w) in crate::ident::root_secret(&spec.entropy).into_iter().enumerate() {
            r[H::ARG[1 + i]].set(w);
        }
        r[H::FLAGS].set(H::FLAGS_INIT);
        // The first time there is: one fair share of this processor, which
        // the root task holds like any context it will make for others.
        let sc = self.slot(slot(SLOT_CONTEXT)).obj.get();
        let here = self.hal.cpu() as u64;
        self.sched_configure(
            sc,
            silica_abi::SCHED_BITS,
            silica_abi::SCHED_FAIR,
            silica_abi::SCHED_DEFAULT_WEIGHT,
            0,
            here,
            here..here + 1,
            0,
        )?;
        self.sched_bind(t, sc)?;
        self.make_runnable(t);
        self.root_thread.set(t);
        Ok(t)
    }
}
