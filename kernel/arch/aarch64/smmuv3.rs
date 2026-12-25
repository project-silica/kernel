//! Arm's SMMUv3: what a device reaches by DMA on the machines that have one.
//! References are to the Arm System Memory Management Unit Architecture
//! Specification, version 3 (IHI 0070); what is written in memory for the
//! units is made by `kernel_core::smmu_v3`.
//!
//! The ACPI IORT table names the units and which PCI functions are which of
//! their streams. A function no unit has, or whose stream is another's too, is
//! not attached: `Unsupported`, and the device manager starts no driver that
//! does DMA for it. From boot on every stream ends in an abort until
//! `DeviceAttach` points it at the page tables of an address space made for
//! devices (stage 2 alone: the tables are the kernel's, and there is one set).
//!
//! Interrupts: a device raises one by writing to the ITS (`its.rs`), and the
//! unit translates that write as any other. So every address space for devices
//! has the ITS's page, at an address of the kernel's (`Shape::doorbell`), and
//! a device's message is given that address. The ITS knows who wrote, and
//! looks the event up in that device's own table: a device that has the page
//! raises only what its driver bound.
//!
//! A refusal is written in the unit's event queue and raises its interrupt. A
//! device is reported once and then kept out of the queue until whoever
//! attached it has looked ([`taken`]). A unit whose queue keeps filling for
//! another reason is left unheard until then.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::boot::RegionTable;
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::refusal::{Bdf, Refused, report};
use kernel_core::smmu_v3::{self as format, Event, Place, Shape};
use silica_abi::{Error, Rights};
use silica_formats::acpi::{IortSmmuv3, iort_device_of, iort_smmuv3_nodes, iort_stream_of, iort_streams};

const PAGE: u64 = 4096;
pub const MAX_UNITS: usize = 32;
/// Address spaces devices can be attached to at one time, and one more: a
/// unit has at least this many domains.
const DOMAINS: usize = 256;
/// Devices attached at one time.
const DEVICES: usize = 256;
/// Pages of 64 streams for the units whose stream table has two levels: each
/// is given to the first device attached that is in it, and stays there.
const STREAM_PAGES: u64 = 128;
/// The most streams, as a power of two, a stream table has entries for: with
/// two levels, a first level of 1 MiB; with one, the table itself is 4 MiB.
const MOST_STREAMS: u32 = 17 + format::SPLIT;
const MOST_STREAMS_FLAT: u32 = 16;

/// Two pages of 64 KiB.
pub const REGISTERS: u64 = 0x2_0000;
// Registers (section 6.3).
const IDR0: u64 = 0x0000;
const IDR1: u64 = 0x0004;
const IDR3: u64 = 0x000C;
const IDR5: u64 = 0x0014;
const CR0: u64 = 0x0020;
const CR0ACK: u64 = 0x0024;
const CR1: u64 = 0x0028;
const CR2: u64 = 0x002C;
const GBPA: u64 = 0x0044;
const IRQ_CTRL: u64 = 0x0050;
const IRQ_CTRLACK: u64 = 0x0054;
const GERROR: u64 = 0x0060;
const GERRORN: u64 = 0x0064;
const STRTAB_BASE: u64 = 0x0080;
const STRTAB_BASE_CFG: u64 = 0x0088;
const CMDQ_BASE: u64 = 0x0090;
const CMDQ_PROD: u64 = 0x0098;
const CMDQ_CONS: u64 = 0x009C;
const EVENTQ_BASE: u64 = 0x00A0;
const EVENTQ_PROD: u64 = 0x1_00A8;
const EVENTQ_CONS: u64 = 0x1_00AC;

const TRANSLATES: u32 = 1 << 0;
const LOGS: u32 = 1 << 2;
const TAKES_COMMANDS: u32 = 1 << 3;
/// Interrupts: for its own errors, and for events.
const HEAR_ERRORS: u32 = 1 << 0;
const HEAR_EVENTS: u32 = 1 << 2;
/// The event queue was full when there was more to write.
const OVERFLOWED: u32 = 1 << 31;
/// In the base of a table or queue: caches may keep what is read or written.
const ALLOCATE: u64 = 1 << 62;

/// Entries in the queues, as a power of two, where the unit allows it: a page
/// of commands (16 bytes), and eight pages of events (32), for one refused
/// request can be logged a bus transfer at a time, and what is logged when the
/// queue is full is lost, whoever's it is.
const COMMANDS: u32 = 8;
const EVENTS: u32 = 10;
const EVENT_PAGES: u64 = 8;
const _: () = assert!(EVENT_PAGES * PAGE == 32 << EVENTS && PAGE == 16 << COMMANDS);

#[derive(Clone, Copy)]
struct Unit {
    /// Physical address of the registers, and where they are mapped.
    base: u64,
    mmio: u64,
    /// The stream table: entries for `1 << streams` streams, in two levels or one.
    table: u64,
    streams: u32,
    two_levels: bool,
    commands: u64,
    events: u64,
    /// The next command's place and the next event's.
    tail: Place,
    head: Place,
    /// IDR5's output address size.
    size: u32,
    /// It reads memory through the processors' caches.
    coherent: bool,
    /// It takes a range of addresses in one command.
    ranges: bool,
    event_gsiv: u32,
    error_gsiv: u32,
    /// The interrupts it is to raise, and those it raises now.
    hears: u32,
    hearing: u32,
}

/// A device attached to an address space (`root`; 0: no device).
#[derive(Clone, Copy)]
struct Attached {
    root: Paddr,
    /// `segment << 16 | requester ID`.
    id: u32,
    unit: u8,
    stream: u32,
    /// Its entry in the stream table.
    entry: Paddr,
}

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    iort: &'static [u8],
    domains: [u64; DOMAINS / 64],
    devices: [Attached; DEVICES],
    stream_pages: u64,
    stream_pages_left: u64,
    shape: Shape,
    /// The entry that gives an address space the ITS's page (0: there is none).
    doorbell: u64,
}

struct Racy(UnsafeCell<State>);
// SAFETY: filled by the boot processor before any other runs; afterwards
// only touched holding `LOCK`, but for what never changes again (`units`' GSIVs).
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [Unit {
        base: 0,
        mmio: 0,
        table: 0,
        streams: 0,
        two_levels: false,
        commands: 0,
        events: 0,
        tail: Place::new(COMMANDS),
        head: Place::new(EVENTS),
        size: 0,
        coherent: false,
        ranges: false,
        event_gsiv: 0,
        error_gsiv: 0,
        hears: 0,
        hearing: 0,
    }; MAX_UNITS],
    n: 0,
    iort: &[],
    domains: [1, 0, 0, 0],
    devices: [Attached { root: 0, id: 0, unit: 0, stream: 0, entry: 0 }; DEVICES],
    stream_pages: 0,
    stream_pages_left: 0,
    shape: Shape::NONE,
    doorbell: 0,
}));
static LOCK: Lock = Lock::new();
/// One past the highest address a driver maps (0: no unit translates).
static TOP: AtomicU64 = AtomicU64::new(0);
/// A unit reads page tables from memory, past the processors' caches.
static PAST_CACHES: AtomicBool = AtomicBool::new(false);

#[inline(always)]
pub fn top() -> u64 {
    TOP.load(Ordering::Acquire)
}

/// `f` on the state, holding its lock; `R::default()` when no unit translates.
fn locked<R: Default>(f: impl FnOnce(&mut State) -> R) -> R {
    if top() == 0 {
        return R::default();
    }
    LOCK.lock();
    // SAFETY: under `LOCK`.
    let r = f(unsafe { &mut *STATE.0.get() });
    LOCK.unlock();
    r
}

pub fn io_pte_table(table: Paddr) -> u64 {
    format::table_entry(table)
}
pub fn io_pte_leaf(frame: Paddr, rights: Rights, level: u8) -> u64 {
    format::page_entry(frame, rights, level != 0)
}

fn r32(u: &Unit, reg: u64) -> u32 {
    // SAFETY: a register of a unit, mapped as device memory in `init`.
    unsafe { ((u.mmio + reg) as *const u32).read_volatile() }
}
fn w32(u: &Unit, reg: u64, v: u32) {
    // SAFETY: as for `r32`.
    unsafe { ((u.mmio + reg) as *mut u32).write_volatile(v) }
}
fn w64(u: &Unit, reg: u64, v: u64) {
    // SAFETY: as for `r32`.
    unsafe { ((u.mmio + reg) as *mut u64).write_volatile(v) }
}

/// A word of the memory carved for the units, or of an address space's header
/// page, in the half that is the architecture's: the kernel's alone, under
/// `LOCK`, but for the units, which read and write it as they please.
fn get(phys: &Phys, at: u64) -> u64 {
    // SAFETY: as above.
    unsafe { phys.ptr(at).cast::<u64>().read_volatile() }
}
fn set(phys: &Phys, at: u64, v: u64) {
    // SAFETY: as above.
    unsafe { phys.ptr(at).cast::<u64>().write_volatile(v) }
}

/// What was written to the `len` bytes at `at` is there for `u` to read
/// before anything written after this.
fn publish(phys: &Phys, u: &Unit, at: u64, len: u64) {
    if u.coherent {
        // SAFETY: a barrier.
        unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) }
    } else {
        super::clean_poc(phys.ptr(at) as u64, len);
    }
}

/// Spin until `done`, which a working unit makes true within microseconds. One
/// that stopped reading commands, or does not answer, has failed: the kernel
/// can no longer say what the devices behind it reach, so the machine stops.
/// (Timed by the counter: the kernel's clock does not run yet at boot.)
fn wait(u: &Unit, what: &str, done: impl Fn() -> bool) {
    let (start, limit) = (super::counter(), (super::counter_frequency() / 100).max(1));
    while !done() {
        if super::counter().wrapping_sub(start) > limit {
            panic!(
                "the SMMU at {:#x} did not answer within 10 ms ({what}; errors {:#x}, commands {:#x})",
                u.base,
                r32(u, GERROR) ^ r32(u, GERRORN),
                r32(u, CMDQ_CONS)
            );
        }
        core::hint::spin_loop();
    }
}

impl Unit {
    /// Have the unit do `commands`, and return when it has.
    fn tell(&mut self, phys: &Phys, commands: impl IntoIterator<Item = [u64; 2]>) {
        for c in commands.into_iter().chain([format::SYNC]) {
            let at = self.commands + self.tail.index() * 16;
            set(phys, at, c[0]);
            set(phys, at + 8, c[1]);
            if !self.coherent {
                publish(phys, self, at, 16);
            }
            self.tail = self.tail.next();
        }
        if self.coherent {
            publish(phys, self, self.commands, PAGE);
        }
        w32(self, CMDQ_PROD, self.tail.value());
        wait(self, "a command", || self.tail.is(r32(self, CMDQ_CONS)));
    }

    /// Write `register`, which the unit says it has taken in `answer`.
    fn control(&self, register: u64, answer: u64, value: u32) {
        w32(self, register, value);
        wait(self, "a control register", || r32(self, answer) == value);
    }

    /// Raise the interrupts in `which`, and no other.
    fn hear(&mut self, which: u32) {
        if self.hearing != which {
            self.control(IRQ_CTRL, IRQ_CTRLACK, which);
            self.hearing = which;
        }
    }

    /// Everything before `head` was read, and the overflow shown in `value`,
    /// the producer's place, was seen.
    fn heard(&mut self, value: u32) {
        w32(self, EVENTQ_CONS, self.head.value() | value & OVERFLOWED);
    }

    /// Hear again from a unit that was left unheard. What it logged meanwhile
    /// is dropped: it is old, and may have filled the queue.
    fn listen(&mut self) {
        if self.hearing != self.hears {
            let written = r32(self, EVENTQ_PROD);
            self.head = self.head.from(written);
            self.heard(written);
            self.hear(self.hears);
        }
    }
}

/// The words kept for an address space with devices attached: its domain (0:
/// none yet), how many devices are attached to it, and the units they are
/// behind, a bit each.
fn header(root: Paddr) -> [u64; 3] {
    let at = root - PAGE + 2048;
    [at, at + 8, at + 16]
}

/// Find the units and make every one translate. Boot processor, once, before
/// the root task gets the rest of memory. `doorbell`: the page of the ITS that
/// devices write to.
#[cold]
#[inline(never)]
pub fn init(
    iort: Option<&'static [u8]>,
    phys: &Phys,
    table: &mut RegionTable,
    doorbell: Option<Paddr>,
    map: impl Fn(u64, u64) -> Option<u64>,
) {
    let Some(iort) = iort else { return };
    let k = super::kernel();
    // SAFETY: boot processor, alone.
    let s = unsafe { &mut *STATE.0.get() };
    s.iort = iort;
    if let Err(why) = find(iort, s, map) {
        klog!(k, "kernel: {why}: devices are not confined");
        s.n = 0;
        return;
    }
    if s.n == 0 {
        return;
    }
    let units = &s.units[..s.n];
    s.shape = Shape::of(units.iter().map(|u| format::output_bits(u.size)).min().unwrap_or(0));
    let flat = |u: &Unit| if u.two_levels { 8 << (u.streams - format::SPLIT) } else { 64 << u.streams };
    let pages = if units.iter().any(|u| u.two_levels) { STREAM_PAGES } else { 0 };
    let tables = if doorbell.is_some() { s.shape.doorbell_tables() as u64 } else { 0 };
    // Each stream table is aligned to its size, so the largest goes first.
    let mut order = [0u8; MAX_UNITS];
    (0..s.n).for_each(|i| order[i] = i as u8);
    order[..s.n].sort_unstable_by_key(|&i| core::cmp::Reverse(flat(&units[i as usize])));
    let stream_tables: u64 = units.iter().map(|u| flat(u).max(EVENT_PAGES * PAGE)).sum();
    // (A queue is aligned to its size too.)
    let align = flat(&units[order[0] as usize]).max(EVENT_PAGES * PAGE);
    let total = stream_tables + ((EVENT_PAGES + 1) * s.n as u64 + pages + tables) * PAGE;
    let Some(memory) = table.carve(total, align, 1 << 20, u64::MAX) else {
        klog!(k, "kernel: no memory for the SMMU's tables; devices are not confined");
        s.n = 0;
        return;
    };
    phys.zero(memory, total);
    let mut next = memory;
    let mut take = |bytes: u64| {
        let at = next;
        next += bytes;
        at
    };
    for &i in &order[..s.n] {
        let u = &mut s.units[i as usize];
        u.table = take(flat(u).max(EVENT_PAGES * PAGE));
        if !u.two_levels {
            (0..1u64 << u.streams).for_each(|stream| set(phys, u.table + stream * 64, format::ABORT));
        }
    }
    s.units[..s.n].iter_mut().for_each(|u| u.events = take(EVENT_PAGES * PAGE));
    (s.stream_pages, s.stream_pages_left) = (take(pages * PAGE), pages);
    for at in (0..pages * PAGE).step_by(64) {
        set(phys, s.stream_pages + at, format::ABORT);
    }
    if let Some(page) = doorbell {
        s.doorbell = format::registers_entry(page);
        for level in 0..s.shape.doorbell_tables() {
            let table = take(PAGE);
            set(phys, table + s.shape.index(level) * 8, s.doorbell);
            s.doorbell = format::table_entry(table);
        }
    }
    s.units[..s.n].iter_mut().for_each(|u| u.commands = take(PAGE));
    assert!(take(0) == memory + total);
    super::clean_poc(phys.ptr(memory) as u64, total);
    PAST_CACHES.store(s.units[..s.n].iter().any(|u| !u.coherent), Ordering::Release);
    s.units[..s.n].iter_mut().for_each(|u| start(phys, u));
    TOP.store(s.shape.top(), Ordering::Release);
    klog!(k, "kernel: devices are confined by Arm's SMMU ({} unit(s))", s.n);
}

/// The units the IORT table names, their registers mapped, and what each can do.
fn find(iort: &[u8], s: &mut State, map: impl Fn(u64, u64) -> Option<u64>) -> Result<(), &'static str> {
    const UNKNOWN: &str = "this machine's SMMU is of a kind Silica does not drive";
    for IortSmmuv3 { base, coherent, event_gsiv, error_gsiv } in iort_smmuv3_nodes(iort) {
        if s.units[..s.n].iter().any(|u| u.base == base) {
            continue;
        }
        if s.n == MAX_UNITS {
            return Err("the IORT table names more SMMUs than Silica drives");
        }
        let Some(mmio) = map(base, REGISTERS) else { return Err("an SMMU does not fit the kernel's device window") };
        let mut u = Unit { base, mmio, event_gsiv, error_gsiv, ..s.units[s.n] };
        let (idr0, idr1, idr3, idr5) = (r32(&u, IDR0), r32(&u, IDR1), r32(&u, IDR3), r32(&u, IDR5));
        // Stage 2, of tables in the processors' 64-bit format, little-endian,
        // with 4 KiB pages.
        if idr0 & 1 == 0 || idr0 >> 3 & 1 == 0 || idr0 >> 21 & 3 == 3 || idr5 >> 4 & 1 == 0 {
            return Err(UNKNOWN);
        }
        // The tables and queues are where the kernel puts them, and a queue
        // has room for the most commands given at once.
        let (commands, events) = (idr1 >> 21 & 31, idr1 >> 16 & 31);
        if idr1 >> 29 & 3 != 0 || commands < 5 {
            return Err(UNKNOWN);
        }
        (u.tail, u.head) = (Place::new(commands.min(COMMANDS)), Place::new(events.min(EVENTS)));
        u.two_levels = idr0 >> 27 & 3 == 1;
        // Entries as far as the highest stream a PCI function is.
        let last = iort_streams(iort).filter(|m| m.base == base).map(|m| m.stream + (m.last - m.first) as u32).max();
        let needed = (32 - last.unwrap_or(0).leading_zeros()).max(format::SPLIT);
        u.streams = needed.min(idr1 & 0x3F).min(if u.two_levels { MOST_STREAMS } else { MOST_STREAMS_FLAT });
        u.two_levels &= u.streams >= format::SPLIT;
        u.size = idr5 & 7;
        u.coherent = coherent || idr0 >> 4 & 1 != 0;
        u.ranges = idr3 >> 10 & 1 != 0;
        s.units[s.n] = u;
        s.n += 1;
    }
    Ok(())
}

/// Make `u` translate, with nothing left of what firmware had it do.
fn start(phys: &Phys, u: &mut Unit) {
    // While it does not translate, it refuses.
    let idle = || r32(u, GBPA) >> 31 == 0;
    wait(u, "its bypass register", idle);
    w32(u, GBPA, r32(u, GBPA) | 1 << 31 | 1 << 20);
    wait(u, "its bypass register", idle);
    u.control(CR0, CR0ACK, 0);
    u.control(IRQ_CTRL, IRQ_CTRLACK, 0);
    // Tables and queues: write-back and inner shareable, or neither cached
    // nor shared. What the processors' TLBs are told is not for it (PTM), and
    // it logs nothing about a stream it has no entry for, which no attacher
    // could be told of and nothing would keep out of the queue.
    w32(u, CR1, if u.coherent { 0b11_01_01_11_01_01 } else { 0b10_00_00_10_00_00 });
    w32(u, CR2, 1 << 2);
    w64(u, STRTAB_BASE, u.table | ALLOCATE);
    w32(u, STRTAB_BASE_CFG, u.streams | if u.two_levels { format::SPLIT << 6 | 1 << 16 } else { 0 });
    w64(u, CMDQ_BASE, u.commands | ALLOCATE | u.tail.shift() as u64);
    w32(u, CMDQ_PROD, 0);
    w32(u, CMDQ_CONS, 0);
    w64(u, EVENTQ_BASE, u.events | ALLOCATE | u.head.shift() as u64);
    w32(u, EVENTQ_PROD, 0);
    w32(u, EVENTQ_CONS, 0);
    w32(u, GERRORN, r32(u, GERROR));
    u.control(CR0, CR0ACK, TAKES_COMMANDS);
    u.tell(phys, [format::FORGET_STREAMS, format::FORGET_ALL]);
    let wired = |gsiv: u32| {
        gsiv.checked_sub(super::gic::SPI_BASE).is_some_and(|line| super::gic::route(line as usize, super::gic::my_affinity(), false))
    };
    u.hears = if wired(u.event_gsiv) { HEAR_EVENTS } else { 0 } | if wired(u.error_gsiv) { HEAR_ERRORS } else { 0 };
    if u.hears & HEAR_EVENTS == 0 {
        klog!(super::kernel(), "kernel: the SMMU at {:#x} has no interrupt Silica can use: refused accesses are not reported", u.base);
    }
    u.control(CR0, CR0ACK, TAKES_COMMANDS | LOGS);
    u.hear(u.hears);
    u.control(CR0, CR0ACK, TAKES_COMMANDS | LOGS | TRANSLATES);
}

/// The units' registers, which are the kernel's alone.
pub fn registers() -> impl Iterator<Item = (u64, u64)> {
    // SAFETY: the units do not change after boot.
    let s = unsafe { &*STATE.0.get() };
    s.units[..s.n].iter().map(|u| (u.base, u.base + REGISTERS))
}

/// `Hal::io_clean`.
pub fn clean(phys: &Phys, at: Paddr, len: usize) {
    if PAST_CACHES.load(Ordering::Acquire) {
        super::clean_poc(phys.ptr(at) as u64, len as u64);
    }
}

impl State {
    /// The unit device `id` is behind and its stream there, if both are its
    /// alone.
    fn stream(&self, id: u32) -> Option<(usize, u32)> {
        let who = ((id >> 16) as u16, id as u16);
        let (base, stream) = iort_stream_of(self.iort, who.0, who.1)?;
        let unit = self.units[..self.n].iter().position(|u| u.base == base && stream >> u.streams == 0)?;
        (iort_device_of(self.iort, base, stream) == Some(who)).then_some((unit, stream))
    }

    /// The stream table entry of `stream` of `unit`, whose page of them it is
    /// given when it has none.
    fn entry(&mut self, phys: &Phys, unit: usize, stream: u32) -> Result<Paddr, Error> {
        let u = &mut self.units[unit];
        if !u.two_levels {
            return Ok(u.table + stream as u64 * 64);
        }
        let first = u.table + (stream >> format::SPLIT) as u64 * 8;
        if get(phys, first) == 0 {
            self.stream_pages_left = self.stream_pages_left.checked_sub(1).ok_or(Error::NoMemory)?;
            set(phys, first, format::streams_at(self.stream_pages + self.stream_pages_left * PAGE));
            publish(phys, u, first, 8);
            u.tell(phys, [format::forget_stream(stream)]);
        }
        Ok(format::table_of(get(phys, first)) + (stream as u64 & ((1 << format::SPLIT) - 1)) * 64)
    }

    /// The device in `slot` reaches nothing from now on, and no unit holds
    /// anything of how it did; with an address space's last, its domain is
    /// free for another.
    fn detach(&mut self, phys: &Phys, slot: usize) {
        let d = core::mem::replace(&mut self.devices[slot].root, 0);
        let Attached { unit, stream, entry, .. } = self.devices[slot];
        let [domain, devices, _] = header(d);
        let vmid = get(phys, domain);
        let u = &mut self.units[unit as usize];
        set(phys, entry, format::ABORT);
        publish(phys, u, entry, 8);
        u.tell(phys, [format::forget_stream(stream), format::SYNC, format::forget_domain(vmid)]);
        set(phys, devices, get(phys, devices) - 1);
        if get(phys, devices) == 0 {
            set(phys, domain, 0);
            self.domains[vmid as usize / 64] &= !(1 << (vmid % 64));
        }
    }

    /// Keep what the device in `slot` is refused out of the event queue, or
    /// let it in again. Says whether that was not so already.
    fn hush(&mut self, phys: &Phys, slot: usize, quiet: bool) -> bool {
        let Attached { unit, stream, entry, .. } = self.devices[slot];
        let word = get(phys, entry + 16);
        if (word & format::RECORD == 0) == quiet {
            return false;
        }
        set(phys, entry + 16, word ^ format::RECORD);
        let u = &mut self.units[unit as usize];
        publish(phys, u, entry + 16, 8);
        u.tell(phys, [format::forget_stream(stream)]);
        true
    }

    fn listen(&mut self) {
        self.units[..self.n].iter_mut().for_each(Unit::listen);
    }
}

/// `Hal::io_attach`.
pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    let (Ok(id), true) = (u32::try_from(id), top() != 0) else { return Err(Error::Unsupported) };
    locked(|s| {
        Some((|| {
            let (unit, stream) = s.stream(id).ok_or(Error::Unsupported)?;
            let had = s.devices.iter().position(|d| d.root != 0 && d.id == id);
            let old = had.map_or(0, |slot| s.devices[slot].root);
            if old == root {
                return Ok(old);
            }
            // What can fail comes before anything changes.
            let mut place = None;
            if root != 0 {
                let slot = had.or_else(|| s.devices.iter().position(|d| d.root == 0)).ok_or(Error::NoMemory)?;
                let entry = s.entry(phys, unit, stream)?;
                let [domain, devices, units] = header(root);
                let mut vmid = get(phys, domain);
                if vmid == 0 {
                    vmid = (1..DOMAINS).find(|d| s.domains[d / 64] & 1 << (d % 64) == 0).ok_or(Error::NoMemory)? as u64;
                    s.domains[vmid as usize / 64] |= 1 << (vmid % 64);
                    set(phys, domain, vmid);
                    set(phys, units, 0);
                    let at = s.shape.doorbell_entry(root);
                    set(phys, at, s.doorbell);
                    clean(phys, at, 8);
                }
                set(phys, devices, get(phys, devices) + 1);
                set(phys, units, get(phys, units) | 1 << unit);
                place = Some((slot, entry, vmid));
            }
            if let Some(slot) = had {
                s.detach(phys, slot);
            }
            if let Some((slot, entry, vmid)) = place {
                let u = &mut s.units[unit];
                let words = format::translated(root, vmid, s.shape, u.size, u.coherent);
                // The unit reads the entry in pieces: the rest of it is there,
                // and what the unit held of it gone, before the word that
                // makes it count.
                (1..4).for_each(|i| set(phys, entry + i as u64 * 8, words[i]));
                publish(phys, u, entry, 64);
                u.tell(phys, [format::forget_stream(stream)]);
                set(phys, entry, words[0]);
                publish(phys, u, entry, 8);
                u.tell(phys, [format::forget_stream(stream)]);
                s.devices[slot] = Attached { root, id, unit: unit as u8, stream, entry };
            }
            s.listen();
            Ok(old)
        })())
    })
    .unwrap_or(Err(Error::Unsupported))
}

/// Have every unit that devices of `root` are behind do what `commands` gives
/// for its domain.
fn forget<I: Iterator<Item = [u64; 2]>>(phys: &Phys, root: Paddr, commands: impl Fn(u64, &Unit) -> I) {
    locked(|s| {
        let [domain, _, units] = header(root);
        let vmid = get(phys, domain);
        if vmid != 0 {
            let units = get(phys, units);
            for u in s.units[..s.n].iter_mut().enumerate().filter(|(i, _)| units >> i & 1 != 0).map(|(_, u)| u) {
                u.tell(phys, commands(vmid, u));
            }
        }
    });
}

/// `Hal::io_flush`.
pub fn flush(phys: &Phys, root: Paddr) {
    forget(phys, root, |vmid, _| [format::forget_domain(vmid)].into_iter());
}

/// `Hal::io_flush_range`.
pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
    forget(phys, root, |vmid, u| format::forget_range(vmid, vaddr, bits, tables != 0, u.ranges));
}

/// `Hal::io_release`.
pub fn release(phys: &Phys, root: Paddr) {
    locked(|s| {
        for slot in 0..DEVICES {
            if s.devices[slot].root == root {
                s.detach(phys, slot);
            }
        }
        s.listen();
    });
}

/// `Hal::io_taken`.
pub fn taken(phys: &Phys, root: Paddr) {
    locked(|s| {
        for slot in 0..DEVICES {
            if s.devices[slot].root == root {
                s.hush(phys, slot, false);
            }
        }
        s.listen();
    });
}

/// The device address space device `id` is attached to now.
pub fn space_of(id: u32) -> Paddr {
    locked(|s| s.devices.iter().find(|d| d.root != 0 && d.id == id).map_or(0, |d| d.root))
}

/// The address device `id` writes to for the ITS's register at `register`.
pub fn message_address(id: u64, register: u64) -> u64 {
    locked(|s| u32::try_from(id).ok().and_then(|id| s.stream(id)).map(|_| s.shape.doorbell() | register & (PAGE - 1))).unwrap_or(register)
}

/// Whether interrupt `intid` is a unit's.
pub fn is_event_irq(intid: u32) -> bool {
    if top() == 0 {
        return false;
    }
    // SAFETY: the units' interrupts do not change after boot.
    let s = unsafe { &*STATE.0.get() };
    s.units[..s.n].iter().any(|u| u.event_gsiv == intid || u.error_gsiv == intid)
}

/// The units' interrupt: read their queues.
pub fn fault(phys: &Phys) -> Refused {
    let mut out = Refused::default();
    let (k, now) = (super::kernel(), super::kernel().hal.now());
    locked(|s| {
        for i in 0..s.n {
            let failed = r32(&s.units[i], GERROR);
            if failed != r32(&s.units[i], GERRORN) {
                w32(&s.units[i], GERRORN, failed);
                report(k, now, format_args!("the SMMU at {:#x} reports an error of its own ({failed:#x})", s.units[i].base));
            }
            // As many as the queue holds: a device that logs as fast as this
            // reads does not keep the processor.
            let mut left = 1u32 << EVENTS;
            let mut unheard = false;
            let mut quieted = None;
            let mut written = r32(&s.units[i], EVENTQ_PROD);
            if (written ^ r32(&s.units[i], EVENTQ_CONS)) & OVERFLOWED != 0 {
                report(k, now, format_args!("the SMMU's event queue was full: refused accesses went unreported"));
            }
            loop {
                let u = &mut s.units[i];
                if u.head.is(written) {
                    // One that comes after this raises the interrupt again.
                    u.heard(written);
                    written = r32(u, EVENTQ_PROD);
                    if u.head.is(written) {
                        break;
                    }
                }
                if left == 0 {
                    unheard = true;
                    break;
                }
                left -= 1;
                let at = u.events + u.head.index() * 32;
                if !u.coherent {
                    super::clean_inv_poc(phys.ptr(at) as u64, 32);
                }
                // SAFETY: a barrier: the event is read after the register
                // that says it is there.
                unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)) }
                let words = [0, 1, 2].map(|w| get(phys, at + w * 8));
                u.head = u.head.next();
                let event = format::event(words);
                let Event::Access { stream, .. } = event else {
                    s.refused(phys, i, event, words[0] & 0xFF, now, &mut out);
                    unheard = true;
                    continue;
                };
                // The rest of what one request was refused.
                if quieted != Some(stream) {
                    s.refused(phys, i, event, words[0] & 0xFF, now, &mut out);
                    quieted = Some(stream);
                }
            }
            let u = &mut s.units[i];
            u.heard(written);
            if unheard {
                u.hear(u.hears & !HEAR_EVENTS);
            }
        }
    });
    out
}

impl State {
    /// Report `event`, of kind `code`, of unit `unit`. What page tables refused
    /// a device is kept out of the queue from here until its attacher has
    /// looked; nothing keeps out the rest.
    fn refused(&mut self, phys: &Phys, unit: usize, event: Event, code: u64, now: u64, out: &mut Refused) {
        let k = super::kernel();
        let (Event::Access { stream, .. } | Event::Other { stream, .. }) = event;
        // One that is found nowhere was attached when it was refused.
        let Some(slot) = self.devices.iter().position(|d| d.root != 0 && d.unit as usize == unit && d.stream == stream) else { return };
        if matches!(event, Event::Access { .. }) && !self.hush(phys, slot, true) {
            // Logged before the unit was told to be quiet about it.
            return;
        }
        let id = self.devices[slot].id;
        out.add(id);
        let name = Bdf(id as u16);
        match event {
            Event::Access { address, write, .. } => {
                let what = if write { "write" } else { "read" };
                report(k, now, format_args!("device {name} was refused a {what} at {address:#x} (SMMU event {code:#x})"));
            }
            Event::Other { address, .. } => {
                report(k, now, format_args!("device {name} was refused a request at {address:#x} (SMMU event {code:#x})"));
            }
        }
    }
}
