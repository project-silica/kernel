use super::aia;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::boot::RegionTable;
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::refusal::{Bdf, Refused, report};
use kernel_core::riscv_acpi::Hart;
use kernel_core::riscv_iommu::{self as format, Abilities, Event, Messages};
use silica_abi::{Error, Rights};
use silica_formats::acpi::{RimtUnit, rimt_device_of, rimt_stream_of, rimt_streams, rimt_units};

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 8;
const DOMAINS: usize = 256;
const DEVICES: usize = 256;
const DEVICE_PAGES: u64 = 128;
const LINES: usize = silica_abi::IRQ_LINES as usize - aia::FIRST_LINE;
const _: () = assert!(silica_abi::IRQ_LINES * 16 <= HEADER && aia::FIRST_LINE as u64 * 16 >= PAGE / 2);
const HEADER: u64 = PAGE - 24;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

const CAPABILITIES: u64 = 0x000;
const CONTROL: u64 = 0x008;
const DIRECTORY: u64 = 0x010;
const COMMANDS_BASE: u64 = 0x018;
const COMMANDS_HEAD: u64 = 0x020;
const COMMANDS_TAIL: u64 = 0x024;
const FAULTS_BASE: u64 = 0x028;
const FAULTS_HEAD: u64 = 0x030;
const FAULTS_TAIL: u64 = 0x034;
const COMMANDS_STATE: u64 = 0x048;
const FAULTS_STATE: u64 = 0x04C;
const PAGES_STATE: u64 = 0x050;
const SIGNALLED: u64 = 0x054;
const VECTORS: u64 = 0x2F8;
const MESSAGE: u64 = 0x300;

const OFF: u64 = 0;
const BUSY_DIRECTORY: u64 = 1 << 4;
const ON: u32 = 1 << 0;
const SIGNALS: u32 = 1 << 1;
const FAILED: u32 = 0b111 << 8;
const RUNS: u32 = 1 << 16;
const BUSY: u32 = 1 << 17;
const FAULT_SIGNAL: u32 = 1 << 1;

const COMMANDS: u32 = 8;
const FAULTS: u32 = 10;
const FAULT_PAGES: u64 = 8;
const _: () = assert!(FAULT_PAGES * PAGE == 32 << FAULTS && PAGE == 16 << COMMANDS);

#[derive(Clone, Copy)]
struct Unit {
    base: u64,
    mmio: u64,
    wide: bool,
    levels: u64,
    directory: Paddr,
    commands: Paddr,
    faults: Paddr,
    tail: u32,
    head: u32,
    hears: bool,
    hearing: bool,
}

impl Unit {
    const NONE: Unit = Unit {
        base: 0,
        mmio: 0,
        wide: false,
        levels: 0,
        directory: 0,
        commands: 0,
        faults: 0,
        tail: 0,
        head: 0,
        hears: false,
        hearing: false,
    };
}

#[derive(Clone, Copy)]
struct Attached {
    root: Paddr,
    source: u32,
    unit: u8,
    id: u32,
    entry: Paddr,
}

#[derive(Clone, Copy)]
struct Line {
    source: Option<u32>,
    file: Paddr,
}

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    rimt: &'static [u8],
    with: Option<Abilities>,
    domains: [u64; DOMAINS / 64],
    devices: [Attached; DEVICES],
    lines: [Line; LINES],
    pages: Paddr,
    pages_left: u64,
    ignored: Paddr,
    doorbells: Paddr,
    doorbell_entry: u64,
}

struct Racy(UnsafeCell<State>);
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [Unit::NONE; MAX_UNITS],
    n: 0,
    rimt: &[],
    with: None,
    domains: [1, 0, 0, 0],
    devices: [Attached { root: 0, source: 0, unit: 0, id: 0, entry: 0 }; DEVICES],
    lines: [Line { source: None, file: 0 }; LINES],
    pages: 0,
    pages_left: 0,
    ignored: 0,
    doorbells: 0,
    doorbell_entry: 0,
}));
static LOCK: Lock = Lock::new();
static TOP: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn top() -> u64 {
    TOP.load(Ordering::Acquire)
}

fn locked<R: Default>(f: impl FnOnce(&mut State, Abilities) -> R) -> R {
    if top() == 0 {
        return R::default();
    }
    LOCK.lock();
    let s = unsafe { &mut *STATE.0.get() };
    let r = s.with.map_or_else(R::default, |with| f(s, with));
    LOCK.unlock();
    r
}

fn get(phys: &Phys, at: u64) -> u64 {
    unsafe { phys.ptr(at).cast::<u64>().read_volatile() }
}
fn set(phys: &Phys, at: u64, v: u64) {
    unsafe { phys.ptr(at).cast::<u64>().write_volatile(v) }
}

impl Unit {
    fn r32(&self, register: u64) -> u32 {
        unsafe { ((self.mmio + register) as *const u32).read_volatile() }
    }
    fn w32(&self, register: u64, v: u32) {
        unsafe {
            core::arch::asm!("fence rw, ow", options(nostack, preserves_flags));
            ((self.mmio + register) as *mut u32).write_volatile(v);
        }
    }
    fn r64(&self, register: u64) -> u64 {
        unsafe { ((self.mmio + register) as *const u64).read_volatile() }
    }
    fn w64(&self, register: u64, v: u64) {
        unsafe {
            core::arch::asm!("fence rw, ow", options(nostack, preserves_flags));
            ((self.mmio + register) as *mut u64).write_volatile(v);
        }
    }

    fn wait(&self, what: &str, done: impl Fn() -> bool) {
        let (start, limit) = (super::counter(), (super::counter_frequency() / 100).max(1));
        while !done() {
            if super::counter().wrapping_sub(start) > limit {
                panic!(
                    "the IOMMU at {:#x} did not answer within 10 ms ({what}; commands {:#x}, faults {:#x})",
                    self.base,
                    self.r32(COMMANDS_STATE),
                    self.r32(FAULTS_STATE)
                );
            }
            core::hint::spin_loop();
        }
        unsafe { core::arch::asm!("fence ir, rw", options(nostack, preserves_flags)) }
    }

    fn tell(&mut self, phys: &Phys, commands: impl IntoIterator<Item = [u64; 2]>) {
        for c in commands.into_iter().chain([format::FENCE]) {
            let at = self.commands + self.tail as u64 * 16;
            set(phys, at, c[0]);
            set(phys, at + 8, c[1]);
            self.tail = (self.tail + 1) % (1 << COMMANDS);
        }
        self.w32(COMMANDS_TAIL, self.tail);
        self.wait("a command", || self.r32(COMMANDS_HEAD) == self.tail);
    }

    fn queue(&self, register: u64, value: u32) {
        self.w32(register, value);
        self.wait("a queue", || {
            let state = self.r32(register);
            state & BUSY == 0 && (state & RUNS != 0) == (value & ON != 0)
        });
    }

    fn translate(&self, mode: u64) -> bool {
        self.w64(DIRECTORY, self.directory >> 2 | mode);
        self.wait("its directory", || self.r64(DIRECTORY) & BUSY_DIRECTORY == 0);
        self.r64(DIRECTORY) & 0xF == mode
    }

    fn hear(&mut self, on: bool) {
        if self.hearing != on {
            self.queue(FAULTS_STATE, ON | if on { SIGNALS } else { 0 });
            self.hearing = on;
        }
    }

    fn listen(&mut self) {
        if self.hears && !self.hearing {
            self.head = self.r32(FAULTS_TAIL);
            self.w32(FAULTS_HEAD, self.head);
            self.w32(SIGNALLED, FAULT_SIGNAL);
            self.hear(true);
        }
    }
}

fn header(root: Paddr) -> [u64; 3] {
    let at = root - PAGE + HEADER;
    [at, at + 8, at + 16]
}

#[cold]
#[inline(never)]
pub fn init(rimt: Option<&'static [u8]>, phys: &Phys, table: &mut RegionTable, own: &Hart) {
    let Some(rimt) = rimt else { return };
    let k = super::kernel();
    let s = unsafe { &mut *STATE.0.get() };
    s.rimt = rimt;
    if let Err(why) = find(s, table) {
        klog!(k, "kernel: {why}: devices are not confined");
        s.n = 0;
        return;
    }
    let Some(with) = s.with else { return };
    let tables = with.doorbell_tables() as u64;
    let total = ((FAULT_PAGES + 2) * s.n as u64 + DEVICE_PAGES + tables + 1) * PAGE;
    let Some(memory) = table.carve(total, FAULT_PAGES * PAGE, 1 << 20, u64::MAX) else {
        klog!(k, "kernel: no memory for the IOMMU's tables: devices are not confined");
        s.n = 0;
        return;
    };
    phys.zero(memory, total);
    let mut next = memory;
    let mut take = |pages: u64| {
        let at = next;
        next += pages * PAGE;
        at
    };
    s.units[..s.n].iter_mut().for_each(|u| u.faults = take(FAULT_PAGES));
    for u in &mut s.units[..s.n] {
        (u.directory, u.commands) = (take(1), take(1));
    }
    (s.pages, s.pages_left) = (take(DEVICE_PAGES), DEVICE_PAGES);
    s.ignored = take(1);
    for word in 0..32 {
        set(phys, s.ignored + word * 16 + 8, u64::MAX);
    }
    s.doorbells = take(1);
    s.doorbell_entry = format::table_entry(s.doorbells);
    for _ in 1..tables {
        let table = take(1);
        set(phys, table, s.doorbell_entry);
        s.doorbell_entry = format::table_entry(table);
    }
    if with.wide() {
        for line in aia::FIRST_LINE..aia::FIRST_LINE + LINES {
            let page = with.message_pages().0 + line as u64 * PAGE;
            set(phys, s.doorbells + line as u64 * 8, format::page_entry(page, RW));
        }
    }
    assert!(take(0) == memory + total);
    for u in &mut s.units[..s.n] {
        if let Err(why) = start(phys, u, with, own) {
            panic!("the IOMMU at {:#x} {why}", u.base);
        }
    }
    TOP.store(with.top(), Ordering::Release);
    klog!(k, "kernel: devices are confined by the RISC-V IOMMU ({} unit(s))", s.n);
    if with.messages == Messages::OwnLines {
        klog!(k, "kernel: interrupts are remapped: a device raises only the interrupts its driver bound");
    } else {
        klog!(k, "kernel: this machine's IOMMU does not remap interrupts: a device can raise any interrupt, as anyone");
    }
}

fn find(s: &mut State, table: &RegionTable) -> Result<(), &'static str> {
    for unit in rimt_units(s.rimt) {
        let RimtUnit::At(base) = unit else { return Err("this machine's IOMMU is a PCI device, which Silica does not drive") };
        if s.units[..s.n].iter().any(|u| u.base == base) {
            continue;
        }
        if s.n == MAX_UNITS {
            return Err("the RIMT table names more IOMMUs than Silica drives");
        }
        let mmio = super::paging::device(base, PAGE).ok_or("an IOMMU does not fit the kernel's device window")?;
        let mut u = Unit { base, mmio, ..Unit::NONE };
        let has = Abilities::read(u.r64(CAPABILITIES)).ok_or("this machine's IOMMU is of a kind Silica does not drive")?;
        let last = rimt_streams(s.rimt).filter(|m| m.base == base).map(|m| m.stream + (m.last - m.first) as u32).max();
        (u.wide, u.levels) = (has.wide(), format::levels(last.unwrap_or(0)));
        s.with = Some(s.with.map_or(has, |all| all.and(has)));
        s.units[s.n] = u;
        s.n += 1;
    }
    let first = s.with.map_or(u64::MAX, |with| with.message_pages().0);
    if table.as_slice().iter().any(|r| r.base + r.len > first) {
        return Err("this machine's memory reaches the addresses its IOMMU takes messages at");
    }
    Ok(())
}

fn start(phys: &Phys, u: &mut Unit, with: Abilities, own: &Hart) -> Result<(), &'static str> {
    if !u.translate(OFF) {
        return Err("does not stop");
    }
    for queue in [COMMANDS_STATE, FAULTS_STATE, PAGES_STATE] {
        u.queue(queue, 0);
    }
    u.w32(CONTROL, 0);
    u.w64(COMMANDS_BASE, u.commands >> 2 | (COMMANDS - 1) as u64);
    u.w64(FAULTS_BASE, u.faults >> 2 | (FAULTS - 1) as u64);
    if u.r64(COMMANDS_BASE) & 31 != (COMMANDS - 1) as u64 || u.r64(FAULTS_BASE) & 31 != (FAULTS - 1) as u64 {
        return Err("has too short queues");
    }
    u.w32(COMMANDS_TAIL, 0);
    u.w32(FAULTS_HEAD, 0);
    u.queue(COMMANDS_STATE, ON);
    u.tell(phys, [format::FORGET_DEVICES, format::FORGET_ALL, format::FORGET_LINES]);
    u.hears = with.signals && aia::own_line().is_some();
    if let Some(line) = aia::own_line().filter(|_| u.hears) {
        u.w64(VECTORS, 0);
        u.w64(MESSAGE, own.messages);
        u.w32(MESSAGE + 8, line as u32);
        u.w32(MESSAGE + 12, 0);
        u.w32(SIGNALLED, u32::MAX);
    } else {
        klog!(super::kernel(), "kernel: the IOMMU at {:#x} has no interrupt Silica can use: refused accesses are not reported", u.base);
    }
    u.queue(FAULTS_STATE, ON);
    u.hear(u.hears);
    u.levels = (u.levels..=3).find(|&levels| u.translate(OFF) && u.translate(levels + 1)).ok_or("takes no directory of devices")?;
    Ok(())
}

pub fn registers() -> impl Iterator<Item = (u64, u64)> {
    let s = unsafe { &*STATE.0.get() };
    let messages = s.with.map(|with| with.message_pages()).filter(|_| s.n != 0);
    s.units[..s.n].iter().map(|u| (u.base, PAGE)).chain(messages.map(|(first, end)| (first, end - first)))
}

impl State {
    fn device(&self, source: u32) -> Option<(usize, u32)> {
        let who = ((source >> 16) as u16, source as u16);
        let (base, id) = rimt_stream_of(self.rimt, who.0, who.1)?;
        let unit = self.units[..self.n].iter().position(|u| u.base == base)?;
        (id >> 24 == 0 && rimt_device_of(self.rimt, base, id) == Some(who)).then_some((unit, id))
    }

    fn entry(&mut self, phys: &Phys, unit: usize, id: u32) -> Result<Paddr, Error> {
        let u = self.units[unit];
        let mut table = u.directory;
        for level in (1..u.levels).rev() {
            let at = table + format::index(id, level, u.wide);
            if get(phys, at) == 0 {
                self.pages_left = self.pages_left.checked_sub(1).ok_or(Error::NoMemory)?;
                set(phys, at, format::table_entry(self.pages + self.pages_left * PAGE));
            }
            table = format::table_of(get(phys, at));
        }
        Ok(table + format::index(id, 0, u.wide))
    }

    fn put(&mut self, phys: &Phys, to: (usize, u32, Paddr), words: Option<[u64; 8]>) {
        let (unit, id, entry) = to;
        let u = &mut self.units[unit];
        set(phys, entry, 0);
        u.tell(phys, [format::forget_device(id)]);
        if let Some(words) = words {
            (1..if u.wide { 8 } else { 4 }).for_each(|i| set(phys, entry + i as u64 * 8, words[i]));
            unsafe { core::arch::asm!("fence w, w", options(nostack, preserves_flags)) }
            set(phys, entry, words[0]);
            u.tell(phys, [format::forget_device(id)]);
        }
    }

    fn line(&mut self, phys: &Phys, with: Abilities, root: Paddr, i: usize, on: bool) {
        let (line, file) = (aia::FIRST_LINE + i, self.lines[i].file);
        if with.wide() {
            let at = root - PAGE + line as u64 * 16;
            let [first, second] = format::line_entry(with, line, file, self.ignored);
            set(phys, at, 0);
            self.everywhere(phys, format::FORGET_LINES);
            if on {
                set(phys, at + 8, second);
                unsafe { core::arch::asm!("fence w, w", options(nostack, preserves_flags)) }
                set(phys, at, first);
                self.everywhere(phys, format::FORGET_LINES);
            }
        } else {
            set(phys, self.doorbells + line as u64 * 8, if on { format::page_entry(file, RW) } else { 0 });
            self.everywhere(phys, format::FORGET_ALL);
        }
    }

    fn everywhere(&mut self, phys: &Phys, command: [u64; 2]) {
        self.units[..self.n].iter_mut().for_each(|u| u.tell(phys, [command]));
    }

    fn lines_of(&mut self, phys: &Phys, with: Abilities, root: Paddr, source: u32, on: bool) {
        for i in 0..LINES {
            if self.lines[i].source == Some(source) {
                self.line(phys, with, root, i, on);
            }
        }
    }

    fn root_of(&self, source: u32) -> Paddr {
        self.devices.iter().find(|d| d.root != 0 && d.source == source).map_or(0, |d| d.root)
    }

    fn detach(&mut self, phys: &Phys, with: Abilities, slot: usize) {
        let Attached { root, source, unit, id, entry } = self.devices[slot];
        self.put(phys, (unit as usize, id, entry), None);
        self.lines_of(phys, with, root, source, false);
        self.devices[slot].root = 0;
        let [domain, devices, _] = header(root);
        let tag = get(phys, domain);
        self.units[unit as usize].tell(phys, [format::forget_domain(tag)]);
        set(phys, devices, get(phys, devices) - 1);
        if get(phys, devices) == 0 {
            set(phys, domain, 0);
            self.domains[tag as usize / 64] &= !(1 << (tag % 64));
        }
    }

    fn hush(&mut self, phys: &Phys, slot: usize, quiet: bool) -> bool {
        let Attached { unit, id, entry, .. } = self.devices[slot];
        let word = get(phys, entry);
        if (word & format::QUIET != 0) == quiet {
            return false;
        }
        set(phys, entry, word ^ format::QUIET);
        self.units[unit as usize].tell(phys, [format::forget_device(id)]);
        true
    }

    fn listen(&mut self) {
        self.units[..self.n].iter_mut().for_each(Unit::listen);
    }
}

pub fn attach(phys: &Phys, source: u64, root: Paddr) -> Result<Paddr, Error> {
    let source = u32::try_from(source).map_err(|_| Error::Unsupported)?;
    locked(|s, with| {
        Some((|| {
            let (unit, id) = s.device(source).ok_or(Error::Unsupported)?;
            let had = s.devices.iter().position(|d| d.root != 0 && d.source == source);
            let old = had.map_or(0, |slot| s.devices[slot].root);
            if old == root {
                return Ok(old);
            }
            let mut place = None;
            if root != 0 {
                let slot = had.or_else(|| s.devices.iter().position(|d| d.root == 0)).ok_or(Error::NoMemory)?;
                let entry = s.entry(phys, unit, id)?;
                let [domain, devices, units] = header(root);
                let mut tag = get(phys, domain);
                if tag == 0 {
                    tag = (1..DOMAINS).find(|d| s.domains[d / 64] & 1 << (d % 64) == 0).ok_or(Error::NoMemory)? as u64;
                    s.domains[tag as usize / 64] |= 1 << (tag % 64);
                    set(phys, domain, tag);
                    set(phys, units, 0);
                    set(phys, with.doorbell_entry(root), s.doorbell_entry);
                }
                set(phys, devices, get(phys, devices) + 1);
                set(phys, units, get(phys, units) | 1 << unit);
                place = Some((slot, entry, tag));
            }
            if let Some(slot) = had {
                s.detach(phys, with, slot);
            }
            if let Some((slot, entry, tag)) = place {
                s.lines_of(phys, with, root, source, true);
                s.put(phys, (unit, id, entry), Some(format::translated(root, tag, with, root - PAGE)));
                s.devices[slot] = Attached { root, source, unit: unit as u8, id, entry };
            }
            s.listen();
            Ok(old)
        })())
    })
    .unwrap_or(Err(Error::Unsupported))
}

fn forget<I: Iterator<Item = [u64; 2]>>(phys: &Phys, root: Paddr, commands: impl Fn(u64) -> I) {
    locked(|s, _| {
        let [domain, _, units] = header(root);
        let tag = get(phys, domain);
        if tag != 0 {
            let units = get(phys, units);
            for (_, u) in s.units[..s.n].iter_mut().enumerate().filter(|(i, _)| units >> i & 1 != 0) {
                u.tell(phys, commands(tag));
            }
        }
    });
}

pub fn flush(phys: &Phys, root: Paddr) {
    forget(phys, root, |tag| [format::forget_domain(tag)].into_iter());
}

pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
    forget(phys, root, |tag| format::forget_range(tag, vaddr, bits, tables != 0));
}

pub fn release(phys: &Phys, root: Paddr) {
    locked(|s, with| {
        for slot in 0..DEVICES {
            if s.devices[slot].root == root {
                s.detach(phys, with, slot);
            }
        }
        s.listen();
    });
}

pub fn taken(phys: &Phys, root: Paddr) {
    locked(|s, _| {
        for slot in 0..DEVICES {
            if s.devices[slot].root == root {
                s.hush(phys, slot, false);
            }
        }
        s.listen();
    });
}

pub fn space_of(source: u32) -> Paddr {
    locked(|s, _| s.root_of(source))
}

pub fn message(phys: &Phys, line: usize, hart: &Hart, source: u64) -> Option<(u64, u64)> {
    let (file, data) = aia::message(line, hart)?;
    let behind = locked(|s, with| {
        let source = u32::try_from(source).ok().filter(|&source| s.device(source).is_some())?;
        let i = line - aia::FIRST_LINE;
        unbind(s, phys, with, i);
        s.lines[i] = Line { source: Some(source), file };
        let root = s.root_of(source);
        if root != 0 {
            s.line(phys, with, root, i, true);
        }
        Some(with.doorbell(line))
    });
    Some((behind.unwrap_or(file), data))
}

fn unbind(s: &mut State, phys: &Phys, with: Abilities, i: usize) {
    if let Some(source) = s.lines[i].source {
        let root = s.root_of(source);
        if root != 0 {
            s.line(phys, with, root, i, false);
        }
        s.lines[i].source = None;
    }
}

pub fn unmessage(phys: &Phys, line: usize) {
    if let Some(i) = line.checked_sub(aia::FIRST_LINE).filter(|&i| i < LINES) {
        locked(|s, with| unbind(s, phys, with, i));
    }
}

pub fn fault(phys: &Phys) -> Refused {
    let mut out = Refused::default();
    let (k, now) = (super::kernel(), super::kernel().hal.now());
    locked(|s, _| {
        for i in 0..s.n {
            let u = &s.units[i];
            u.w32(SIGNALLED, FAULT_SIGNAL);
            let failed = u.r32(FAULTS_STATE) & FAILED;
            if failed != 0 {
                u.queue(FAULTS_STATE, ON | failed | if u.hearing { SIGNALS } else { 0 });
                report(k, now, format_args!("the IOMMU's fault queue was full: refused accesses went unreported ({failed:#x})"));
            }
            let mut unheard = false;
            let mut quieted = None;
            let mut left = 1u32 << FAULTS;
            while s.units[i].r32(FAULTS_TAIL) != s.units[i].head {
                if left == 0 {
                    unheard = true;
                    break;
                }
                left -= 1;
                let u = &mut s.units[i];
                unsafe { core::arch::asm!("fence ir, r", options(nostack, preserves_flags)) }
                let at = u.faults + u.head as u64 * 32;
                let words = [0, 1, 2].map(|w| get(phys, at + w * 8));
                u.head = (u.head + 1) % (1 << FAULTS);
                u.w32(FAULTS_HEAD, u.head);
                let (event, cause) = format::event(words);
                match event {
                    Event::Access { id, .. } if quieted == Some(id) => {}
                    Event::Access { id, .. } => {
                        s.refused(phys, i, event, cause, now, &mut out);
                        quieted = Some(id);
                    }
                    Event::Other { .. } => {
                        s.refused(phys, i, event, cause, now, &mut out);
                        unheard = true;
                    }
                }
            }
            if unheard {
                s.units[i].hear(false);
            }
        }
    });
    out
}

impl State {
    fn refused(&mut self, phys: &Phys, unit: usize, event: Event, cause: u64, now: u64, out: &mut Refused) {
        let k = super::kernel();
        let (Event::Access { id, .. } | Event::Other { id, .. }) = event;
        let Some(slot) = self.devices.iter().position(|d| d.root != 0 && d.unit as usize == unit && d.id == id) else { return };
        if matches!(event, Event::Access { .. }) && !self.hush(phys, slot, true) {
            return;
        }
        let source = self.devices[slot].source;
        out.add(source);
        let name = Bdf(source as u16);
        match event {
            Event::Access { address, write, .. } => {
                let what = if write { "write" } else { "read" };
                report(k, now, format_args!("device {name} was refused a {what} at {address:#x} (IOMMU cause {cause})"));
            }
            Event::Other { address, .. } => {
                report(k, now, format_args!("device {name} was refused a request at {address:#x} (IOMMU cause {cause})"));
            }
        }
    }
}
