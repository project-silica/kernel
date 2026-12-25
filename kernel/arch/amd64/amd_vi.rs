use core::cell::{Cell, UnsafeCell};
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_core::amd_vi::{self as format, Event};
use kernel_core::boot::{BootInfo, RegionTable};
use kernel_core::hal::Hal as _;
use kernel_core::klog;
use kernel_core::lock::Lock;
use kernel_core::mem::{Paddr, Phys};
use kernel_core::refusal::{Bdf, Refused};
use silica_abi::{Error, IRQ_LINES, Rights};
use silica_formats::acpi::{IvhdDevice, ivhd_devices, ivrs_ivhds, ivrs_ivmds};

const PAGE: u64 = 4096;
const MAX_UNITS: usize = 32;
const MAX_SEGMENTS: usize = 8;
const MAX_IOAPICS: usize = 8;
const DOMAINS: usize = 256;
const MAX_KEPT: usize = 32;
pub const TOP: u64 = 0xFD_0000_0000;

const DEVICE_TABLE: u64 = 0x0000;
const COMMANDS: u64 = 0x0008;
const EVENTS: u64 = 0x0010;
const CONTROL: u64 = 0x0018;
const FEATURES: u64 = 0x0030;
const X2APIC_INTERRUPT: u64 = 0x0170;
const COMMAND_TAIL: u64 = 0x2008;
const EVENT_HEAD: u64 = 0x2010;
const EVENT_TAIL: u64 = 0x2018;
const STATUS: u64 = 0x2020;

const ENABLE: u64 = 1 << 0;
const EVENT_LOG: u64 = 1 << 2;
const EVENT_INTERRUPT: u64 = 1 << 3;
const COHERENT: u64 = 1 << 10;
const COMMAND_BUFFER: u64 = 1 << 12;
const WIDE_ENTRIES: u64 = 1 << 17;
const X2APIC: u64 = 1 << 50;
const X2APIC_OWN: u64 = 1 << 51;

const HAS_X2APIC: u64 = 1 << 2;
const HAS_INVALIDATE_ALL: u64 = 1 << 6;
const HAS_WIDE_ENTRIES: u64 = 1 << 7;
const HAS_COUNTERS: u64 = 1 << 9;

const OVERFLOWED: u64 = 1 << 0;
const LOGGED: u64 = 1 << 1;
const LOG_RUNS: u64 = 1 << 3;
const COMMANDS_RUN: u64 = 1 << 4;

const RING: u64 = 256;
const RING_BASE: u64 = 8 << 56;
const ANSWER_NS: u64 = 10_000_000;
const EVENT_NS: u64 = 100_000;

#[derive(Clone, Copy)]
struct Unit {
    base: u64,
    mmio: u64,
    size: u64,
    segment: u8,
    device: u16,
    capability: u16,
    control: u64,
    commands: u64,
    events: u64,
    tail: u64,
    head: u64,
    heard: bool,
}

#[derive(Clone, Copy)]
struct Segment {
    id: u16,
    buses: u64,
    table: u64,
    known: u64,
    attached: u64,
}

const BEHIND: u8 = 0x3F;
const KEEPS: u8 = 0x80;

struct State {
    units: [Unit; MAX_UNITS],
    n: usize,
    segments: [Segment; MAX_SEGMENTS],
    nsegments: usize,
    status: u64,
    domains: [u64; DOMAINS / 64],
    kept: u64,
    kept_domain: u64,
    interrupt_tables: u64,
    tables: format::Tables,
    x2apic: bool,
    ioapics: [(u8, u16); MAX_IOAPICS],
    nioapics: usize,
    remembers_missing: bool,
}

struct Racy(UnsafeCell<State>);
unsafe impl Sync for Racy {}
static STATE: Racy = Racy(UnsafeCell::new(State {
    units: [Unit {
        base: 0,
        mmio: 0,
        size: 0,
        segment: 0,
        device: 0,
        capability: 0,
        control: 0,
        commands: 0,
        events: 0,
        tail: 0,
        head: 0,
        heard: false,
    }; MAX_UNITS],
    n: 0,
    segments: [Segment { id: 0, buses: 0, table: 0, known: 0, attached: 0 }; MAX_SEGMENTS],
    nsegments: 0,
    status: 0,
    domains: [1, 0, 0, 0],
    kept: 0,
    kept_domain: 0,
    interrupt_tables: 0,
    tables: format::Tables::new(),
    x2apic: false,
    ioapics: [(0, 0); MAX_IOAPICS],
    nioapics: 0,
    remembers_missing: false,
}));
static LOCK: Lock = Lock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);

#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

fn locked<R>(f: impl FnOnce(&mut State) -> R) -> R {
    LOCK.lock();
    let r = f(unsafe { &mut *STATE.0.get() });
    LOCK.unlock();
    r
}

fn r64(u: &Unit, reg: u64) -> u64 {
    unsafe { ((u.mmio + reg) as *const u64).read_volatile() }
}
fn w64(u: &Unit, reg: u64, v: u64) {
    unsafe { ((u.mmio + reg) as *mut u64).write_volatile(v) }
}

fn get(phys: &Phys, at: u64) -> u64 {
    unsafe { phys.ptr(at).cast::<u64>().read_volatile() }
}
fn set(phys: &Phys, at: u64, v: u64) {
    unsafe { phys.ptr(at).cast::<u64>().write_volatile(v) }
}

fn wait(u: &Unit, what: &str, done: impl Fn() -> bool) {
    let start = super::kernel().hal.now();
    while !done() {
        if super::kernel().hal.now().saturating_sub(start) > ANSWER_NS {
            panic!("the IOMMU at {:#x} did not answer within 10 ms ({what}; status {:#x})", u.base, r64(u, STATUS));
        }
        core::hint::spin_loop();
    }
}

impl State {
    fn tell(&mut self, phys: &Phys, units: u64, commands: &[[u64; 2]]) {
        for i in (0..self.n).filter(|i| units >> i & 1 != 0) {
            let u = &mut self.units[i];
            let done = self.status + i as u64 * 8;
            set(phys, done, 0);
            for c in commands.iter().chain([&format::wait_and_store(done, 1)]) {
                set(phys, u.commands + u.tail * 16, c[0]);
                set(phys, u.commands + u.tail * 16 + 8, c[1]);
                u.tail = (u.tail + 1) % RING;
            }
            w64(u, COMMAND_TAIL, u.tail << 4);
        }
        for i in (0..self.n).filter(|i| units >> i & 1 != 0) {
            wait(&self.units[i], "a command", || get(phys, self.status + i as u64 * 8) == 1);
        }
    }

    fn device(&self, phys: &Phys, id: u32) -> Option<(u64, u8)> {
        let (segment, device) = ((id >> 16) as u16, id as u64 & 0xFFFF);
        let s = self.segments[..self.nsegments].iter().find(|s| s.id == segment && device < s.buses * 256)?;
        let known = unsafe { phys.ptr(s.known + device).read() };
        (known & BEHIND != 0).then_some((s.table + device * 32, known))
    }

    fn point(&self, phys: &Phys, (entry, known): (u64, u8), root: Paddr, did: u64) {
        let (root, did) = if root == 0 && known & KEEPS != 0 { (self.kept, self.kept_domain) } else { (root, did) };
        set(phys, entry + 8, format::in_domain(get(phys, entry + 8), did));
        set(phys, entry, if root != 0 { format::translated(root) } else { format::BLOCKED });
    }

    fn repoint(&mut self, phys: &Phys, id: u32, device: (u64, u8), root: Paddr, did: u64) {
        let unit = 1 << ((device.1 & BEHIND) - 1);
        let had = get(phys, device.0 + 8) & 0xFFFF;
        set(phys, device.0, format::BLOCKED);
        self.tell(phys, unit, &[format::forget_device(id as u16), format::forget_domain(had)]);
        self.point(phys, device, root, did);
        self.tell(phys, unit, &[format::forget_device(id as u16)]);
    }

    fn count(&self, phys: &Phys, id: u32, by: i16) {
        let s = self.segments[..self.nsegments].iter().find(|s| s.id == (id >> 16) as u16);
        if let Some(s) = s {
            let at = phys.ptr(s.attached + (id as u64 >> 8 & 0xFF) * 2).cast::<u16>();
            unsafe { at.write(at.read().wrapping_add_signed(by)) }
        }
    }

    fn each(&mut self, phys: &Phys, root: Paddr, mut f: impl FnMut(&mut State, u32, (u64, u8))) {
        for i in 0..self.nsegments {
            let s = self.segments[i];
            for bus in 0..s.buses {
                if unsafe { phys.ptr(s.attached + bus * 2).cast::<u16>().read() } == 0 {
                    continue;
                }
                for id in (bus << 8..(bus + 1) << 8).map(|d| (s.id as u32) << 16 | d as u32) {
                    if let Some(device) = self.device(phys, id)
                        && format::root_of(get(phys, device.0)) == root
                    {
                        f(self, id, device);
                    }
                }
            }
        }
    }

    fn listen(&mut self) {
        for u in &mut self.units[..self.n] {
            if u.heard && u.control & EVENT_INTERRUPT == 0 {
                u.control |= EVENT_INTERRUPT;
                u.head = r64(u, EVENT_TAIL) >> 4;
                w64(u, EVENT_HEAD, u.head << 4);
                restart_log(u);
            }
        }
    }
}

fn header(root: Paddr) -> [u64; 3] {
    let at = root - PAGE + 2048;
    [at, at + 8, at + 16]
}

pub fn io_pte_table(table: Paddr, child_level: u8) -> u64 {
    format::table_entry(table, child_level)
}
pub fn io_pte_leaf(frame: Paddr, rights: Rights, large: bool) -> u64 {
    format::page_entry(frame, rights, large)
}

#[cold]
#[inline(never)]
pub fn reserve_kept(bi: &BootInfo, phys: &Phys, table: &mut RegionTable) {
    let Some(ivrs) = super::acpi_table(bi, phys, b"IVRS") else { return };
    for m in ivrs_ivmds(ivrs) {
        let (lo, hi) = pages(&m);
        if !table.reserve(lo, hi) {
            panic!("iommu: region table capacity exhausted while withholding IVRS memory [{lo:#x}..{hi:#x})");
        }
    }
}

fn pages(m: &silica_formats::acpi::Ivmd) -> (u64, u64) {
    (m.start & !(PAGE - 1), (m.start + m.len).saturating_add(PAGE - 1) & !(PAGE - 1))
}

#[cold]
#[inline(never)]
pub fn init(bi: &BootInfo, phys: &Phys, table: &mut RegionTable, reserved: &mut [(u64, u64)]) -> bool {
    let Some(ivrs) = super::acpi_table(bi, phys, b"IVRS") else { return false };
    let k = super::kernel();
    let s = unsafe { &mut *STATE.0.get() };
    if let Err(why) = find(bi, phys, table, ivrs, s) {
        klog!(k, "kernel: {why}: devices are not confined");
        s.n = 0;
        return false;
    }
    if s.n == 0 {
        return false;
    }
    let features = s.units[..s.n].iter().fold(!0, |all, u| all & r64(u, FEATURES));
    if features & HAS_INVALIDATE_ALL == 0 || s.units[..s.n].iter().any(|u| r64(u, FEATURES) >> 10 & 3 == 3) {
        klog!(k, "kernel: this machine's IOMMU is of a kind Silica does not drive; devices are not confined");
        s.n = 0;
        return false;
    }
    let remaps = features & HAS_WIDE_ENTRIES != 0;
    s.x2apic = remaps && features & HAS_X2APIC != 0;
    let mut keep = |lo: u64, hi: u64| {
        let slot = reserved.iter_mut().find(|r| r.1 == 0);
        *slot.unwrap_or_else(|| panic!("iommu: reserved table exhausted at {lo:#x}")) = (lo, hi);
    };
    s.units[..s.n].iter().for_each(|u| keep(u.base, u.base + u.size));

    let mut kept = [(0u64, 0u64); MAX_KEPT];
    let mut nkept = 0;
    for m in ivrs_ivmds(ivrs) {
        let (lo, hi) = pages(&m);
        keep(lo, hi);
        if nkept == MAX_KEPT || hi > TOP {
            klog!(k, "kernel: the IVRS table keeps more memory for devices than Silica can: devices are not confined");
            s.n = 0;
            return false;
        }
        kept[nkept] = (lo, hi);
        nkept += 1;
    }
    let kept_pages = if nkept != 0 { kernel_core::amd64::rmrr_slpt_pages(&kept[..nkept], true, true) } else { 0 };

    let interrupt_pages = if remaps { IRQ_LINES } else { 0 };
    let of_segment = |s: &Segment| s.buses * 2 + (s.buses * (256 + 2)).div_ceil(PAGE);
    let total = 1 + kept_pages + interrupt_pages + s.n as u64 * 2 + s.segments[..s.nsegments].iter().map(of_segment).sum::<u64>();
    let Some(memory) = table.carve(total * PAGE, PAGE, 1 << 20, bi.phys_map_len) else {
        klog!(k, "kernel: no memory for the IOMMU's tables; devices are not confined");
        s.n = 0;
        return false;
    };
    phys.zero(memory, total * PAGE);
    let mut next = memory;
    let mut take = |pages: u64| {
        let at = next;
        next += pages * PAGE;
        at
    };
    s.status = take(1);
    s.interrupt_tables = take(interrupt_pages);
    for sg in &mut s.segments[..s.nsegments] {
        sg.table = take(sg.buses * 2);
        sg.known = take(of_segment(sg) - sg.buses * 2);
        sg.attached = sg.known + sg.buses * 256;
    }
    for u in &mut s.units[..s.n] {
        (u.commands, u.events) = (take(1), take(1));
    }
    if nkept != 0 {
        s.kept = take(1);
        s.kept_domain = 1;
        s.domains[0] |= 1 << 1;
        for &range in &kept[..nkept] {
            let page = |frame, large| format::page_entry(frame, Rights(Rights::READ.0 | Rights::WRITE.0), large);
            let mapped = kernel_core::amd64::identity_map(phys, (s.kept, 3), range, true, format::table_entry, page, || Some(take(1)));
            assert!(mapped);
        }
    }
    assert!(take(0) <= memory + total * PAGE);
    describe(phys, ivrs, s, remaps);

    let boot_apic = super::cpu::percpu().apic_id;
    for i in 0..s.n {
        start(phys, s, i, remaps, boot_apic);
    }
    ACTIVE.store(true, Ordering::Release);
    klog!(k, "kernel: devices are confined by AMD's IOMMU ({} unit(s))", s.n);
    if remaps {
        klog!(k, "kernel: interrupts are remapped: a device raises only the interrupts its driver bound");
        for id in super::ioapic::ids().filter(|id| !s.ioapics[..s.nioapics].iter().any(|(i, _)| i == id)) {
            klog!(k, "kernel: the IVRS table does not say who I/O APIC {id} is: its lines cannot be used");
        }
    } else {
        klog!(k, "kernel: this machine's IOMMU does not remap interrupts: a device can raise any interrupt, as anyone");
    }
    remaps
}

fn find(bi: &BootInfo, phys: &Phys, table: &mut RegionTable, ivrs: &[u8], s: &mut State) -> Result<(), &'static str> {
    let mcfg = super::acpi_table(bi, phys, b"MCFG");
    for (unit, _) in ivrs_ivhds(ivrs) {
        if s.units[..s.n].iter().any(|u| u.base == unit.base) {
            continue;
        }
        let segment = match s.segments[..s.nsegments].iter().position(|g| g.id == unit.segment) {
            Some(at) => at,
            None if s.nsegments == MAX_SEGMENTS => return Err("the IVRS table names more PCI segments than Silica drives"),
            None => {
                let buses = mcfg.and_then(|t| silica_formats::acpi::mcfg_buses(t, unit.segment)).unwrap_or(256).clamp(1, 256);
                s.segments[s.nsegments] = Segment { id: unit.segment, buses, table: 0, known: 0, attached: 0 };
                s.nsegments += 1;
                s.nsegments - 1
            }
        };
        if s.n == MAX_UNITS {
            return Err("the IVRS table names more IOMMUs than Silica drives");
        }
        let mut map = |size: u64| {
            let end = unit.base.checked_add(size)?;
            if end <= bi.phys_map_len {
                super::check_uncached(phys, unit.base, "an IOMMU");
                return Some(phys.ptr(unit.base) as u64);
            }
            super::map_mmio(phys, table, bi.phys_map_len, unit.base, size, false)
        };
        let Some(mmio) = map(16 << 10) else { return Err("an IOMMU is out of reach") };
        let mut u = Unit { base: unit.base, mmio, size: 16 << 10, segment: segment as u8, ..s.units[s.n] };
        (u.device, u.capability) = (unit.device, unit.capability);
        let flags = unit.flags as u64;
        u.control = (flags & 1) << 1 | (flags >> 1 & 3) << 8 | (flags >> 3 & 1) << 11;
        let header = if unit.segment == 0 { config(u.device, u.capability) } else { 0 };
        if unit.kind == 0x10 && header >> 27 & 1 == 0 {
            return Err("this machine's IOMMU is of a kind Silica does not drive");
        }
        if r64(&u, FEATURES) & HAS_COUNTERS != 0 {
            u.size = 512 << 10;
        }
        s.remembers_missing |= header >> 26 & 1 != 0;
        s.units[s.n] = u;
        s.n += 1;
    }
    Ok(())
}

fn describe(phys: &Phys, ivrs: &[u8], s: &mut State, remaps: bool) {
    let every = |s: &State, segment: Option<u16>, first: u16, last: u16, f: &mut dyn FnMut(&Cell<u8>, u64)| {
        for sg in s.segments[..s.nsegments].iter().filter(|g| segment.is_none_or(|id| id == g.id)) {
            for device in first as u64..=(last as u64).min(sg.buses * 256 - 1) {
                f(unsafe { &*phys.ptr(sg.known + device).cast() }, sg.table + device * 32);
            }
        }
    };
    every(s, None, 0, u16::MAX, &mut |_, entry| {
        set(phys, entry, format::BLOCKED);
        set(phys, entry + 16, if remaps { format::NO_INTERRUPTS } else { 0 });
    });
    for (unit, entries) in ivrs_ivhds(ivrs) {
        let Some(n) = s.units[..s.n].iter().position(|u| u.base == unit.base) else { continue };
        for d in ivhd_devices(entries) {
            match d {
                IvhdDevice::Own { first, last, settings } => every(s, Some(unit.segment), first, last, &mut |known, entry| {
                    known.set(n as u8 + 1);
                    set(phys, entry + 8, format::sys_mgt(settings));
                }),
                IvhdDevice::Alias { first, last, .. } => {
                    every(s, Some(unit.segment), first, last, &mut |known, _| known.set(0));
                }
                IvhdDevice::IoApic { id, source } if unit.segment == 0 => {
                    every(s, Some(0), source, source, &mut |known, _| {
                        if known.get() == 0 {
                            known.set(n as u8 + 1);
                        }
                    });
                    if s.nioapics < MAX_IOAPICS && !s.ioapics[..s.nioapics].iter().any(|(i, _)| *i == id) {
                        s.ioapics[s.nioapics] = (id, source);
                        s.nioapics += 1;
                    }
                }
                IvhdDevice::IoApic { .. } => {}
            }
        }
    }
    for m in ivrs_ivmds(ivrs) {
        every(s, m.segment, m.first, m.last, &mut |known, entry| {
            known.set(known.get() | KEEPS);
            s.point(phys, (entry, known.get()), 0, 0);
        });
    }
}

fn start(phys: &Phys, s: &mut State, i: usize, remaps: bool, boot_apic: u32) {
    let segment = s.segments[s.units[i].segment as usize];
    let x2apic = s.x2apic;
    let u = &mut s.units[i];
    w64(u, CONTROL, 0);
    wait(u, "switching it off", || r64(u, STATUS) & (LOG_RUNS | COMMANDS_RUN) == 0);
    w64(u, STATUS, OVERFLOWED | LOGGED);
    w64(u, DEVICE_TABLE, segment.table | (segment.buses * 2 - 1));
    w64(u, COMMANDS, u.commands | RING_BASE);
    w64(u, EVENTS, u.events | RING_BASE);
    u.control |= ENABLE | EVENT_LOG | COHERENT | COMMAND_BUFFER;
    if remaps {
        u.control |= WIDE_ENTRIES | if x2apic { X2APIC } else { 0 };
    }
    let to = boot_apic as u64;
    let own = (to >> 24) << 56 | super::iommu::FAULT_VECTOR << 32 | (to & 0xFF_FFFF) << 8;
    u.heard = if r64(u, FEATURES) & HAS_X2APIC != 0 && {
        w64(u, X2APIC_INTERRUPT, own);
        r64(u, X2APIC_INTERRUPT) == own
    } {
        u.control |= X2APIC_OWN;
        true
    } else {
        segment.id == 0 && boot_apic < 0xFF && message(u.device, 0xFEE0_0000 | boot_apic << 12, super::iommu::FAULT_VECTOR as u32)
    };
    if u.heard {
        u.control |= EVENT_INTERRUPT;
    } else {
        klog!(super::kernel(), "kernel: the IOMMU at {:#x} has no interrupt Silica can use: refused accesses are not reported", u.base);
    }
    w64(u, CONTROL, u.control);
    s.tell(phys, 1 << i, &[format::FORGET_ALL]);
}

fn config(device: u16, at: u16) -> u32 {
    let hal = &super::kernel().hal;
    hal.port_io(0xCF8, 4, true, 1 << 31 | (device as u32) << 8 | at as u32 & 0xFC);
    hal.port_io(0xCFC, 4, false, 0)
}
fn set_config(device: u16, at: u16, v: u32) {
    let hal = &super::kernel().hal;
    hal.port_io(0xCF8, 4, true, 1 << 31 | (device as u32) << 8 | at as u32 & 0xFC);
    hal.port_io(0xCFC, 4, true, v);
}

fn message(device: u16, address: u32, data: u32) -> bool {
    let mut at = config(device, 0x34) as u16 & 0xFC;
    for _ in 0..48 {
        if at == 0 {
            return false;
        }
        let header = config(device, at);
        if header & 0xFF == 5 {
            set_config(device, at + 4, address);
            let wide = header >> 23 & 1 != 0;
            if wide {
                set_config(device, at + 8, 0);
            }
            set_config(device, at + if wide { 12 } else { 8 }, data);
            set_config(device, at, header & !(7 << 20) | 1 << 16);
            return true;
        }
        at = (header >> 8) as u16 & 0xFC;
    }
    false
}

pub fn attach(phys: &Phys, id: u64, root: Paddr) -> Result<Paddr, Error> {
    let id = u32::try_from(id).map_err(|_| Error::Unsupported)?;
    locked(|s| {
        let device = s.device(phys, id).ok_or(Error::Unsupported)?;
        let now = format::root_of(get(phys, device.0));
        let old = if now == s.kept { 0 } else { now };
        if old == root {
            return Ok(old);
        }
        let mut did = 0;
        if root != 0 {
            let [domain, devices, units] = header(root);
            did = get(phys, domain);
            if did == 0 {
                did = (1..DOMAINS).find(|d| s.domains[d / 64] & 1 << (d % 64) == 0).ok_or(Error::NoMemory)? as u64;
                s.domains[did as usize / 64] |= 1 << (did % 64);
                set(phys, domain, did);
                set(phys, units, 0);
            }
            set(phys, devices, get(phys, devices) + 1);
            set(phys, units, get(phys, units) | 1 << ((device.1 & BEHIND) - 1));
            s.count(phys, id, 1);
        }
        s.repoint(phys, id, device, root, did);
        s.hush(phys, id, device, false);
        if old != 0 {
            s.count(phys, id, -1);
            s.leave(phys, old);
        }
        s.listen();
        Ok(old)
    })
}

impl State {
    fn leave(&mut self, phys: &Phys, root: Paddr) {
        let [domain, devices, _] = header(root);
        set(phys, devices, get(phys, devices) - 1);
        if get(phys, devices) == 0 {
            let did = get(phys, domain);
            set(phys, domain, 0);
            self.domains[did as usize / 64] &= !(1 << (did % 64));
        }
    }

    fn hush(&mut self, phys: &Phys, id: u32, device: (u64, u8), quiet: bool) -> bool {
        let (domain, interrupts) = (get(phys, device.0 + 8), get(phys, device.0 + 16));
        if (domain & format::QUIET != 0) == quiet {
            return false;
        }
        set(phys, device.0 + 8, domain ^ format::QUIET);
        set(phys, device.0 + 16, interrupts & !format::QUIET_INTERRUPTS | if quiet { format::QUIET_INTERRUPTS } else { 0 });
        self.tell(phys, 1 << ((device.1 & BEHIND) - 1), &[format::forget_device(id as u16)]);
        true
    }
}

fn domain(phys: &Phys, root: Paddr) -> Option<(u64, u64)> {
    let [domain, _, units] = header(root);
    let did = get(phys, domain);
    (did != 0).then(|| (did, get(phys, units)))
}

pub fn flush(phys: &Phys, root: Paddr) {
    locked(|s| {
        if let Some((did, units)) = domain(phys, root) {
            s.tell(phys, units, &[format::forget_domain(did)]);
        }
    });
}

pub fn flush_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8, tables: u8) {
    locked(|s| {
        if let Some((did, units)) = domain(phys, root) {
            s.tell(phys, units, &[format::forget_range(did, vaddr, bits, tables)]);
        }
    });
}

pub fn mapped_range(phys: &Phys, root: Paddr, vaddr: u64, bits: u8) {
    if unsafe { (*STATE.0.get()).remembers_missing } {
        flush_range(phys, root, vaddr, bits, 0);
    }
}

pub fn release(phys: &Phys, root: Paddr) {
    locked(|s| {
        if domain(phys, root).is_some() {
            s.each(phys, root, |s, id, device| {
                s.repoint(phys, id, device, 0, 0);
                s.count(phys, id, -1);
                s.leave(phys, root);
            });
        }
        s.listen();
    });
}

pub fn taken(phys: &Phys, root: Paddr) {
    locked(|s| {
        s.each(phys, root, |s, id, device| {
            s.hush(phys, id, device, false);
        });
        s.listen();
    });
}

pub fn space_of(phys: &Phys, id: u32) -> Paddr {
    locked(|s| s.device(phys, id).map(|(entry, _)| format::root_of(get(phys, entry))).filter(|&r| r != s.kept).unwrap_or(0))
}

fn restart_log(u: &Unit) {
    w64(u, CONTROL, u.control & !EVENT_LOG);
    w64(u, STATUS, OVERFLOWED | LOGGED);
    w64(u, CONTROL, u.control);
}

pub fn fault(phys: &Phys, now: u64, out: &mut Refused) {
    locked(|s| {
        for i in 0..s.n {
            w64(&s.units[i], STATUS, LOGGED);
            let segment = (s.segments[s.units[i].segment as usize].id as u32) << 16;
            let mut left = RING;
            let mut unheard = false;
            loop {
                let u = &mut s.units[i];
                if r64(u, EVENT_TAIL) >> 4 == u.head {
                    break;
                }
                if left == 0 {
                    unheard = true;
                    break;
                }
                left -= 1;
                let at = u.events + u.head * 16;
                let from = super::kernel().hal.now();
                while get(phys, at) >> 60 == 0 && super::kernel().hal.now().saturating_sub(from) < EVENT_NS {
                    core::hint::spin_loop();
                }
                let words = [get(phys, at), get(phys, at + 8)];
                set(phys, at, 0);
                u.head = (u.head + 1) % RING;
                w64(u, EVENT_HEAD, u.head << 4);
                let Some(event) = format::event(words) else { continue };
                unheard |= !s.refused(phys, segment, event, words[0] >> 48, now, out);
            }
            let u = &mut s.units[i];
            if unheard {
                u.control &= !EVENT_INTERRUPT;
                w64(u, CONTROL, u.control);
            } else if r64(u, STATUS) & OVERFLOWED != 0 {
                super::iommu::report(now, format_args!("the IOMMU's event log was full: refused accesses went unreported"));
                restart_log(u);
            }
        }
    });
}

impl State {
    fn refused(&mut self, phys: &Phys, segment: u32, event: Event, why: u64, now: u64, out: &mut Refused) -> bool {
        let (device, quieted) = match event {
            Event::Access { device, .. } | Event::Interrupt { device } => (device, true),
            Event::Request { device, .. } => (device, false),
            Event::Failure { code, address } => {
                super::iommu::report(now, format_args!("an IOMMU failed at {address:#x} (event {code})"));
                return false;
            }
        };
        let id = segment | device as u32;
        let known = self.device(phys, id);
        if quieted && known.is_some_and(|d| !self.hush(phys, id, d, true)) {
            return true;
        }
        out.add(id);
        let name = Bdf(device);
        match event {
            Event::Access { address, write, .. } => {
                let what = write.map_or("an access", |w| if w { "a write" } else { "a read" });
                super::iommu::report(now, format_args!("device {name} was refused {what} at {address:#x} (IOMMU event {why:#x})"));
            }
            Event::Request { address, .. } => {
                super::iommu::report(now, format_args!("device {name} was refused a request at {address:#x} (IOMMU event {why:#x})"));
            }
            _ => super::iommu::report(now, format_args!("device {name} was refused an interrupt (IOMMU event {why:#x})")),
        }
        quieted && known.is_some()
    }
}

pub fn ioapic_source(id: u8) -> Option<u16> {
    locked(|s| s.ioapics[..s.nioapics].iter().find(|(i, _)| *i == id).map(|(_, source)| *source))
}

pub fn has(phys: &Phys, source: u64) -> bool {
    u32::try_from(source).is_ok_and(|id| locked(|s| s.device(phys, id).is_some()))
}

fn index(line: usize) -> u64 {
    line as u64 + if line < super::ioapic::lines() { super::ioapic::FIRST_VECTOR } else { 0 }
}

impl State {
    fn line(&self, line: usize) -> Option<(u64, u16)> {
        self.tables.of(line).map(|(table, device)| (self.interrupt_tables + table as u64 * PAGE + index(line) * 16, device))
    }

    fn change(&mut self, phys: &Phys, line: usize, word: u64, value: u64) -> bool {
        let Some((entry, device)) = self.line(line) else { return false };
        set(phys, entry + word * 8, value);
        self.forget_interrupts(phys, device);
        true
    }

    fn forget_interrupts(&mut self, phys: &Phys, device: u16) {
        if let Some((_, known)) = self.device(phys, device as u32) {
            self.tell(phys, 1 << ((known & BEHIND) - 1), &[format::forget_interrupts(device)]);
        }
    }

    fn give_table(&mut self, phys: &Phys, device: u16, table: u64) {
        if let Some((entry, known)) = self.device(phys, device as u32) {
            let quiet = get(phys, entry + 16) & format::QUIET_INTERRUPTS;
            set(phys, entry + 16, quiet | if table != 0 { format::interrupts_through(table) } else { format::NO_INTERRUPTS });
            let commands = [format::forget_device(device), format::forget_interrupts(device)];
            self.tell(phys, 1 << ((known & BEHIND) - 1), &commands);
        }
    }
}

pub fn remap(phys: &Phys, line: usize, apic_id: u32, vector: u8, source: u16) -> Option<u16> {
    locked(|s| {
        if line >= IRQ_LINES as usize || !format::nameable(apic_id, s.x2apic) {
            return None;
        }
        s.device(phys, source as u32)?;
        let had = s.line(line);
        let (left, table, new) = s.tables.bind(line, source);
        if let (Some(left), Some((entry, _))) = (left, had) {
            set(phys, entry, 0);
            if left.last {
                s.give_table(phys, left.device, 0);
            } else {
                s.forget_interrupts(phys, left.device);
            }
        }
        let table = s.interrupt_tables + table as u64 * PAGE;
        if new {
            phys.zero(table, PAGE);
        }
        let entry = table + index(line) * 16;
        set(phys, entry, 0);
        set(phys, entry + 8, vector as u64);
        set(phys, entry, format::delivers_to(apic_id));
        if new {
            s.give_table(phys, source, table);
        } else {
            s.forget_interrupts(phys, source);
        }
        Some(index(line) as u16)
    })
}

pub fn retarget(phys: &Phys, line: usize, apic_id: u32) -> bool {
    locked(|s| format::nameable(apic_id, s.x2apic) && s.change(phys, line, 0, format::delivers_to(apic_id)))
}

pub fn deliver_at(phys: &Phys, line: usize, vector: u64) {
    locked(|s| s.change(phys, line, 1, vector));
}
