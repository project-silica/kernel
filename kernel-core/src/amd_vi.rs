//! What AMD's IOMMU (AMD-Vi) reads and writes in memory: its device table,
//! page tables, interrupt tables, commands and events, as the AMD I/O
//! Virtualization Technology specification (48882) lays them out. The kernel's
//! driver (`arch/amd64/amd_vi.rs`) does the rest; what is here is arithmetic,
//! checked on any machine.

use crate::mem::Paddr;
use silica_abi::{IRQ_LINES, Rights};

const PRESENT: u64 = 1;
const READ: u64 = 1 << 61;
const WRITE: u64 = 1 << 62;
/// A device's request that asks not to be kept coherent with the processors'
/// caches is all the same: no driver flushes its buffers for one that does.
const COHERENT: u64 = 1 << 60;
/// Bit 7 of a page table entry, which the unit ignores: an entry that maps
/// 2 MiB, where `kernel-core` looks for it (the processor's own format).
const LARGE: u64 = 1 << 7;
/// The physical address in an entry of any of the tables.
pub const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

/// The entry that points at the page table `table`, whose entries are of
/// level `level` as the kernel counts them (0 maps 4 KiB pages); the unit
/// counts from 1.
#[inline(always)]
pub fn table_entry(table: Paddr, level: u8) -> u64 {
    table | PRESENT | (level as u64 + 1) << 9 | READ | WRITE
}

/// The entry that maps the page (2 MiB where `large`) at `frame`.
#[inline(always)]
pub fn page_entry(frame: Paddr, rights: Rights, large: bool) -> u64 {
    frame | PRESENT | COHERENT | READ | if rights.has(Rights::WRITE) { WRITE } else { 0 } | if large { LARGE } else { 0 }
}

/// The first word of a device table entry (Table 7). V without TV: the unit
/// ends every access the device makes.
pub const BLOCKED: u64 = 1;
const TRANSLATED: u64 = 1 << 1;

/// The first word for a device that reaches memory through the four-level
/// page tables at `root`.
pub fn translated(root: Paddr) -> u64 {
    BLOCKED | TRANSLATED | 4 << 9 | root | READ | WRITE
}

/// The page tables a device table entry's first word names (0: none).
pub fn root_of(word: u64) -> Paddr {
    if word & TRANSLATED != 0 { word & ADDRESS } else { 0 }
}

/// The second word: its domain, whether refused accesses are kept out of the
/// event log (SA), and what firmware says of the device's system management
/// messages ([`sys_mgt`]).
pub const QUIET: u64 = 1 << 34;
const SYS_MGT: u64 = 3 << 40;
/// The second word's system management field, from an IVHD entry's settings.
pub fn sys_mgt(settings: u8) -> u64 {
    (settings as u64 >> 4 & 3) << 40
}
/// The second word for domain `did`, the rest of it as in `word`.
pub fn in_domain(word: u64, did: u64) -> u64 {
    word & (SYS_MGT | QUIET) | did
}

/// The third word: every interrupt the device sends is refused.
pub const NO_INTERRUPTS: u64 = 1;
/// In the third word: refused interrupts are kept out of the event log (IG).
pub const QUIET_INTERRUPTS: u64 = 1 << 5;
/// The third word for a device whose fixed interrupts are looked up in the
/// page of 256 entries at `table`; every other kind is refused.
pub fn interrupts_through(table: Paddr) -> u64 {
    NO_INTERRUPTS | 8 << 1 | table | 2 << 60
}

/// The first word of an interrupt table entry (Table 22, the 128-bit format):
/// fixed, to the one processor `apic_id`. Its second word is the vector.
pub fn delivers_to(apic_id: u32) -> u64 {
    PRESENT | (apic_id as u64) << 8
}
/// Processors an entry can name in its first word, which one store changes
/// whole; without x2APIC support the unit reads eight bits.
pub fn nameable(apic_id: u32, x2apic: bool) -> bool {
    if x2apic { apic_id < 1 << 24 } else { apic_id < 0xFF }
}

/// The commands a unit takes, each two words.
pub fn wait_and_store(at: Paddr, value: u64) -> [u64; 2] {
    [1 << 60 | at | 1, value]
}
pub fn forget_device(device: u16) -> [u64; 2] {
    [2 << 60 | device as u64, 0]
}
pub fn forget_interrupts(device: u16) -> [u64; 2] {
    [5 << 60 | device as u64, 0]
}
pub const FORGET_ALL: [u64; 2] = [8 << 60, 0];
/// Every translation of domain `did`, and every pointer to a page table.
pub fn forget_domain(did: u64) -> [u64; 2] {
    [3 << 60 | did << 32, 0x7FFF_FFFF_FFFF_F000 | 0b11]
}
/// Every translation of domain `did` in the `1 << bits` bytes at `address`.
///
/// `tables`: page tables that translated `1 << tables` bytes there or less
/// were freed (0: none were). A unit drops a pointer to a page table only when
/// what it is told to forget covers all the table translates (section 2.4.3),
/// so then this covers that much. Otherwise the pointers are kept, and the
/// next miss beside this one costs one read instead of four.
pub fn forget_range(did: u64, address: u64, bits: u8, tables: u8) -> [u64; 2] {
    let size = bits.max(tables);
    if size >= 48 {
        return forget_domain(did);
    }
    // The size is said by the lowest clear bit from bit 12 up (Table 14).
    let address = address & !((1 << size) - 1) | if size > 12 { ((1 << (size - 1)) - 1) & !0xFFF | 1 } else { 0 };
    [3 << 60 | did << 32, address | if tables != 0 { 0b10 } else { 0 }]
}

/// What a unit wrote in its event log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `device` was refused memory at `address`: a write, a read, or, where
    /// nothing was mapped, one or the other (the unit does not say).
    Access { device: u16, address: u64, write: Option<bool> },
    /// `device` was refused an interrupt.
    Interrupt { device: u16 },
    /// `device` asked for what no device may.
    Request { device: u16, address: u64 },
    /// The unit itself failed: the event's code, and the address it was at.
    Failure { code: u8, address: u64 },
}

/// The event in a log entry; `None` while the unit has not written it yet.
pub fn event(words: [u64; 2]) -> Option<Event> {
    let (device, address) = (words[0] as u16, words[1]);
    // A write to the interrupt range, as the device sends it or as the fabric
    // carries it (Table 3), is an interrupt.
    let interrupt = matches!(address, 0xFEE0_0000..=0xFEEF_FFFF | 0xFD_F800_0000..=0xFD_F8FF_FFFF);
    Some(match (words[0] >> 60) as u8 {
        0 => return None,
        2 if interrupt => Event::Interrupt { device },
        // RW means something only where PR says the page was there.
        2 => Event::Access { device, address, write: (words[0] >> 52 & 1 != 0).then_some(words[0] >> 53 & 1 != 0) },
        8 if interrupt => Event::Interrupt { device },
        8 => Event::Request { device, address },
        code => Event::Failure { code, address },
    })
}

const LINES: usize = IRQ_LINES as usize;

/// Which device each interrupt line belongs to, and which interrupt table
/// each device has.
///
/// A unit does not check who sent an interrupt against the entry it finds, as
/// Intel's does: whatever device is given a table may raise everything in it.
/// So each device has a table of its own, and in it only its own lines. A
/// device has a table while a line is its, so there are never more tables than
/// lines.
pub struct Tables {
    /// The device of each table, plus one (0: free), and its lines.
    device: [u32; LINES],
    lines: [u8; LINES],
    /// The table of each line, plus one (0: the line is nobody's).
    table: [u8; LINES],
}

/// A line that changes hands ([`Tables::bind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    pub table: usize,
    pub device: u16,
    /// It was the device's last: its table is free, and must be taken from it
    /// before the table is used again.
    pub last: bool,
}

impl Default for Tables {
    fn default() -> Tables {
        Tables::new()
    }
}

impl Tables {
    pub const fn new() -> Tables {
        Tables { device: [0; LINES], lines: [0; LINES], table: [0; LINES] }
    }

    /// The table line `line` is in, and the device it belongs to.
    pub fn of(&self, line: usize) -> Option<(usize, u16)> {
        let table = (*self.table.get(line)? as usize).checked_sub(1)?;
        Some((table, (self.device[table] - 1) as u16))
    }

    /// Line `line` is `device`'s from now on. Returns whose it was, if it was
    /// another's; the table it is in now; and whether that table is new to the
    /// device (its entries are whatever they were: to be cleared, and then the
    /// device told of it).
    pub fn bind(&mut self, line: usize, device: u16) -> (Option<Left>, usize, bool) {
        let mut left = None;
        if let Some((table, had)) = self.of(line) {
            if had == device {
                return (None, table, false);
            }
            self.lines[table] -= 1;
            let last = self.lines[table] == 0;
            if last {
                self.device[table] = 0;
            }
            left = Some(Left { table, device: had, last });
        }
        let wanted = device as u32 + 1;
        let have = self.device.iter().position(|&d| d == wanted);
        // Every table in use holds a line, and this line is in none.
        let table =
            have.or_else(|| self.device.iter().position(|&d| d == 0)).unwrap_or_else(|| unreachable!("more interrupt tables than lines"));
        self.device[table] = wanted;
        self.lines[table] += 1;
        self.table[line] = table as u8 + 1;
        (left, table, have.is_none())
    }
}
