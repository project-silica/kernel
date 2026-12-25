//! What Arm's SMMUv3 reads and writes in memory: its stream table, stage 2
//! page tables, commands and events, as the Arm System Memory Management Unit
//! Architecture Specification, version 3 (IHI 0070) lays them out. The
//! kernel's driver (`arch/aarch64/smmuv3.rs`) does the rest; what is here is
//! arithmetic, checked on any machine.

use crate::mem::Paddr;
use silica_abi::Rights;

const PAGE: u64 = 4096;
/// The physical address in an entry of any of the tables.
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

const VALID: u64 = 1;
/// An entry that is not a 2 MiB block: a table, or a 4 KiB page.
const WHOLE: u64 = 1 << 1;
/// Bits 5:2 of a leaf: what the memory is.
const NORMAL: u64 = 0xF << 2;
const DEVICE: u64 = 1 << 2;
const READ: u64 = 1 << 6;
const WRITE: u64 = 1 << 7;
const INNER_SHAREABLE: u64 = 3 << 8;
const ACCESSED: u64 = 1 << 10;

/// The entry that points at the page table `table`.
#[inline(always)]
pub fn table_entry(table: Paddr) -> u64 {
    table | WHOLE | VALID
}

/// The entry that maps the page (2 MiB where `large`) at `frame`.
#[inline(always)]
pub fn page_entry(frame: Paddr, rights: Rights, large: bool) -> u64 {
    frame
        | ACCESSED
        | INNER_SHAREABLE
        | NORMAL
        | READ
        | if rights.has(Rights::WRITE) { WRITE } else { 0 }
        | if large { 0 } else { WHOLE }
        | VALID
}

/// The entry that lets a device write the page of registers at `frame`.
pub fn registers_entry(frame: Paddr) -> u64 {
    frame | ACCESSED | DEVICE | WRITE | WHOLE | VALID
}

/// The addresses devices are given, which follow from the physical addresses
/// every unit can put out: a unit translates no wider than that, and walks
/// four levels of 4 KiB tables only from 44 bits up.
///
/// The entry that maps the highest of them, in the table the walk starts with,
/// is the kernel's: a device's interrupts are writes to the interrupt
/// controller's register, which the unit translates like any other, so each
/// address space has that page ([`Shape::doorbell`]) and no driver can have
/// anything there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    bits: u32,
}

/// The output address size in IDR5, in bits. (52 needs larger pages.)
pub fn output_bits(idr5: u32) -> u32 {
    [32, 36, 40, 42, 44].get(idr5 as usize & 7).copied().unwrap_or(48)
}

impl Shape {
    /// Of no unit.
    pub const NONE: Shape = Shape { bits: 32 };
    pub fn of(output_bits: u32) -> Shape {
        Shape { bits: if output_bits >= 44 { output_bits.min(48) } else { output_bits.min(39) } }
    }
    fn four_levels(self) -> bool {
        self.bits >= 44
    }
    /// The level the walk starts at, as the kernel counts them.
    fn top_level(self) -> u8 {
        if self.four_levels() { 3 } else { 2 }
    }
    /// One past the highest address a driver can map.
    pub fn top(self) -> u64 {
        (1 << self.bits) - (1 << (12 + 9 * self.top_level()))
    }
    /// The table the walk starts with, in a device address space whose
    /// four-level tables start at `root`: with three levels, the one that is
    /// always under entry 0 of that (`Kernel::init_io_space`).
    pub fn start(self, root: Paddr) -> Paddr {
        if self.four_levels() { root } else { root + PAGE }
    }
    /// The kernel's page of device addresses.
    pub fn doorbell(self) -> u64 {
        (1 << self.bits) - PAGE
    }
    /// Where the entry for [`Shape::doorbell`] is, in the space at `root`.
    pub fn doorbell_entry(self, root: Paddr) -> Paddr {
        self.start(root) + self.index(self.top_level()) * 8
    }
    /// The tables below that entry.
    pub fn doorbell_tables(self) -> u8 {
        self.top_level()
    }
    /// The doorbell's place in a table of level `level`.
    pub fn index(self, level: u8) -> u64 {
        self.doorbell() >> (12 + 9 * level) & 511
    }
}

/// A stream table entry's first word when the device reaches nothing. The unit
/// does not log what it refuses such a stream.
pub const ABORT: u64 = VALID;
const STAGE_2: u64 = 0b110 << 1;
/// In the third word: what page tables refuse is logged.
pub const RECORD: u64 = 1 << 58;

/// A stream table entry (section 5.2) for a device that reaches memory
/// through the page tables at `root`, in domain `vmid`, by a unit of output
/// size `size` (IDR5) that reads the tables through the processors' caches
/// if `coherent`. Its other four words are zero.
pub fn translated(root: Paddr, vmid: u64, shape: Shape, size: u32, coherent: bool) -> [u64; 4] {
    let start = if shape.four_levels() { 2 } else { 1 };
    // Write-back and inner shareable, or neither cached nor shared.
    let walks: u64 = if coherent { 1 << 8 | 1 << 10 | 3 << 12 } else { 2 << 12 };
    let control = (64 - shape.bits) as u64 | start << 6 | walks | (size as u64 & 7).min(5) << 16;
    // Shareability is as the device says it.
    [ABORT | STAGE_2, 1 << 44, vmid | control << 32 | 1 << 51 | RECORD, shape.start(root)]
}

/// Streams in one second-level stream table, as a power of two: a page.
pub const SPLIT: u32 = 6;
/// The first-level entry for the page of [`SPLIT`] streams at `table`.
pub fn streams_at(table: Paddr) -> u64 {
    table | (SPLIT as u64 + 1)
}
pub fn table_of(entry: u64) -> Paddr {
    entry & ADDRESS
}

/// The commands a unit takes, each two words. (Section 4.)
pub const SYNC: [u64; 2] = [0x46, 0];
/// Everything it holds of the stream table, and of all page tables.
pub const FORGET_STREAMS: [u64; 2] = [0x04, 31];
pub const FORGET_ALL: [u64; 2] = [0x30, 0];
/// What it holds of the entry of `stream`, and of the first-level entry.
pub fn forget_stream(stream: u32) -> [u64; 2] {
    [0x03 | (stream as u64) << 32, 0]
}
/// Every translation of domain `vmid`, and every pointer to a page table.
pub fn forget_domain(vmid: u64) -> [u64; 2] {
    [0x28 | vmid << 32, 0]
}

/// More commands than this for one range cost more than the misses that
/// forgetting the domain does.
const MOST: u64 = 16;

/// Every translation of domain `vmid` in the `1 << bits` bytes at `address`,
/// which one mapping made: pages of 4 KiB, or of 2 MiB where it was that large.
/// With `tables`, page tables that led there were freed, and the pointers to
/// them go too. `ranges`: the unit takes a range in one command (IDR3.RIL).
pub fn forget_range(vmid: u64, address: u64, bits: u8, tables: bool, ranges: bool) -> impl Iterator<Item = [u64; 2]> + Clone {
    let step = if bits < 21 { 12 } else { 21 };
    let address = address & !((1 << bits) - 1);
    let n = 1u64 << (bits - step);
    let (n, first, by) = if n == 1 {
        (1, [0x2A | vmid << 32, address], 0)
    } else if ranges && bits <= 12 + 31 {
        // 2^SCALE pages of 4 KiB.
        (1, [0x2A | (bits as u64 - 12) << 20 | vmid << 32, address | 1 << 10], 0)
    } else if n <= MOST {
        (n, [0x2A | vmid << 32, address], 1u64 << step)
    } else {
        (1, forget_domain(vmid), 0)
    };
    let leaf = (first[0] & 0xFF == 0x2A && !tables) as u64;
    (0..n).map(move |i| [first[0], (first[1] + i * by) | leaf])
}

/// A place in a queue of `1 << shift` entries, as its registers hold it: the
/// bit above the index says which time round it is, so that full differs from
/// empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    at: u32,
    shift: u32,
}

impl Place {
    pub const fn new(shift: u32) -> Place {
        Place { at: 0, shift }
    }
    pub fn shift(self) -> u32 {
        self.shift
    }
    pub fn index(self) -> u64 {
        (self.at & ((1 << self.shift) - 1)) as u64
    }
    pub fn next(self) -> Place {
        Place { at: (self.at + 1) & self.mask(), ..self }
    }
    pub fn value(self) -> u32 {
        self.at
    }
    fn mask(self) -> u32 {
        (2 << self.shift) - 1
    }
    /// Whether a register that holds `value` is at this place.
    pub fn is(self, value: u32) -> bool {
        value & self.mask() == self.at
    }
    /// The place in a register that holds `value`.
    pub fn from(self, value: u32) -> Place {
        Place { at: value & self.mask(), ..self }
    }
}

/// What a unit wrote in its event queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `stream` was refused a read or a write at `address`.
    Access { stream: u32, address: u64, write: bool },
    /// Something else went wrong with what `stream` asked.
    Other { stream: u32, address: u64 },
}

/// The event in a queue entry (section 7.3), whose fourth word says nothing
/// that is used.
pub fn event(words: [u64; 3]) -> Event {
    let (stream, address) = ((words[0] >> 32) as u32, words[2]);
    match words[0] & 0xFF {
        // Translation, address size, access flag, permission.
        0x10..=0x13 => Event::Access { stream, address, write: words[1] >> 35 & 1 == 0 },
        _ => Event::Other { stream, address },
    }
}
