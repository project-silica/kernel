use crate::mem::Paddr;
use silica_abi::Rights;

const PAGE: u64 = 4096;
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

const VALID: u64 = 1;
const WHOLE: u64 = 1 << 1;
const NORMAL: u64 = 0xF << 2;
const DEVICE: u64 = 1 << 2;
const READ: u64 = 1 << 6;
const WRITE: u64 = 1 << 7;
const INNER_SHAREABLE: u64 = 3 << 8;
const ACCESSED: u64 = 1 << 10;

#[inline(always)]
pub fn table_entry(table: Paddr) -> u64 {
    table | WHOLE | VALID
}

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

pub fn registers_entry(frame: Paddr) -> u64 {
    frame | ACCESSED | DEVICE | WRITE | WHOLE | VALID
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    bits: u32,
}

pub fn output_bits(idr5: u32) -> u32 {
    [32, 36, 40, 42, 44].get(idr5 as usize & 7).copied().unwrap_or(48)
}

impl Shape {
    pub const NONE: Shape = Shape { bits: 32 };
    pub fn of(output_bits: u32) -> Shape {
        Shape { bits: if output_bits >= 44 { output_bits.min(48) } else { output_bits.min(39) } }
    }
    fn four_levels(self) -> bool {
        self.bits >= 44
    }
    fn top_level(self) -> u8 {
        if self.four_levels() { 3 } else { 2 }
    }
    pub fn top(self) -> u64 {
        (1 << self.bits) - (1 << (12 + 9 * self.top_level()))
    }
    pub fn start(self, root: Paddr) -> Paddr {
        if self.four_levels() { root } else { root + PAGE }
    }
    pub fn doorbell(self) -> u64 {
        (1 << self.bits) - PAGE
    }
    pub fn doorbell_entry(self, root: Paddr) -> Paddr {
        self.start(root) + self.index(self.top_level()) * 8
    }
    pub fn doorbell_tables(self) -> u8 {
        self.top_level()
    }
    pub fn index(self, level: u8) -> u64 {
        self.doorbell() >> (12 + 9 * level) & 511
    }
}

pub const ABORT: u64 = VALID;
const STAGE_2: u64 = 0b110 << 1;
pub const RECORD: u64 = 1 << 58;

pub fn translated(root: Paddr, vmid: u64, shape: Shape, size: u32, coherent: bool) -> [u64; 4] {
    let start = if shape.four_levels() { 2 } else { 1 };
    let walks: u64 = if coherent { 1 << 8 | 1 << 10 | 3 << 12 } else { 2 << 12 };
    let control = (64 - shape.bits) as u64 | start << 6 | walks | (size as u64 & 7).min(5) << 16;
    [ABORT | STAGE_2, 1 << 44, vmid | control << 32 | 1 << 51 | RECORD, shape.start(root)]
}

pub const SPLIT: u32 = 6;
pub fn streams_at(table: Paddr) -> u64 {
    table | (SPLIT as u64 + 1)
}
pub fn table_of(entry: u64) -> Paddr {
    entry & ADDRESS
}

pub const SYNC: [u64; 2] = [0x46, 0];
pub const FORGET_STREAMS: [u64; 2] = [0x04, 31];
pub const FORGET_ALL: [u64; 2] = [0x30, 0];
pub fn forget_stream(stream: u32) -> [u64; 2] {
    [0x03 | (stream as u64) << 32, 0]
}
pub fn forget_domain(vmid: u64) -> [u64; 2] {
    [0x28 | vmid << 32, 0]
}

const MOST: u64 = 16;

pub fn forget_range(vmid: u64, address: u64, bits: u8, tables: bool, ranges: bool) -> impl Iterator<Item = [u64; 2]> + Clone {
    let step = if bits < 21 { 12 } else { 21 };
    let address = address & !((1 << bits) - 1);
    let n = 1u64 << (bits - step);
    let (n, first, by) = if n == 1 {
        (1, [0x2A | vmid << 32, address], 0)
    } else if ranges && bits <= 12 + 31 {
        (1, [0x2A | (bits as u64 - 12) << 20 | vmid << 32, address | 1 << 10], 0)
    } else if n <= MOST {
        (n, [0x2A | vmid << 32, address], 1u64 << step)
    } else {
        (1, forget_domain(vmid), 0)
    };
    let leaf = (first[0] & 0xFF == 0x2A && !tables) as u64;
    (0..n).map(move |i| [first[0], (first[1] + i * by) | leaf])
}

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
    pub fn is(self, value: u32) -> bool {
        value & self.mask() == self.at
    }
    pub fn from(self, value: u32) -> Place {
        Place { at: value & self.mask(), ..self }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Access { stream: u32, address: u64, write: bool },
    Other { stream: u32, address: u64 },
}

pub fn event(words: [u64; 3]) -> Event {
    let (stream, address) = ((words[0] >> 32) as u32, words[2]);
    match words[0] & 0xFF {
        0x10..=0x13 => Event::Access { stream, address, write: words[1] >> 35 & 1 == 0 },
        _ => Event::Other { stream, address },
    }
}
