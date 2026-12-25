use crate::mem::Paddr;
use silica_abi::Rights;

const PAGE: u64 = 4096;
const VALID: u64 = 1;
const READ: u64 = 1 << 1;
const WRITE: u64 = 1 << 2;
const USER: u64 = 1 << 4;
const ACCESSED: u64 = 1 << 6;
const DIRTY: u64 = 1 << 7;

#[inline(always)]
pub fn table_entry(table: Paddr) -> u64 {
    table >> 2 | VALID
}

#[inline(always)]
pub fn page_entry(frame: Paddr, rights: Rights) -> u64 {
    frame >> 2 | ACCESSED | USER | READ | if rights.has(Rights::WRITE) { WRITE | DIRTY } else { 0 } | VALID
}

pub fn table_of(entry: u64) -> Paddr {
    (entry >> 10 & 0xFFF_FFFF_FFFF) << 12
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Messages {
    AnyLine,
    AnyLineByTable,
    OwnLines,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abilities {
    pub messages: Messages,
    pub signals: bool,
    pub address_bits: u32,
    four_levels: bool,
}

impl Abilities {
    pub fn read(capabilities: u64) -> Option<Abilities> {
        let has = |bit: u32| capabilities >> bit & 1 != 0;
        let messages = match (has(22), has(23)) {
            (true, true) => Messages::OwnLines,
            (true, false) => Messages::AnyLineByTable,
            _ => Messages::AnyLine,
        };
        let address_bits = (capabilities >> 32) as u32 & 0x3F;
        let known = capabilities >> 4 & 0xF == 1 && (has(9) || has(10)) && (32..=56).contains(&address_bits);
        known.then_some(Abilities { messages, signals: capabilities >> 28 & 3 != 1, address_bits, four_levels: has(10) })
    }

    pub fn and(self, other: Abilities) -> Abilities {
        Abilities {
            messages: self.messages.min(other.messages),
            signals: self.signals && other.signals,
            address_bits: self.address_bits.min(other.address_bits),
            four_levels: self.four_levels && other.four_levels,
        }
    }

    pub fn wide(self) -> bool {
        self.messages != Messages::AnyLine
    }

    pub fn doorbell_tables(self) -> u8 {
        if self.four_levels { 3 } else { 2 }
    }

    pub fn top(self) -> u64 {
        255 << (12 + 9 * self.doorbell_tables())
    }

    pub fn doorbell(self, line: usize) -> u64 {
        self.top() + line as u64 * PAGE
    }

    pub fn start(self, root: Paddr) -> Paddr {
        if self.four_levels { root } else { root + PAGE }
    }

    pub fn doorbell_entry(self, root: Paddr) -> Paddr {
        self.start(root) + 255 * 8
    }

    pub fn message_pages(self) -> (u64, u64) {
        let end = 1u64 << self.address_bits;
        (end - MESSAGES * PAGE, end)
    }
}

pub const MESSAGES: u64 = 256;
pub const QUIET: u64 = 1 << 4;

pub fn translated(root: Paddr, domain: u64, with: Abilities, lines: Paddr) -> [u64; 8] {
    let mode: u64 = if with.four_levels { 9 } else { 8 };
    let mut words = [VALID, 0, domain << 12, mode << 60 | with.start(root) >> 12, 0, 0, 0, 0];
    if with.wide() {
        words[4..7].copy_from_slice(&[1 << 60 | lines >> 12, MESSAGES - 1, with.message_pages().0 >> 12]);
    }
    words
}

pub fn line_entry(with: Abilities, line: usize, file: Paddr, ignored: Paddr) -> [u64; 2] {
    match with.messages {
        Messages::OwnLines => [ignored >> 2 | 1 << 1 | VALID, file >> 2 | (line as u64 & 0x3FF) | (line as u64 >> 10) << 60],
        _ => [file >> 2 | 3 << 1 | VALID, 0],
    }
}

pub fn levels(ids: u32) -> u64 {
    match ids {
        0..64 => 1,
        64..0x8000 => 2,
        _ => 3,
    }
}

pub fn index(id: u32, level: u64, wide: bool) -> u64 {
    let last = if wide { 6 } else { 7 };
    match level {
        0 => (id as u64 & ((1 << last) - 1)) * if wide { 64 } else { 32 },
        level => (id as u64 >> (last + 9 * (level - 1)) & 511) * 8,
    }
}

pub const FENCE: [u64; 2] = [2 | 1 << 12 | 1 << 13, 0];
pub const FORGET_ALL: [u64; 2] = [1, 0];
pub const FORGET_LINES: [u64; 2] = [1 | 1 << 7, 0];
pub const FORGET_DEVICES: [u64; 2] = [3, 0];
pub fn forget_device(id: u32) -> [u64; 2] {
    [3 | 1 << 33 | (id as u64) << 40, 0]
}
pub fn forget_domain(domain: u64) -> [u64; 2] {
    [1 | domain << 12 | 1 << 32, 0]
}

const MOST: u64 = 16;

pub fn forget_range(domain: u64, address: u64, bits: u8, tables: bool) -> impl Iterator<Item = [u64; 2]> + Clone {
    let step = if bits < 21 { 12 } else { 21 };
    let (n, first) = (1u64 << (bits - step), (address & !((1 << bits) - 1)) >> 2);
    let whole = tables || n > MOST;
    let [word, _] = forget_domain(domain);
    (0..if whole { 1 } else { n }).map(move |i| if whole { [word, 0] } else { [word | 1 << 10, first + (i << step >> 2)] })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Access { id: u32, address: u64, write: bool },
    Other { id: u32, address: u64 },
}

pub fn event(words: [u64; 3]) -> (Event, u64) {
    let (cause, id, address) = (words[0] & 0xFFF, (words[0] >> 40) as u32, words[2]);
    let kept_quiet = !matches!(cause, 256..=259 | 268 | 272 | 273);
    let write = matches!(words[0] >> 34 & 0x3F, 3 | 7);
    (if kept_quiet { Event::Access { id, address, write } } else { Event::Other { id, address } }, cause)
}
