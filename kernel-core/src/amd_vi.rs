use crate::mem::Paddr;
use silica_abi::{IRQ_LINES, Rights};

const PRESENT: u64 = 1;
const READ: u64 = 1 << 61;
const WRITE: u64 = 1 << 62;
const COHERENT: u64 = 1 << 60;
const LARGE: u64 = 1 << 7;
pub const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

#[inline(always)]
pub fn table_entry(table: Paddr, level: u8) -> u64 {
    table | PRESENT | (level as u64 + 1) << 9 | READ | WRITE
}

#[inline(always)]
pub fn page_entry(frame: Paddr, rights: Rights, large: bool) -> u64 {
    frame | PRESENT | COHERENT | READ | if rights.has(Rights::WRITE) { WRITE } else { 0 } | if large { LARGE } else { 0 }
}

pub const BLOCKED: u64 = 1;
const TRANSLATED: u64 = 1 << 1;

pub fn translated(root: Paddr) -> u64 {
    BLOCKED | TRANSLATED | 4 << 9 | root | READ | WRITE
}

pub fn root_of(word: u64) -> Paddr {
    if word & TRANSLATED != 0 { word & ADDRESS } else { 0 }
}

pub const QUIET: u64 = 1 << 34;
const SYS_MGT: u64 = 3 << 40;
pub fn sys_mgt(settings: u8) -> u64 {
    (settings as u64 >> 4 & 3) << 40
}
pub fn in_domain(word: u64, did: u64) -> u64 {
    word & (SYS_MGT | QUIET) | did
}

pub const NO_INTERRUPTS: u64 = 1;
pub const QUIET_INTERRUPTS: u64 = 1 << 5;
pub fn interrupts_through(table: Paddr) -> u64 {
    NO_INTERRUPTS | 8 << 1 | table | 2 << 60
}

pub fn delivers_to(apic_id: u32) -> u64 {
    PRESENT | (apic_id as u64) << 8
}
pub fn nameable(apic_id: u32, x2apic: bool) -> bool {
    if x2apic { apic_id < 1 << 24 } else { apic_id < 0xFF }
}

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
pub fn forget_domain(did: u64) -> [u64; 2] {
    [3 << 60 | did << 32, 0x7FFF_FFFF_FFFF_F000 | 0b11]
}
pub fn forget_range(did: u64, address: u64, bits: u8, tables: u8) -> [u64; 2] {
    let size = bits.max(tables);
    if size >= 48 {
        return forget_domain(did);
    }
    let address = address & !((1 << size) - 1) | if size > 12 { ((1 << (size - 1)) - 1) & !0xFFF | 1 } else { 0 };
    [3 << 60 | did << 32, address | if tables != 0 { 0b10 } else { 0 }]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Access { device: u16, address: u64, write: Option<bool> },
    Interrupt { device: u16 },
    Request { device: u16, address: u64 },
    Failure { code: u8, address: u64 },
}

pub fn event(words: [u64; 2]) -> Option<Event> {
    let (device, address) = (words[0] as u16, words[1]);
    let interrupt = matches!(address, 0xFEE0_0000..=0xFEEF_FFFF | 0xFD_F800_0000..=0xFD_F8FF_FFFF);
    Some(match (words[0] >> 60) as u8 {
        0 => return None,
        2 if interrupt => Event::Interrupt { device },
        2 => Event::Access { device, address, write: (words[0] >> 52 & 1 != 0).then_some(words[0] >> 53 & 1 != 0) },
        8 if interrupt => Event::Interrupt { device },
        8 => Event::Request { device, address },
        code => Event::Failure { code, address },
    })
}

const LINES: usize = IRQ_LINES as usize;

pub struct Tables {
    device: [u32; LINES],
    lines: [u8; LINES],
    table: [u8; LINES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    pub table: usize,
    pub device: u16,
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

    pub fn of(&self, line: usize) -> Option<(usize, u16)> {
        let table = (*self.table.get(line)? as usize).checked_sub(1)?;
        Some((table, (self.device[table] - 1) as u16))
    }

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
        let table =
            have.or_else(|| self.device.iter().position(|&d| d == 0)).unwrap_or_else(|| unreachable!("more interrupt tables than lines"));
        self.device[table] = wanted;
        self.lines[table] += 1;
        self.table[line] = table as u8 + 1;
        (left, table, have.is_none())
    }
}
