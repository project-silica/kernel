use crate::blake2s::Blake2s;

const SLOT_MAGIC: &[u8; 12] = b"SILICA SLOT\0";
const STATE_MAGIC: &[u8; 12] = b"SILICA STATE";
const VERSION: u32 = 1;

pub const SLOT_TYPE: &str = "53494c49-4341-4f53-8000-736c6f745f31";
pub const SLOT_GUID: [u8; 16] = *b"ILISACSO\x80\x00slot_1";
pub const STATE_TYPE: &str = "53494c49-4341-4f53-8000-73746174655f";
pub const STATE_GUID: [u8; 16] = *b"ILISACSO\x80\x00state_";

pub const DATA_TYPE: &str = "53494c49-4341-4653-8000-646174615f31";
pub const DATA_GUID: [u8; 16] = *b"ILISACSF\x80\x00data_1";

pub const MIB: u64 = 1 << 20;
pub const MIN_DATA: u64 = 64 * MIB;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub esp: (u64, u64),
    pub state: (u64, u64),
    pub slots: [(u64, u64); 2],
    pub data: (u64, u64),
}

impl Plan {
    pub fn new(block: u64, disk_blocks: u64, esp_blocks: u64, slot_bytes: u64) -> Option<Plan> {
        let mib = MIB / block;
        let (_, last) = crate::gpt::usable(block as usize, disk_blocks)?;
        let mut at = mib;
        let mut next = |blocks: u64| {
            let first = at;
            at = at.checked_add(blocks.max(1).div_ceil(mib).checked_mul(mib)?)?;
            Some((first, first + blocks.max(1) - 1))
        };
        let esp = next(esp_blocks)?;
        let state = next(mib)?;
        let slot = slot_bytes.div_ceil(block);
        let slots = [next(slot)?, next(slot)?];
        let data = (at, last);
        (last >= at && (last - at + 1).checked_mul(block)? >= MIN_DATA).then_some(Plan { esp, state, slots, data })
    }

    pub fn disk_blocks(block: u64, esp_blocks: u64, slot_bytes: u64, data_bytes: u64) -> u64 {
        let mib = MIB / block;
        let up = |b: u64| b.max(1).div_ceil(mib) * mib;
        mib + up(esp_blocks)
            + mib
            + 2 * up(slot_bytes.div_ceil(block))
            + data_bytes.max(MIN_DATA).div_ceil(block)
            + 1
            + crate::gpt::table_blocks(block as usize)
    }
}

pub const ALIGN: u64 = 4096;
pub const HEADER: usize = 48;
pub const MAX_KERNEL: u64 = 64 << 20;
pub const MAX_ARCHIVE: u64 = 1 << 30;
pub const MAX_CMDLINE: u64 = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub signature: (u64, u64),
    pub kernel: (u64, u64),
    pub archive: (u64, u64),
    pub cmdline: (u64, u64),
    pub total: u64,
}

fn up(n: u64) -> u64 {
    n.div_ceil(ALIGN) * ALIGN
}

impl Layout {
    pub fn new(signature: u64, kernel: u64, archive: u64, cmdline: u64) -> Option<Layout> {
        if signature != crate::bootsig::LEN as u64 || kernel == 0 || kernel > MAX_KERNEL || archive > MAX_ARCHIVE || cmdline > MAX_CMDLINE {
            return None;
        }
        let s = ALIGN;
        let k = s + up(signature);
        let a = k + up(kernel);
        let c = a + up(archive);
        Some(Layout {
            signature: (s, signature),
            kernel: (k, kernel),
            archive: (a, archive),
            cmdline: (c, cmdline),
            total: c + up(cmdline),
        })
    }

    pub fn parse(header: &[u8]) -> Option<Layout> {
        let h: &[u8; HEADER] = header.get(..HEADER)?.try_into().ok()?;
        if h[..12] != *SLOT_MAGIC || h[12..16] != VERSION.to_le_bytes() {
            return None;
        }
        let n = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().expect("8 bytes"));
        Layout::new(n(16), n(24), n(32), n(40))
    }

    pub fn header(&self) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..12].copy_from_slice(SLOT_MAGIC);
        h[12..16].copy_from_slice(&VERSION.to_le_bytes());
        for (at, piece) in [(16, self.signature), (24, self.kernel), (32, self.archive), (40, self.cmdline)] {
            h[at..at + 8].copy_from_slice(&piece.1.to_le_bytes());
        }
        h
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Booted {
    pub slot: u8,
    pub trial: bool,
    pub disk: [u8; 16],
}

impl Booted {
    pub const ENTRY: &str = "boot.slot";
    pub const LEN: usize = 18;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0] = self.slot;
        b[1] = self.trial as u8;
        b[2..].copy_from_slice(&self.disk);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Booted> {
        let b: &[u8; Self::LEN] = b.try_into().ok()?;
        if b[0] > 1 || b[1] > 1 {
            return None;
        }
        Some(Booted { slot: b[0], trial: b[1] == 1, disk: b[2..].try_into().expect("16 bytes") })
    }
}

pub const STATE: usize = 64;
pub const COPIES: [u64; 2] = [0, 4096];
pub const TRIES: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub generation: u64,
    pub active: u8,
    pub trial: Option<u8>,
    pub tries: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub slot: u8,
    pub trial: bool,
    pub gave_up: Option<u8>,
    pub write: Option<State>,
}

impl State {
    pub const FIRST: State = State { generation: 0, active: 0, trial: None, tries: 0 };

    pub fn decode(copy: &[u8]) -> Option<State> {
        let c: &[u8; STATE] = copy.get(..STATE)?.try_into().ok()?;
        if c[..12] != *STATE_MAGIC || c[12..16] != VERSION.to_le_bytes() || c[32..] != Blake2s::new().update(&c[..32]).finish() {
            return None;
        }
        let trial = match c[25] {
            255 => None,
            t @ 0..=1 => Some(t),
            _ => return None,
        };
        if c[24] > 1 || trial == Some(c[24]) || c[27..32] != [0; 5] {
            return None;
        }
        Some(State { generation: u64::from_le_bytes(c[16..24].try_into().expect("8 bytes")), active: c[24], trial, tries: c[26] })
    }

    pub fn encode(&self) -> [u8; STATE] {
        let mut c = [0u8; STATE];
        c[..12].copy_from_slice(STATE_MAGIC);
        c[12..16].copy_from_slice(&VERSION.to_le_bytes());
        c[16..24].copy_from_slice(&self.generation.to_le_bytes());
        c[24] = self.active;
        c[25] = self.trial.unwrap_or(255);
        c[26] = self.tries;
        let sum = Blake2s::new().update(&c[..32]).finish();
        c[32..].copy_from_slice(&sum);
        c
    }

    pub fn pick(copies: [Option<State>; 2]) -> (Option<State>, usize) {
        match copies {
            [Some(a), Some(b)] if b.generation > a.generation => (Some(b), 0),
            [Some(a), _] => (Some(a), 1),
            [None, Some(b)] => (Some(b), 0),
            [None, None] => (None, 0),
        }
    }

    fn next(self, active: u8, trial: Option<u8>, tries: u8) -> State {
        State { generation: self.generation.wrapping_add(1), active, trial, tries }
    }

    pub fn boot(self) -> Boot {
        match self.trial {
            Some(slot) if self.tries > 0 => {
                Boot { slot, trial: true, gave_up: None, write: Some(self.next(self.active, self.trial, self.tries - 1)) }
            }
            Some(slot) => Boot { slot: self.active, trial: false, gave_up: Some(slot), write: Some(self.next(self.active, None, 0)) },
            None => Boot { slot: self.active, trial: false, gave_up: None, write: None },
        }
    }

    pub fn refused(self, slot: u8, before: Option<u8>) -> Option<(State, u8)> {
        let other = slot ^ 1;
        if before == Some(other) {
            return None;
        }
        Some((self.next(other, None, 0), other))
    }

    pub fn healthy(self) -> Option<State> {
        self.trial.map(|t| self.next(t, None, 0))
    }

    pub fn try_other(self) -> State {
        self.next(self.active, Some(self.active ^ 1), TRIES)
    }

    pub fn running(self) -> u8 {
        self.trial.unwrap_or(self.active)
    }
}
