//! The two system slots of an installed disk, and which of them boots.
//!
//! An installed disk has, beside the firmware's partition (the loader
//! alone), three partitions of Silica's: the boot state and two slots.
//! A slot holds one whole signed system; the running one is never
//! written, so an update that is cut, refused or simply wrong leaves the
//! machine with the system it had.
//!
//! # A slot
//!
//! ```text
//! 0     "SILICA SLOT\0"
//! 12    version, u32 (1)
//! 16    length of the boot signature, u64
//! 24    length of the kernel image, u64
//! 32    length of the boot archive, u64
//! 40    length of the command line, u64
//! 4096  the four, in that order, each from a multiple of 4096
//! ```
//!
//! Nothing in the header is believed further than where to read: what is
//! read boots only as what the signature states (`bootsig`).
//!
//! # The boot state
//!
//! Two copies, at bytes 0 and 4096 of its partition, each 64 bytes:
//!
//! ```text
//! 0   "SILICA STATE"
//! 12  version, u32 (1)
//! 16  generation, u64
//! 24  active slot, u8 (0 or 1)
//! 25  slot on trial, u8 (0 or 1; 255: none)
//! 26  boots the trial has left, u8
//! 27  zeros
//! 32  BLAKE2s-256 of bytes 0..32
//! ```
//!
//! The copy that checks and has the higher generation is the state; a
//! change is written over the other one. A write that is cut leaves the
//! state it was to replace.
//!
//! The state is not signed: whoever writes the disk chooses between two
//! slots, each of which boots only if signed and no older than the
//! machine has booted (`bootsig`), and can do no more than that.
//!
//! # Which slot boots
//!
//! [`State::boot`] is the loader's whole decision, [`State::refused`] and
//! [`State::healthy`] what follows from a slot that does not verify and
//! from a system that came up. A slot on trial is booted while it has
//! boots left, each taken before it is tried; when none is left and the
//! system never said it was healthy, the trial is over and the active
//! slot boots. No clock is read: a system that hangs is the watchdog's to
//! reset, and the reset is the next boot.
use crate::blake2s::Blake2s;

/// Integers are little-endian.
const SLOT_MAGIC: &[u8; 12] = b"SILICA SLOT\0";
const STATE_MAGIC: &[u8; 12] = b"SILICA STATE";
const VERSION: u32 = 1;

/// The GPT type of a slot (the first on the disk is slot 0), as text and
/// as it lies in a partition entry.
pub const SLOT_TYPE: &str = "53494c49-4341-4f53-8000-736c6f745f31";
pub const SLOT_GUID: [u8; 16] = *b"ILISACSO\x80\x00slot_1";
/// The GPT type of the boot state's partition.
pub const STATE_TYPE: &str = "53494c49-4341-4f53-8000-73746174655f";
pub const STATE_GUID: [u8; 16] = *b"ILISACSO\x80\x00state_";

/// The GPT type of the partition of the machine's own volume (`fsd`).
pub const DATA_TYPE: &str = "53494c49-4341-4653-8000-646174615f31";
pub const DATA_GUID: [u8; 16] = *b"ILISACSF\x80\x00data_1";

/// An installed disk's partitions are aligned to this many bytes.
pub const MIB: u64 = 1 << 20;
/// The smallest data partition an installed disk is planned with.
pub const MIN_DATA: u64 = 64 * MIB;

/// Where an installed disk's partitions lie: first and last block of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The firmware's partition (the loader alone), from 1 MiB.
    pub esp: (u64, u64),
    /// The boot state: 1 MiB.
    pub state: (u64, u64),
    pub slots: [(u64, u64); 2],
    /// The rest of the disk, but for the backup table.
    pub data: (u64, u64),
}

impl Plan {
    /// The plan of a disk of `disk_blocks` blocks of `block` bytes (512 or
    /// 4096) with an ESP of `esp_blocks` and slots of `slot_bytes` each;
    /// none when the data partition left is smaller than [`MIN_DATA`].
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

    /// The blocks a disk planned so needs for a data partition of
    /// `data_bytes` (at least [`MIN_DATA`]).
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

/// The pieces of a slot begin at multiples of this.
pub const ALIGN: u64 = 4096;
/// The header's length.
pub const HEADER: usize = 48;
/// The longest kernel image, boot archive and command line a slot holds.
pub const MAX_KERNEL: u64 = 64 << 20;
pub const MAX_ARCHIVE: u64 = 1 << 30;
pub const MAX_CMDLINE: u64 = 64 << 10;

/// Where a slot's pieces lie: (offset, length) in bytes from its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub signature: (u64, u64),
    pub kernel: (u64, u64),
    pub archive: (u64, u64),
    pub cmdline: (u64, u64),
    /// The slot's length: the end of the last piece, rounded up.
    pub total: u64,
}

fn up(n: u64) -> u64 {
    n.div_ceil(ALIGN) * ALIGN
}

impl Layout {
    /// The layout of a slot with pieces of these lengths; none when one
    /// is longer than a slot holds or the signature is not one.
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

    /// The layout a slot's first bytes state; none when they are not a
    /// slot's header.
    pub fn parse(header: &[u8]) -> Option<Layout> {
        let h: &[u8; HEADER] = header.get(..HEADER)?.try_into().ok()?;
        if h[..12] != *SLOT_MAGIC || h[12..16] != VERSION.to_le_bytes() {
            return None;
        }
        let n = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().expect("8 bytes"));
        Layout::new(n(16), n(24), n(32), n(40))
    }

    /// The header of a slot of this layout.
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

/// What the loader tells the system it booted (the boot archive's
/// `boot.slot`, added in memory): the slot, whether it is on trial, and the
/// GUID of the disk it lies on (its GPT header's), so the system finds
/// that disk among the machine's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Booted {
    pub slot: u8,
    pub trial: bool,
    pub disk: [u8; 16],
}

impl Booted {
    /// The entry's name and length.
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

/// The length of one copy of the state.
pub const STATE: usize = 64;
/// Where the two copies lie in the state's partition, in bytes.
pub const COPIES: [u64; 2] = [0, 4096];
/// The boots a slot newly on trial is given: one, and one more for the
/// boot that a power cut took.
pub const TRIES: u8 = 2;

/// Which slot boots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub generation: u64,
    /// The slot that boots when none is on trial: 0 or 1.
    pub active: u8,
    /// The slot on trial.
    pub trial: Option<u8>,
    /// The boots the trial has left.
    pub tries: u8,
}

/// What the loader does with a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    /// The slot to boot.
    pub slot: u8,
    /// It is on trial: the highest epoch the machine has booted is not
    /// raised to its.
    pub trial: bool,
    /// The trial that ended without the system saying it was healthy.
    pub gave_up: Option<u8>,
    /// The state to write before the slot is tried, when it changed.
    pub write: Option<State>,
}

impl State {
    /// The state of a disk that has none: slot 0, nothing on trial.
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

    /// The state the two copies make, and the copy a change is written
    /// over (the one that is not it).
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

    /// What boots now.
    pub fn boot(self) -> Boot {
        match self.trial {
            Some(slot) if self.tries > 0 => {
                Boot { slot, trial: true, gave_up: None, write: Some(self.next(self.active, self.trial, self.tries - 1)) }
            }
            Some(slot) => Boot { slot: self.active, trial: false, gave_up: Some(slot), write: Some(self.next(self.active, None, 0)) },
            None => Boot { slot: self.active, trial: false, gave_up: None, write: None },
        }
    }

    /// The state after `slot` did not verify, and the slot to boot
    /// instead; none when the other one was refused before it.
    /// `before`: a slot already refused this boot.
    pub fn refused(self, slot: u8, before: Option<u8>) -> Option<(State, u8)> {
        let other = slot ^ 1;
        if before == Some(other) {
            return None;
        }
        // A refused trial is over; a refused active slot leaves the other
        // one as the system this machine has.
        Some((self.next(other, None, 0), other))
    }

    /// The state after the running system said it was healthy: a slot on
    /// trial is the active one from now on. None when nothing changes.
    pub fn healthy(self) -> Option<State> {
        self.trial.map(|t| self.next(t, None, 0))
    }

    /// The state that puts the other slot on trial (it was just written).
    pub fn try_other(self) -> State {
        self.next(self.active, Some(self.active ^ 1), TRIES)
    }

    /// The slot the running system was booted from, by a loader that
    /// left this state.
    pub fn running(self) -> u8 {
        self.trial.unwrap_or(self.active)
    }
}
