//! Booting an installed disk: one of its two system slots
//! (`silica_formats::slots`).
//!
//! The loader was started from a partition (the firmware's, which holds
//! the loader alone); the disk it lies on is found through the firmware's
//! device paths. When that disk's partition table has a boot state, the
//! system boots from a slot: the state says which, the slot is read whole
//! and boots only as the boot signature in it states (`trust`), and a slot
//! that does not is refused and the other one boots instead. A disk with no
//! boot state (an install medium, a test image) boots from the files on the
//! loader's own volume, as before.
//!
//! The state is written before the slot it chooses is tried: a slot on
//! trial has one boot fewer left before it is booted, so a system that
//! never comes up is given up on however it fails (a hang, a reset, a
//! power cut). It is not believed for more than which of two signed
//! systems to try (`silica_formats::slots`).

use crate::{Boot, PAGE, efi, fail, print, print_u64, trust};
use core::ptr;
use silica_formats::gpt;
use silica_formats::slots::{self, Layout, State};

/// The most bytes of device path the loader walks.
const MAX_PATH: usize = 4096;

/// A whole disk, through the firmware's Block I/O.
struct Disk {
    io: *mut efi::BlockIo,
    media: u32,
    block: u64,
    blocks: u64,
}

impl Disk {
    /// Read whole blocks from `lba` into `buf` (a multiple of a block).
    fn read(&self, lba: u64, buf: &mut [u8]) -> bool {
        // SAFETY: the protocol is valid while boot services run; `buf` is
        // as long as said, in pages (the firmware's alignment).
        (buf.len() as u64).is_multiple_of(self.block)
            && unsafe { ((*self.io).read_blocks)(self.io, self.media, lba, buf.len(), buf.as_mut_ptr()) } == efi::SUCCESS
    }

    /// Write whole blocks at `lba`, then make them durable.
    fn write(&self, lba: u64, buf: &[u8]) -> bool {
        // SAFETY: as in `read`.
        unsafe {
            (buf.len() as u64).is_multiple_of(self.block)
                && ((*self.io).write_blocks)(self.io, self.media, lba, buf.len(), buf.as_ptr()) == efi::SUCCESS
                && ((*self.io).flush_blocks)(self.io) == efi::SUCCESS
        }
    }
}

/// Zeroed loader pages of at least `len` bytes, as a slice.
fn buffer(boot: &Boot, len: u64) -> &'static mut [u8] {
    let len = len.max(1).div_ceil(PAGE) * PAGE;
    let at = boot.pages(efi::MEM_LOADER_DATA, len, "out of memory reading the disk");
    // SAFETY: just allocated, `len` bytes, the loader's alone.
    unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) }
}

/// Give back what [`buffer`] took.
fn free(boot: &Boot, buf: &mut [u8]) {
    // SAFETY: pages from `buffer`, not used again.
    let _ = unsafe { ((*boot.bs).free_pages)(buf.as_mut_ptr() as u64, buf.len() / PAGE as usize) };
}

/// The whole disk whose partition `device` is: its device path up to the
/// partition's node, and the device with Block I/O there.
fn disk_of(boot: &Boot, device: efi::Handle) -> Option<Disk> {
    let path: *const u8 = boot.protocol(device, &efi::DEVICE_PATH)?;
    let copy = buffer(boot, MAX_PATH as u64);
    let mut at = 0;
    loop {
        // SAFETY: the firmware's device path, read node by node; each node
        // says its length, and no more than MAX_PATH bytes are read.
        let (kind, sub, len) =
            unsafe { (*path.add(at), *path.add(at + 1), u16::from_le_bytes([*path.add(at + 2), *path.add(at + 3)]) as usize) };
        if (kind, sub) == efi::PATH_END || len < 4 || at + len + 4 > MAX_PATH {
            // No partition on the way: the loader is not on a disk's partition.
            free(boot, copy);
            return None;
        }
        if (kind, sub) == efi::PATH_PARTITION {
            break;
        }
        // SAFETY: as above.
        unsafe { ptr::copy_nonoverlapping(path.add(at), copy.as_mut_ptr().add(at), len) };
        at += len;
    }
    copy[at..at + 4].copy_from_slice(&[efi::PATH_END.0, efi::PATH_END.1, 4, 0]);
    let mut rest = copy.as_ptr();
    let mut handle: efi::Handle = ptr::null_mut();
    // SAFETY: valid boot services; the path ends with an end node.
    let found = unsafe { ((*boot.bs).locate_device_path)(&efi::BLOCK_IO, &mut rest, &mut handle) } == efi::SUCCESS;
    // The device found must be the whole path: the disk itself.
    // SAFETY: `rest` points into `copy`, at a node.
    let whole = found && unsafe { (*rest, *rest.add(1)) } == efi::PATH_END;
    free(boot, copy);
    if !whole {
        return None;
    }
    let io: *mut efi::BlockIo = boot.protocol(handle, &efi::BLOCK_IO)?;
    // SAFETY: the protocol and its media are valid while boot services run.
    let m = unsafe { &*(*io).media };
    let block = m.block_size as u64;
    if m.present == 0 || m.logical_partition != 0 || !(512..=PAGE).contains(&block) || !block.is_power_of_two() {
        return None;
    }
    Some(Disk { io, media: m.media_id, block, blocks: m.last_block.checked_add(1)? })
}

/// An installed disk: its boot state and its two slots.
pub struct Installed {
    disk: Disk,
    /// The state's partition: its first block.
    state_at: u64,
    /// Each slot's first block and length in bytes.
    slots: [(u64, u64); 2],
    state: State,
    /// The disk's GUID (its GPT header's).
    guid: [u8; 16],
    /// The copy of the state a change is written over.
    copy: usize,
}

/// What a slot holds, read and verified.
pub struct Loaded {
    pub cmdline: (u64, u64),
    pub kernel: (u64, u64),
    pub archive: (u64, u64),
    /// The statement the signature made, to be measured.
    pub statement: &'static [u8],
    /// The slot it came from, whether it is on trial, and its disk.
    pub booted: slots::Booted,
}

/// The installed disk the loader was started from, if it was.
pub fn find(boot: &Boot, device: efi::Handle) -> Option<Installed> {
    let disk = disk_of(boot, device)?;
    let block = buffer(boot, disk.block);
    if !disk.read(1, block) {
        free(boot, block);
        return None;
    }
    let header = gpt::header_at(block, disk.blocks, 1, gpt::crc32_update);
    free(boot, block);
    let h = header.ok()??;
    let table = buffer(boot, h.entries_len() as u64 + disk.block);
    let table = &mut table[..(h.entries_len() as u64).div_ceil(disk.block) as usize * disk.block as usize];
    if !disk.read(h.entries_at, table) {
        fail("the disk's partition table cannot be read");
    }
    let mut state_at = None;
    let mut found = [(0, 0); 2];
    let mut n = 0;
    for e in gpt::entries(&h, table, gpt::crc32_update).ok()? {
        let Some(blocks) = e.blocks(&h) else { continue };
        let bytes = blocks.checked_mul(disk.block)?;
        if *e.kind == slots::STATE_GUID && state_at.is_none() && bytes >= slots::COPIES[1] + disk.block.max(slots::STATE as u64) {
            state_at = Some(e.first);
        } else if *e.kind == slots::SLOT_GUID && n < 2 {
            found[n] = (e.first, bytes);
            n += 1;
        }
    }
    let state_at = state_at?;
    if n < 2 {
        fail("the disk has a boot state but not two system slots");
    }
    let mut copies = [None; 2];
    let buf = buffer(boot, disk.block);
    for (i, at) in slots::COPIES.iter().enumerate() {
        if disk.read(state_at + at / disk.block, buf) {
            copies[i] = State::decode(&buf[(at % disk.block) as usize..]);
        }
    }
    free(boot, buf);
    let (state, copy) = State::pick(copies);
    if state.is_none() {
        print("WARNING: loader: the disk's boot state reads as nothing: slot 0 boots\r\n");
    }
    Some(Installed { disk, state_at, slots: found, state: state.unwrap_or(State::FIRST), guid: h.disk, copy })
}

impl Installed {
    /// Write `s` over the older copy of the state; the newer is then it.
    fn write(&mut self, boot: &Boot, s: State) -> bool {
        let at = slots::COPIES[self.copy];
        let buf = buffer(boot, self.disk.block);
        let off = (at % self.disk.block) as usize;
        buf[off..off + slots::STATE].copy_from_slice(&s.encode());
        let ok = self.disk.write(self.state_at + at / self.disk.block, &buf[..self.disk.block as usize]);
        free(boot, buf);
        if ok {
            self.state = s;
            self.copy ^= 1;
        }
        ok
    }

    /// The slot the state chooses, read and verified; when it does not
    /// verify, the other one. Stops when neither boots.
    pub fn boot(mut self, boot: &Boot, rt: *const efi::RuntimeServices) -> Loaded {
        let decision = self.state.boot();
        let (mut slot, mut trial) = (decision.slot, decision.trial);
        if let Some(gave_up) = decision.gave_up {
            print("loader: slot ");
            print_u64(gave_up as u64);
            print(" never said its system came up: its trial is over\r\n");
        }
        if let Some(next) = decision.write
            && !self.write(boot, next)
            && trial
        {
            // A trial whose boot was not counted could be tried for ever.
            print("WARNING: loader: the boot state cannot be written: the slot on trial is not tried\r\n");
            (slot, trial) = (self.state.active, false);
        }
        let mut refused = None;
        loop {
            print("loader: booting slot ");
            print_u64(slot as u64);
            print(if trial { " (on trial)\r\n" } else { "\r\n" });
            match self.load(boot, rt, slot) {
                Ok((mut loaded, epoch)) => {
                    if !trial {
                        trust::keep_epoch(rt, epoch);
                    }
                    loaded.booted = slots::Booted { slot, trial, disk: self.guid };
                    return loaded;
                }
                Err(why) => {
                    print("ERROR: loader: slot ");
                    print_u64(slot as u64);
                    print(" is refused: ");
                    print(why);
                    print("\r\n");
                    let Some((next, other)) = self.state.refused(slot, refused) else {
                        fail("neither system slot boots");
                    };
                    if !self.write(boot, next) {
                        print("WARNING: loader: the boot state cannot be written\r\n");
                    }
                    (refused, slot, trial) = (Some(slot), other, false);
                }
            }
        }
    }

    /// Read slot `slot` and verify it: what boots, and its epoch.
    fn load(&self, boot: &Boot, rt: *const efi::RuntimeServices, slot: u8) -> Result<(Loaded, u64), &'static str> {
        let (first, len) = self.slots[slot as usize];
        let block = self.disk.block;
        let head = buffer(boot, block);
        let ok = self.disk.read(first, &mut head[..block as usize]);
        let layout = Layout::parse(head);
        free(boot, head);
        if !ok {
            return Err("it cannot be read");
        }
        let layout = layout.ok_or("it holds no system (its header is not a slot's)")?;
        if layout.total > len {
            return Err("its header says it is longer than its partition");
        }
        let mut pieces: [&'static mut [u8]; 4] = [&mut [], &mut [], &mut [], &mut []];
        let mut failed = None;
        for (piece, (at, n)) in pieces.iter_mut().zip([layout.signature, layout.kernel, layout.archive, layout.cmdline]) {
            let buf = buffer(boot, n.div_ceil(block) * block);
            let whole = &mut buf[..(n.div_ceil(block) * block) as usize];
            if n != 0 && !self.disk.read(first + at / block, whole) {
                failed = Some("it cannot be read");
            }
            *piece = buf;
        }
        let [sig, kernel, archive, cmdline] = pieces;
        let lens = [layout.signature.1, layout.kernel.1, layout.archive.1, layout.cmdline.1].map(|n| n as usize);
        crate::harness(&cmdline[..lens[3]]);
        let checked = match failed {
            Some(why) => Err(why),
            None => trust::check(&sig[..lens[0]], &kernel[..lens[1]], &archive[..lens[2]], &cmdline[..lens[3]]).and_then(|(epoch, _)| {
                if trust::too_old(rt, epoch) { Err("its system is older than this machine has booted") } else { Ok(epoch) }
            }),
        };
        match checked {
            Ok(epoch) => {
                let at = |b: &mut [u8], n: usize| (if n == 0 { 0 } else { b.as_ptr() as u64 }, n as u64);
                let loaded = Loaded {
                    cmdline: at(cmdline, lens[3]),
                    kernel: at(kernel, lens[1]),
                    archive: at(archive, lens[2]),
                    statement: &sig[..silica_formats::bootsig::STATEMENT],
                    booted: slots::Booted { slot, trial: false, disk: self.guid },
                };
                Ok((loaded, epoch))
            }
            Err(why) => {
                for b in [sig, kernel, archive, cmdline] {
                    free(boot, b);
                }
                Err(why)
            }
        }
    }
}
