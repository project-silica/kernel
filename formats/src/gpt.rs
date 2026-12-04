//! The GUID Partition Table (UEFI 2.10, section 5.3): read as the loader
//! and the partitions service read it, written as the installer and the
//! image builder write it. Nothing here does I/O or allocates.
//!
//! A disk's table is untrusted input. A header is taken only with its
//! checksum right and its sizes those a table can have; an entry's blocks
//! only inside the header's usable blocks and the disk.

/// The most entries a table is read with.
pub const MAX_ENTRIES: usize = 1024;
/// The entries of a table this writes, and the bytes of each.
pub const ENTRIES: usize = 128;
pub const ENTRY: usize = 128;
/// The bytes of a written table's entries.
pub const TABLE: usize = ENTRIES * ENTRY;
/// The type of the firmware's partition (the EFI system partition), as it
/// lies in an entry.
pub const ESP: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];

/// CRC-32 (IEEE, reflected), as the GPT uses: `crc32(!0, ..)` over each
/// run of bytes in turn, then the complement.
fn crc32_more(mut c: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

/// CRC-32 (IEEE, reflected) of `bytes`.
pub fn crc32(bytes: &[u8]) -> u32 {
    !crc32_more(!0, bytes)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    le32(b, at) as u64 | (le32(b, at + 4) as u64) << 32
}

/// A GPT header, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The block the entries start at.
    pub entries_at: u64,
    /// How many entries, and the bytes of each (128 to 1024, a power of two).
    pub count: usize,
    pub entry_bytes: usize,
    /// The CRC-32 of the entries.
    pub entries_crc: u32,
    /// The blocks partitions may use, first and last.
    pub first_usable: u64,
    pub last_usable: u64,
    /// The disk's GUID, as it lies in the header.
    pub disk: [u8; 16],
}

impl Header {
    /// Bytes the entries take.
    pub fn entries_len(&self) -> usize {
        self.count * self.entry_bytes
    }
}

/// The header in `block` (block 1 of a disk of `disk_blocks` blocks, as
/// many bytes as a block has, at least 512): `Ok(None)` when the disk has
/// no GPT, `Err` when what it has is not one.
pub fn header(block: &[u8], disk_blocks: u64) -> Result<Option<Header>, &'static str> {
    if block.len() < 512 || &block[..8] != b"EFI PART" {
        return Ok(None);
    }
    let size = le32(block, 12) as usize;
    if !(92..=block.len()).contains(&size) {
        return Err("its GPT header's size is not one a header has");
    }
    // The checksum is of the header with zeros where the checksum lies.
    let sum = !crc32_more(crc32_more(crc32_more(!0, &block[..16]), &[0; 4]), &block[20..size]);
    if sum != le32(block, 16) {
        return Err("its GPT header's checksum is wrong");
    }
    let (count, entry_bytes) = (le32(block, 80) as usize, le32(block, 84) as usize);
    if !(128..=1024).contains(&entry_bytes) || !entry_bytes.is_power_of_two() || count > MAX_ENTRIES {
        return Err("its GPT describes entries no table has");
    }
    let (first_usable, last_usable) = (le64(block, 40), le64(block, 48));
    if first_usable > last_usable || last_usable >= disk_blocks {
        return Err("its GPT's usable blocks lie outside the disk");
    }
    Ok(Some(Header {
        entries_at: le64(block, 72),
        count,
        entry_bytes,
        entries_crc: le32(block, 88),
        first_usable,
        last_usable,
        disk: block[56..72].try_into().expect("16 bytes"),
    }))
}

/// [`header`] for the copy read from block `at`: the primary (block 1) or
/// the backup (the disk's last block), which says where it is itself (UEFI
/// 2.10 5.3.2: a header found at one place that names another is not this
/// one).
pub fn header_at(block: &[u8], disk_blocks: u64, at: u64) -> Result<Option<Header>, &'static str> {
    let h = header(block, disk_blocks)?;
    if h.is_some() && le64(block, 24) != at {
        return Err("its GPT header names another block as its own");
    }
    Ok(h)
}

/// An entry that is in use, as the table has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Its index in the table.
    pub index: usize,
    /// Its type and its own GUID, as they lie in the entry.
    pub kind: &'a [u8; 16],
    pub id: &'a [u8; 16],
    /// Its first and last block, as the entry says: [`Entry::blocks`]
    /// checks them.
    pub first: u64,
    pub last: u64,
    /// Its name: 36 UTF-16 units, little-endian, ended by a zero unit.
    pub name: &'a [u8; 72],
}

impl Entry<'_> {
    /// How many blocks it has, when they lie inside the table's usable
    /// blocks.
    pub fn blocks(&self, h: &Header) -> Option<u64> {
        (self.first <= self.last && self.first >= h.first_usable && self.last <= h.last_usable).then(|| self.last - self.first + 1)
    }
}

/// The entries in use in `bytes` (at least [`Header::entries_len`] of
/// them, as read from [`Header::entries_at`]), in table order; `Err` when
/// they were not all read or their checksum is wrong.
pub fn entries<'a>(h: &Header, bytes: &'a [u8]) -> Result<impl Iterator<Item = Entry<'a>> + use<'a>, &'static str> {
    let bytes = bytes.get(..h.entries_len()).ok_or("its GPT entries were not all read")?;
    if crc32(bytes) != h.entries_crc {
        return Err("its GPT entries' checksum is wrong");
    }
    Ok(bytes.chunks_exact(h.entry_bytes).enumerate().filter_map(|(index, e)| {
        let kind: &[u8; 16] = e[..16].try_into().ok()?;
        if kind.iter().all(|b| *b == 0) {
            return None;
        }
        Some(Entry {
            index,
            kind,
            id: e[16..32].try_into().ok()?,
            first: le64(e, 32),
            last: le64(e, 40),
            name: e[56..128].try_into().ok()?,
        })
    }))
}

/// A partition to write.
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    pub kind: [u8; 16],
    pub id: [u8; 16],
    pub first: u64,
    pub last: u64,
    /// At most 35 characters of the basic plane.
    pub name: &'a str,
}

/// The first block a partition may use on a disk of blocks of
/// `block_bytes` (512 or 4096) with a table as this writes it, and how
/// many blocks the table's entries take.
pub fn table_blocks(block_bytes: usize) -> u64 {
    TABLE.div_ceil(block_bytes) as u64
}

/// The first and the last block partitions may use on a disk of
/// `disk_blocks` blocks; none when the disk is too small for a table.
pub fn usable(block_bytes: usize, disk_blocks: u64) -> Option<(u64, u64)> {
    let t = table_blocks(block_bytes);
    let last = disk_blocks.checked_sub(2 + t)?;
    (2 + t <= last).then_some((2 + t, last))
}

/// The entries of a table of `parts`, into `out` ([`TABLE`] bytes).
pub fn write_entries(parts: &[Part<'_>], out: &mut [u8; TABLE]) {
    out.fill(0);
    for (p, e) in parts.iter().zip(out.as_chunks_mut::<ENTRY>().0) {
        e[..16].copy_from_slice(&p.kind);
        e[16..32].copy_from_slice(&p.id);
        e[32..40].copy_from_slice(&p.first.to_le_bytes());
        e[40..48].copy_from_slice(&p.last.to_le_bytes());
        for (unit, at) in p.name.encode_utf16().take(35).zip((56..).step_by(2)) {
            e[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
}

/// A header into `out` (one block, zeroed first) for a disk of
/// `disk_blocks` blocks: the primary (`backup` false: block 1, its
/// entries from block 2) or the backup (the last block, its entries just
/// before it).
pub fn write_header(out: &mut [u8], disk_blocks: u64, disk: &[u8; 16], entries: &[u8; TABLE], backup: bool) {
    let block_bytes = out.len();
    out.fill(0);
    let t = table_blocks(block_bytes);
    let last = disk_blocks - 1;
    let (my, other, table) = if backup { (last, 1, last - t) } else { (1, last, 2) };
    out[..8].copy_from_slice(b"EFI PART");
    out[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    out[12..16].copy_from_slice(&92u32.to_le_bytes());
    out[24..32].copy_from_slice(&my.to_le_bytes());
    out[32..40].copy_from_slice(&other.to_le_bytes());
    out[40..48].copy_from_slice(&(2 + t).to_le_bytes());
    out[48..56].copy_from_slice(&(last - 1 - t).to_le_bytes());
    out[56..72].copy_from_slice(disk);
    out[72..80].copy_from_slice(&table.to_le_bytes());
    out[80..84].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
    out[84..88].copy_from_slice(&(ENTRY as u32).to_le_bytes());
    out[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
    let sum = crc32(&out[..92]);
    out[16..20].copy_from_slice(&sum.to_le_bytes());
}

/// The protective MBR (block 0) of a disk of `disk_blocks` blocks, into
/// the first 512 bytes of `out` (zeroed first).
pub fn write_protective_mbr(out: &mut [u8], disk_blocks: u64) {
    out.fill(0);
    out[446 + 1..446 + 4].copy_from_slice(&[0, 2, 0]);
    out[446 + 4] = 0xEE;
    out[446 + 5..446 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    out[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    out[446 + 12..446 + 16].copy_from_slice(&u32::try_from(disk_blocks - 1).unwrap_or(u32::MAX).to_le_bytes());
    out[510] = 0x55;
    out[511] = 0xAA;
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK: [u8; 16] = [7; 16];

    fn table(block: usize, blocks: u64) -> (std::vec::Vec<u8>, std::vec::Vec<u8>, [u8; TABLE]) {
        let (first, last) = usable(block, blocks).unwrap();
        let parts = [
            Part { kind: ESP, id: [1; 16], first, last: first + 99, name: "EFI System" },
            Part { kind: [9; 16], id: [2; 16], first: first + 100, last, name: "the rest" },
        ];
        let mut entries = [0u8; TABLE];
        write_entries(&parts, &mut entries);
        let (mut primary, mut backup) = (std::vec![0u8; block], std::vec![0u8; block]);
        write_header(&mut primary, blocks, &DISK, &entries, false);
        write_header(&mut backup, blocks, &DISK, &entries, true);
        (primary, backup, entries)
    }

    #[test]
    fn what_is_written_reads_back_on_both_block_sizes() {
        for block in [512usize, 4096] {
            let blocks = 100_000;
            let (primary, backup, entries) = table(block, blocks);
            let (first, last) = usable(block, blocks).unwrap();
            let h = header_at(&primary, blocks, 1).unwrap().unwrap();
            assert_eq!((h.entries_at, h.count, h.entry_bytes, h.first_usable, h.last_usable), (2, ENTRIES, ENTRY, first, last));
            let b = header_at(&backup, blocks, blocks - 1).unwrap().unwrap();
            assert_eq!(b.entries_at, blocks - 1 - table_blocks(block));
            assert_eq!(b.entries_at, last + 1);
            // Each copy says where it is.
            assert!(header_at(&backup, blocks, 1).is_err());
            let got: std::vec::Vec<_> = entries_of(&h, &entries);
            assert_eq!(got.len(), 2);
            assert_eq!((got[0].0, got[0].1, got[0].2), (ESP, first, Some(100)));
            assert_eq!((got[1].0, got[1].1, got[1].2), ([9; 16], first + 100, Some(last - first - 99)));
            assert_eq!(got[1].3, "the rest");
        }
    }

    fn entries_of(h: &Header, bytes: &[u8]) -> std::vec::Vec<([u8; 16], u64, Option<u64>, std::string::String)> {
        entries(h, bytes)
            .unwrap()
            .map(|e| {
                let units = e.name.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).take_while(|u| *u != 0);
                (*e.kind, e.first, e.blocks(h), char::decode_utf16(units).map(|c| c.unwrap()).collect())
            })
            .collect()
    }

    #[test]
    fn a_changed_bit_is_no_table() {
        let blocks = 4096;
        let (primary, _, mut entries) = table(512, blocks);
        let h = header(&primary, blocks).unwrap().unwrap();
        for bit in (0..92 * 8).filter(|b| !(0..64).contains(b)) {
            let mut p = primary.clone();
            p[bit / 8] ^= 1 << (bit % 8);
            assert!(header(&p, blocks).is_err(), "bit {bit}");
        }
        // Without its signature it is no GPT at all.
        let mut p = primary.clone();
        p[0] ^= 1;
        assert_eq!(header(&p, blocks), Ok(None));
        entries[40] ^= 1;
        assert!(super::entries(&h, &entries).is_err());
        assert!(super::entries(&h, &entries[..TABLE - 1]).is_err());
    }

    #[test]
    fn a_partition_outside_the_usable_blocks_has_no_blocks() {
        let h = Header { entries_at: 2, count: 1, entry_bytes: 128, entries_crc: 0, first_usable: 34, last_usable: 1000, disk: [0; 16] };
        let e = |first, last| Entry { index: 0, kind: &[1; 16], id: &[0; 16], first, last, name: &[0; 72] };
        assert_eq!(e(34, 1000).blocks(&h), Some(967));
        assert_eq!(e(33, 1000).blocks(&h), None);
        assert_eq!(e(34, 1001).blocks(&h), None);
        assert_eq!(e(50, 49).blocks(&h), None);
        assert_eq!(e(u64::MAX, u64::MAX).blocks(&h), None);
    }

    #[test]
    fn a_disk_too_small_for_a_table_has_no_usable_blocks() {
        assert_eq!(usable(512, 67), None);
        assert_eq!(usable(512, 68), Some((34, 34)));
        assert_eq!(usable(4096, 11), None);
        assert_eq!(usable(4096, 12), Some((6, 6)));
    }
}
