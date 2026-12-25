pub const MAX_ENTRIES: usize = 1024;
pub const ENTRIES: usize = 128;
pub const ENTRY: usize = 128;
pub const TABLE: usize = ENTRIES * ENTRY;
pub const ESP: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];

#[inline]
pub fn crc32_update(mut state: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        state ^= b as u32;
        for _ in 0..8 {
            state = state >> 1 ^ (0xEDB8_8320 & (state & 1).wrapping_neg());
        }
    }
    state
}

pub fn crc32(bytes: &[u8]) -> u32 {
    !crc32_update(!0, bytes)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    le32(b, at) as u64 | (le32(b, at + 4) as u64) << 32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub entries_at: u64,
    pub count: usize,
    pub entry_bytes: usize,
    pub entries_crc: u32,
    pub first_usable: u64,
    pub last_usable: u64,
    pub disk: [u8; 16],
}

impl Header {
    pub fn entries_len(&self) -> usize {
        self.count * self.entry_bytes
    }
}

pub fn header(block: &[u8], disk_blocks: u64, crc: impl Fn(u32, &[u8]) -> u32) -> Result<Option<Header>, &'static str> {
    if block.len() < 512 || &block[..8] != b"EFI PART" {
        return Ok(None);
    }
    let size = le32(block, 12) as usize;
    if !(92..=block.len()).contains(&size) {
        return Err("its GPT header's size is not one a header has");
    }
    let sum = !crc(crc(crc(!0, &block[..16]), &[0; 4]), &block[20..size]);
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

pub fn header_at(block: &[u8], disk_blocks: u64, at: u64, crc: impl Fn(u32, &[u8]) -> u32) -> Result<Option<Header>, &'static str> {
    let h = header(block, disk_blocks, crc)?;
    if h.is_some() && le64(block, 24) != at {
        return Err("its GPT header names another block as its own");
    }
    Ok(h)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub index: usize,
    pub kind: &'a [u8; 16],
    pub id: &'a [u8; 16],
    pub first: u64,
    pub last: u64,
    pub name: &'a [u8; 72],
}

impl Entry<'_> {
    pub fn blocks(&self, h: &Header) -> Option<u64> {
        (self.first <= self.last && self.first >= h.first_usable && self.last <= h.last_usable).then(|| self.last - self.first + 1)
    }
}

pub fn entries<'a, C: Fn(u32, &[u8]) -> u32>(
    h: &Header,
    bytes: &'a [u8],
    crc: C,
) -> Result<impl Iterator<Item = Entry<'a>> + use<'a, C>, &'static str> {
    let bytes = bytes.get(..h.entries_len()).ok_or("its GPT entries were not all read")?;
    if !crc(!0, bytes) != h.entries_crc {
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

#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    pub kind: [u8; 16],
    pub id: [u8; 16],
    pub first: u64,
    pub last: u64,
    pub name: &'a str,
}

pub fn table_blocks(block_bytes: usize) -> u64 {
    TABLE.div_ceil(block_bytes) as u64
}

pub fn usable(block_bytes: usize, disk_blocks: u64) -> Option<(u64, u64)> {
    let t = table_blocks(block_bytes);
    let last = disk_blocks.checked_sub(2 + t)?;
    (2 + t <= last).then_some((2 + t, last))
}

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
