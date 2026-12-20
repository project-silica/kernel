//! A reader for the ELF64 images the system loads: the kernel (by the
//! loader), the root task (by the kernel) and every other program (by the
//! process spawner). It trusts nothing in the file: every offset is checked
//! before use and a malformed file is an error.

/// Why an image was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Too short, wrong magic, not 64-bit little-endian, or not an executable.
    NotElf,
    /// Built for another machine.
    WrongMachine,
    /// A header or segment lies outside the file or overflows.
    Truncated,
    /// A loadable segment has a size, alignment or address the loader cannot honour.
    BadSegment,
}

/// `e_machine` for amd64.
pub const EM_AMD64: u16 = 62;
/// `e_machine` for aarch64.
pub const EM_AARCH64: u16 = 183;
/// `e_machine` for RISC-V.
pub const EM_RISCV: u16 = 243;
/// `e_machine` of the machine this code is built for: what a program loader
/// running here accepts.
pub const EM_NATIVE: u16 = if cfg!(target_arch = "aarch64") {
    EM_AARCH64
} else if cfg!(target_arch = "riscv64") {
    EM_RISCV
} else if cfg!(target_arch = "x86_64") {
    EM_AMD64
} else {
    panic!("unsupported Silica machine")
};

/// Segment may be executed.
pub const PF_X: u32 = 1;
/// Segment may be written.
pub const PF_W: u32 = 2;

/// One loadable segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Virtual address of the first byte.
    pub vaddr: u64,
    /// Size in memory; bytes past `data` are zero.
    pub memsz: u64,
    /// `PF_` flags.
    pub flags: u32,
    /// Bytes present in the file.
    pub data: &'a [u8],
}

/// A validated image.
#[derive(Clone, Copy, Debug)]
pub struct Elf<'a> {
    file: &'a [u8],
    /// Entry point.
    pub entry: u64,
    phoff: usize,
    phnum: usize,
    /// Whether the image is position-independent (`ET_DYN`).
    pub pie: bool,
    /// The `R_*_RELATIVE` relocation number of the image's architecture.
    relative: u32,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PHENT: usize = 56;

impl<'a> Elf<'a> {
    /// Validate the headers of `file` for `machine`.
    pub fn parse(file: &'a [u8], machine: u16) -> Result<Elf<'a>, ElfError> {
        if file.len() < 64 || file[..4] != *b"\x7fELF" || file[4] != 2 || file[5] != 1 {
            return Err(ElfError::NotElf);
        }
        let ty = u16_at(file, 16).ok_or(ElfError::NotElf)?;
        if ty != 2 && ty != 3 {
            return Err(ElfError::NotElf);
        }
        if u16_at(file, 18) != Some(machine) {
            return Err(ElfError::WrongMachine);
        }
        let entry = u64_at(file, 24).ok_or(ElfError::Truncated)?;
        let phoff = usize::try_from(u64_at(file, 32).ok_or(ElfError::Truncated)?).map_err(|_| ElfError::Truncated)?;
        let phentsize = u16_at(file, 54).ok_or(ElfError::Truncated)? as usize;
        let phnum = u16_at(file, 56).ok_or(ElfError::Truncated)? as usize;
        if phentsize != PHENT {
            return Err(ElfError::NotElf);
        }
        let end = phnum.checked_mul(PHENT).and_then(|n| n.checked_add(phoff)).ok_or(ElfError::Truncated)?;
        if end > file.len() {
            return Err(ElfError::Truncated);
        }
        let relative = match machine {
            EM_AMD64 => 8,
            EM_AARCH64 => 1027,
            EM_RISCV => 3,
            _ => 0, // none: a position-independent image cannot be relocated
        };
        let elf = Elf { file, entry, phoff, phnum, pie: ty == 3, relative };
        for s in elf.raw_segments() {
            s?;
        }
        Ok(elf)
    }

    fn raw_segments(&self) -> impl Iterator<Item = Result<Segment<'a>, ElfError>> + '_ {
        (0..self.phnum).filter_map(move |i| {
            let o = self.phoff + i * PHENT;
            let f = self.file;
            if u32_at(f, o)? != PT_LOAD {
                return None;
            }
            Some((|| {
                let flags = u32_at(f, o + 4).ok_or(ElfError::Truncated)?;
                let off = u64_at(f, o + 8).ok_or(ElfError::Truncated)?;
                let vaddr = u64_at(f, o + 16).ok_or(ElfError::Truncated)?;
                let filesz = u64_at(f, o + 32).ok_or(ElfError::Truncated)?;
                let memsz = u64_at(f, o + 40).ok_or(ElfError::Truncated)?;
                if filesz > memsz || vaddr.checked_add(memsz).is_none() {
                    return Err(ElfError::BadSegment);
                }
                let off = usize::try_from(off).map_err(|_| ElfError::Truncated)?;
                let len = usize::try_from(filesz).map_err(|_| ElfError::Truncated)?;
                let data = off.checked_add(len).and_then(|e| f.get(off..e)).ok_or(ElfError::Truncated)?;
                Ok(Segment { vaddr, memsz, flags, data })
            })())
        })
    }

    /// The loadable segments, in file order.
    pub fn segments(&self) -> impl Iterator<Item = Segment<'a>> + '_ {
        self.raw_segments().filter_map(Result::ok)
    }

    /// Lowest and one-past-highest virtual address of the loadable segments,
    /// rounded out to 4 KiB. `None` for an image with no segments.
    pub fn span(&self) -> Option<(u64, u64)> {
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        for s in self.segments() {
            lo = lo.min(s.vaddr & !0xFFF);
            hi = hi.max(s.vaddr.checked_add(s.memsz)?.checked_add(0xFFF)? & !0xFFF);
        }
        (lo < hi).then_some((lo, hi))
    }

    /// Size of one ELF64 program header entry (`AT_PHENT`).
    pub const fn phent(&self) -> usize {
        PHENT
    }

    /// Number of ELF64 program header entries (`AT_PHNUM`).
    pub const fn phnum(&self) -> usize {
        self.phnum
    }

    /// Virtual address of the program header table in the loaded image (`AT_PHDR`,
    /// before adding any ASLR load bias for `ET_DYN`). Prefers an explicit
    /// `PT_PHDR`, falling back to the `PT_LOAD` segment mapping `e_phoff`.
    pub fn phdr_vaddr(&self) -> Option<u64> {
        let f = self.file;
        for i in 0..self.phnum {
            let o = self.phoff + i * PHENT;
            if u32_at(f, o) == Some(PT_PHDR) {
                return u64_at(f, o + 16);
            }
        }
        let phoff = self.phoff as u64;
        let phbytes = (self.phnum as u64).checked_mul(PHENT as u64)?;
        let phend = phoff.checked_add(phbytes)?;
        for i in 0..self.phnum {
            let o = self.phoff + i * PHENT;
            if u32_at(f, o) != Some(PT_LOAD) {
                continue;
            }
            let off = u64_at(f, o + 8)?;
            let vaddr = u64_at(f, o + 16)?;
            let filesz = u64_at(f, o + 32)?;
            if phoff >= off && phend <= off.checked_add(filesz)? {
                return vaddr.checked_add(phoff - off);
            }
        }
        None
    }

    /// Interpreter identifier from `PT_INTERP` (for example `"ld-silica.so"`),
    /// if present. Rejects out-of-bounds or non-UTF-8 `PT_INTERP` entries.
    pub fn interp(&self) -> Result<Option<&'a str>, ElfError> {
        let f = self.file;
        for i in 0..self.phnum {
            let o = self.phoff + i * PHENT;
            if u32_at(f, o) != Some(PT_INTERP) {
                continue;
            }
            let off = u64_at(f, o + 8).and_then(|v| usize::try_from(v).ok()).ok_or(ElfError::Truncated)?;
            let len = u64_at(f, o + 32).and_then(|v| usize::try_from(v).ok()).ok_or(ElfError::Truncated)?;
            let raw = off.checked_add(len).and_then(|e| f.get(off..e)).ok_or(ElfError::Truncated)?;
            let trimmed = match raw.iter().position(|&b| b == 0) {
                Some(z) => &raw[..z],
                None => raw,
            };
            if trimmed.is_empty() {
                return Err(ElfError::BadSegment);
            }
            let s = core::str::from_utf8(trimmed).map_err(|_| ElfError::BadSegment)?;
            return Ok(Some(s));
        }
        Ok(None)
    }

    /// The `R_*_RELATIVE` relocations of a position-independent image, as
    /// (virtual address to patch, addend) pairs. Other relocation types are
    /// reported as `Err`: the kernel is linked so that none exist.
    pub fn relative_relocs(&self) -> impl Iterator<Item = Result<(u64, u64), ElfError>> + '_ {
        let f = self.file;
        let mut rela = 0u64;
        let mut relasz = 0u64;
        let mut err: Option<ElfError> = None;
        for i in 0..self.phnum {
            let o = self.phoff + i * PHENT;
            if u32_at(f, o) != Some(PT_DYNAMIC) {
                continue;
            }
            // The dynamic section: (tag, value) pairs inside the file.
            let Some(off) = u64_at(f, o + 8).and_then(|v| usize::try_from(v).ok()) else {
                err = Some(ElfError::Truncated);
                break;
            };
            let Some(len) = u64_at(f, o + 32).and_then(|v| usize::try_from(v).ok()) else {
                err = Some(ElfError::Truncated);
                break;
            };
            let Some(dynamic) = off.checked_add(len).and_then(|end| f.get(off..end)) else {
                err = Some(ElfError::Truncated);
                break;
            };
            for pair in dynamic.as_chunks::<16>().0 {
                let (Some(tag), Some(val)) = (u64_at(pair, 0), u64_at(pair, 8)) else {
                    break;
                };
                match tag {
                    0 => break,
                    7 => rela = val,
                    8 => relasz = val,
                    // DT_RELAENT: every Elf64_Rela entry must be 24 bytes.
                    9 if val != 24 => {
                        err = Some(ElfError::BadSegment);
                        break;
                    }
                    // DT_REL (17), DT_RELSZ (18), DT_RELRSZ (35), DT_RELR (36):
                    // unsupported relocation formats must be rejected, not skipped.
                    17 | 18 | 35 | 36 if val != 0 => {
                        err = Some(ElfError::BadSegment);
                        break;
                    }
                    _ => {}
                }
            }
            if err.is_some() {
                break;
            }
        }
        // DT_RELA is a virtual address; find its file offset through the segments.
        let table: Result<&'a [u8], ElfError> = if let Some(e) = err {
            Err(e)
        } else if relasz == 0 {
            Ok(&f[..0])
        } else if !relasz.is_multiple_of(24) {
            Err(ElfError::BadSegment)
        } else {
            self.segments()
                .find_map(|s| {
                    let o = usize::try_from(rela.checked_sub(s.vaddr)?).ok()?;
                    s.data.get(o..o.checked_add(usize::try_from(relasz).ok()?)?)
                })
                .ok_or(ElfError::Truncated)
        };
        let count = table.map_or(1, |t| t.len() / 24);
        (0..count).map(move |i| {
            let t = table?;
            let at = u64_at(t, i * 24).ok_or(ElfError::Truncated)?;
            let info = u64_at(t, i * 24 + 8).ok_or(ElfError::Truncated)?;
            let addend = u64_at(t, i * 24 + 16).ok_or(ElfError::Truncated)?;
            // Only the image's own architecture's number: the same number
            // means another relocation elsewhere (3 is R_AMD64_PC32).
            if info & 0xFFFF_FFFF == self.relative as u64 { Ok((at, addend)) } else { Err(ElfError::BadSegment) }
        })
    }
}
