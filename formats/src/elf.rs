#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    NotElf,
    WrongMachine,
    Truncated,
    BadSegment,
}

pub const EM_AMD64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const EM_NATIVE: u16 = if cfg!(target_arch = "aarch64") {
    EM_AARCH64
} else if cfg!(target_arch = "riscv64") {
    EM_RISCV
} else if cfg!(target_arch = "x86_64") {
    EM_AMD64
} else {
    panic!("unsupported Silica machine")
};

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub vaddr: u64,
    pub memsz: u64,
    pub flags: u32,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Elf<'a> {
    file: &'a [u8],
    pub entry: u64,
    phoff: usize,
    phnum: usize,
    pub pie: bool,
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
            _ => 0,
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

    pub fn segments(&self) -> impl Iterator<Item = Segment<'a>> + '_ {
        self.raw_segments().filter_map(Result::ok)
    }

    pub fn span(&self) -> Option<(u64, u64)> {
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        for s in self.segments() {
            lo = lo.min(s.vaddr & !0xFFF);
            hi = hi.max(s.vaddr.checked_add(s.memsz)?.checked_add(0xFFF)? & !0xFFF);
        }
        (lo < hi).then_some((lo, hi))
    }

    pub const fn phent(&self) -> usize {
        PHENT
    }

    pub const fn phnum(&self) -> usize {
        self.phnum
    }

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
                    9 if val != 24 => {
                        err = Some(ElfError::BadSegment);
                        break;
                    }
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
            if info & 0xFFFF_FFFF == self.relative as u64 { Ok((at, addend)) } else { Err(ElfError::BadSegment) }
        })
    }
}
