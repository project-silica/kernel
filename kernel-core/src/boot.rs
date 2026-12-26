pub const BOOT_MAGIC: u64 = 0x544F_4F42_4C49_5321;
pub const BOOT_VERSION: u32 = 2;

pub const PHYS_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_BASE: u64 = 0xFFFF_FFFF_8000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RegionKind {
    Usable = 1,
    Kernel = 2,
    Ramdisk = 3,
    Loader = 4,
    Firmware = 5,
    FirmwareMemory = 6,
    Withheld = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Region {
    pub base: u64,
    pub len: u64,
    pub kind: u32,
    pub reserved: u32,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub reserved: u32,
    pub phys_map_len: u64,
    pub kernel_phys: u64,
    pub kernel_virt: u64,
    pub kernel_len: u64,
    pub kernel_slide: u64,
    pub regions: u64,
    pub region_count: u64,
    pub ramdisk: u64,
    pub ramdisk_len: u64,
    pub cmdline: u64,
    pub cmdline_len: u64,
    pub rsdp: u64,
    pub fb_base: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub fb_format: u32,
    pub entropy: [u8; 32],
    pub entropy_sources: u64,
    pub wall_secs: u64,
    pub wall_tsc: u64,
    pub loader_tsc: u64,
    pub crash: u64,
}

#[derive(Clone, Copy)]
pub struct Cmdline<'a>(pub &'a [u8]);

impl<'a> Cmdline<'a> {
    pub fn get(&self, key: &str) -> Option<&'a [u8]> {
        for word in self.0.split(|&b| b == b' ' || b == b'\n' || b == b'\r' || b == b'\t') {
            let (k, v) = match word.iter().position(|&b| b == b'=') {
                Some(i) => (&word[..i], &word[i + 1..]),
                None => (word, &word[word.len()..]),
            };
            if !k.is_empty() && k == key.as_bytes() {
                return Some(v);
            }
        }
        None
    }
}

pub struct RegionTable {
    r: [Region; 1100],
    n: usize,
}

impl RegionTable {
    pub const fn new() -> RegionTable {
        RegionTable { r: [Region { base: 0, len: 0, kind: 0, reserved: 0 }; 1100], n: 0 }
    }

    pub fn fill(&mut self, from: &[Region]) {
        self.n = from.len().min(self.r.len() - 64);
        self.r[..self.n].copy_from_slice(&from[..self.n]);
    }

    pub fn as_slice(&self) -> &[Region] {
        &self.r[..self.n]
    }

    pub fn carve(&mut self, len: u64, align: u64, min: u64, max: u64) -> Option<u64> {
        for i in (0..self.n).rev() {
            let r = self.r[i];
            if r.kind != RegionKind::Usable as u32 {
                continue;
            }
            let (lo, hi) = (r.base.max(min), (r.base + r.len).min(max));
            if hi < lo + len {
                continue;
            }
            let at = (hi - len) & !(align - 1);
            if at < lo || self.n + 2 > self.r.len() {
                continue;
            }
            let parts =
                [(r.base, at - r.base, r.kind), (at, len, RegionKind::Kernel as u32), (at + len, r.base + r.len - at - len, r.kind)];
            let keep = parts.iter().filter(|p| p.1 != 0).count();
            self.r.copy_within(i + 1..self.n, i + keep);
            let mut j = i;
            for (base, len, kind) in parts {
                if len != 0 {
                    self.r[j] = Region { base, len, kind, reserved: 0 };
                    j += 1;
                }
            }
            self.n = self.n + keep - 1;
            return Some(at);
        }
        None
    }

    pub fn reserve(&mut self, lo: u64, hi: u64) -> bool {
        if lo >= hi {
            return true;
        }
        let mut i = 0;
        while i < self.n {
            let r = self.r[i];
            if r.kind != RegionKind::Usable as u32 && r.kind != RegionKind::Loader as u32 {
                i += 1;
                continue;
            }
            let r_end = r.base.saturating_add(r.len);
            if r_end <= lo || r.base >= hi {
                i += 1;
                continue;
            }
            let cut_lo = r.base.max(lo);
            let cut_hi = r_end.min(hi);
            let parts = [
                (r.base, cut_lo - r.base, r.kind),
                (cut_lo, cut_hi - cut_lo, RegionKind::Withheld as u32),
                (cut_hi, r_end - cut_hi, r.kind),
            ];
            let keep = parts.iter().filter(|p| p.1 != 0).count();
            if self.n + keep - 1 > self.r.len() {
                return false;
            }
            self.r.copy_within(i + 1..self.n, i + keep);
            let mut j = i;
            for (base, len, kind) in parts {
                if len != 0 {
                    self.r[j] = Region { base, len, kind, reserved: 0 };
                    j += 1;
                }
            }
            self.n = self.n + keep - 1;
            i += keep;
        }
        true
    }
}

impl Default for RegionTable {
    fn default() -> RegionTable {
        RegionTable::new()
    }
}

fn restrictiveness(kind: u32) -> u8 {
    match kind {
        k if k == RegionKind::Usable as u32 => 0,
        k if k == RegionKind::Loader as u32 => 1,
        k if k == RegionKind::Kernel as u32 || k == RegionKind::Ramdisk as u32 => 2,
        k if k == RegionKind::Withheld as u32 => 5,
        k if k == RegionKind::FirmwareMemory as u32 => 3,
        _ => 4,
    }
}

pub fn convert_map(count: usize, desc: impl Fn(usize) -> (u64, u64, u32), out: &mut [Region]) -> Result<usize, &'static str> {
    let end_of = |i: usize| {
        let (base, len, _) = desc(i);
        base.checked_add(len).ok_or("the firmware memory map has a range past the top of the address space")
    };
    for i in 0..count {
        end_of(i)?;
    }
    let mut at = (0..count).filter(|&i| desc(i).1 != 0).map(|i| desc(i).0).min();
    let mut n = 0usize;
    while let Some(cur) = at {
        let mut next = u64::MAX;
        let mut kind: Option<u32> = None;
        for i in 0..count {
            let (base, len, k) = desc(i);
            if len == 0 {
                continue;
            }
            let end = end_of(i)?;
            if base > cur {
                next = next.min(base);
            }
            if end > cur {
                next = next.min(end);
            }
            if base <= cur && end > cur && kind.is_none_or(|c| restrictiveness(k) > restrictiveness(c)) {
                kind = Some(k);
            }
        }
        if next == u64::MAX {
            break;
        }
        if let Some(kind) = kind {
            let len = next - cur;
            if n > 0 && out[n - 1].kind == kind && out[n - 1].base + out[n - 1].len == cur {
                out[n - 1].len += len;
            } else {
                *out.get_mut(n).ok_or("the firmware memory map has too many regions")? = Region { base: cur, len, kind, reserved: 0 };
                n += 1;
            }
        }
        at = Some(next);
    }
    Ok(n)
}

pub fn framebuffer_is_apart(regions: &[Region], base: u64, len: u64) -> bool {
    let Some(end) = base.checked_add(len) else { return false };
    !regions.iter().any(|r| r.kind == RegionKind::Usable as u32 && r.base < end && base < r.base.saturating_add(r.len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKept {
    Exactly,
    Otherwise,
    Missing,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretPlan {
    Use,
    MakeAndKeep,
    ThisBoot,
}

pub fn secret_plan(kept: SecretKept, trusted: bool) -> SecretPlan {
    match kept {
        SecretKept::Exactly => SecretPlan::Use,
        SecretKept::Missing | SecretKept::Otherwise if trusted => SecretPlan::MakeAndKeep,
        SecretKept::Missing | SecretKept::Otherwise | SecretKept::Unreadable => SecretPlan::ThisBoot,
    }
}

pub fn entropy_verdict(sources: u64, setting: Option<&[u8]>) -> Result<Option<&'static str>, &'static str> {
    if sources != 1 << 31 {
        return Err("ERROR: kernel: broken on purpose");
    }
    match (sources, setting) {
        (0, Some(b"accept")) => Ok(Some(
            "WARNING: kernel: no source of randomness the loader trusts; the owner accepted that every key and seed on this machine may be guessable (entropy=accept)",
        )),
        (0, _) => Err(
            "ERROR: kernel: the loader found no source of randomness it trusts (the processor's RDSEED or RDRAND, Arm's RNDR, the firmware's generator): every key and seed on this machine would be guessable. Not started; `entropy=accept` on the kernel command line runs it anyway",
        ),
        _ => Ok(None),
    }
}
