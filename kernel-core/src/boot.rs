//! The boot protocol: what the loader hands to the kernel (component B02),
//! and the kernel command line (B06).

/// `BootInfo::magic`.
pub const BOOT_MAGIC: u64 = 0x544F_4F42_4C49_5321; // "!SILBOOT"
/// Version of this structure. The kernel refuses any other.
pub const BOOT_VERSION: u32 = 2;

/// Virtual address at which the loader maps all physical memory.
pub const PHYS_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;
/// Lowest virtual address the kernel image may be loaded at.
pub const KERNEL_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Kind of a physical memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RegionKind {
    /// Free memory.
    Usable = 1,
    /// The kernel image and the page tables the loader built. Kept by the kernel.
    Kernel = 2,
    /// The ramdisk archive.
    Ramdisk = 3,
    /// Loader data that is free once the kernel has read it (this structure,
    /// the region table, the command line).
    Loader = 4,
    /// Firmware ranges that must stay untouched and may not be memory at
    /// all (memory-mapped I/O, reserved ranges). Handed to userspace as
    /// device memory.
    Firmware = 5,
    /// Firmware data in RAM that must stay untouched (ACPI tables, runtime
    /// services). Handed to userspace as kept memory that maps as ordinary
    /// memory: tables are read with ordinary loads, unaligned ones too
    /// (on Arm a device mapping faults on those).
    FirmwareMemory = 6,
    /// Memory-mapped I/O the firmware keeps for its runtime services
    /// (EFI_MEMORY_RUNTIME): on a PC its flash, where its variables are,
    /// the machine's secret among them (the loader's `machine_secret`).
    /// Silica calls no runtime service, so it is handed to no program, as
    /// device memory or otherwise; mapped, where it is, as device memory.
    Withheld = 7,
}

/// One physical memory region. Regions do not overlap and are sorted by base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Region {
    /// First byte.
    pub base: u64,
    /// Length in bytes, a multiple of 4096.
    pub len: u64,
    /// A [`RegionKind`] value.
    pub kind: u32,
    /// Zero.
    pub reserved: u32,
}

/// Handed to the kernel entry point by physical address in the first
/// argument register. Every address in it is physical.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BootInfo {
    /// [`BOOT_MAGIC`].
    pub magic: u64,
    /// [`BOOT_VERSION`].
    pub version: u32,
    /// Zero.
    pub reserved: u32,
    /// Bytes of physical memory mapped at [`PHYS_MAP_BASE`].
    pub phys_map_len: u64,
    /// Where the kernel image is in physical memory.
    pub kernel_phys: u64,
    /// Where the kernel image is mapped (link address plus slide).
    pub kernel_virt: u64,
    /// Length of the mapped kernel image.
    pub kernel_len: u64,
    /// Difference between the address the kernel runs at and its link address.
    pub kernel_slide: u64,
    /// Region table and its entry count.
    pub regions: u64,
    /// Number of entries in `regions`.
    pub region_count: u64,
    /// Ramdisk archive (length 0 when absent).
    pub ramdisk: u64,
    /// Length of the ramdisk archive.
    pub ramdisk_len: u64,
    /// Kernel command line bytes (length 0 when absent).
    pub cmdline: u64,
    /// Length of the command line.
    pub cmdline_len: u64,
    /// ACPI RSDP, or 0.
    pub rsdp: u64,
    /// Framebuffer base, or 0.
    pub fb_base: u64,
    /// Framebuffer width in pixels.
    pub fb_width: u32,
    /// Framebuffer height in pixels.
    pub fb_height: u32,
    /// Pixels per scan line.
    pub fb_stride: u32,
    /// 0 none, 1 RGBX, 2 BGRX (8 bits each, byte order in memory).
    pub fb_format: u32,
    /// The root task's secret, given to it in its start registers
    /// (`silica_abi::root::secret`).
    pub entropy: [u8; 32],
    /// `RootInfo::entropy_sources`.
    pub entropy_sources: u64,
    /// Wall-clock time read from the firmware, seconds since 1970 (0 unknown).
    pub wall_secs: u64,
    /// Timestamp counter when `wall_secs` was read.
    pub wall_tsc: u64,
    /// Timestamp counter when the loader started.
    pub loader_tsc: u64,
    /// Physical address of the crash record's region
    /// ([`crate::crash::REGION_BYTES`], kept out of every allocation and
    /// never cleared by the loader); 0 when the firmware would not give it.
    pub crash: u64,
}

/// The kernel command line: space-separated `key=value` words and bare flags.
#[derive(Clone, Copy)]
pub struct Cmdline<'a>(pub &'a [u8]);

impl<'a> Cmdline<'a> {
    /// The value of `key`, the empty slice for a bare flag, `None` when absent.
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

/// The copy of the loader's memory map the kernel takes its own memory from
/// before handing the rest to the root task.
pub struct RegionTable {
    r: [Region; 1100],
    n: usize,
}

impl RegionTable {
    /// An empty table.
    pub const fn new() -> RegionTable {
        RegionTable { r: [Region { base: 0, len: 0, kind: 0, reserved: 0 }; 1100], n: 0 }
    }

    /// Copy the loader's regions in, leaving room for the splits `carve` makes.
    pub fn fill(&mut self, from: &[Region]) {
        self.n = from.len().min(self.r.len() - 64);
        self.r[..self.n].copy_from_slice(&from[..self.n]);
    }

    /// The regions.
    pub fn as_slice(&self) -> &[Region] {
        &self.r[..self.n]
    }

    /// Take `len` bytes aligned to `align` from free memory inside
    /// `[min, max)`, as high as possible, and mark them the kernel's.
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
            // Replace region i by up to three: before, the carved part, after.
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

    /// Withhold any `Usable` or `Loader` memory overlapping `[lo, hi)` by
    /// marking it `Withheld` so neither `carve` nor `boot_root` hands it out as
    /// usable RAM (used for firmware-declared DMAR RMRR ranges). Returns
    /// `false` if splitting a region would exceed table capacity.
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

/// How much a region kind keeps from the rest of the system: where the
/// firmware's ranges overlap, the most restrictive kind covers the overlap.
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

/// The firmware's memory map as regions, in address order, neighbours of
/// one kind merged: descriptor `i` of `count` is `desc(i)` = (base, length
/// in bytes, kind). Firmware maps can lie: ranges overlap (a usable range
/// over ACPI NVS or a reserved hole), so each stretch takes the most
/// restrictive kind of every range covering it, and memory the firmware
/// keeps is never handed out; a range that runs past the top of the
/// address space is refused by name rather than wrapped. Returns how many
/// regions were written to `out`.
pub fn convert_map(count: usize, desc: impl Fn(usize) -> (u64, u64, u32), out: &mut [Region]) -> Result<usize, &'static str> {
    let end_of = |i: usize| {
        let (base, len, _) = desc(i);
        base.checked_add(len).ok_or("the firmware memory map has a range past the top of the address space")
    };
    for i in 0..count {
        end_of(i)?;
    }
    // From the lowest start, stretch by stretch between consecutive
    // boundaries (starts and ends of every range).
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

/// Whether the framebuffer at `base`, `len` bytes, lies outside memory the
/// firmware calls usable: the kernel writes it, so one inside usable memory
/// (a firmware that lies) would have it write over what programs are given.
pub fn framebuffer_is_apart(regions: &[Region], base: u64, len: u64) -> bool {
    let Some(end) = base.checked_add(len) else { return false };
    !regions.iter().any(|r| r.kind == RegionKind::Usable as u32 && r.base < end && base < r.base.saturating_add(r.len))
}

/// What the firmware answered for the machine's secret's variable (the
/// loader's `machine_secret`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKept {
    /// Kept exactly as only a loader keeps it: 32 bytes, non-volatile,
    /// boot-services access alone.
    Exactly,
    /// Kept otherwise: another size, or other attributes (runtime access,
    /// which a running system could have set or read).
    Otherwise,
    /// Not kept (`EFI_NOT_FOUND`).
    Missing,
    /// Any other answer: the store could not be read now.
    Unreadable,
}

/// What the loader does with the machine's secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretPlan {
    /// Use what is kept.
    Use,
    /// Make it from the boot's seed and keep it, in place of what is kept.
    MakeAndKeep,
    /// Make one for this boot alone, from the boot's seed, and leave the
    /// store as it is.
    ThisBoot,
}

/// The loader's plan for the machine's secret, from what the firmware
/// answered and whether a source the loader trusts went into the boot's
/// seed. Kept exactly: used, whatever this boot's seed. Missing or kept
/// otherwise: made and kept only from a trusted seed (a seed of timing
/// jitter alone would make a guessable secret that lasts). Unreadable: this
/// boot's alone, and the store left as it is (a passing fault must not
/// change the machine's keys).
pub fn secret_plan(kept: SecretKept, trusted: bool) -> SecretPlan {
    match kept {
        SecretKept::Exactly => SecretPlan::Use,
        SecretKept::Missing | SecretKept::Otherwise if trusted => SecretPlan::MakeAndKeep,
        SecretKept::Missing | SecretKept::Otherwise | SecretKept::Unreadable => SecretPlan::ThisBoot,
    }
}

/// Whether the machine starts with a boot secret gathered from `sources`
/// (`RootInfo::entropy_sources`: the loader's trusted sources, the
/// processor's generator and the firmware's; 0 is timing jitter alone),
/// when the command line's `entropy=` says `setting`. Every program's seed
/// and every service's key descends from the boot secret, so without a
/// trusted source the machine is not started, unless its owner accepts
/// that (`entropy=accept`): `Err` with the line that says why, or `Ok`
/// with a warning line to say (or none).
pub fn entropy_verdict(sources: u64, setting: Option<&[u8]>) -> Result<Option<&'static str>, &'static str> {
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
