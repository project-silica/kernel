//! ACPI tables, read from untrusted memory.
//!
//! [`find_table`] walks from the RSDP through the XSDT to a table with a
//! given signature, reading physical memory through a function the caller
//! supplies (the kernel's map of memory, a root task's mapping of firmware
//! memory, a test's byte array). [`devices`] finds, in a DSDT or SSDT, the
//! devices with a given hardware ID whose `_CRS` is a fixed resource
//! template, and the memory range and interrupt it names: the subset of AML
//! that firmware uses for simple on-chip devices. Anything else (a `_CRS`
//! computed by a method, a `_HID` given as an EISA number) is not found here
//! and needs the AML interpreter (E03). Every length and offset is checked;
//! malformed input yields nothing, never a panic.

/// Reads `buf.len()` bytes of physical memory at the address given; false
/// when that memory cannot be read.
pub type Read<'a> = &'a mut dyn FnMut(u64, &mut [u8]) -> bool;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The physical address and length of the table with signature `sig`
/// (the first one, in XSDT order), found from the RSDP at `rsdp`.
pub fn find_table(read: Read, rsdp: u64, sig: &[u8; 4]) -> Option<(u64, u32)> {
    let mut r = [0u8; 36];
    if rsdp == 0 || !read(rsdp, &mut r) || &r[..8] != b"RSD PTR " || r[15] < 2 {
        return None;
    }
    let xsdt = u64_at(&r, 24)?;
    let mut h = [0u8; 36];
    if xsdt == 0 || !read(xsdt, &mut h) || &h[..4] != b"XSDT" {
        return None;
    }
    let entries_at = xsdt.checked_add(36)?;
    let len = u32_at(&h, 4)?;
    let entries = (len.checked_sub(36)? / 8).min(256);
    for i in 0..entries as u64 {
        let at = entries_at.checked_add(i.checked_mul(8)?)?;
        at.checked_add(8)?;
        let mut e = [0u8; 8];
        if !read(at, &mut e) {
            return None;
        }
        let t = u64::from_le_bytes(e);
        let mut th = [0u8; 8];
        if t != 0 && read(t, &mut th) && &th[..4] == sig {
            let tlen = u32_at(&th, 4)?;
            return (tlen >= 36).then_some((t, tlen));
        }
    }
    None
}

/// The FADT's DSDT: the physical address of the table that describes the
/// machine's devices.
pub fn dsdt(read: Read, rsdp: u64) -> Option<(u64, u32)> {
    let (fadt, len) = find_table(read, rsdp, b"FACP")?;
    let mut f = [0u8; 148];
    let n = (len as usize).min(f.len());
    if !read(fadt, &mut f[..n]) {
        return None;
    }
    // X_DSDT (64-bit, offset 140) when present, else DSDT (offset 40).
    let x = if n >= 148 { u64_at(&f, 140)? } else { 0 };
    let at = if x != 0 { x } else { u32_at(&f, 40)? as u64 };
    let mut h = [0u8; 8];
    if at == 0 || !read(at, &mut h) || &h[..4] != b"DSDT" {
        return None;
    }
    Some((at, u32_at(&h, 4)?))
}

/// A device's resources, from its `_CRS` template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Resources {
    /// The first memory range: base and length (0, 0 when none).
    pub mem: (u64, u64),
    /// The first interrupt (a global system interrupt number), if any.
    pub irq: Option<u32>,
}

/// Every device in the AML table `aml` (a whole DSDT or SSDT, header
/// included) whose `_HID` is the string `hid`, with the resources its
/// `_CRS` resource template names.
pub fn devices<'a>(aml: &'a [u8], hid: &'a [u8]) -> impl Iterator<Item = Resources> + 'a {
    // A `_HID` declared as a string: NameOp, the name, StringPrefix, the
    // characters, the terminating zero.
    let mut pat = [0u8; 32];
    let plen = 6 + hid.len() + 1;
    let ok = hid.len() <= 24 && !hid.is_empty();
    if ok {
        pat[..6].copy_from_slice(b"\x08_HID\x0D");
        pat[6..6 + hid.len()].copy_from_slice(hid);
    }
    let mut at = 36.min(aml.len());
    core::iter::from_fn(move || {
        if !ok {
            return None;
        }
        while at + plen <= aml.len() {
            let here = at;
            at += 1;
            if aml[here..here + plen] != pat[..plen] {
                continue;
            }
            // The `_CRS` of the same device follows within its scope: the
            // next `_CRS` before the next `_HID`.
            let rest = &aml[here + plen..];
            let next_hid = find(rest, b"\x08_HID").unwrap_or(rest.len());
            let Some(c) = find(&rest[..next_hid], b"\x08_CRS\x11") else { continue };
            if let Some(r) = crs(&rest[c + 6..next_hid]) {
                return Some(r);
            }
        }
        None
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// An AML package length at the start of `b`: (length, bytes it took).
fn pkg_len(b: &[u8]) -> Option<(usize, usize)> {
    let lead = *b.first()?;
    let extra = (lead >> 6) as usize;
    if extra == 0 {
        return Some(((lead & 0x3F) as usize, 1));
    }
    let mut n = (lead & 0x0F) as usize;
    for i in 0..extra {
        n |= (*b.get(1 + i)? as usize) << (4 + 8 * i);
    }
    Some((n, 1 + extra))
}

/// A Buffer (after its BufferOp) holding a resource template.
fn crs(b: &[u8]) -> Option<Resources> {
    let (len, used) = pkg_len(b)?;
    let body = b.get(used..len)?;
    // The buffer size, as a constant (BytePrefix, WordPrefix or DWordPrefix).
    let skip = match *body.first()? {
        0x0A => 2,
        0x0B => 3,
        0x0C => 5,
        _ => return None,
    };
    let mut d = body.get(skip..)?;
    let mut r = Resources::default();
    while let Some(&tag) = d.first() {
        let (kind, n, head) = if tag & 0x80 != 0 {
            (tag, u16::from_le_bytes(d.get(1..3)?.try_into().ok()?) as usize, 3)
        } else {
            (tag >> 3, (tag & 7) as usize, 1)
        };
        let v = d.get(head..head + n)?;
        match kind {
            // End tag.
            0x0F if tag & 0x80 == 0 => break,
            // Memory32Fixed: write flag, base, length.
            0x86 if n >= 9 && r.mem == (0, 0) => r.mem = (u32_at(v, 1)? as u64, u32_at(v, 5)? as u64),
            // QWordMemory: flags, granularity, min, max, translation, length.
            0x8A if n >= 43 && v[0] == 0 && r.mem == (0, 0) => r.mem = (u64_at(v, 11)?, u64_at(v, 35)?),
            // DWordMemory.
            0x87 if n >= 23 && v[0] == 0 && r.mem == (0, 0) => r.mem = (u32_at(v, 7)? as u64, u32_at(v, 19)? as u64),
            // Extended Interrupt: flags, count, the interrupts.
            0x89 if n >= 6 && v[1] >= 1 && r.irq.is_none() => r.irq = Some(u32_at(v, 2)?),
            _ => {}
        }
        d = &d[head + n..];
    }
    Some(r)
}

/// The sleep type values of the sleep state `name` (`b"_S5_"` for soft
/// off), from the package the AML table `aml` declares under that name:
/// `Name (_S5, Package () { a, b, ... })`, the first two elements being the
/// values for the PM1a and PM1b control registers. Only constant elements
/// (Zero, One, a byte, word or dword constant) are understood; `None` for
/// anything else, or when the name is not declared.
pub fn sleep_type(aml: &[u8], name: &[u8; 4]) -> Option<(u8, u8)> {
    let mut from = 36.min(aml.len());
    while let Some(at) = find(&aml[from..], name) {
        let here = from + at;
        from = here + 1;
        // NameOp before the name (possibly with a root prefix), PackageOp after it.
        let named = here >= 1 && (aml[here - 1] == 0x08 || (here >= 2 && aml[here - 1] == b'\\' && aml[here - 2] == 0x08));
        if !named || aml.get(here + 4) != Some(&0x12) {
            continue;
        }
        let rest = aml.get(here + 5..)?;
        let (_, used) = pkg_len(rest)?;
        let mut d = rest.get(used + 1..)?; // after the element count
        let mut values = [0u8; 2];
        for v in &mut values {
            let (value, n) = match *d.first()? {
                0x00 => (0, 1),
                0x01 => (1, 1),
                0xFF => (0xFF, 1),
                0x0A => (*d.get(1)? as u64, 2),
                0x0B => (u16::from_le_bytes(d.get(1..3)?.try_into().ok()?) as u64, 3),
                0x0C => (u32::from_le_bytes(d.get(1..5)?.try_into().ok()?) as u64, 5),
                _ => return None,
            };
            *v = value as u8;
            d = d.get(n..)?;
        }
        return Some((values[0], values[1]));
    }
    None
}

/// What the FADT says about turning the machine off and resetting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Power {
    /// I/O ports of the PM1a and PM1b control registers (0: none).
    pub pm1_control: [u16; 2],
    /// The port to write `acpi_enable` to, to put the machine in ACPI mode
    /// (0: it is in ACPI mode already, or cannot leave it).
    pub smi_command: u16,
    /// See `smi_command`.
    pub acpi_enable: u8,
    /// The reset register, when the firmware offers one in I/O space: its
    /// port and the value to write.
    pub reset: Option<(u16, u8)>,
    /// I/O ports of the PM1a and PM1b event blocks (0: none), and the
    /// length of each: a status register, then an enable register, each
    /// half of it. The fixed power button is bit 8 of both.
    pub pm1_event: [u16; 2],
    /// See `pm1_event`.
    pub pm1_event_len: u8,
    /// The general-purpose event block 0 (port, length: status registers,
    /// then as many enable registers).
    pub gpe0: (u16, u8),
    /// The interrupt the ACPI events arrive on (a global system interrupt).
    pub sci: u16,
}

/// The power registers of a FADT (the whole table).
pub fn power(fadt: &[u8]) -> Option<Power> {
    let u32_at = |at: usize| u32_at(fadt, at);
    let port = |at: usize| u32_at(at).filter(|p| *p != 0 && *p < 0x1_0000).map(|p| p as u16);
    if fadt.len() < 116 || &fadt[..4] != b"FACP" {
        return None;
    }
    let mut p = Power {
        pm1_control: [port(64).unwrap_or(0), port(68).unwrap_or(0)],
        smi_command: port(48).unwrap_or(0),
        acpi_enable: *fadt.get(52)?,
        reset: None,
        pm1_event: [port(56).unwrap_or(0), port(60).unwrap_or(0)],
        pm1_event_len: *fadt.get(88)?,
        gpe0: (port(80).unwrap_or(0), *fadt.get(92)?),
        sci: u16::from_le_bytes(fadt.get(46..48)?.try_into().ok()?),
    };
    // ACPI 2.0 and later: the extended address of PM1a's control block, a
    // generic address in I/O space, when the 32-bit one is not given.
    if p.pm1_control[0] == 0 && fadt.len() >= 184 && fadt[172] == 1 {
        let a = u64_at(fadt, 176)?;
        if a != 0 && a < 0x1_0000 {
            p.pm1_control[0] = a as u16;
        }
    }
    // The reset register: flag RESET_REG_SUP, a generic address in I/O space.
    let flags = u32_at(112)?;
    if flags & 1 << 10 != 0 && fadt.len() >= 129 && fadt[116] == 1 {
        let a = u64_at(fadt, 120)?;
        if a != 0 && a < 0x1_0000 {
            p.reset = Some((a as u16, fadt[128]));
        }
    }
    Some(p)
}

/// The I/O port of the ACPI power-management timer from the FADT: `PM_TMR_BLK`
/// (offset 76), falling back to `X_PM_TMR_BLK` (offset 208, Generic Address
/// Structure in System I/O space) when the 32-bit field is zero.
pub fn pm_timer_port(fadt: &[u8]) -> Option<u16> {
    if fadt.len() < 80 || &fadt[..4] != b"FACP" {
        return None;
    }
    let legacy = u32_at(fadt, 76)?;
    if legacy != 0 && legacy < 0xFFFC {
        return Some(legacy as u16);
    }
    if fadt.len() >= 220 && fadt[208] == 1 {
        let x = u64_at(fadt, 212)?;
        if x != 0 && x < 0xFFFC {
            return Some(x as u16);
        }
    }
    None
}

/// The ITS DeviceID of the PCI function with requester ID `rid` in segment
/// `segment`, as the firmware's I/O Remapping Table (`iort`, the whole
/// table) maps it: through the root complex node of that segment and, where
/// one is between, an SMMU node, to an ITS group. `None` when the table maps
/// that function to no ITS: the device cannot raise message interrupts, and
/// no other device's identity is assumed for it.
pub fn iort_its_device(iort: &[u8], segment: u32, rid: u32) -> Option<u32> {
    let count = u32_at(iort, 36)? as usize;
    let first = u32_at(iort, 40)? as usize;
    // The node at `at`: (type, its ID mappings' offset and count).
    let node = |at: usize| -> Option<(u8, usize, usize)> {
        let len = u16::from_le_bytes(iort.get(at + 1..at + 3)?.try_into().ok()?) as usize;
        if len < 16 || at.checked_add(len)? > iort.len() {
            return None;
        }
        Some((iort[at], u32_at(iort, at + 12)? as usize, u32_at(iort, at + 8)? as usize))
    };
    // The root complex node of the segment (type 2, segment at 28).
    let mut at = first;
    let mut rc = None;
    for _ in 0..count.min(1024) {
        let (ty, _, _) = node(at)?;
        if ty == 2 && u32_at(iort, at + 28) == Some(segment) {
            rc = Some(at);
            break;
        }
        at = at.checked_add(u16::from_le_bytes(iort.get(at + 1..at + 3)?.try_into().ok()?) as usize)?;
    }
    let (mut at, mut id) = (rc?, rid);
    // An ID mapping: input base, number of IDs (less one), output base,
    // output node, flags (bit 0: a single mapping, for the node itself).
    for _ in 0..4 {
        let (_, maps, n) = node(at)?;
        let mut next = None;
        for i in 0..n.min(4096) {
            let m = at.checked_add(maps)?.checked_add(i * 20)?;
            let (base, ids, out, to, flags) =
                (u32_at(iort, m)?, u32_at(iort, m + 4)?, u32_at(iort, m + 8)?, u32_at(iort, m + 12)? as usize, u32_at(iort, m + 16)?);
            if flags & 1 == 0 && id >= base && id - base <= ids {
                next = Some((to, out.checked_add(id - base)?));
                break;
            }
        }
        let (to, out) = next?;
        match node(to)?.0 {
            0 => return Some(out),         // an ITS group
            3 | 4 => (at, id) = (to, out), // an SMMU: on through its mappings
            _ => return None,
        }
    }
    None
}

/// The buses of PCI segment `segment` the MCFG table `mcfg` gives
/// configuration space for: one past its highest bus number (how many
/// root-table entries can have devices), or `None` when it names none.
/// Entries are 16 bytes from offset 44: base, segment, start and end bus.
pub fn mcfg_buses(mcfg: &[u8], segment: u16) -> Option<u64> {
    let entries = mcfg.get(44..)?;
    entries
        .as_chunks::<16>()
        .0
        .iter()
        .filter(|e| u16::from_le_bytes([e[8], e[9]]) == segment && e[10] <= e[11])
        .map(|e| e[11] as u64 + 1)
        .max()
}

/// Where segment `segment`'s configuration space is (MCFG, PCI Firmware
/// Specification 3.2 section 4.1.2): each of its entries' base address and
/// first and last bus. The base is bus 0's address whatever bus the entry
/// starts at: bus `b` of the entry is at `base + (b << 20)`.
pub fn mcfg_windows(mcfg: &[u8], segment: u16) -> impl Iterator<Item = (u64, u8, u8)> + '_ {
    mcfg.get(44..)
        .unwrap_or(&[])
        .as_chunks::<16>()
        .0
        .iter()
        .filter(move |e| u16::from_le_bytes([e[8], e[9]]) == segment && e[10] <= e[11])
        .map(|e| {
            let base = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
            (base, e[10], e[11])
        })
}

/// Register window size in bytes encoded by a DMAR DRHD `Size` field
/// (Intel VT-d Architecture Specification §8.3, byte 5): `4096 << (size & 0xF)`.
/// Older DMAR revisions leave byte 5 zero, yielding 4 KiB.
pub const fn dmar_drhd_size(size_byte: u8) -> u64 {
    4096u64 << (size_byte & 0xF)
}

/// Maximum number of `(device, function)` path elements parsed from a single
/// DMAR Device Scope structure (§8.3.1).
pub const DMAR_SCOPE_MAX_PATH: usize = 8;

/// One parsed DMAR Device Scope entry (Intel VT-d Architecture Specification §8.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarDeviceScope {
    /// Device Scope type (1: PCI Endpoint, 2: PCI Sub-hierarchy, 3: I/O APIC, ...).
    pub kind: u8,
    /// Enumeration ID (e.g., I/O APIC ID for type 3).
    pub enum_id: u8,
    /// Starting PCI bus number.
    pub start_bus: u8,
    /// Path of `(device, function)` pairs from `start_bus`.
    pub path: [(u8, u8); DMAR_SCOPE_MAX_PATH],
    /// Number of valid `(device, function)` pairs in `path`.
    pub path_len: u8,
}

/// Why a DMAR Device Scope entry (§8.3.1) could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarScopeError {
    /// Header or body is truncated (`bytes` ends mid-entry or `len < 6`).
    Truncated,
    /// Path byte length (`len - 6`) is odd (not a whole number of `(dev, func)` pairs).
    OddPathLength,
    /// Scope contains zero `(dev, func)` path elements (`len == 6`).
    EmptyPath,
    /// Scope path exceeds [`DMAR_SCOPE_MAX_PATH`] elements.
    PathTooLong,
    /// A path element has `device >= 32` or `function >= 8`.
    InvalidPciAddress,
}

/// Parse DMAR Device Scope structures from `bytes` (e.g., DRHD bytes from
/// offset 16 or RMRR bytes from offset 24). Every truncated, odd-length,
/// empty-path, oversize (`>` [`DMAR_SCOPE_MAX_PATH`] hops), or out-of-range
/// `(dev >= 32 || func >= 8)` entry yields `Err(DmarScopeError)` rather than
/// being silently skipped, so callers can fail closed. Truncated entries end
/// iteration after yielding `Err(DmarScopeError::Truncated)`; never panics.
pub fn dmar_device_scopes(bytes: &[u8]) -> impl Iterator<Item = Result<DmarDeviceScope, DmarScopeError>> + '_ {
    let mut at = 0usize;
    core::iter::from_fn(move || {
        if at >= bytes.len() {
            return None;
        }
        if at + 2 > bytes.len() {
            at = bytes.len();
            return Some(Err(DmarScopeError::Truncated));
        }
        let kind = bytes[at];
        let len = bytes[at + 1] as usize;
        if len < 6 || at.checked_add(len).is_none_or(|e| e > bytes.len()) {
            at = bytes.len();
            return Some(Err(DmarScopeError::Truncated));
        }
        let e = &bytes[at..at + len];
        at += len;
        let path_bytes = len - 6;
        if path_bytes & 1 != 0 {
            return Some(Err(DmarScopeError::OddPathLength));
        }
        let elems = path_bytes / 2;
        if elems == 0 {
            return Some(Err(DmarScopeError::EmptyPath));
        }
        if elems > DMAR_SCOPE_MAX_PATH {
            return Some(Err(DmarScopeError::PathTooLong));
        }
        let mut path = [(0u8, 0u8); DMAR_SCOPE_MAX_PATH];
        for (i, slot) in path[..elems].iter_mut().enumerate() {
            let (d, f) = (e[6 + 2 * i], e[7 + 2 * i]);
            if d >= 32 || f >= 8 {
                return Some(Err(DmarScopeError::InvalidPciAddress));
            }
            *slot = (d, f);
        }
        Some(Ok(DmarDeviceScope { kind, enum_id: e[4], start_bus: e[5], path, path_len: elems as u8 }))
    })
}

/// One ACPI DMAR Reserved Memory Region Reporting (RMRR, type 1) entry:
/// physical addresses `[base, limit]` (inclusive) that firmware-managed
/// devices (USB, integrated GPU, BMC) may DMA into during and after handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarRmrr {
    /// PCI segment group number.
    pub segment: u16,
    /// Lowest physical byte address of the reserved region.
    pub base: u64,
    /// Highest physical byte address of the reserved region (inclusive).
    pub limit: u64,
}

fn dmar_rmrr_entries(dmar: &[u8]) -> impl Iterator<Item = (DmarRmrr, &[u8])> + '_ {
    let mut o = 48usize;
    core::iter::from_fn(move || {
        while o + 4 <= dmar.len() {
            let ty = u16::from_le_bytes([dmar[o], dmar[o + 1]]);
            let len = u16::from_le_bytes([dmar[o + 2], dmar[o + 3]]) as usize;
            if len < 4 || o.checked_add(len).is_none_or(|e| e > dmar.len()) {
                o = dmar.len();
                return None;
            }
            let e = &dmar[o..o + len];
            o += len;
            if ty == 1 && e.len() >= 24 {
                let seg = u16::from_le_bytes([e[6], e[7]]);
                let base = u64::from_le_bytes([e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]]);
                let limit = u64::from_le_bytes([e[16], e[17], e[18], e[19], e[20], e[21], e[22], e[23]]);
                if base <= limit {
                    return Some((DmarRmrr { segment: seg, base, limit }, &e[24..]));
                }
            }
        }
        None
    })
}

/// Every valid DMAR RMRR (type 1) entry for PCI `segment` in `dmar` together
/// with its raw Device Scope sub-table (bytes from offset 24), parseable via
/// [`dmar_device_scopes`]. Truncated entries and inverted ranges
/// (`limit < base`) are ignored without panicking.
pub fn dmar_rmrr_with_scopes(dmar: &[u8], segment: u16) -> impl Iterator<Item = (DmarRmrr, &[u8])> + '_ {
    dmar_rmrr_entries(dmar).filter(move |(r, _)| r.segment == segment)
}

/// Every valid DMAR RMRR (type 1) entry for PCI `segment` in `dmar`
/// (Intel VT-d Architecture Specification §8.4). Truncated entries and
/// inverted ranges (`limit < base`) are ignored without panicking.
pub fn dmar_rmrr(dmar: &[u8], segment: u16) -> impl Iterator<Item = DmarRmrr> + '_ {
    dmar_rmrr_with_scopes(dmar, segment).map(|(r, _)| r)
}

/// Every valid DMAR RMRR (type 1) entry across all PCI segments in `dmar`
/// (Intel VT-d Architecture Specification §8.4). Truncated entries and
/// inverted ranges (`limit < base`) are ignored without panicking.
pub fn dmar_rmrr_all(dmar: &[u8]) -> impl Iterator<Item = DmarRmrr> + '_ {
    dmar_rmrr_entries(dmar).map(|(r, _)| r)
}

/// One enabled CPU affinity entry from an ACPI SRAT table (types 0, 2, 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SratCpu {
    /// Local APIC ID (type 0), x2APIC ID (type 2), or GICC ACPI Processor UID (type 3).
    pub id: u32,
    /// Proximity (NUMA) domain identifier.
    pub domain: u32,
    /// True for ARM64 GICC affinity (type 3); false for amd64 LAPIC/x2APIC.
    pub is_gicc: bool,
}

/// One enabled memory affinity range from an ACPI SRAT table (type 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SratMem {
    pub base: u64,
    pub len: u64,
    pub domain: u32,
}

/// Every enabled processor affinity entry in an ACPI SRAT table (`b"SRAT"`).
/// Malformed or truncated subtables end iteration cleanly without panicking.
pub fn srat_cpus(srat: &[u8]) -> impl Iterator<Item = SratCpu> + '_ {
    let mut o = if srat.len() >= 48 && &srat[..4] == b"SRAT" { 48usize } else { srat.len() };
    core::iter::from_fn(move || {
        while o + 2 <= srat.len() {
            let ty = srat[o];
            let len = srat[o + 1] as usize;
            if len < 2 || o.checked_add(len).is_none_or(|e| e > srat.len()) {
                o = srat.len();
                return None;
            }
            let e = &srat[o..o + len];
            o += len;
            match ty {
                // Processor Local APIC/SAPIC Affinity (len >= 16).
                0 if e.len() >= 16 => {
                    let flags = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                    if flags & 1 != 0 {
                        let domain = (e[2] as u32) | ((e[9] as u32) << 8) | ((e[10] as u32) << 16) | ((e[11] as u32) << 24);
                        return Some(SratCpu { id: e[3] as u32, domain, is_gicc: false });
                    }
                }
                // Processor Local x2APIC Affinity (len >= 24).
                2 if e.len() >= 24 => {
                    let flags = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
                    if flags & 1 != 0 {
                        let domain = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                        let id = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                        return Some(SratCpu { id, domain, is_gicc: false });
                    }
                }
                // GICC Affinity (ARM64, len >= 18).
                3 if e.len() >= 18 => {
                    let flags = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
                    if flags & 1 != 0 {
                        let domain = u32::from_le_bytes([e[2], e[3], e[4], e[5]]);
                        let id = u32::from_le_bytes([e[6], e[7], e[8], e[9]]);
                        return Some(SratCpu { id, domain, is_gicc: true });
                    }
                }
                _ => {}
            }
        }
        None
    })
}

/// Every enabled memory affinity range in an ACPI SRAT table (`b"SRAT"`).
pub fn srat_mem(srat: &[u8]) -> impl Iterator<Item = SratMem> + '_ {
    let mut o = if srat.len() >= 48 && &srat[..4] == b"SRAT" { 48usize } else { srat.len() };
    core::iter::from_fn(move || {
        while o + 2 <= srat.len() {
            let ty = srat[o];
            let len = srat[o + 1] as usize;
            if len < 2 || o.checked_add(len).is_none_or(|e| e > srat.len()) {
                o = srat.len();
                return None;
            }
            let e = &srat[o..o + len];
            o += len;
            if ty == 1 && e.len() >= 40 {
                let flags = u32::from_le_bytes([e[28], e[29], e[30], e[31]]);
                if flags & 1 != 0 {
                    let domain = u32::from_le_bytes([e[2], e[3], e[4], e[5]]);
                    let base = u64::from_le_bytes([e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]]);
                    let length = u64::from_le_bytes([e[16], e[17], e[18], e[19], e[20], e[21], e[22], e[23]]);
                    if length != 0 && base.checked_add(length).is_some() {
                        return Some(SratMem { base, len: length, domain });
                    }
                }
            }
        }
        None
    })
}

/// One AMD-Vi IOMMU unit, as an IVHD block of an ACPI IVRS table describes it
/// (types `0x10`, `0x11` and `0x40`: AMD I/O Virtualization Technology
/// specification, 48882, section 5.2.2.1). Firmware may describe one unit in
/// blocks of several types; they have the same `base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivhd {
    /// `0x10`, or a later type, which a unit has only if it has an extended
    /// feature register.
    pub kind: u8,
    /// How firmware recommends the unit be set: bit 0 HtTunEn, 1 PassPW,
    /// 2 ResPassPW, 3 Isoc, 5 Coherent.
    pub flags: u8,
    /// The PCI segment whose devices it translates for.
    pub segment: u16,
    /// Its own PCI function, and where its capability is in that function's
    /// configuration space.
    pub device: u16,
    pub capability: u16,
    /// Physical address of its registers.
    pub base: u64,
}

/// What a device entry of an IVHD block says ([`ivhd_devices`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvhdDevice {
    /// The unit translates for devices `first..=last`, each under its own
    /// identity. `settings` is what they need let through (Table 103).
    Own { first: u16, last: u16, settings: u8 },
    /// It translates for devices `first..=last`, whose requests all arrive
    /// under the identity `source` (a bridge's).
    Alias { first: u16, last: u16, source: u16 },
    /// The I/O APIC with identifier `id` (as in the MADT) sends its
    /// interrupts under the identity `source`.
    IoApic { id: u8, source: u16 },
}

/// One IVMD block of an ACPI IVRS table: memory firmware or its devices use,
/// which devices `first..=last` must go on reaching at the same addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivmd {
    /// `None`: every segment (the block is for all devices).
    pub segment: Option<u16>,
    pub first: u16,
    pub last: u16,
    pub read: bool,
    pub write: bool,
    pub start: u64,
    pub len: u64,
}

/// The blocks of an IVRS table: each its type and its bytes. A block that is
/// malformed, or runs past the table, ends them.
fn ivrs_blocks(ivrs: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    let mut rest = if ivrs.starts_with(b"IVRS") { ivrs.get(48..).unwrap_or(&[]) } else { &[] };
    core::iter::from_fn(move || {
        let len = u16_at(rest, 2)? as usize;
        let block = rest.get(..len).filter(|b| b.len() >= 4)?;
        rest = &rest[len..];
        Some(block)
    })
}

/// Every IOMMU an ACPI IVRS table describes, each with the bytes of its
/// device entries.
pub fn ivrs_ivhds(ivrs: &[u8]) -> impl Iterator<Item = (Ivhd, &[u8])> + '_ {
    ivrs_blocks(ivrs).filter_map(|b| {
        let header = match b[0] {
            0x10 => 24,
            0x11 | 0x40 => 40,
            _ => return None,
        };
        let entries = b.get(header..)?;
        let base = u64_at(b, 8)?;
        let unit = Ivhd { kind: b[0], flags: b[1], segment: u16_at(b, 16)?, device: u16_at(b, 4)?, capability: u16_at(b, 6)?, base };
        (base != 0 && base.is_multiple_of(4096)).then_some((unit, entries))
    })
}

/// The device entries of an IVHD block, in the table's order (a later one is
/// about the devices it names again). An entry cut short, or an end of range
/// without its start, ends them.
pub fn ivhd_devices(entries: &[u8]) -> impl Iterator<Item = IvhdDevice> + '_ {
    let mut rest = entries;
    // The start of a range whose end has not been read yet: its first device,
    // its settings, and whose identity its devices use.
    let mut range: Option<(u16, u8, Option<u16>)> = None;
    core::iter::from_fn(move || {
        loop {
            let kind = *rest.first()?;
            let len = match kind {
                0x00..=0x3F => 4,
                0x40..=0x7F => 8,
                // An ACPI device by name: 22 bytes and its unique identifier.
                0xF0 => 22 + *rest.get(21)? as usize,
                _ => return None,
            };
            let e = rest.get(..len)?;
            rest = &rest[len..];
            let (device, settings) = (u16_at(e, 1)?, e[3]);
            match kind {
                0x01 => return Some(IvhdDevice::Own { first: 0, last: u16::MAX, settings }),
                0x02 | 0x46 | 0xF0 => return Some(IvhdDevice::Own { first: device, last: device, settings }),
                0x03 | 0x47 => range = Some((device, settings, None)),
                0x04 => {
                    let (first, settings, source) = range.take()?;
                    if first > device {
                        return None;
                    }
                    return Some(match source {
                        None => IvhdDevice::Own { first, last: device, settings },
                        Some(source) => IvhdDevice::Alias { first, last: device, source },
                    });
                }
                0x42 => return Some(IvhdDevice::Alias { first: device, last: device, source: u16_at(e, 5)? }),
                0x43 => range = Some((device, settings, Some(u16_at(e, 5)?))),
                0x48 if e[7] == 1 => return Some(IvhdDevice::IoApic { id: e[4], source: u16_at(e, 5)? }),
                _ => {}
            }
        }
    })
}

/// Every IVMD block of an ACPI IVRS table (types `0x20` to `0x22`) whose
/// devices may reach its memory. An exclusion range is memory they reach
/// untranslated, whatever the block's permissions say.
pub fn ivrs_ivmds(ivrs: &[u8]) -> impl Iterator<Item = Ivmd> + '_ {
    ivrs_blocks(ivrs).filter(|b| b.len() >= 32).filter_map(|b| {
        let (flags, device) = (b[1], u16_at(b, 4)?);
        let (segment, first, last) = match b[0] {
            0x20 => (None, 0, u16::MAX),
            0x21 => (Some(u16_at(b, 8)?), device, device),
            0x22 => (Some(u16_at(b, 8)?), device, u16_at(b, 6)?),
            _ => return None,
        };
        let excluded = flags & 8 != 0;
        let (start, len) = (u64_at(b, 16)?, u64_at(b, 24)?);
        let m = Ivmd { segment, first, last, read: excluded || flags & 2 != 0, write: excluded || flags & 4 != 0, start, len };
        ((m.read || m.write) && first <= last && len != 0 && start.checked_add(len).is_some()).then_some(m)
    })
}

/// An SMMUv3 of an ACPI `IORT` table (a node of type 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IortSmmuv3 {
    /// Physical address of its registers.
    pub base: u64,
    /// It reads tables through the processors' caches whatever its own
    /// registers say.
    pub coherent: bool,
    /// The interrupts it raises for events and for its own errors (0: none).
    pub event_gsiv: u32,
    pub error_gsiv: u32,
}

/// The nodes of an ACPI `IORT` table: where each starts, and its bytes.
fn iort_nodes(iort: &[u8]) -> impl Iterator<Item = (usize, &[u8])> + '_ {
    let known = iort.len() >= 48 && iort.starts_with(b"IORT");
    let mut left = if known { u32_at(iort, 36).unwrap_or(0).min(1024) } else { 0 };
    let mut at = u32_at(iort, 40).unwrap_or(0) as usize;
    core::iter::from_fn(move || {
        left = left.checked_sub(1)?;
        let (here, len) = (at, u16_at(iort, at.checked_add(1)?)? as usize);
        at = here.checked_add(len)?;
        (len >= 16).then_some((here, iort.get(here..at)?))
    })
}

/// The SMMUv3 a node is.
fn iort_smmuv3(node: &[u8]) -> Option<IortSmmuv3> {
    if node[0] != 4 || node.len() < 60 {
        return None;
    }
    let smmu = IortSmmuv3 {
        base: u64_at(node, 16)?,
        coherent: u32_at(node, 24)? & 1 != 0,
        event_gsiv: u32_at(node, 44)?,
        error_gsiv: u32_at(node, 52)?,
    };
    (smmu.base != 0 && smmu.base.is_multiple_of(4096)).then_some(smmu)
}

/// Every SMMUv3 an ACPI `IORT` table describes.
pub fn iort_smmuv3_nodes(iort: &[u8]) -> impl Iterator<Item = IortSmmuv3> + '_ {
    iort_nodes(iort).filter_map(|(_, node)| iort_smmuv3(node))
}

/// PCI functions that are behind an SMMUv3: those of `segment` from requester
/// ID `first` to `last`, the first of which is stream `stream` of the unit at
/// `base`, the next the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IortStreams {
    pub segment: u16,
    pub first: u16,
    pub last: u16,
    pub base: u64,
    pub stream: u32,
}

/// Every mapping of PCI functions to an SMMUv3's streams in an ACPI `IORT`
/// table (those of its root complex nodes, type 2).
pub fn iort_streams(iort: &[u8]) -> impl Iterator<Item = IortStreams> + '_ {
    iort_nodes(iort).filter(|(_, node)| node[0] == 2 && node.len() >= 32).flat_map(move |(at, node)| {
        let (n, maps) = (u32_at(node, 8).unwrap_or(0).min(4096) as usize, u32_at(node, 12).unwrap_or(0) as usize);
        let segment = u32_at(node, 28).and_then(|s| u16::try_from(s).ok());
        (0..n).filter_map(move |i| {
            // Input base, how many follow it, output base, the node, flags
            // (bit 0: one identity, for the node itself).
            let m = at.checked_add(maps)?.checked_add(i * 20)?;
            let field = |f: usize| u32_at(iort, m + f * 4);
            let (first, more, stream) = (u16::try_from(field(0)?).ok()?, field(1)?, field(2)?);
            if field(4)? & 1 != 0 {
                return None;
            }
            let more = more.min((u16::MAX - first) as u32);
            stream.checked_add(more)?;
            let to = field(3)? as usize;
            let len = u16_at(iort, to.checked_add(1)?)? as usize;
            let smmu = iort_smmuv3(iort.get(to..to.checked_add(len)?).filter(|_| len >= 16)?)?;
            Some(IortStreams { segment: segment?, first, last: first + more as u16, base: smmu.base, stream })
        })
    })
}

/// The SMMUv3 (its registers' address) that the PCI function `rid` of
/// `segment` is behind, and its stream there.
pub fn iort_stream_of(iort: &[u8], segment: u16, rid: u16) -> Option<(u64, u32)> {
    let m = iort_streams(iort).find(|m| m.segment == segment && (m.first..=m.last).contains(&rid))?;
    Some((m.base, m.stream + (rid - m.first) as u32))
}

/// The PCI function, segment and requester ID, that is stream `stream` of the
/// SMMUv3 at `base`; `None` when none is, or more than one.
pub fn iort_device_of(iort: &[u8], base: u64, stream: u32) -> Option<(u16, u16)> {
    let mut who = iort_streams(iort).filter(|m| m.base == base).filter_map(|m| {
        let i = stream.checked_sub(m.stream).filter(|i| *i <= (m.last - m.first) as u32)?;
        Some((m.segment, m.first + i as u16))
    });
    let one = who.next()?;
    who.all(|other| other == one).then_some(one)
}

#[cfg(test)]
mod iommu_acpi_tests {
    use super::*;

    fn ivrs(blocks: &[&[u8]]) -> std::vec::Vec<u8> {
        let mut t = std::vec![0u8; 48];
        t[..4].copy_from_slice(b"IVRS");
        blocks.iter().for_each(|b| t.extend_from_slice(b));
        t
    }

    fn ivhd(kind: u8, base: u64, entries: &[u8]) -> std::vec::Vec<u8> {
        let header = if kind == 0x10 { 24 } else { 40 };
        let mut b = std::vec![0u8; header];
        (b[0], b[1]) = (kind, 0x25);
        b[2..4].copy_from_slice(&((header + entries.len()) as u16).to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[6..8].copy_from_slice(&0x40u16.to_le_bytes());
        b[8..16].copy_from_slice(&base.to_le_bytes());
        b[16..18].copy_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(entries);
        b
    }

    #[test]
    fn an_ivrs_names_its_units_and_the_devices_behind_them() {
        let entries = [
            &[3, 0x00, 0x00, 0x10][..],               // 00:00.0 on, which send system management messages,
            &[4, 0xFF, 0x00, 0],                      // to 00:1f.7
            &[0, 0, 0, 0],                            // padding
            &[0x42, 0x08, 0x01, 0, 0, 0x00, 0x01, 0], // 01:01.0, which uses 01:00.0's identity
            &[0x43, 0x10, 0x01, 0, 0, 0x00, 0x01, 0], // and 01:02.0
            &[4, 0x1F, 0x01, 0],                      // to 01:03.7
            &[0x48, 0, 0, 0xD7, 0x21, 0xA0, 0x00, 1], // I/O APIC 0x21 is 00:14.0
            &[0x48, 0, 0, 0, 0, 0xA0, 0x00, 2],       // (an HPET)
            &[0xF0, 0xA5, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, b'A', b'B', b'C'],
            &[2, 0x00, 0x02, 0], // 02:00.0
        ]
        .concat();
        let t = ivrs(&[&ivhd(0x10, 0xFEB8_0000, &[1, 0, 0, 0]), &ivhd(0x40, 0xFEB8_0000, &entries), &ivhd(0x11, 0xFEB8_0001, &[])]);
        let units: std::vec::Vec<_> = ivrs_ivhds(&t).collect();
        let unit = Ivhd { kind: 0x10, flags: 0x25, segment: 1, device: 2, capability: 0x40, base: 0xFEB8_0000 };
        assert_eq!(units[0].0, unit);
        assert_eq!(units[1].0, Ivhd { kind: 0x40, ..unit });
        assert_eq!(units.len(), 2, "registers not at a page are no unit's");
        let all: std::vec::Vec<_> = ivhd_devices(units[0].1).collect();
        assert_eq!(all, [IvhdDevice::Own { first: 0, last: 0xFFFF, settings: 0 }]);
        let named: std::vec::Vec<_> = ivhd_devices(units[1].1).collect();
        assert_eq!(
            named,
            [
                IvhdDevice::Own { first: 0, last: 0xFF, settings: 0x10 },
                IvhdDevice::Alias { first: 0x108, last: 0x108, source: 0x100 },
                IvhdDevice::Alias { first: 0x110, last: 0x11F, source: 0x100 },
                IvhdDevice::IoApic { id: 0x21, source: 0xA0 },
                IvhdDevice::Own { first: 0xA5, last: 0xA5, settings: 0 },
                IvhdDevice::Own { first: 0x200, last: 0x200, settings: 0 },
            ]
        );
        // Cut anywhere, it says no more than it did whole.
        for cut in 0..entries.len() {
            assert!(ivhd_devices(&entries[..cut]).zip(&named).all(|(a, b)| a == *b), "{cut}");
        }
        for cut in 0..t.len() {
            assert!(ivrs_ivhds(&t[..cut]).zip(&units).all(|(a, b)| a == *b), "{cut}");
        }
        // An end without a start, and a range that ends before it starts.
        assert_eq!(ivhd_devices(&[4, 0, 0, 0, 1, 0, 0, 0]).next(), None);
        assert_eq!(ivhd_devices(&[3, 8, 0, 0, 4, 0, 0, 0]).next(), None);
    }

    #[test]
    fn an_ivrs_names_the_memory_devices_must_keep_reaching() {
        let block = |kind: u8, flags: u8, first: u16, last: u16, start: u64, len: u64| {
            let mut b = std::vec![0u8; 32];
            (b[0], b[1], b[2]) = (kind, flags, 32);
            b[4..6].copy_from_slice(&first.to_le_bytes());
            b[6..8].copy_from_slice(&last.to_le_bytes());
            b[8] = 1;
            b[16..24].copy_from_slice(&start.to_le_bytes());
            b[24..32].copy_from_slice(&len.to_le_bytes());
            b
        };
        let t = ivrs(&[
            &block(0x21, 0b0011, 0x108, 7, 0x2000_0000, 0x1000),
            &block(0x22, 0b1000, 0x10, 0x1F, 0x3000_0000, 0x2000),
            &block(0x20, 0b0111, 9, 9, 0x4000_0000, 0x3000),
            &block(0x20, 0b0001, 0, 0, 0x5000_0000, 0x1000), // nobody may reach it
            &block(0x21, 0b0111, 0, 0, u64::MAX, 2),
            &block(0x22, 0b0111, 2, 1, 0x1000, 0x1000),
        ]);
        let all: std::vec::Vec<_> = ivrs_ivmds(&t).collect();
        let one = Ivmd { segment: Some(1), first: 0x108, last: 0x108, read: true, write: false, start: 0x2000_0000, len: 0x1000 };
        assert_eq!(
            all,
            [
                one,
                Ivmd { first: 0x10, last: 0x1F, write: true, start: 0x3000_0000, len: 0x2000, ..one },
                Ivmd { segment: None, first: 0, last: 0xFFFF, write: true, start: 0x4000_0000, len: 0x3000, ..one },
            ]
        );
    }

    #[test]
    fn parses_iort_smmuv3_nodes_and_stream_mapping() {
        // IORT header (48) + SMMUv3 node (64, at 48) + Root Complex node (36 + 20 = 56, at 112)
        let mut iort = [0u8; 48 + 64 + 56];
        iort[..4].copy_from_slice(b"IORT");
        let ilen = iort.len() as u32;
        iort[4..8].copy_from_slice(&ilen.to_le_bytes());
        iort[36..40].copy_from_slice(&2u32.to_le_bytes()); // node count
        iort[40..44].copy_from_slice(&48u32.to_le_bytes()); // node offset

        // SMMUv3 node at 48
        let smmu = 48usize;
        iort[smmu] = 4;
        iort[smmu + 1..smmu + 3].copy_from_slice(&64u16.to_le_bytes());
        iort[smmu + 16..smmu + 24].copy_from_slice(&0x0905_0000u64.to_le_bytes());
        iort[smmu + 24..smmu + 28].copy_from_slice(&1u32.to_le_bytes()); // COHACC
        iort[smmu + 44..smmu + 48].copy_from_slice(&106u32.to_le_bytes()); // event GSIV
        iort[smmu + 52..smmu + 56].copy_from_slice(&108u32.to_le_bytes()); // gerr GSIV

        // Root Complex node at 112 (len 56, 1 ID mapping at +36)
        let rc = 112usize;
        iort[rc] = 2;
        iort[rc + 1..rc + 3].copy_from_slice(&56u16.to_le_bytes());
        iort[rc + 8..rc + 12].copy_from_slice(&1u32.to_le_bytes()); // num mappings
        iort[rc + 12..rc + 16].copy_from_slice(&36u32.to_le_bytes()); // mapping offset
        iort[rc + 28..rc + 32].copy_from_slice(&0u32.to_le_bytes()); // segment 0
        // ID mapping at rc + 36: input 0..=0xFFFF -> output 0x1000.. -> SMMUv3 at 48
        let m = rc + 36;
        iort[m..m + 4].copy_from_slice(&0u32.to_le_bytes());
        iort[m + 4..m + 8].copy_from_slice(&0xFFFFu32.to_le_bytes());
        iort[m + 8..m + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        iort[m + 12..m + 16].copy_from_slice(&(smmu as u32).to_le_bytes());

        let unit = IortSmmuv3 { base: 0x0905_0000, coherent: true, event_gsiv: 106, error_gsiv: 108 };
        assert!(iort_smmuv3_nodes(&iort).eq([unit]));
        let streams = IortStreams { segment: 0, first: 0, last: 0xFFFF, base: unit.base, stream: 0x1000 };
        assert!(iort_streams(&iort).eq([streams]));
        assert_eq!(iort_stream_of(&iort, 0, 0x0018), Some((0x0905_0000, 0x1018)));
        assert_eq!(iort_stream_of(&iort, 1, 0x0018), None);
        assert_eq!(iort_device_of(&iort, unit.base, 0x1018), Some((0, 0x18)));
        assert_eq!(iort_device_of(&iort, unit.base, 0xFFF), None);
        assert_eq!(iort_device_of(&iort, unit.base, 0x1_1000), None);
        assert_eq!(iort_device_of(&iort, 0x0906_0000, 0x1018), None);

        // A second mapping to the same streams: whose they are is not known.
        let mut twice = iort.to_vec();
        let again = twice[m..m + 20].to_vec();
        twice.extend_from_slice(&again);
        twice[rc + 1..rc + 3].copy_from_slice(&76u16.to_le_bytes());
        twice[rc + 8..rc + 12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(iort_device_of(&twice, unit.base, 0x1018), Some((0, 0x18)), "the same function twice is one");
        twice[m + 20..m + 24].copy_from_slice(&0x100u32.to_le_bytes());
        assert_eq!(iort_device_of(&twice, unit.base, 0x1018), None);
        for cut in 0..iort.len() {
            assert!(iort_streams(&iort[..cut]).count() <= 1);
        }
    }
}

#[cfg(test)]
mod srat_tests {
    use super::*;

    #[test]
    fn parses_srat_lapic_x2apic_gicc_and_mem() {
        let mut srat = [0u8; 48 + 16 + 24 + 18 + 40 + 40];
        srat[..4].copy_from_slice(b"SRAT");
        let len = srat.len() as u32;
        srat[4..8].copy_from_slice(&len.to_le_bytes());
        // Type 0: LAPIC id=2, domain=1, enabled
        let mut o = 48;
        srat[o] = 0;
        srat[o + 1] = 16;
        srat[o + 2] = 1;
        srat[o + 3] = 2;
        srat[o + 4..o + 8].copy_from_slice(&1u32.to_le_bytes());
        o += 16;
        // Type 2: x2APIC id=260, domain=3, enabled
        srat[o] = 2;
        srat[o + 1] = 24;
        srat[o + 4..o + 8].copy_from_slice(&3u32.to_le_bytes());
        srat[o + 8..o + 12].copy_from_slice(&260u32.to_le_bytes());
        srat[o + 12..o + 16].copy_from_slice(&1u32.to_le_bytes());
        o += 24;
        // Type 3: GICC uid=7, domain=2, enabled
        srat[o] = 3;
        srat[o + 1] = 18;
        srat[o + 2..o + 6].copy_from_slice(&2u32.to_le_bytes());
        srat[o + 6..o + 10].copy_from_slice(&7u32.to_le_bytes());
        srat[o + 12..o + 16].copy_from_slice(&1u32.to_le_bytes());
        o += 18;
        // Type 1: Memory [0x1_0000_0000, +0x8000_0000) domain 1, enabled
        srat[o] = 1;
        srat[o + 1] = 40;
        srat[o + 2..o + 6].copy_from_slice(&1u32.to_le_bytes());
        srat[o + 8..o + 16].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        srat[o + 16..o + 24].copy_from_slice(&0x8000_0000u64.to_le_bytes());
        srat[o + 28..o + 32].copy_from_slice(&1u32.to_le_bytes());
        o += 40;
        // Type 1: Disabled memory entry (must be skipped)
        srat[o] = 1;
        srat[o + 1] = 40;
        srat[o + 16..o + 24].copy_from_slice(&0x1000u64.to_le_bytes());

        let mut cpus = srat_cpus(&srat);
        assert_eq!(cpus.next(), Some(SratCpu { id: 2, domain: 1, is_gicc: false }));
        assert_eq!(cpus.next(), Some(SratCpu { id: 260, domain: 3, is_gicc: false }));
        assert_eq!(cpus.next(), Some(SratCpu { id: 7, domain: 2, is_gicc: true }));
        assert_eq!(cpus.next(), None);

        let mut mems = srat_mem(&srat);
        assert_eq!(mems.next(), Some(SratMem { base: 0x1_0000_0000, len: 0x8000_0000, domain: 1 }));
        assert_eq!(mems.next(), None);
    }
}
