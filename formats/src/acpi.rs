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

pub fn dsdt(read: Read, rsdp: u64) -> Option<(u64, u32)> {
    let (fadt, len) = find_table(read, rsdp, b"FACP")?;
    let mut f = [0u8; 148];
    let n = (len as usize).min(f.len());
    if !read(fadt, &mut f[..n]) {
        return None;
    }
    let x = if n >= 148 { u64_at(&f, 140)? } else { 0 };
    let at = if x != 0 { x } else { u32_at(&f, 40)? as u64 };
    let mut h = [0u8; 8];
    if at == 0 || !read(at, &mut h) || &h[..4] != b"DSDT" {
        return None;
    }
    Some((at, u32_at(&h, 4)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Resources {
    pub mem: (u64, u64),
    pub irq: Option<u32>,
}

pub fn devices<'a>(aml: &'a [u8], hid: &'a [u8]) -> impl Iterator<Item = Resources> + 'a {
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

fn crs(b: &[u8]) -> Option<Resources> {
    let (len, used) = pkg_len(b)?;
    let body = b.get(used..len)?;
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
            0x0F if tag & 0x80 == 0 => break,
            0x86 if n >= 9 && r.mem == (0, 0) => r.mem = (u32_at(v, 1)? as u64, u32_at(v, 5)? as u64),
            0x8A if n >= 43 && v[0] == 0 && r.mem == (0, 0) => r.mem = (u64_at(v, 11)?, u64_at(v, 35)?),
            0x87 if n >= 23 && v[0] == 0 && r.mem == (0, 0) => r.mem = (u32_at(v, 7)? as u64, u32_at(v, 19)? as u64),
            0x89 if n >= 6 && v[1] >= 1 && r.irq.is_none() => r.irq = Some(u32_at(v, 2)?),
            _ => {}
        }
        d = &d[head + n..];
    }
    Some(r)
}

pub fn sleep_type(aml: &[u8], name: &[u8; 4]) -> Option<(u8, u8)> {
    let mut from = 36.min(aml.len());
    while let Some(at) = find(&aml[from..], name) {
        let here = from + at;
        from = here + 1;
        let named = here >= 1 && (aml[here - 1] == 0x08 || (here >= 2 && aml[here - 1] == b'\\' && aml[here - 2] == 0x08));
        if !named || aml.get(here + 4) != Some(&0x12) {
            continue;
        }
        let rest = aml.get(here + 5..)?;
        let (_, used) = pkg_len(rest)?;
        let mut d = rest.get(used + 1..)?;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Power {
    pub pm1_control: [u16; 2],
    pub smi_command: u16,
    pub acpi_enable: u8,
    pub reset: Option<(u16, u8)>,
    pub pm1_event: [u16; 2],
    pub pm1_event_len: u8,
    pub gpe0: (u16, u8),
    pub sci: u16,
}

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
    if p.pm1_control[0] == 0 && fadt.len() >= 184 && fadt[172] == 1 {
        let a = u64_at(fadt, 176)?;
        if a != 0 && a < 0x1_0000 {
            p.pm1_control[0] = a as u16;
        }
    }
    let flags = u32_at(112)?;
    if flags & 1 << 10 != 0 && fadt.len() >= 129 && fadt[116] == 1 {
        let a = u64_at(fadt, 120)?;
        if a != 0 && a < 0x1_0000 {
            p.reset = Some((a as u16, fadt[128]));
        }
    }
    Some(p)
}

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

pub fn iort_its_device(iort: &[u8], segment: u32, rid: u32) -> Option<u32> {
    let count = u32_at(iort, 36)? as usize;
    let first = u32_at(iort, 40)? as usize;
    let node = |at: usize| -> Option<(u8, usize, usize)> {
        let len = u16::from_le_bytes(iort.get(at + 1..at + 3)?.try_into().ok()?) as usize;
        if len < 16 || at.checked_add(len)? > iort.len() {
            return None;
        }
        Some((iort[at], u32_at(iort, at + 12)? as usize, u32_at(iort, at + 8)? as usize))
    };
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
            0 => return Some(out),
            3 | 4 => (at, id) = (to, out),
            _ => return None,
        }
    }
    None
}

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

pub const fn dmar_drhd_size(size_byte: u8) -> u64 {
    4096u64 << (size_byte & 0xF)
}

pub const DMAR_SCOPE_MAX_PATH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarDeviceScope {
    pub kind: u8,
    pub enum_id: u8,
    pub start_bus: u8,
    pub path: [(u8, u8); DMAR_SCOPE_MAX_PATH],
    pub path_len: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarScopeError {
    Truncated,
    OddPathLength,
    EmptyPath,
    PathTooLong,
    InvalidPciAddress,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarRmrr {
    pub segment: u16,
    pub base: u64,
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

pub fn dmar_rmrr_with_scopes(dmar: &[u8], segment: u16) -> impl Iterator<Item = (DmarRmrr, &[u8])> + '_ {
    dmar_rmrr_entries(dmar).filter(move |(r, _)| r.segment == segment)
}

pub fn dmar_rmrr(dmar: &[u8], segment: u16) -> impl Iterator<Item = DmarRmrr> + '_ {
    dmar_rmrr_with_scopes(dmar, segment).map(|(r, _)| r)
}

pub fn dmar_rmrr_all(dmar: &[u8]) -> impl Iterator<Item = DmarRmrr> + '_ {
    dmar_rmrr_entries(dmar).map(|(r, _)| r)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SratCpu {
    pub id: u32,
    pub domain: u32,
    pub is_gicc: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SratMem {
    pub base: u64,
    pub len: u64,
    pub domain: u32,
}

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
                0 if e.len() >= 16 => {
                    let flags = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                    if flags & 1 != 0 {
                        let domain = (e[2] as u32) | ((e[9] as u32) << 8) | ((e[10] as u32) << 16) | ((e[11] as u32) << 24);
                        return Some(SratCpu { id: e[3] as u32, domain, is_gicc: false });
                    }
                }
                2 if e.len() >= 24 => {
                    let flags = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
                    if flags & 1 != 0 {
                        let domain = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
                        let id = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                        return Some(SratCpu { id, domain, is_gicc: false });
                    }
                }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivhd {
    pub kind: u8,
    pub flags: u8,
    pub segment: u16,
    pub device: u16,
    pub capability: u16,
    pub base: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvhdDevice {
    Own { first: u16, last: u16, settings: u8 },
    Alias { first: u16, last: u16, source: u16 },
    IoApic { id: u8, source: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivmd {
    pub segment: Option<u16>,
    pub first: u16,
    pub last: u16,
    pub read: bool,
    pub write: bool,
    pub start: u64,
    pub len: u64,
}

fn ivrs_blocks(ivrs: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    let mut rest = if ivrs.starts_with(b"IVRS") { ivrs.get(48..).unwrap_or(&[]) } else { &[] };
    core::iter::from_fn(move || {
        let len = u16_at(rest, 2)? as usize;
        let block = rest.get(..len).filter(|b| b.len() >= 4)?;
        rest = &rest[len..];
        Some(block)
    })
}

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

pub fn ivhd_devices(entries: &[u8]) -> impl Iterator<Item = IvhdDevice> + '_ {
    let mut rest = entries;
    let mut range: Option<(u16, u8, Option<u16>)> = None;
    core::iter::from_fn(move || {
        loop {
            let kind = *rest.first()?;
            let len = match kind {
                0x00..=0x3F => 4,
                0x40..=0x7F => 8,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IortSmmuv3 {
    pub base: u64,
    pub coherent: bool,
    pub event_gsiv: u32,
    pub error_gsiv: u32,
}

fn nodes<'a>(table: &'a [u8], name: &[u8; 4], length_at: usize) -> impl Iterator<Item = (usize, &'a [u8])> + 'a {
    let known = table.len() >= 48 && table.starts_with(name);
    let mut left = if known { u32_at(table, 36).unwrap_or(0).min(1024) } else { 0 };
    let mut at = u32_at(table, 40).unwrap_or(0) as usize;
    core::iter::from_fn(move || {
        left = left.checked_sub(1)?;
        let (here, len) = (at, u16_at(table, at.checked_add(length_at)?)? as usize);
        at = here.checked_add(len)?;
        (len >= 16).then_some((here, table.get(here..at)?))
    })
}

fn iort_nodes(iort: &[u8]) -> impl Iterator<Item = (usize, &[u8])> + '_ {
    nodes(iort, b"IORT", 1)
}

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

pub fn iort_smmuv3_nodes(iort: &[u8]) -> impl Iterator<Item = IortSmmuv3> + '_ {
    iort_nodes(iort).filter_map(|(_, node)| iort_smmuv3(node))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Streams {
    pub segment: u16,
    pub first: u16,
    pub last: u16,
    pub base: u64,
    pub stream: u32,
}

pub fn iort_streams(iort: &[u8]) -> impl Iterator<Item = Streams> + '_ {
    iort_nodes(iort).filter(|(_, node)| node[0] == 2 && node.len() >= 32).flat_map(move |(at, node)| {
        let (n, maps) = (u32_at(node, 8).unwrap_or(0).min(4096) as usize, u32_at(node, 12).unwrap_or(0) as usize);
        let segment = u32_at(node, 28).and_then(|s| u16::try_from(s).ok());
        (0..n).filter_map(move |i| {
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
            Some(Streams { segment: segment?, first, last: first + more as u16, base: smmu.base, stream })
        })
    })
}

pub fn iort_stream_of(iort: &[u8], segment: u16, rid: u16) -> Option<(u64, u32)> {
    stream_of(iort_streams(iort), segment, rid)
}

pub fn iort_device_of(iort: &[u8], base: u64, stream: u32) -> Option<(u16, u16)> {
    device_of(iort_streams(iort), base, stream)
}

fn stream_of(mut all: impl Iterator<Item = Streams>, segment: u16, rid: u16) -> Option<(u64, u32)> {
    let m = all.find(|m| m.segment == segment && (m.first..=m.last).contains(&rid))?;
    Some((m.base, m.stream + (rid - m.first) as u32))
}

fn device_of(all: impl Iterator<Item = Streams>, base: u64, stream: u32) -> Option<(u16, u16)> {
    let mut who = all.filter(|m| m.base == base).filter_map(|m| {
        let i = stream.checked_sub(m.stream).filter(|i| *i <= (m.last - m.first) as u32)?;
        Some((m.segment, m.first + i as u16))
    });
    let one = who.next()?;
    who.all(|other| other == one).then_some(one)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RimtUnit {
    At(u64),
    OnPci,
}

fn rimt_unit(node: &[u8]) -> Option<RimtUnit> {
    if node[0] != 0 || node.len() < 40 {
        return None;
    }
    if u32_at(node, 24)? & 1 != 0 {
        return Some(RimtUnit::OnPci);
    }
    let base = u64_at(node, 16)?;
    (base != 0 && base.is_multiple_of(4096)).then_some(RimtUnit::At(base))
}

pub fn rimt_units(rimt: &[u8]) -> impl Iterator<Item = RimtUnit> + '_ {
    nodes(rimt, b"RIMT", 2).filter_map(|(_, node)| rimt_unit(node))
}

pub fn rimt_streams(rimt: &[u8]) -> impl Iterator<Item = Streams> + '_ {
    nodes(rimt, b"RIMT", 2).filter(|(_, node)| node[0] == 1 && node.len() >= 20).flat_map(move |(at, node)| {
        let (maps, n) = (u16_at(node, 16).unwrap_or(0) as usize, u16_at(node, 18).unwrap_or(0) as usize);
        (0..n).filter_map(move |i| {
            let field = |f: usize| u32_at(node, maps + i * 20 + f * 4);
            let (first, more, stream) = (u16::try_from(field(0)?).ok()?, field(1)?.checked_sub(1)?, field(2)?);
            let more = more.min((u16::MAX - first) as u32);
            stream.checked_add(more)?;
            let to = field(3)? as usize;
            let len = u16_at(rimt, to.checked_add(2)?)? as usize;
            let RimtUnit::At(base) = rimt_unit(rimt.get(to..to.checked_add(len)?).filter(|_| at != to && len >= 16)?)? else { return None };
            Some(Streams { segment: u16_at(node, 14)?, first, last: first + more as u16, base, stream })
        })
    })
}

pub fn rimt_stream_of(rimt: &[u8], segment: u16, rid: u16) -> Option<(u64, u32)> {
    stream_of(rimt_streams(rimt), segment, rid)
}

pub fn rimt_device_of(rimt: &[u8], base: u64, stream: u32) -> Option<(u16, u16)> {
    device_of(rimt_streams(rimt), base, stream)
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
            &[3, 0x00, 0x00, 0x10][..],
            &[4, 0xFF, 0x00, 0],
            &[0, 0, 0, 0],
            &[0x42, 0x08, 0x01, 0, 0, 0x00, 0x01, 0],
            &[0x43, 0x10, 0x01, 0, 0, 0x00, 0x01, 0],
            &[4, 0x1F, 0x01, 0],
            &[0x48, 0, 0, 0xD7, 0x21, 0xA0, 0x00, 1],
            &[0x48, 0, 0, 0, 0, 0xA0, 0x00, 2],
            &[0xF0, 0xA5, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, b'A', b'B', b'C'],
            &[2, 0x00, 0x02, 0],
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
        for cut in 0..entries.len() {
            assert!(ivhd_devices(&entries[..cut]).zip(&named).all(|(a, b)| a == *b), "{cut}");
        }
        for cut in 0..t.len() {
            assert!(ivrs_ivhds(&t[..cut]).zip(&units).all(|(a, b)| a == *b), "{cut}");
        }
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
            &block(0x20, 0b0001, 0, 0, 0x5000_0000, 0x1000),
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
    fn a_rimt_says_which_unit_a_device_is_behind() {
        let mut t = std::vec![0u8; 48];
        t[..4].copy_from_slice(b"RIMT");
        t[36..40].copy_from_slice(&2u32.to_le_bytes());
        t[40..44].copy_from_slice(&48u32.to_le_bytes());
        let mut unit = [0u8; 40];
        unit[2..4].copy_from_slice(&40u16.to_le_bytes());
        unit[8..16].copy_from_slice(b"RSCV0004");
        unit[16..24].copy_from_slice(&0x301_0000u64.to_le_bytes());
        let mut bridge = [0u8; 20];
        bridge[0] = 1;
        bridge[2..4].copy_from_slice(&60u16.to_le_bytes());
        bridge[14..16].copy_from_slice(&3u16.to_le_bytes());
        bridge[16..18].copy_from_slice(&20u16.to_le_bytes());
        bridge[18..20].copy_from_slice(&2u16.to_le_bytes());
        t.extend(unit);
        t.extend(bridge);
        for map in [[0u32, 0x100, 0x1_0000, 48, 0], [0x8000, 0x1_0000, 0, 48, 0]] {
            t.extend(map.iter().flat_map(|w| w.to_le_bytes()));
        }
        assert!(rimt_units(&t).eq([RimtUnit::At(0x301_0000)]));
        assert_eq!(rimt_stream_of(&t, 3, 0xFF), Some((0x301_0000, 0x1_00FF)));
        assert_eq!(rimt_stream_of(&t, 3, 0x100), None, "a range is a count of devices, not its last one");
        assert_eq!(rimt_stream_of(&t, 3, 0xFFFF), Some((0x301_0000, 0x7FFF)), "a range ends with its bus numbers");
        assert_eq!(rimt_stream_of(&t, 0, 0), None);
        assert_eq!(rimt_device_of(&t, 0x301_0000, 0x1_0001), Some((3, 1)));
        for cut in 0..t.len() {
            assert!(rimt_streams(&t[..cut]).count() <= 2 && rimt_units(&t[..cut]).count() <= 1);
        }
        let mut shared = t.clone();
        shared[48 + 40 + 20 + 20 + 8..][..4].copy_from_slice(&0x1_0000u32.to_le_bytes());
        assert_eq!(rimt_device_of(&shared, 0x301_0000, 0x1_0001), None, "two devices of one name are not told apart");
        t[48 + 24] = 1;
        assert!(rimt_units(&t).eq([RimtUnit::OnPci]));
        assert_eq!(rimt_streams(&t).count(), 0);
    }

    #[test]
    fn parses_iort_smmuv3_nodes_and_stream_mapping() {
        let mut iort = [0u8; 48 + 64 + 56];
        iort[..4].copy_from_slice(b"IORT");
        let ilen = iort.len() as u32;
        iort[4..8].copy_from_slice(&ilen.to_le_bytes());
        iort[36..40].copy_from_slice(&2u32.to_le_bytes());
        iort[40..44].copy_from_slice(&48u32.to_le_bytes());

        let smmu = 48usize;
        iort[smmu] = 4;
        iort[smmu + 1..smmu + 3].copy_from_slice(&64u16.to_le_bytes());
        iort[smmu + 16..smmu + 24].copy_from_slice(&0x0905_0000u64.to_le_bytes());
        iort[smmu + 24..smmu + 28].copy_from_slice(&1u32.to_le_bytes());
        iort[smmu + 44..smmu + 48].copy_from_slice(&106u32.to_le_bytes());
        iort[smmu + 52..smmu + 56].copy_from_slice(&108u32.to_le_bytes());

        let rc = 112usize;
        iort[rc] = 2;
        iort[rc + 1..rc + 3].copy_from_slice(&56u16.to_le_bytes());
        iort[rc + 8..rc + 12].copy_from_slice(&1u32.to_le_bytes());
        iort[rc + 12..rc + 16].copy_from_slice(&36u32.to_le_bytes());
        iort[rc + 28..rc + 32].copy_from_slice(&0u32.to_le_bytes());
        let m = rc + 36;
        iort[m..m + 4].copy_from_slice(&0u32.to_le_bytes());
        iort[m + 4..m + 8].copy_from_slice(&0xFFFFu32.to_le_bytes());
        iort[m + 8..m + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        iort[m + 12..m + 16].copy_from_slice(&(smmu as u32).to_le_bytes());

        let unit = IortSmmuv3 { base: 0x0905_0000, coherent: true, event_gsiv: 106, error_gsiv: 108 };
        assert!(iort_smmuv3_nodes(&iort).eq([unit]));
        let streams = Streams { segment: 0, first: 0, last: 0xFFFF, base: unit.base, stream: 0x1000 };
        assert!(iort_streams(&iort).eq([streams]));
        assert_eq!(iort_stream_of(&iort, 0, 0x0018), Some((0x0905_0000, 0x1018)));
        assert_eq!(iort_stream_of(&iort, 1, 0x0018), None);
        assert_eq!(iort_device_of(&iort, unit.base, 0x1018), Some((0, 0x18)));
        assert_eq!(iort_device_of(&iort, unit.base, 0xFFF), None);
        assert_eq!(iort_device_of(&iort, unit.base, 0x1_1000), None);
        assert_eq!(iort_device_of(&iort, 0x0906_0000, 0x1018), None);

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
        let mut o = 48;
        srat[o] = 0;
        srat[o + 1] = 16;
        srat[o + 2] = 1;
        srat[o + 3] = 2;
        srat[o + 4..o + 8].copy_from_slice(&1u32.to_le_bytes());
        o += 16;
        srat[o] = 2;
        srat[o + 1] = 24;
        srat[o + 4..o + 8].copy_from_slice(&3u32.to_le_bytes());
        srat[o + 8..o + 12].copy_from_slice(&260u32.to_le_bytes());
        srat[o + 12..o + 16].copy_from_slice(&1u32.to_le_bytes());
        o += 24;
        srat[o] = 3;
        srat[o + 1] = 18;
        srat[o + 2..o + 6].copy_from_slice(&2u32.to_le_bytes());
        srat[o + 6..o + 10].copy_from_slice(&7u32.to_le_bytes());
        srat[o + 12..o + 16].copy_from_slice(&1u32.to_le_bytes());
        o += 18;
        srat[o] = 1;
        srat[o + 1] = 40;
        srat[o + 2..o + 6].copy_from_slice(&1u32.to_le_bytes());
        srat[o + 8..o + 16].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        srat[o + 16..o + 24].copy_from_slice(&0x8000_0000u64.to_le_bytes());
        srat[o + 28..o + 32].copy_from_slice(&1u32.to_le_bytes());
        o += 40;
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
