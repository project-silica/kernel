use crate::riscv::Isa;
use crate::smp::MAX_CPUS;

pub const NO_CONTEXT: u32 = u32::MAX;
pub const SOURCES_MOST: u32 = 1023;
const KEPT: usize = 2 * MAX_CPUS + 16;
const PAGE: u64 = 4096;
const APLIC_BYTES: u64 = 0x4000;
const FREQUENCIES: core::ops::RangeInclusive<u64> = 1_000..=10_000_000_000;

const HART: u8 = 0x18;
const IMSIC: u8 = 0x19;
const APLIC: u8 = 0x1A;
const PLIC: u8 = 0x1B;
const ENABLED: u32 = 1;

const ISA_STRING: u16 = 0;
const MMU: u16 = 2;
const HART_NODES: u16 = 0xFFFF;
const SV39: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hart {
    pub id: u64,
    pub context: u32,
    pub messages: u64,
    pub message_index: u32,
    pub isa: Isa,
}

impl Hart {
    pub const NONE: Hart = Hart { id: 0, context: NO_CONTEXT, messages: 0, message_index: 0, isa: Isa::NONE };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plic {
    pub base: u64,
    pub len: u64,
    pub sources: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Messages {
    pub identities: u32,
    guest_bits: u8,
    hart_bits: u8,
    group_bits: u8,
    group_shift: u8,
}

impl Messages {
    fn read(e: &[u8]) -> Option<Messages> {
        let [guest_bits, hart_bits, group_bits, group_shift] = *e.get(12..16)? else { return None };
        let sound = guest_bits <= 3 && hart_bits <= 15 && group_bits <= 3 && hart_bits + group_bits <= 14 && group_shift < 60;
        let identities = u32::from(u16_at(e, 8)?);
        (sound && (63..=2047).contains(&identities)).then_some(Messages { identities, guest_bits, hart_bits, group_bits, group_shift })
    }

    fn index(&self, page: u64) -> u32 {
        let within = |shift: u8, bits: u8| (page >> shift) as u32 & ((1 << bits) - 1);
        within(self.group_shift, self.group_bits) << self.hart_bits | within(12 + self.guest_bits, self.hart_bits)
    }
}

pub struct Machine {
    pub frequency: u64,
    pub plic: Option<Plic>,
    pub messages: Option<Messages>,
    pub wires: Option<Plic>,
    harts: [Hart; MAX_CPUS],
    hart_count: usize,
    kept: [(u64, u64); KEPT],
    kept_count: usize,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn entries(madt: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = 44usize;
    core::iter::from_fn(move || {
        let (kind, len) = (*madt.get(at)?, *madt.get(at + 1)? as usize);
        let entry = madt.get(at..at.checked_add(len.max(2))?)?;
        at += entry.len();
        Some((kind, entry))
    })
}

fn node(rhct: &[u8], at: usize) -> Option<(u16, &[u8])> {
    let len = u16_at(rhct, at.checked_add(2)?)? as usize;
    Some((u16_at(rhct, at)?, rhct.get(at..at.checked_add(len.max(6))?)?))
}

fn isa_of(rhct: &[u8], uid: u32) -> Option<Isa> {
    let mut at = u32_at(rhct, 52)? as usize;
    for _ in 0..u32_at(rhct, 48)? {
        let (kind, n) = node(rhct, at)?;
        at += n.len();
        if kind != HART_NODES || u32_at(n, 8)? != uid {
            continue;
        }
        let (mut isa, mut tables) = (None, false);
        for i in 0..u16_at(n, 6)? as usize {
            match node(rhct, u32_at(n, 12 + 4 * i)? as usize)? {
                (ISA_STRING, n) => isa = Some(Isa::from_string(n.get(8..8 + u16_at(n, 6)? as usize)?)),
                (MMU, n) => tables = *n.get(7)? > SV39,
                _ => {}
            }
        }
        return isa.filter(|isa| tables && isa.runs_the_kernel());
    }
    None
}

impl Machine {
    pub const NONE: Machine = Machine {
        frequency: 0,
        plic: None,
        messages: None,
        wires: None,
        harts: [Hart::NONE; MAX_CPUS],
        hart_count: 0,
        kept: [(0, 0); KEPT],
        kept_count: 0,
    };

    pub fn read(&mut self, madt: &[u8], rhct: &[u8], spcr: Option<&[u8]>, boot_hart: u64) -> Result<(), &'static str> {
        let m = self;
        m.frequency = u64_at(rhct, 40).unwrap_or(0);
        if !FREQUENCIES.contains(&m.frequency) {
            return Err("the firmware's RHCT does not give the time counter a frequency from 1 kHz to 10 GHz");
        }
        const CUT: &str = "the firmware's MADT describes an interrupt controller in too few bytes";
        let mut plic_id = 0;
        for (kind, e) in entries(madt) {
            match kind {
                PLIC => {
                    let (base, len) = (u64_at(e, 24).ok_or(CUT)?, u32_at(e, 20).ok_or(CUT)?.into());
                    let (sources, first) = (u16_at(e, 12).ok_or(CUT)?.into(), u32_at(e, 32).ok_or(CUT)?);
                    m.keep(base, len)?;
                    if first == 0 && m.plic.is_none() {
                        m.plic = Some(Plic { base, len, sources: SOURCES_MOST.min(sources) });
                        plic_id = e[3];
                    }
                }
                APLIC => {
                    let (base, len) = (u64_at(e, 24).ok_or(CUT)?, u32_at(e, 32).ok_or(CUT)?.into());
                    let (sources, first) = (u16_at(e, 18).ok_or(CUT)?.into(), u32_at(e, 20).ok_or(CUT)?);
                    m.keep(base, len)?;
                    if first == 0 && m.wires.is_none() && len >= APLIC_BYTES {
                        m.wires = Some(Plic { base, len, sources: SOURCES_MOST.min(sources) });
                    }
                }
                IMSIC => m.messages = Messages::read(e),
                HART => m.keep(u64_at(e, 24).ok_or(CUT)?, u32_at(e, 32).ok_or(CUT)?.into())?,
                _ => {}
            }
        }
        if let Some(t) = spcr
            && let (Some(&0), Some(base)) = (t.get(40), u64_at(t, 44))
        {
            m.keep(base, PAGE)?;
        }
        let mut boot = None;
        for (_, e) in entries(madt).filter(|e| e.0 == HART && u32_at(e.1, 4).is_some_and(|flags| flags & ENABLED != 0)) {
            let (Some(id), Some(uid), Some(wire)) = (u64_at(e, 8), u32_at(e, 16), u32_at(e, 20)) else { continue };
            let Some(isa) = isa_of(rhct, uid) else { continue };
            if m.hart_count == MAX_CPUS || m.harts().iter().any(|h| h.id == id) {
                continue;
            }
            let wired = m.plic.is_some() && wire >> 24 == u32::from(plic_id);
            if id == boot_hart {
                boot = Some(m.hart_count);
            }
            let sized = u32_at(e, 32).is_some_and(|len| u64::from(len) >= PAGE);
            let messages = u64_at(e, 24).filter(|_| sized).unwrap_or(0);
            let message_index = m.messages.map_or(0, |files| files.index(messages));
            m.harts[m.hart_count] = Hart { id, context: if wired { wire & 0xFFFF } else { NO_CONTEXT }, messages, message_index, isa };
            m.hart_count += 1;
        }
        let boot = boot.ok_or("the firmware does not describe the boot processor as one this kernel runs on (rv64gc with Sv48)")?;
        m.harts.swap(0, boot);
        if m.harts().iter().any(|h| h.messages == 0 || !h.messages.is_multiple_of(PAGE) || !h.isa.ssaia) {
            m.messages = None;
        }
        Ok(())
    }

    pub fn keep(&mut self, base: u64, len: u64) -> Result<(), &'static str> {
        if len == 0 {
            return Ok(());
        }
        let end = base
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(PAGE))
            .ok_or("an interrupt controller the firmware describes wraps the address space")?;
        let place =
            self.kept.get_mut(self.kept_count).ok_or("the firmware describes more interrupt controllers than this kernel can keep")?;
        *place = (base & !(PAGE - 1), end);
        self.kept_count += 1;
        Ok(())
    }

    pub fn kept(&self) -> &[(u64, u64)] {
        &self.kept[..self.kept_count]
    }

    pub fn harts(&self) -> &[Hart] {
        &self.harts[..self.hart_count]
    }
}
