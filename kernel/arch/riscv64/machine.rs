use super::paging::{BLOCK, PAGE};
use kernel_core::boot::{PHYS_MAP_BASE, Region, RegionKind, convert_map};
use kernel_core::riscv::Isa;
use kernel_core::smp::MAX_CPUS;
use silica_formats::fdt::{self, Node, Tree};

pub const NO_CONTEXT: u32 = u32::MAX;
const RANGES: usize = 64;
const RESERVED: usize = 32;
const SEED: usize = 32;
const FREQUENCIES: core::ops::RangeInclusive<u64> = 1_000..=10_000_000_000;
const CONTROLLERS: [&str; 10] = [
    "riscv,plic0",
    "sifive,plic-1.0.0",
    "riscv,aplic",
    "riscv,imsics",
    "riscv,clint0",
    "sifive,clint0",
    "sifive,clint2",
    "riscv,aclint-mswi",
    "riscv,aclint-sswi",
    "riscv,aclint-mtimer",
];

#[derive(Clone, Copy)]
pub struct Hart {
    pub id: u64,
    pub context: u32,
    pub isa: Isa,
}

#[derive(Clone, Copy)]
pub struct Plic {
    pub base: u64,
    pub len: u64,
    pub sources: u32,
}

pub struct Machine {
    pub cmdline: &'static [u8],
    pub ramdisk: [u64; 2],
    pub seed: Option<[u8; SEED]>,
    pub frequency: u64,
    pub plic: Option<Plic>,
    harts: [Hart; MAX_CPUS],
    hart_count: usize,
    reserved: [(u64, u64); RESERVED],
    reserved_count: usize,
}

pub struct Blob {
    pub at: u64,
    pub len: usize,
}

impl Blob {
    pub fn find(at: u64) -> Option<Blob> {
        if at == 0 || !at.is_multiple_of(8) {
            return None;
        }
        let bytes = |len: usize| unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + at) as *const u8, len) };
        let len = fdt::total_size(bytes(fdt::HEADER)).filter(|&n| n as u64 <= BLOCK)?;
        Some(Blob { at, len })
    }

    fn bytes(&self) -> &'static [u8] {
        unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + self.at) as *const u8, self.len) }
    }

    fn take_seed(&self) -> Option<[u8; SEED]> {
        let (offset, seed, len) = {
            let blob = self.bytes();
            let value = Tree::new(blob)?.find(b"/chosen")?.prop("rng-seed")?;
            (value.as_ptr() as usize - blob.as_ptr() as usize, value.first_chunk::<SEED>().copied(), value.len())
        };
        for i in 0..len {
            unsafe { ((PHYS_MAP_BASE + self.at) as *mut u8).add(offset + i).write_volatile(0) }
        }
        seed
    }
}

fn has_wide_tables(cpu: &Node<'_>) -> bool {
    cpu.prop("mmu-type").is_some_and(|m| matches!(m, b"riscv,sv48\0" | b"riscv,sv57\0"))
}

fn interrupt_controller(tree: &Tree<'_>, hart: u64) -> Option<u32> {
    let mut inside = false;
    for n in tree.nodes() {
        if n.prop("device_type") == Some(b"cpu\0") {
            inside = n.reg().next().map(|r| r.0) == Some(hart);
        } else if inside && n.is("riscv,cpu-intc") {
            return n.prop("phandle").and_then(|v| fdt::cells(v).next());
        }
    }
    None
}

fn context_of(plic: &Node<'_>, controller: u32) -> u32 {
    let wires = plic.prop("interrupts-extended").unwrap_or(&[]);
    wires
        .as_chunks::<8>()
        .0
        .iter()
        .position(|w| fdt::cells(w).eq([controller, super::SUPERVISOR_EXTERNAL]))
        .map_or(NO_CONTEXT, |i| i as u32)
}

impl Machine {
    pub fn read(blob: &Blob, boot_hart: u64) -> Result<Machine, &'static str> {
        let seed = blob.take_seed();
        let tree = Tree::new(blob.bytes()).ok_or("the device tree is damaged")?;
        let chosen = tree.find(b"/chosen");
        let of_chosen = |name| chosen.and_then(|c| c.prop(name));
        let edge = |name| of_chosen(name).and_then(fdt::number);
        let ramdisk = match (edge("linux,initrd-start"), edge("linux,initrd-end")) {
            (Some(lo), Some(hi)) if lo < hi => [lo, hi - lo],
            _ => [0, 0],
        };
        let mut m = Machine {
            cmdline: of_chosen("bootargs").and_then(|v| fdt::strings(v).next()).unwrap_or(&[]),
            ramdisk,
            seed,
            frequency: tree.find(b"/cpus").and_then(|c| c.prop("timebase-frequency")).and_then(fdt::number).unwrap_or(0),
            plic: None,
            harts: [Hart { id: 0, context: NO_CONTEXT, isa: Isa::NONE }; MAX_CPUS],
            hart_count: 0,
            reserved: [(0, 0); RESERVED],
            reserved_count: 0,
        };
        if !FREQUENCIES.contains(&m.frequency) {
            return Err("the device tree does not give a time counter a frequency from 1 kHz to 10 GHz");
        }
        let plic = tree.nodes().find(|n| n.enabled() && (n.is("riscv,plic0") || n.is("sifive,plic-1.0.0")));
        if let Some(p) = &plic
            && let Some((base, len)) = p.reg().next()
        {
            let sources = p.prop("riscv,ndev").and_then(|v| fdt::cells(v).next()).unwrap_or(0).min(super::plic::SOURCES_MOST);
            m.plic = Some(Plic { base, len, sources });
        }
        for n in tree.nodes().filter(|n| CONTROLLERS.iter().any(|c| n.is(c))) {
            for (base, len) in n.whole_reg().ok_or("the device tree does not say where an interrupt controller is")? {
                m.keep_from_programs(base, len)?;
            }
        }
        if let Some((base, len)) = of_chosen("stdout-path").and_then(|p| Self::console(&tree, p)).and_then(|n| n.reg().next()) {
            m.keep_from_programs(base, len)?;
        }
        let mut boot = None;
        for cpu in tree.children("/cpus").filter(|c| c.prop("device_type") == Some(b"cpu\0") && c.enabled() && has_wide_tables(c)) {
            let Some((id, _)) = cpu.reg().next() else { continue };
            let isa = Isa::of(&cpu);
            if !isa.runs_the_kernel() || m.hart_count == MAX_CPUS {
                continue;
            }
            let context = match (&plic, interrupt_controller(&tree, id)) {
                (Some(p), Some(c)) => context_of(p, c),
                _ => NO_CONTEXT,
            };
            if id == boot_hart {
                boot = Some(m.hart_count);
            }
            m.harts[m.hart_count] = Hart { id, context, isa };
            m.hart_count += 1;
        }
        let boot = boot.ok_or("the device tree does not describe the boot processor as one this kernel runs on (rv64gc with Sv48)")?;
        m.harts.swap(0, boot);
        Ok(m)
    }

    fn console<'a>(tree: &Tree<'a>, path: &'a [u8]) -> Option<Node<'a>> {
        let path = path.split(|&c| c == b':' || c == 0).next()?;
        if path.starts_with(b"/") {
            return tree.find(path);
        }
        let alias = tree.find(b"/aliases")?.prop(core::str::from_utf8(path).ok()?)?;
        tree.find(fdt::strings(alias).next()?)
    }

    fn keep_from_programs(&mut self, base: u64, len: u64) -> Result<(), &'static str> {
        let end = base
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(PAGE))
            .ok_or("a device in the device tree wraps the address space")?;
        let place =
            self.reserved.get_mut(self.reserved_count).ok_or("the device tree has more interrupt controllers than this kernel can keep")?;
        *place = (base & !(PAGE - 1), end);
        self.reserved_count += 1;
        Ok(())
    }

    pub fn reserved(&self) -> &[(u64, u64)] {
        &self.reserved[..self.reserved_count]
    }

    pub fn harts(&self) -> &[Hart] {
        &self.harts[..self.hart_count]
    }

    pub fn memory(&self, blob: &Blob, kernel: (u64, u64), out: &mut [Region]) -> Result<usize, &'static str> {
        let tree = Tree::new(blob.bytes()).ok_or("the device tree is damaged")?;
        let mut ranges = [(0u64, 0u64, 0u32); RANGES];
        let mut n = 0;
        let mut add = |base: u64, len: u64, kind: RegionKind| -> Result<(), &'static str> {
            let end =
                base.checked_add(len).and_then(|e| e.checked_add(PAGE - 1)).ok_or("memory in the device tree wraps the address space")?;
            let (lo, hi) = if kind == RegionKind::Usable {
                (base.next_multiple_of(PAGE), (base + len) & !(PAGE - 1))
            } else {
                (base & !(PAGE - 1), end & !(PAGE - 1))
            };
            if lo < hi {
                *ranges.get_mut(n).ok_or("the device tree has too many memory ranges")? = (lo, hi - lo, kind as u32);
                n += 1;
            }
            Ok(())
        };
        for node in tree.nodes().filter(|n| n.depth == 1 && n.prop("device_type") == Some(b"memory\0") && n.enabled()) {
            for (base, len) in node.reg() {
                add(base, len, RegionKind::Usable)?;
            }
        }
        for node in tree.children("/reserved-memory") {
            for (base, len) in node.whole_reg().ok_or("the device tree reserves memory without saying where")? {
                add(base, len, RegionKind::Withheld)?;
            }
        }
        for (base, len) in tree.reserved() {
            add(base, len, RegionKind::Withheld)?;
        }
        add(0, PAGE, RegionKind::Withheld)?;
        add(blob.at, blob.len as u64, RegionKind::Kernel)?;
        add(kernel.0, kernel.1 - kernel.0, RegionKind::Kernel)?;
        add(self.ramdisk[0], self.ramdisk[1], RegionKind::Ramdisk)?;
        convert_map(n, |i| ranges[i], out)
    }
}
