pub const SLOT_THREAD: u64 = 1;
pub const SLOT_CAPSPACE: u64 = 2;
pub const SLOT_ASPACE: u64 = 3;
pub const SLOT_PORTS: u64 = 4;
pub const SLOT_IRQS: u64 = 5;
pub const SLOT_IPCBUF: u64 = 6;
pub const SLOT_CONSOLE: u64 = 8;
pub const SLOT_POWER: u64 = 9;
pub const SLOT_DEVICES: u64 = 10;
pub const SLOT_SCHED: u64 = 11;
pub const SLOT_CONTEXT: u64 = 12;
pub const SLOT_BOOT_UNTYPED: u64 = 7;
pub const SLOT_KLOG: u64 = 13;
pub const SLOT_INFO: u64 = 15;
pub const SLOT_FIRST_UNTYPED: u64 = 16;

pub const ROOT_MAGIC: u64 = 0x4F46_4E49_544F_4F52;
pub const KLOG_MAGIC: u64 = 0x3147_4F4C_4B49_4C53;
pub const KLOG_BITS: u8 = 14;
pub const KLOG_SIZE: usize = 1 << KLOG_BITS;
pub const KLOG_HEADER: usize = 64;
pub const KLOG_DATA: usize = KLOG_SIZE - KLOG_HEADER;
pub const ENTROPY_FIRMWARE: u64 = 1;
pub const ENTROPY_CPU: u64 = 2;
pub const MAX_UNTYPED: usize = 1000;
pub const MAX_CPUS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct UntypedDesc {
    pub base: u64,
    pub bits: u8,
    pub kind: u8,
    pub numa_node: u8,
    pub reserved: [u8; 5],
}

pub const SMT_NONE: u16 = u16::MAX;
pub const CPU_KIND_STANDARD: u8 = 0;
pub const CPU_KIND_EFFICIENCY: u8 = 1;

pub const KIND_RAM: u8 = 0;
pub const KIND_DEVICE: u8 = 1;
pub const KIND_FIRMWARE: u8 = 3;
pub const KIND_RAMDISK: u8 = 2;

#[repr(C)]
pub struct RootInfo {
    pub magic: u64,
    pub capspace_slots: u64,
    pub first_free_slot: u64,
    pub untyped_count: u64,
    pub ipc_buffer: u64,
    pub ramdisk: [u64; 2],
    pub rsdp: u64,
    pub framebuffer: [u64; 5],
    pub clock: [u64; 3],
    pub wall_clock: [u64; 2],
    pub entropy_sources: u64,
    pub cpus: u64,
    pub dma_top: u64,
    pub msi_first: u64,
    pub cmdline_len: u64,
    pub cmdline: [u8; 256],
    pub untyped: [UntypedDesc; MAX_UNTYPED],
    pub last_panic_len: u64,
    pub last_panic: [u8; LAST_PANIC],
    pub cpu_llc: [u16; MAX_CPUS],
    pub cpu_smt_sibling: [u16; MAX_CPUS],
    pub cpu_numa: [u8; MAX_CPUS],
    pub cpu_kind: [u8; MAX_CPUS],
    pub cpu_features: [u64; 4],
}

pub const LAST_PANIC: usize = 4096;

pub fn secret(words: [u64; 4]) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        s[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    s
}
