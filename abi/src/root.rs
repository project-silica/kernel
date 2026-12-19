//! What the root task finds when it starts.
//!
//! The kernel creates one thread from the ramdisk entry named `root` and
//! gives it every capability there is. Its CapSpace is laid out as below, and
//! its first argument register holds the address of a read-only [`RootInfo`].
//! The next four hold the boot secret ([`secret`]): every source of
//! randomness the loader found, hashed together, so it is unpredictable if
//! any one of them is. It is in registers, not in a frame, so that no frame
//! the root task hands on carries it: the root task keeps it in its own
//! memory and derives what others need from it.

/// Slot of the root thread's own Thread capability.
pub const SLOT_THREAD: u64 = 1;
/// Slot of the root CapSpace capability.
pub const SLOT_CAPSPACE: u64 = 2;
/// Slot of the root AddressSpace capability.
pub const SLOT_ASPACE: u64 = 3;
/// Slot of the Hw capability for every I/O port (x86_64; empty elsewhere).
pub const SLOT_PORTS: u64 = 4;
/// Slot of the Hw capability for every interrupt line.
pub const SLOT_IRQS: u64 = 5;
/// Slot of the root thread's IPC buffer frame.
pub const SLOT_IPCBUF: u64 = 6;
/// Slot of the console capability: writes to the kernel's console
/// (`Syscall::Console`).
pub const SLOT_CONSOLE: u64 = 8;
/// Slot of the power capability: turns the machine off (`Syscall::PowerOff`).
pub const SLOT_POWER: u64 = 9;
/// Slot of the device-identity capability: every device of the machine, by
/// PCI segment, bus, device and function (`Syscall::DeviceAttach`,
/// `Syscall::IrqBind` with `IRQ_MSI`).
pub const SLOT_DEVICES: u64 = 10;
/// Slot of the processor-time capability: every processor of the machine,
/// by index (`Syscall::SchedConfigure`: what gives a scheduling context a
/// share or a reservation of a processor it covers). Narrowed by `CapCopy`
/// as any range is.
pub const SLOT_SCHED: u64 = 11;
/// Slot of the root thread's own scheduling context: one fair share of
/// the boot processor at the default weight, the first time there is.
/// Every other context is made by the root task or by whoever it gives
/// processor time to.
pub const SLOT_CONTEXT: u64 = 12;
/// Slot of the Untyped the root task's own objects were made from; what is
/// left of it is the root task's to use.
pub const SLOT_BOOT_UNTYPED: u64 = 7;
/// Slot of the read-only kernel log ring frame (`KLOG_SIZE` bytes, C30):
/// carries kernel boot, fault, and IOMMU lines for `logd` to ingest under
/// source `"kernel"`.
pub const SLOT_KLOG: u64 = 13;
/// Slot of the frame holding the [`RootInfo`] itself, so the root task can
/// hand the description of the machine on (read-only) to whoever manages
/// its devices.
pub const SLOT_INFO: u64 = 15;
/// First slot of the Untyped capabilities listed in [`RootInfo::untyped`].
pub const SLOT_FIRST_UNTYPED: u64 = 16;

/// `RootInfo::magic`.
pub const ROOT_MAGIC: u64 = 0x4F46_4E49_544F_4F52; // "ROOTINFO"
/// Kernel log ring (`SLOT_KLOG`) header magic.
pub const KLOG_MAGIC: u64 = 0x3147_4F4C_4B49_4C53; // "SILKLOG1"
/// Size in bits of the kernel log ring frame (16 KiB).
pub const KLOG_BITS: u8 = 14;
/// Byte size of the kernel log ring frame.
pub const KLOG_SIZE: usize = 1 << KLOG_BITS;
/// Byte offset where circular log data begins inside `SLOT_KLOG`.
pub const KLOG_HEADER: usize = 64;
/// Capacity of the circular data area inside `SLOT_KLOG`.
pub const KLOG_DATA: usize = KLOG_SIZE - KLOG_HEADER;
/// `RootInfo::entropy_sources`: the firmware's random number protocol.
pub const ENTROPY_FIRMWARE: u64 = 1;
/// `RootInfo::entropy_sources`: the processor's own generator (RDSEED or
/// RDRAND on x86, RNDRRS or RNDR on Arm).
pub const ENTROPY_CPU: u64 = 2;
/// Most Untyped descriptors in a [`RootInfo`].
pub const MAX_UNTYPED: usize = 1000;
/// Most processors described in [`RootInfo::cpu_llc`].
pub const MAX_CPUS: usize = 256;

/// One Untyped capability handed to the root task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct UntypedDesc {
    /// Physical address.
    pub base: u64,
    /// Size in bits.
    pub bits: u8,
    /// One of the `KIND_` constants.
    pub kind: u8,
    /// NUMA proximity domain ID (`0` on UMA / unknown).
    pub numa_node: u8,
    /// Zero.
    pub reserved: [u8; 5],
}

/// Sentinel in [`RootInfo::cpu_smt_sibling`] when a logical processor has no SMT sibling.
pub const SMT_NONE: u16 = u16::MAX;
/// [`RootInfo::cpu_kind`] value for standard / performance (P) cores.
pub const CPU_KIND_STANDARD: u8 = 0;
/// [`RootInfo::cpu_kind`] value for efficiency (E / LITTLE) cores.
pub const CPU_KIND_EFFICIENCY: u8 = 1;

/// Ordinary memory.
pub const KIND_RAM: u8 = 0;
/// Device or firmware memory: not zeroed, only retyped into frames or
/// smaller untyped.
pub const KIND_DEVICE: u8 = 1;
/// Ordinary memory the firmware keeps data in (ACPI tables, runtime
/// services): never zeroed, only frames and smaller untyped, mapped as
/// ordinary memory. Its contents are the firmware's; reading the tables
/// is what it is for.
pub const KIND_FIRMWARE: u8 = 3;
/// Ordinary memory holding the ramdisk archive: like device memory it is
/// never zeroed and becomes only frames and smaller untyped, but those map
/// as ordinary memory.
pub const KIND_RAMDISK: u8 = 2;

/// The root task's start-up record. Read-only, mapped by the kernel.
#[repr(C)]
pub struct RootInfo {
    /// [`ROOT_MAGIC`].
    pub magic: u64,
    /// Number of slots in the root CapSpace.
    pub capspace_slots: u64,
    /// First slot the kernel left empty.
    pub first_free_slot: u64,
    /// Number of entries used in `untyped`.
    pub untyped_count: u64,
    /// Virtual address of the IPC buffer.
    pub ipc_buffer: u64,
    /// Physical address and length of the ramdisk archive (0 when absent).
    pub ramdisk: [u64; 2],
    /// Physical address of the ACPI RSDP (0 when absent).
    pub rsdp: u64,
    /// Framebuffer: physical base, width, height, pixels per line, format
    /// (0 none, 1 RGBX, 2 BGRX).
    pub framebuffer: [u64; 5],
    /// The processor's timestamp counter: ticks per second, its value when
    /// the boot loader started, and its value at monotonic time 0.
    pub clock: [u64; 3],
    /// Wall-clock time from the firmware, in seconds since 1970, and the
    /// monotonic nanoseconds at which it was read (both 0 when unknown).
    pub wall_clock: [u64; 2],
    /// Which sources went into the boot secret ([`ENTROPY_FIRMWARE`],
    /// [`ENTROPY_CPU`]); timing jitter always does, and is never counted.
    /// 0: no source the loader trusts was present, and the secret must not
    /// be used for keys until something better (a device) is mixed in.
    ///
    /// The secret itself is not here: this record describes the machine
    /// and is lent on (to whoever manages its devices), so it holds nothing
    /// secret. The root thread starts with it in its second to fifth
    /// argument registers ([`secret`]).
    pub entropy_sources: u64,
    /// Number of processors. Threads start on the processor that created
    /// them and can be moved to any index below this.
    pub cpus: u64,
    /// One past the highest address a device can be given in an address
    /// space made for devices, when the machine confines DMA (it has an
    /// IOMMU the kernel drives): a device then reaches only what its driver
    /// mapped for it. 0: it cannot, and a device that does DMA reaches all
    /// of memory whatever its driver holds, so starting such a driver is
    /// trusting it with the machine.
    pub dma_top: u64,
    /// Interrupt lines from this one up are message-signalled
    /// (`IRQ_MSI`); below it they are wires, numbered as ACPI numbers them.
    pub msi_first: u64,
    /// Length of the kernel command line in `cmdline`.
    pub cmdline_len: u64,
    /// The kernel command line.
    pub cmdline: [u8; 256],
    /// The Untyped capabilities, in slot order from `SLOT_FIRST_UNTYPED`.
    pub untyped: [UntypedDesc; MAX_UNTYPED],
    /// Length of `last_panic` (0: the last boot did not end in a panic, or
    /// its record did not survive the reset).
    pub last_panic_len: u64,
    /// The beginning of the last boot's crash record: the console's last
    /// lines, the panic and its backtrace (the kernel says it whole on the
    /// console when it boots).
    pub last_panic: [u8; LAST_PANIC],
    /// Last-level cache / cluster domain ID per logical processor (`0..cpus`).
    /// Processors sharing a value share an LLC domain (0 when topology is flat).
    pub cpu_llc: [u16; MAX_CPUS],
    /// SMT sibling logical processor index per processor (`SMT_NONE` if none).
    pub cpu_smt_sibling: [u16; MAX_CPUS],
    /// NUMA proximity domain ID per logical processor (`0` on UMA).
    pub cpu_numa: [u8; MAX_CPUS],
    /// Core performance class per logical processor (`CPU_KIND_STANDARD` or `CPU_KIND_EFFICIENCY`).
    pub cpu_kind: [u8; MAX_CPUS],
    /// Sanitized lowest-common-denominator CPU ISA feature block across all
    /// online processors (0 syscalls to read; copied into every child's
    /// `ProcessInfo::cpu_features`).
    ///
    /// - **aarch64:** `[ID_AA64ISAR0_EL1, ID_AA64ISAR1_EL1, ID_AA64PFR0_EL1, ID_AA64PFR1_EL1]`
    ///   masked to user-visible architectural ISA nibbles and intersected per-nibble.
    /// - **x86_64:** OS-gated CPUID feature words:
    ///   `[0] = (leaf 1 ECX) | (leaf 1 EDX << 32)`,
    ///   `[1] = (leaf 7.0 EBX) | (leaf 7.0 ECX << 32)` (AVX-512 gated by XCR0, PKU/OSPKE by CR4.PKE, CET_SS by CR4.CET),
    ///   `[2] = (leaf 7.0 EDX) | (leaf 7.1 EAX << 32)` (CET_IBT gated by CR4.CET, AVX-512_BF16 by XCR0),
    ///   `[3] = (leaf 0x8000_0001 ECX) | (leaf 0x8000_0001 EDX << 32)`.
    pub cpu_features: [u64; 4],
}

/// How much of the last boot's crash record [`RootInfo`] carries.
pub const LAST_PANIC: usize = 4096;

/// The boot secret from the root thread's start registers: the second to
/// fifth argument registers (`a1` to `a4`), little-endian, in order. 32
/// bytes, independent of the kernel's own randomness (its address slide):
/// knowing one says nothing about the other. The kernel derives it from
/// the boot's entropy under a label of its own, and what it keeps for
/// itself (the key of the identities `Inspect` shows) under another, so
/// the root task cannot work out the kernel's from it.
pub fn secret(words: [u64; 4]) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        s[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    s
}
