use core::ffi::c_void;

pub type Status = usize;
pub const SUCCESS: Status = 0;
pub const BUFFER_TOO_SMALL: Status = (1 << (usize::BITS - 1)) | 5;
pub const NOT_FOUND: Status = (1 << (usize::BITS - 1)) | 14;
pub type Handle = *mut c_void;

#[repr(C)]
#[derive(PartialEq, Eq)]
pub struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);

pub const LOADED_IMAGE: Guid = Guid(0x5B1B_31A1, 0x9562, 0x11D2, [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const SIMPLE_FS: Guid = Guid(0x964E_5B22, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const GOP: Guid = Guid(0x9042_A9DE, 0x23DC, 0x4A38, [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A]);
pub const RNG: Guid = Guid(0x3152_BCA5, 0xEADE, 0x433D, [0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44]);
pub const DEVICE_PATH: Guid = Guid(0x0957_6E91, 0x6D3F, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const BLOCK_IO: Guid = Guid(0x964E_5B21, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const ACPI2: Guid = Guid(0x8868_E871, 0xE4F1, 0x11D3, [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81]);

#[repr(C)]
pub struct SystemTable {
    hdr: [u8; 24],
    firmware_vendor: *const u16,
    firmware_revision: u32,
    con_in_handle: Handle,
    con_in: *mut c_void,
    con_out_handle: Handle,
    pub con_out: *mut TextOutput,
    std_err_handle: Handle,
    std_err: *mut c_void,
    pub runtime_services: *const RuntimeServices,
    pub boot_services: *const BootServices,
    pub config_count: usize,
    pub config_table: *const ConfigTable,
}

#[repr(C)]
pub struct ConfigTable {
    pub guid: Guid,
    pub table: *const c_void,
}

#[repr(C)]
pub struct RuntimeServices {
    hdr: [u8; 24],
    pub get_time: unsafe extern "efiapi" fn(*mut Time, *mut c_void) -> Status,
    set_time: usize,
    get_wakeup_time: usize,
    set_wakeup_time: usize,
    set_virtual_address_map: usize,
    convert_pointer: usize,
    pub get_variable: unsafe extern "efiapi" fn(*const u16, *const Guid, *mut u32, *mut usize, *mut c_void) -> Status,
    get_next_variable_name: usize,
    pub set_variable: unsafe extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const c_void) -> Status,
}

pub const VARIABLE_NON_VOLATILE: u32 = 1;
pub const VARIABLE_BOOTSERVICE_ACCESS: u32 = 2;
pub const SILICA_VARIABLES: Guid = Guid(0x5C1A_1CA0, 0x2026, 0x4B27, [0x9E, 0x5A, 0x71, 0xCA, 0x5E, 0xC2, 0xE7, 0x01]);

#[repr(C)]
#[derive(Default)]
pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pad1: u8,
    nanosecond: u32,
    pub timezone: i16,
    daylight: u8,
    pad2: u8,
}

#[repr(C)]
pub struct BootServices {
    hdr: [u8; 24],
    raise_tpl: usize,
    restore_tpl: usize,
    pub allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    pub free_pages: unsafe extern "efiapi" fn(u64, usize) -> Status,
    pub get_memory_map: unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    unused1: [usize; 11],
    pub handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    unused2: [usize; 3],
    pub locate_device_path: unsafe extern "efiapi" fn(*const Guid, *mut *const u8, *mut Handle) -> Status,
    unused2b: [usize; 5],
    pub exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    unused3: [usize; 10],
    pub locate_protocol: unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
pub struct MemoryDescriptor {
    pub ty: u32,
    pub phys: u64,
    virt: u64,
    pub pages: u64,
    pub attr: u64,
}

#[repr(C)]
pub struct LoadedImage {
    revision: u32,
    parent: Handle,
    system_table: *const c_void,
    pub device: Handle,
}

#[repr(C)]
pub struct SimpleFs {
    revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(*mut SimpleFs, *mut *mut File) -> Status,
}

#[repr(C)]
pub struct File {
    revision: u64,
    pub open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> Status,
    pub close: unsafe extern "efiapi" fn(*mut File) -> Status,
    delete: usize,
    pub read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut u8) -> Status,
    write: usize,
    pub get_position: unsafe extern "efiapi" fn(*mut File, *mut u64) -> Status,
    pub set_position: unsafe extern "efiapi" fn(*mut File, u64) -> Status,
}

#[cfg(target_arch = "riscv64")]
pub const RISCV_BOOT: Guid = Guid(0xCCD1_5FEC, 0x6F73, 0x4EEC, [0x83, 0x95, 0x3E, 0x69, 0xE4, 0xB9, 0x40, 0xBF]);

#[cfg(target_arch = "riscv64")]
#[repr(C)]
pub struct RiscvBoot {
    revision: u64,
    pub get_boot_hart: unsafe extern "efiapi" fn(*const RiscvBoot, *mut usize) -> Status,
}

#[repr(C)]
pub struct Gop {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    pub mode: *const GopMode,
}

#[repr(C)]
pub struct GopMode {
    max_mode: u32,
    mode: u32,
    pub info: *const GopInfo,
    info_size: usize,
    pub fb_base: u64,
    fb_size: usize,
}

#[repr(C)]
pub struct GopInfo {
    version: u32,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    masks: [u32; 4],
    pub stride: u32,
}

#[repr(C)]
pub struct Rng {
    get_info: usize,
    pub get_rng: unsafe extern "efiapi" fn(*mut Rng, *const Guid, usize, *mut u8) -> Status,
}

pub const MEM_LOADER_CODE: u32 = 1;
pub const MEM_LOADER_DATA: u32 = 2;
pub const MEM_BS_CODE: u32 = 3;
pub const MEM_BS_DATA: u32 = 4;
pub const MEM_CONVENTIONAL: u32 = 7;
pub const MEM_RUNTIME_CODE: u32 = 5;
pub const MEM_RUNTIME_DATA: u32 = 6;
pub const MEM_SILICA_KERNEL: u32 = 0x8000_0001;
pub const MEM_SILICA_RAMDISK: u32 = 0x8000_0002;
pub const MEM_SILICA_CRASH: u32 = 0x8000_0003;

#[repr(C)]
pub struct TextOutput {
    reset: *const c_void,
    pub output_string: unsafe extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
}

pub const MEM_RESERVED: u32 = 0;
pub const MEM_MMIO: u32 = 11;
pub const MEM_MMIO_PORT: u32 = 12;
pub const MEMORY_RUNTIME: u64 = 1 << 63;

#[repr(C)]
pub struct BlockIo {
    revision: u64,
    pub media: *const BlockIoMedia,
    reset: usize,
    pub read_blocks: unsafe extern "efiapi" fn(*mut BlockIo, u32, u64, usize, *mut u8) -> Status,
    pub write_blocks: unsafe extern "efiapi" fn(*mut BlockIo, u32, u64, usize, *const u8) -> Status,
    pub flush_blocks: unsafe extern "efiapi" fn(*mut BlockIo) -> Status,
}

#[repr(C)]
pub struct BlockIoMedia {
    pub media_id: u32,
    removable: u8,
    pub present: u8,
    pub logical_partition: u8,
    pub read_only: u8,
    write_caching: u8,
    pub block_size: u32,
    io_align: u32,
    pub last_block: u64,
}

pub const PATH_END: (u8, u8) = (0x7F, 0xFF);
pub const PATH_PARTITION: (u8, u8) = (4, 1);

pub const TCG2: Guid = Guid(0x607F_766C, 0x7455, 0x42BE, [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F]);

#[repr(C)]
pub struct Tcg2 {
    pub get_capability: unsafe extern "efiapi" fn(*mut Tcg2, *mut u8) -> Status,
    get_event_log: usize,
    pub hash_log_extend_event: unsafe extern "efiapi" fn(*mut Tcg2, u64, u64, u64, *const u8) -> Status,
    pub submit_command: unsafe extern "efiapi" fn(*mut Tcg2, u32, *const u8, u32, *mut u8) -> Status,
}

pub const TCG2_SHA256: u32 = 2;
pub const EV_IPL: u32 = 0x0D;
