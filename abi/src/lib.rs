#![no_std]
#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("Silica requires a 64-bit target");

pub mod root;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Syscall {
    Call = 0,
    Send = 1,
    Recv = 2,
    ReplyRecv = 3,
    Yield = 4,
    Retype = 5,
    CapCopy = 6,
    CapMove = 7,
    CapDelete = 8,
    CapRevoke = 9,
    Map = 10,
    Unmap = 11,
    ThreadConfigure = 12,
    ThreadStart = 13,
    ThreadControl = 14,
    PortIo = 15,
    IrqBind = 16,
    IrqAck = 17,
    Inspect = 18,
    Console = 19,
    PowerOff = 20,
    SchedConfigure = 21,
    DeviceAttach = 22,
    SignalRecv = 23,
    IrqWatch = 24,
    IrqQuiet = 25,
    CapNotice = 26,
    Protect = 27,
    ThreadRegs = 28,
    Grow = 29,
}

impl Syscall {
    pub const COUNT: u64 = 30;

    pub const fn from_u64(n: u64) -> Option<Syscall> {
        Some(match n {
            0 => Syscall::Call,
            1 => Syscall::Send,
            2 => Syscall::Recv,
            3 => Syscall::ReplyRecv,
            4 => Syscall::Yield,
            5 => Syscall::Retype,
            6 => Syscall::CapCopy,
            7 => Syscall::CapMove,
            8 => Syscall::CapDelete,
            9 => Syscall::CapRevoke,
            10 => Syscall::Map,
            11 => Syscall::Unmap,
            12 => Syscall::ThreadConfigure,
            13 => Syscall::ThreadStart,
            14 => Syscall::ThreadControl,
            15 => Syscall::PortIo,
            16 => Syscall::IrqBind,
            17 => Syscall::IrqAck,
            18 => Syscall::Inspect,
            19 => Syscall::Console,
            20 => Syscall::PowerOff,
            21 => Syscall::SchedConfigure,
            22 => Syscall::DeviceAttach,
            23 => Syscall::SignalRecv,
            24 => Syscall::IrqWatch,
            25 => Syscall::IrqQuiet,
            26 => Syscall::CapNotice,
            27 => Syscall::Protect,
            28 => Syscall::ThreadRegs,
            29 => Syscall::Grow,
            _ => return None,
        })
    }
}

pub const IRQ_LEVEL: u64 = 1;
pub const IRQ_ACTIVE_LOW: u64 = 2;
pub const IRQ_MSI: u64 = 4;
pub const MAP_WRITE_COMBINE: u64 = 1 << 8;
pub const MAP_GUARDED: u64 = 1 << 9;
pub const MAP_PKEY_SHIFT: u32 = 12;
pub const MAP_PKEY_MASK: u64 = 0xF << MAP_PKEY_SHIFT;
pub const FRAME_CACHED: u64 = 1 << 8;
pub const ASPACE_IO: u64 = 1 << 8;
pub const ASPACE_ISOLATED: u64 = 1 << 9;
pub const INSPECT_ISOLATED: u64 = 1 << 16;
pub const INSPECT_DERIVED: u64 = 1 << 17;
pub const CONSOLE_MORE: u64 = 1 << 63;

pub const IRQ_LINES: u64 = 192;

pub const THREAD_INACTIVE: u64 = 0;
pub const THREAD_RUNNABLE: u64 = 1;
pub const THREAD_SENDING: u64 = 2;
pub const THREAD_RECEIVING: u64 = 3;
pub const THREAD_REPLY: u64 = 4;
pub const THREAD_THROTTLED: u64 = 5;

pub const LISTEN_SHIFT: u32 = 32;
pub const KEEP: u64 = u64::MAX;
pub const SAME: u64 = u64::MAX - 1;
pub const NONBLOCK: u64 = 1 << 63;
pub const CALL_TIMEOUT_SHIFT: u32 = 32;
pub const CALL_SLOT: u64 = (1 << CALL_TIMEOUT_SHIFT) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    Untyped = 1,
    CapSpace = 2,
    Thread = 3,
    AddressSpace = 4,
    Frame = 5,
    Endpoint = 6,
    Notification = 7,
    SchedContext = 8,
    Hw = 9,
    Vcpu = 10,
}

impl ObjectType {
    pub fn storage_bits(self, bits: u64) -> Result<u8, Error> {
        match self {
            Self::Untyped if (SLOT_BITS as u64..=UNTYPED_MAX_BITS as u64).contains(&bits) => Ok(bits as u8),
            Self::Frame if (PAGE_BITS as u64..=UNTYPED_MAX_BITS as u64).contains(&(bits & !FRAME_CACHED)) => Ok(bits as u8),
            Self::CapSpace if (1..=32).contains(&bits) => Ok(bits as u8 + SLOT_BITS),
            Self::AddressSpace if (ASPACE_MIN_BITS as u64..=30).contains(&(bits & !(ASPACE_IO | ASPACE_ISOLATED))) => Ok(bits as u8),
            Self::Thread => Ok(THREAD_BITS),
            Self::Endpoint | Self::Notification => Ok(ENDPOINT_BITS),
            Self::SchedContext if bits == 0 => Ok(SCHED_BITS),
            Self::SchedContext if (SCHED_BITS as u64..=SCHED_MAX_BITS as u64).contains(&bits) => Ok(bits as u8),
            Self::Vcpu => Err(Error::Unsupported),
            _ => Err(Error::BadArg),
        }
    }

    pub const fn from_u64(n: u64) -> Option<ObjectType> {
        Some(match n {
            1 => ObjectType::Untyped,
            2 => ObjectType::CapSpace,
            3 => ObjectType::Thread,
            4 => ObjectType::AddressSpace,
            5 => ObjectType::Frame,
            6 => ObjectType::Endpoint,
            7 => ObjectType::Notification,
            8 => ObjectType::SchedContext,
            9 => ObjectType::Hw,
            10 => ObjectType::Vcpu,
            _ => return None,
        })
    }
}

pub const PAGE_BITS: u8 = 12;
pub const LARGE_BITS: u8 = 21;
pub const GIGA_BITS: u8 = 30;
pub const SLOT_BITS: u8 = 6;
pub const THREAD_BITS: u8 = 12;
pub const ENDPOINT_BITS: u8 = 6;
pub const SCHED_BITS: u8 = 8;
pub const SCHED_MAX_BITS: u8 = 13;
pub const fn sched_bits(cpus: usize) -> u8 {
    let cpus = if cpus > 63 {
        63
    } else if cpus == 0 {
        1
    } else {
        cpus
    };
    ((cpus + 1) * 128).next_power_of_two().trailing_zeros() as u8
}
pub const SCHED_FAIR: u64 = 0;
pub const SCHED_DEADLINE: u64 = 1;
pub const SCHED_DEFAULT_WEIGHT: u64 = 1024;
pub const SCHED_MAX_WEIGHT: u64 = 1 << 20;
pub const SCHED_CPU_MASK: u64 = 1 << 63;
pub const ASPACE_MIN_BITS: u8 = 13;
pub const UNTYPED_MAX_BITS: u8 = 47;
pub const RETYPE_MAX: u64 = 256;
pub const MAP_MAX_ENTRIES: u64 = 1 << 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(pub u8);

impl Rights {
    pub const READ: Rights = Rights(1);
    pub const WRITE: Rights = Rights(2);
    pub const EXEC: Rights = Rights(4);
    pub const GRANT: Rights = Rights(8);
    pub const ALL: Rights = Rights(15);
    pub const NONE: Rights = Rights(0);

    pub const fn has(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    BadSyscall = 1,
    BadCap = 2,
    WrongType = 3,
    NoRights = 4,
    BadArg = 5,
    NoMemory = 6,
    SlotFull = 7,
    Mapped = 8,
    Overlap = 9,
    WouldBlock = 10,
    Timeout = 11,
    Gone = 12,
    NoCaller = 13,
    InUse = 14,
    Unsupported = 15,
    TooDeep = 16,
    Overload = 17,
    NoTime = 18,
}

impl Error {
    pub const fn result(code: u64) -> Result<(), Error> {
        Err(match code {
            0 => return Ok(()),
            2 => Error::BadCap,
            3 => Error::WrongType,
            4 => Error::NoRights,
            5 => Error::BadArg,
            6 => Error::NoMemory,
            7 => Error::SlotFull,
            8 => Error::Mapped,
            9 => Error::Overlap,
            10 => Error::WouldBlock,
            11 => Error::Timeout,
            12 => Error::Gone,
            13 => Error::NoCaller,
            14 => Error::InUse,
            15 => Error::Unsupported,
            16 => Error::TooDeep,
            17 => Error::Overload,
            18 => Error::NoTime,
            _ => Error::BadSyscall,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgInfo(pub u64);

impl MsgInfo {
    pub const NOTIFIED: MsgInfo = MsgInfo(1 << 13);
    pub const MAX_WORDS: usize = 1000;
    pub const MAX_CAPS: usize = 4;
    pub const REG_WORDS: usize = 4;

    pub const fn new(label: u64, words: usize) -> MsgInfo {
        MsgInfo(label << 16 | (words as u64 & 0x3ff))
    }
    pub const fn with_caps(label: u64, words: usize, caps: usize) -> MsgInfo {
        MsgInfo(label << 16 | (caps as u64 & 7) << 10 | (words as u64 & 0x3ff))
    }
    pub const fn label(self) -> u64 {
        self.0 >> 16
    }
    pub const fn caps(self) -> usize {
        let n = (self.0 >> 10 & 7) as usize;
        if n > Self::MAX_CAPS { Self::MAX_CAPS } else { n }
    }
    pub const fn words(self) -> usize {
        let n = (self.0 & 0x3ff) as usize;
        if n > Self::MAX_WORDS { Self::MAX_WORDS } else { n }
    }
}

pub const IPC_BUFFER_BITS: u8 = 13;
pub const IPC_CAPS: usize = 8000;
pub const IPC_RECV: usize = 8032;
pub const IPC_RECV_TYPES: usize = 8064;
pub const IPC_BADGES: usize = 8072;
pub const IPC_CAP_SLOT: u64 = (1 << 56) - 1;
pub const IPC_CAP_RIGHTS_SHIFT: u32 = 56;
pub const IPC_CAP_DERIVE: u64 = 0;
pub const IPC_CAP_DUPLICATE: u64 = 1;
pub const IPC_CAP_MOVE: u64 = 2;
pub const IPC_CAP_MINT: u64 = 3;

pub const FAULT_LABEL: u64 = 0xFFFF_0000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Fault {
    Page = 1,
    Instruction = 2,
    Exception = 3,
}

pub const FAULT_PRESENT: u64 = 1;
pub const FAULT_WRITE: u64 = 2;
pub const FAULT_FETCH: u64 = 4;

pub const FAULT_RESUME: u64 = 1;
pub const FAULT_MAP: u64 = 2;
pub const FAULT_CONTINUE: u64 = 3;

pub const REGS_READ: u64 = 0;
pub const REGS_WRITE: u64 = 1;
pub const REGS_INCLUDE_FPU: u64 = 1 << 8;

pub const REGS_VERSION: u32 = 1;
pub const REGS_HAS_FPU: u32 = 1;
pub const ARCH_AMD64: u32 = 1;
pub const ARCH_AARCH64: u32 = 2;
pub const ARCH_RISCV64: u32 = 3;

pub const THREAD_REGS_WORDS: usize = 40;
pub const THREAD_FPU_BYTES: usize = 3072;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ThreadRegsBuf {
    pub version: u32,
    pub arch: u32,
    pub flags: u32,
    pub fpu_size: u32,
    pub fault_kind: u64,
    pub fault_addr: u64,
    pub fault_code: u64,
    pub tls_base: u64,
    pub regs: [u64; THREAD_REGS_WORDS],
    pub fpu: [u8; THREAD_FPU_BYTES],
}

const _: () = assert!(core::mem::size_of::<ThreadRegsBuf>() <= (1 << PAGE_BITS));
