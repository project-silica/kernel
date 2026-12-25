#![no_std]
#![deny(unsafe_code)]

macro_rules! ctor {
    ($(#[$m:meta])* $v:vis fn $name:ident() -> $t:ty $body:block) => {
        $(#[$m])* $v const fn $name() -> $t $body
    };
}

pub mod arm;
pub mod boot;
pub mod cap;
pub mod crash;
pub use silica_formats::{acpi, elf, ramdisk};
pub mod amd64;
pub mod amd_vi;
#[cfg(test)]
mod exhaustive;
pub mod hal;
pub mod ident;
pub mod ipc;
pub mod kernel;
pub mod lock;
pub mod log;
pub mod mem;
mod order;
#[cfg(kani)]
mod proofs;
pub mod refusal;
pub mod riscv;
pub mod riscv_acpi;
pub mod riscv_iommu;
pub mod root;
pub mod sched;
pub mod smmu_v3;
pub mod smp;
mod tally;
pub mod thread;
pub mod untyped;
pub mod vm;
pub mod watch;

pub use kernel::Kernel;

pub const fn tuned(set: Option<&str>, default: u64) -> u64 {
    let Some(s) = set else { return default };
    let b = s.as_bytes();
    assert!(!b.is_empty(), "a SILICA_TUNE_ variable is set to nothing");
    let (mut v, mut i) = (0u64, 0);
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "a SILICA_TUNE_ variable is not a decimal number");
        v = v * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    v
}

mod sync {
    pub(crate) use core::hint::spin_loop as spin;
    pub(crate) use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
}

pub const BOOT_BANNER: &str = "BOOT OK";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatus {
    Success = 0x10,
    Failure = 0x11,
}

impl ExitStatus {
    pub const fn code(self) -> u8 {
        self as u8
    }
}
