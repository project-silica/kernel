#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("Silica formats require a 64-bit target");

pub mod acpi;
pub mod blake2s;
pub mod bootsig;
pub mod ed25519;
pub mod elf;
pub mod fdt;
pub mod font;
pub mod gpt;
pub mod mldsa;
pub mod pkgsig;
pub mod ramdisk;
pub mod sha512;
pub mod shake;
pub mod slots;
pub mod tpm2;
