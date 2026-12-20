//! Readers for the two file formats the system boots from: ELF64 images
//! ([`elf`]) and the initial ramdisk archive ([`ramdisk`]); the firmware's
//! ACPI tables ([`acpi`]); the console font ([`font`]); and the hash
//! the loader conditions boot entropy with ([`blake2s`]); TPM 2.0 commands
//! and answers as bytes ([`tpm2`]); the boot signature and a package's ([`bootsig`], [`pkgsig`]:
//! Ed25519 and ML-DSA-87 together, over [`sha512`] and [`shake`]); a disk's
//! partition table ([`gpt`]) and the two system slots of an installed one
//! ([`slots`]). Shared by the
//! loader, the kernel and userspace. They trust nothing in the bytes they
//! are given: every offset is checked before use, and malformed input is an
//! error or "not found", never a panic.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("Silica formats require a 64-bit target");

pub mod acpi;
pub mod blake2s;
pub mod bootsig;
pub mod ed25519;
pub mod elf;
pub mod font;
pub mod gpt;
pub mod mldsa;
pub mod pkgsig;
pub mod ramdisk;
pub mod sha512;
pub mod shake;
pub mod slots;
pub mod tpm2;
