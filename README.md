# kernel

The Silica capability microkernel (`no_std`, zero heap, zero external runtime crates) and its ABI/boot/syscall crates. See [spec/SPEC.md](../spec/SPEC.md) sections 1 to 5.

## Workspace Crates

| Crate | Role |
| --- | --- |
| `abi` | Private kernel ABI (`Syscall`, `ObjectType`, `Rights`, `Error`, `MsgInfo`, `RootInfo`). `#![forbid(unsafe_code)]`. |
| `formats` | Shared untrusted-input parsers (`acpi`, `blake2s`, `elf`, `font`, `ramdisk`), the boot signature and a package's (`bootsig`, `pkgsig`: Ed25519 and ML-DSA-87 together, with `ed25519`, `mldsa`, `sha512`, `shake`; signing behind the `sign` feature, for host tools only) and TPM 2.0 commands with sealing to PCRs (`tpm2`). `#![forbid(unsafe_code)]`. |
| `accel` (`silica-accel`) | Operations a processor may have instructions for (SHA-256, CRC-32, AES-128-GCM, ChaCha20, Poly1305, BLAKE2s's compression), chosen once from the kernel's feature block, with portable code where an instruction is missing. For programs only: no other crate here may depend on it (`tools/check-deps.sh`). BLAKE2s itself is `formats`', whose `Hasher` takes the compression function as a parameter; the loader uses the safe `Portable` one. |
| `kernel-core` | Arch-independent kernel: capabilities/CDT (`cap.rs`), `untyped.rs`, `thread.rs`, `ipc.rs`, `sched.rs`, `smp.rs`, `vm.rs`, `watch.rs`, `crash.rs`, `root.rs`, `kernel.rs`. Host-testable under Miri/Loom/Kani/libFuzzer; `unsafe` confined to `mem.rs`. |
| `kernel` | Architecture HAL (`arch/amd64`, `arch/aarch64`, `arch/riscv64`) and kernel binary. Both `amd64` and `aarch64` boot SMP and run full userspace/systest suites (`amd64` includes VT-d IOMMU + interrupt remapping; `aarch64` uses GICv3 + ITS). `riscv64` boots SMP from the signed UEFI loader and ACPI (Sv48, PLIC, Sstc or the SBI timer) at a random address and runs `roottest`; it has no IOMMU, message interrupts or userspace yet. |
| `libsys` | Typed userspace syscall wrappers, `IpcBuffer`, and monotonic clock. `block`: the thread block every thread's thread pointer points at (amd64 FS base, aarch64 `TPIDR_EL0`, riscv64 `tp`): its IPC buffer's address and a word for the runtime, at fixed offsets, so a program with any runtime (silica-rt, Rust std, C) finds its own per thread; `thread_entry` starts a new thread on a record at its stack top. `Cap::SAME` in `thread_configure`: the new thread gets the caller's own CapSpace, address space or fault endpoint, so a program's threads report their faults where its first does without the program holding that endpoint. |
| `boot-uefi` | `no_std` UEFI loader for `amd64`, `aarch64` and `riscv64` (which LLVM links as ELF; `silica-image --efi` makes it the EFI program): loads kernel + ramdisk + cmdline and boots them only when `SILICA\BOOT.SIG` is the signature of exactly those three by the keys the loader was built with (`SILICA_BOOT_KEYS`; a loader built with none boots nothing) at an epoch no lower than the highest this machine has booted (`SilicaBootEpoch`); measures the command line (PCR 8) and the signed statement (PCR 9) into the TPM; keeps the machine's secret sealed in the TPM to PCRs 4, 7 and 11 and extends PCR 11 once it is out, so nothing after the loader can ask for it; applies KASLR, validates memory map, preserves warm-reset crash record, hands over `BootInfo`. |
| `roottest` | In-OS kernel test and micro-benchmark root task (`tests/inos-{amd64,aarch64,riscv64}.txt`). |

## Key Entry Points

- `abi/src/lib.rs` (all 27 syscalls & 10 object types), `kernel-core/src/kernel.rs` (dispatcher), `kernel-core/src/ipc.rs` (fastpath), `kernel-core/src/cap.rs` (CDT & `CapNotice`), `kernel/arch/amd64/cpu.rs` & `kernel/arch/aarch64/cpu.rs` (entry/exit).

## Local Checks

```sh
cargo test --manifest-path kernel/Cargo.toml -p kernel-core       # host unit, model, hostile, sched tests
./tools/boot.sh --test <name>                                     # single in-OS test (amd64; add --arch aarch64)
./tools/test.sh --fast --repo kernel                              # lint + host + builds + fast guests
./tools/bench.sh --only insns                                     # exact instruction counts on hot paths
./tools/fuzz.sh --repo kernel --target syscalls                   # syscall grammar fuzzer
```

License: MIT OR Apache-2.0.
