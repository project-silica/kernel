mod cpu;
#[cfg(feature = "harness")]
mod harness;
mod machine;
mod paging;
mod sbi;

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel_core::boot::{KERNEL_BASE, PHYS_MAP_BASE, Region, RegionKind, RegionTable};

pub const SUPERVISOR_EXTERNAL: u32 = 9;
const STACK_SIZE: usize = 64 << 10;
const FAULT_STACK_SIZE: usize = 16 << 10;

#[repr(C, align(4096))]
struct Stack<const N: usize>(UnsafeCell<[u8; N]>);
unsafe impl<const N: usize> Sync for Stack<N> {}
#[unsafe(link_section = ".boot_stack")]
static BOOT_STACK: Stack<STACK_SIZE> = Stack(UnsafeCell::new([0; STACK_SIZE]));
static FAULT_STACK: Stack<FAULT_STACK_SIZE> = Stack(UnsafeCell::new([0; FAULT_STACK_SIZE]));
static FAULTED: AtomicU32 = AtomicU32::new(0);

static BOOT_TABLES: [paging::Table; 4] = [const { paging::Table::new() }; 4];

global_asm!(
    r#"
.section .text.boot, "ax"
.global _start
_start:
    csrw sie, zero
    csrci sstatus, 2
    csrw sscratch, zero
    mv tp, zero
    mv s0, a0
    mv s1, a1
    rdtime s2
    lla s3, _start
    lla t0, __bss_start
    lla t1, __bss_end
1:  bgeu t0, t1, 2f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 1b
2:  lla t0, {tables}
    li t6, 4096
    add t1, t0, t6
    add t2, t1, t6
    add t3, t2, t6
    srli t4, t1, 2
    ori t4, t4, 1
    li t5, 511 * 8
    add t5, t5, t0
    sd t4, 0(t5)
    srli t4, t3, 2
    ori t4, t4, 1
    li t5, 256 * 8
    add t5, t5, t0
    sd t4, 0(t5)
    srli t4, t2, 2
    ori t4, t4, 1
    li t5, 510 * 8
    add t5, t5, t1
    sd t4, 0(t5)
    srli t4, s3, 2
    ori t4, t4, {code}
    li t5, 1 << 19
    lla t6, __kernel_end
    sub t6, t6, s3
    li a2, 1 << 21
3:  sd t4, 0(t2)
    add t4, t4, t5
    addi t2, t2, 8
    sub t6, t6, a2
    bgtz t6, 3b
    li t4, {data}
    li t5, 1 << 28
    li t6, 512
4:  sd t4, 0(t3)
    add t4, t4, t5
    addi t3, t3, 8
    addi t6, t6, -1
    bnez t6, 4b
    li t1, {base}
    lla t2, 6f
    sub t2, t2, s3
    add t1, t1, t2
    csrw stvec, t1
    srli t0, t0, 12
    li t1, {mode}
    or t0, t0, t1
    sfence.vma
    csrw satp, t0
    lla a1, 7f
    li a0, 8f - 7f
    li a2, 0
    li a6, 0
    li a7, {console}
    ecall
    li a0, 0
    li a1, 1
    li a6, 0
    li a7, {power}
    ecall
5:  wfi
    j 5b
7:  .ascii "ERROR: kernel: this processor has no Sv48 page tables\r\n"
8:
.balign 4
6:  lla sp, {stack}
    li t0, {size}
    add sp, sp, t0
    lla t0, trap_entry
    csrw stvec, t0
    mv a0, s0
    mv a1, s1
    mv a2, s2
    mv a3, s3
    mv s0, zero
    mv ra, zero
    call {kmain}
9:  j 9b
"#,
    tables = sym BOOT_TABLES,
    code = const paging::WRITE | kernel_core::riscv::PTE_X,
    data = const paging::WRITE,
    base = const KERNEL_BASE,
    mode = const paging::SV48,
    console = const sbi::DBCN,
    power = const sbi::SRST,
    stack = sym BOOT_STACK,
    size = const STACK_SIZE,
    kmain = sym kmain,
);

static IMAGE: AtomicU64 = AtomicU64::new(0);

fn kernel_phys(v: u64) -> u64 {
    v - KERNEL_BASE + IMAGE.load(Ordering::Relaxed)
}

fn io_bits() -> u64 {
    0
}

fn read_satp() -> u64 {
    let v: u64;
    unsafe { asm!("csrr {}, satp", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

fn counter() -> u64 {
    let v: u64;
    unsafe { asm!("rdtime {}", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

static CONSOLE_UP: AtomicBool = AtomicBool::new(false);

fn write_bytes(s: &[u8]) {
    if CONSOLE_UP.load(Ordering::Relaxed) {
        s.iter().for_each(|&b| sbi::put(b));
    }
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

fn halt() -> ! {
    #[cfg(feature = "harness")]
    harness::exit(kernel_core::ExitStatus::Failure);
    loop {
        unsafe { asm!("csrw sie, zero", "wfi", options(nomem, nostack)) }
    }
}

fn refuse(why: core::fmt::Arguments<'_>) -> ! {
    let _ = write!(Out, "ERROR: kernel: {why}\r\n");
    #[cfg(feature = "harness")]
    harness::exit(kernel_core::ExitStatus::Failure);
    sbi::power_off(true);
    halt()
}

fn backtrace(first: u64, mut fp: u64, sp: u64) {
    let _ = write!(Out, "#0 {first:#018x}\r\n");
    let boot_top = BOOT_STACK.0.get() as u64 + STACK_SIZE as u64;
    let Some(hi) = [boot_top].into_iter().find(|&top| (top - STACK_SIZE as u64 - paging::PAGE..top).contains(&sp)) else { return };
    for n in 1..32 {
        if !(fp.is_multiple_of(16) && fp >= (sp + 16).max(hi - STACK_SIZE as u64 + 16) && fp <= hi) {
            break;
        }
        let (next, ret) = unsafe { (*((fp - 16) as *const u64), *((fp - 8) as *const u64)) };
        if ret == 0 {
            break;
        }
        let _ = write!(Out, "#{n} {ret:#018x}\r\n");
        if next <= fp {
            break;
        }
        fp = next;
    }
}

fn after_panic() -> ! {
    #[cfg(feature = "harness")]
    if harness::listens() {
        halt();
    }
    let _ = write!(Out, "kernel: resetting the machine\r\n");
    sbi::reset();
    halt()
}

pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = write!(Out, "\r\nPANIC: {}\r\n", info.message());
    if let Some(l) = info.location() {
        let _ = write!(Out, "  at {}:{}\r\n", l.file(), l.line());
    }
    let _ = write!(Out, "  backtrace (link addresses):\r\n");
    let (pc, fp, sp): (u64, u64, u64);
    unsafe { asm!("auipc {}, 0", "mv {}, s0", "mv {}, sp", out(reg) pc, out(reg) fp, out(reg) sp, options(nomem, nostack)) }
    backtrace(pc, fp, sp);
    after_panic()
}

extern "C" fn kernel_fault(cause: u64, pc: u64, value: u64, fp: u64, sp: u64) -> ! {
    let _ = write!(
        Out,
        "\r\nPANIC: kernel exception (cause {cause:#x}) at {pc:#x}, value {value:#x}, stack {sp:#x}\r\n  backtrace (link addresses):\r\n"
    );
    backtrace(pc, fp, sp);
    after_panic()
}

struct RegionCell(UnsafeCell<RegionTable>);
unsafe impl Sync for RegionCell {}
static REGIONS: RegionCell = RegionCell(UnsafeCell::new(RegionTable::new()));

extern "C" fn kmain(hart: u64, tree: u64, _started: u64, image: u64) -> ! {
    IMAGE.store(image, Ordering::Relaxed);
    CONSOLE_UP.store(sbi::has(sbi::DBCN), Ordering::Relaxed);
    let (major, minor) = sbi::version();
    let Some(blob) = machine::Blob::find(tree) else { refuse(format_args!("the firmware gave no device tree")) };
    let machine = machine::Machine::read(&blob, hart).unwrap_or_else(|why| refuse(format_args!("{why}")));
    let [start, _, _, _, end] = paging::image();
    let mut found = [Region { base: 0, len: 0, kind: 0, reserved: 0 }; 128];
    let n = machine.memory(&blob, (kernel_phys(start), kernel_phys(end)), &mut found).unwrap_or_else(|why| refuse(format_args!("{why}")));
    let table = unsafe { &mut *REGIONS.0.get() };
    table.fill(&found[..n]);
    if !table.reserve(paging::DIRECT_MAX, u64::MAX) {
        refuse(format_args!("the memory map has too many ranges"));
    }
    let usable: u64 = table.as_slice().iter().filter(|r| r.kind == RegionKind::Usable as u32).map(|r| r.len).sum();
    let _ = write!(
        Out,
        "silica: riscv64, {} MiB free, counter {} Hz, hart {hart} of {}, SBI {major}.{minor}, image at {image:#x}\r\n",
        usable >> 20,
        machine.frequency,
        machine.harts().len()
    );
    let root = paging::build(table);
    paging::verify_image();
    paging::verify_stack(BOOT_STACK.0.get() as u64 + STACK_SIZE as u64);
    let _ = write!(Out, "kernel: Sv48 tables at {root:#x}: text read-execute, constants read-only, data read-write, one mapping each\r\n");
    for r in table.as_slice() {
        let _ = write!(Out, "kernel: memory {:#x}..{:#x} kind {}\r\n", r.base, r.base + r.len, r.kind);
    }
    #[cfg(feature = "harness")]
    {
        harness::words(kernel_core::boot::Cmdline(machine.cmdline));
        harness::deliberate(kernel_core::boot::Cmdline(machine.cmdline));
    }
    let words = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + blob.at) as *const u8, 4) };
    let _ = write!(Out, "kernel: the direct map reads the device tree at {:#x}: {words:x?}\r\n", blob.at);
    refuse(format_args!("no root task: this kernel cannot start one yet"))
}
