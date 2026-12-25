mod cpu;
mod hal;
#[cfg(feature = "harness")]
mod harness;
mod machine;
mod paging;
mod plic;
mod sbi;
mod smp;

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use cpu::{Pending, PerCpu, percpu};
use hal::{Riscv, io_bits, kernel};
use kernel_core::Kernel;
use kernel_core::boot::{Cmdline, KERNEL_BASE, PHYS_MAP_BASE, Region, RegionKind, RegionTable};
use kernel_core::hal::Hal;
use kernel_core::riscv::{CAUSE_ECALL, CAUSE_ILLEGAL, Isa};
use kernel_core::root::RootSpec;
use machine::{Blob, Hart, Machine, NO_CONTEXT};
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
static CONSOLE_LOCK: kernel_core::lock::Lock = kernel_core::lock::Lock::new();
static CONSOLE: kernel_core::log::TxRing<16384> = kernel_core::log::TxRing::new();
static CONSOLE_DUE: AtomicU64 = AtomicU64::new(u64::MAX);

const CONSOLE_DRAIN_NS: u64 = 1_400_000;
const CONSOLE_TURN_NS: u64 = 350_000;

fn console_feed(now: u64) {
    let clock = &kernel().hal;
    while clock.now().saturating_sub(now) < CONSOLE_TURN_NS
        && let Some(b) = CONSOLE.take()
    {
        sbi::put(b);
    }
    CONSOLE_DUE.store(if CONSOLE.pending() { now.saturating_add(CONSOLE_DRAIN_NS) } else { u64::MAX }, Ordering::Relaxed);
}

fn console_drain(now: u64) {
    if CONSOLE_DUE.load(Ordering::Relaxed) > now {
        return;
    }
    CONSOLE_LOCK.lock();
    console_feed(now);
    CONSOLE_LOCK.unlock();
}

fn console(bytes: &[u8], now: u64) {
    if CONSOLE_UP.load(Ordering::Relaxed) {
        CONSOLE_LOCK.lock();
        CONSOLE.put(bytes);
        console_feed(now);
        CONSOLE_LOCK.unlock();
    }
}

fn write_bytes(s: &[u8]) {
    if CONSOLE_UP.load(Ordering::Relaxed) {
        core::iter::from_fn(|| CONSOLE.take()).chain(s.iter().copied()).for_each(sbi::put);
    }
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_bytes(s.as_bytes());
        record(s.as_bytes());
        Ok(())
    }
}

static CRASH: AtomicU64 = AtomicU64::new(0);
static RECORD: kernel_core::crash::Recorder = kernel_core::crash::Recorder::new();

fn crash_region() -> Option<&'static mut [u8]> {
    let at = CRASH.load(Ordering::Relaxed);
    (at != 0)
        .then(|| unsafe { core::slice::from_raw_parts_mut((PHYS_MAP_BASE + at) as *mut u8, kernel_core::crash::REGION_BYTES as usize) })
}

fn record(bytes: &[u8]) {
    RECORD.say(crash_region, bytes);
}

fn last_panic(at: u64) -> &'static [u8] {
    struct Kept(UnsafeCell<[u8; silica_abi::root::LAST_PANIC]>);
    unsafe impl Sync for Kept {}
    static KEPT: Kept = Kept(UnsafeCell::new([0; silica_abi::root::LAST_PANIC]));
    CRASH.store(at, Ordering::Relaxed);
    let Some(region) = crash_region() else { return &[] };
    let kept = unsafe { &mut *KEPT.0.get() };
    RECORD.start(region, kept, |was, text| {
        let _ = write!(Out, "kernel: the last boot (boot {was}) ended in a panic; its record:\r\n");
        write_bytes(text);
        let _ = write!(Out, "\r\nkernel: end of the last boot's record\r\n");
    })
}

static PANICKING: AtomicBool = AtomicBool::new(false);
static STOPPED: AtomicUsize = AtomicUsize::new(0);

fn stop_others() -> Option<(usize, usize)> {
    if PANICKING.swap(true, Ordering::AcqRel) || cpu::installed() == 0 {
        return None;
    }
    let me = percpu().index;
    let mut others = 0;
    for c in (0..kernel_core::smp::MAX_CPUS).map_while(cpu::percpu_of) {
        if c.index != me && c.online.load(Ordering::Acquire) {
            sbi::interrupt(c.hart.id);
            others += 1;
        }
    }
    if others == 0 {
        return None;
    }
    for _ in 0..50_000_000u64 {
        if STOPPED.load(Ordering::Acquire) == others {
            break;
        }
        core::hint::spin_loop();
    }
    Some((STOPPED.load(Ordering::Acquire), others))
}

fn halt() -> ! {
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
    let mut tops = core::iter::once(boot_top)
        .chain((1..kernel_core::smp::MAX_CPUS).filter_map(cpu::percpu_of).map(|p| p.kstack_top.load(Ordering::Relaxed)));
    let Some(hi) = tops.find(|&top| (top - STACK_SIZE as u64 - paging::PAGE..top).contains(&sp)) else { return };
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

fn after_panic(stopped: Option<(usize, usize)>) -> ! {
    if let Some((got, total)) = stopped {
        let _ = write!(Out, "kernel: {got} of {total} other processors stopped\r\n");
    }
    RECORD.seal(crash_region());
    #[cfg(feature = "harness")]
    if harness::listens() {
        harness::exit(kernel_core::ExitStatus::Failure);
        halt();
    }
    let _ = write!(Out, "kernel: resetting the machine\r\n");
    sbi::reset();
    halt()
}

pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let stopped = stop_others();
    RECORD.begin(crash_region(), |last| CONSOLE.recent(last));
    let _ = write!(Out, "\r\nPANIC: {}\r\n", info.message());
    if let Some(l) = info.location() {
        let _ = write!(Out, "  at {}:{}\r\n", l.file(), l.line());
    }
    let _ = write!(Out, "  backtrace (link addresses):\r\n");
    let (pc, fp, sp): (u64, u64, u64);
    unsafe { asm!("auipc {}, 0", "mv {}, s0", "mv {}, sp", out(reg) pc, out(reg) fp, out(reg) sp, options(nomem, nostack)) }
    backtrace(pc, fp, sp);
    after_panic(stopped)
}

extern "C" fn kernel_fault(cause: u64, pc: u64, value: u64, fp: u64, sp: u64) -> ! {
    let stopped = stop_others();
    RECORD.begin(crash_region(), |last| CONSOLE.recent(last));
    let _ = write!(
        Out,
        "\r\nPANIC: kernel exception (cause {cause:#x}) at {pc:#x}, value {value:#x}, stack {sp:#x}\r\n  backtrace (link addresses):\r\n"
    );
    backtrace(pc, fp, sp);
    after_panic(stopped)
}

extern "C" fn user_trap(cause: u64) -> ! {
    let k = kernel();
    handle_trap(k, cause);
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
    unsafe { asm!("tail {r}", r = sym cpu::restore_user, options(noreturn)) }
}

#[inline(always)]
fn handle_trap(k: &'static Kernel<Riscv>, cause: u64) {
    percpu().mode.enter_kernel();
    k.enter();
    if cause == CAUSE_ECALL {
        k.syscall();
        return;
    }
    if cause >> 63 != 0 {
        irq(true);
        return;
    }
    if cause == CAUSE_ILLEGAL && k.hal.float_wanted(&k.phys, k.current()) {
        return;
    }
    let value: u64;
    unsafe { asm!("csrr {}, stval", out(reg) value, options(nomem, nostack, preserves_flags)) }
    let leaf = |at: u64| {
        if at < Riscv::USER_TOP { paging::walk((read_satp() & paging::PPN) << 12, at).0 } else { 0 }
    };
    match kernel_core::riscv::user_fault(cause, value, leaf) {
        Some((kind, address, detail)) => k.fault(kind, address, detail),
        None => hal::flush_current(),
    }
}

fn irq(locked: bool) {
    let k = kernel();
    loop {
        let pending = Pending::read();
        if !pending.any() {
            return;
        }
        if pending.software() {
            cpu::clear_software();
            if PANICKING.load(Ordering::Acquire) {
                STOPPED.fetch_add(1, Ordering::AcqRel);
                halt();
            }
        }
        if pending.timer() {
            k.hal.disarm();
            console_drain(k.hal.now());
            if CONSOLE_DUE.load(Ordering::Relaxed) != u64::MAX {
                k.hal.set_timer(u64::MAX);
            }
            if locked {
                k.on_timer();
            }
        }
        if pending.external() {
            let context = percpu().hart.context;
            while let Some(line) = plic::claim(context) {
                if plic::is_level(line) {
                    plic::mask(line, true);
                }
                plic::complete(context, line);
                if locked {
                    k.irq(line);
                } else {
                    percpu().mode.enter_kernel();
                    k.enter();
                    k.irq(line);
                    percpu().mode.idle();
                    k.leave();
                }
            }
        }
    }
}

extern "C" fn schedule_rust() {
    let k = kernel();
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
}

struct RegionCell(UnsafeCell<RegionTable>);
unsafe impl Sync for RegionCell {}
static REGIONS: RegionCell = RegionCell(UnsafeCell::new(RegionTable::new()));

struct BootCpu(UnsafeCell<PerCpu>);
unsafe impl Sync for BootCpu {}
static BOOT_CPU: BootCpu = BootCpu(UnsafeCell::new(PerCpu::new(0, 0, Hart { id: 0, context: NO_CONTEXT, isa: Isa::NONE })));

fn install_boot_cpu(hart: Hart) -> &'static PerCpu {
    let top = BOOT_STACK.0.get() as u64 + STACK_SIZE as u64;
    unsafe {
        BOOT_CPU.0.get().write(PerCpu::new(0, top, hart));
        cpu::install(&*BOOT_CPU.0.get());
    }
    paging::verify_stack(top);
    percpu()
}

fn start_interrupts(machine: &Machine) {
    let Some(plic) = &machine.plic else {
        let _ = write!(Out, "kernel: the device tree describes no PLIC: devices have no interrupts\r\n");
        return;
    };
    let Some(registers) = paging::device(plic.base, plic.len) else {
        refuse(format_args!("the interrupt controller does not fit the kernel's device window"))
    };
    if machine.harts().iter().any(|h| !plic::fits(plic, h.context)) {
        refuse(format_args!("the interrupt controller has no supervisor context for a processor"));
    }
    plic::init(plic, registers);
}

extern "C" fn kmain(hart: u64, tree: u64, started: u64, image: u64) -> ! {
    IMAGE.store(image, Ordering::Relaxed);
    CONSOLE_UP.store(sbi::has(sbi::DBCN), Ordering::Relaxed);
    let (major, minor) = sbi::version();
    let Some(blob) = Blob::find(tree) else { refuse(format_args!("the firmware gave no device tree")) };
    let machine = Machine::read(&blob, hart).unwrap_or_else(|why| refuse(format_args!("{why}")));
    let cmdline = Cmdline(machine.cmdline);
    #[cfg(feature = "harness")]
    harness::words(cmdline);
    let [start, _, _, _, end] = paging::image();
    let mut found = [Region { base: 0, len: 0, kind: 0, reserved: 0 }; 128];
    let n = machine.memory(&blob, (kernel_phys(start), kernel_phys(end)), &mut found).unwrap_or_else(|why| refuse(format_args!("{why}")));
    let table = unsafe { &mut *REGIONS.0.get() };
    table.fill(&found[..n]);
    if !table.reserve(paging::DIRECT_MAX, u64::MAX) {
        refuse(format_args!("the memory map has too many ranges"));
    }
    let last_panic = last_panic(table.carve(kernel_core::crash::REGION_BYTES, paging::PAGE, 0, paging::EARLY_MAX).unwrap_or(0));
    let usable: u64 = table.as_slice().iter().filter(|r| r.kind == RegionKind::Usable as u32).map(|r| r.len).sum();
    let _ = write!(
        Out,
        "silica: riscv64, {} MiB free, counter {} Hz, hart {hart} of {}, SBI {major}.{minor}, image at {image:#x}\r\n",
        usable >> 20,
        machine.frequency,
        machine.harts().len()
    );
    let common = machine.harts().iter().map(|h| h.isa).reduce(Isa::and).unwrap_or(Isa::NONE);
    hal::MEMORY_TYPES.store(common.svpbmt, Ordering::Relaxed);
    hal::COMPARE.store(common.sstc, Ordering::Relaxed);
    if !common.sstc && !sbi::has(sbi::TIME) {
        refuse(format_args!("the processors have no Sstc and the firmware no timer"));
    }
    let root = paging::build(table);
    paging::verify_image();
    let boot = install_boot_cpu(machine.harts()[0]);
    #[cfg(feature = "harness")]
    if last_panic.is_empty() {
        harness::deliberate(cmdline);
    }
    start_interrupts(&machine);
    plic::init_processor(boot.hart.context);
    boot.online.store(true, Ordering::Release);

    let k = kernel();
    let h = &k.hal;
    let freq = machine.frequency;
    h.count0.set(counter());
    h.ns_per_tick.set(((1_000_000_000u128 << 32) / freq as u128) as u64);
    h.ticks_per_ns.set((((freq as u128) << 32) / 1_000_000_000) as u64);
    h.kernel_root.set(root);
    h.measure_asids();
    h.disarm();
    let slots = match cmdline.get("cpus") {
        Some(b"1") => 1,
        _ => smp::prepare(machine.harts(), table),
    };
    k.set_cpu_count(slots);
    k.enter();

    let regions = table.as_slice();
    let [archive, archive_len] = machine.ramdisk;
    if archive_len == 0
        || !regions.iter().any(|r| r.kind == RegionKind::Ramdisk as u32 && r.base <= archive && archive + archive_len <= r.base + r.len)
    {
        refuse(format_args!("no root task: the firmware gave no boot archive in memory of its own"));
    }
    let ramdisk = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + archive) as *const u8, archive_len as usize) };
    if let Err(why) = kernel_core::ramdisk::check(ramdisk, kernel_core::ramdisk::crc32c_update) {
        refuse(format_args!("no root task: the boot archive is refused: {why}"));
    }
    let Some(image) = kernel_core::ramdisk::find(ramdisk, "root") else {
        refuse(format_args!("no root task: the boot archive has no entry named \"root\""));
    };
    let entropy_sources = if machine.seed.is_some() { silica_abi::root::ENTROPY_FIRMWARE } else { 0 };
    match kernel_core::boot::entropy_verdict(entropy_sources, cmdline.get("entropy")) {
        Err(why) => refuse(format_args!("{}", why.trim_start_matches("ERROR: kernel: "))),
        Ok(Some(warning)) => {
            let _ = write!(Out, "{warning}\r\n");
        }
        Ok(None) => {}
    }
    let _ = write!(
        Out,
        "WARNING: kernel: RISC-V has no standard barrier against branch-target injection: isolated address spaces are not protected from it\r\n"
    );
    let launch_start = h.now();
    let cpus = if slots > 1 { smp::launch(slots, freq) } else { 1 };
    k.set_cpu_count(cpus);
    let user = (1..cpus).map(|i| smp::wait_online(i, freq).hart.isa).fold(boot.hart.isa, Isa::and).user;
    let _ = write!(Out, "kernel: boot: {cpus} processors started in {} us\r\n", h.now().saturating_sub(launch_start) / 1000);
    #[cfg(feature = "harness")]
    harness::ALL_ONLINE.store(true, Ordering::Release);
    let spec = RootSpec {
        regions,
        elf: image,
        machine: kernel_core::elf::EM_RISCV,
        reserved: machine.reserved(),
        device_top: 1 << 48,
        ports: false,
        ramdisk: machine.ramdisk,
        rsdp: 0,
        framebuffer: [0; 5],
        clock: [freq, started, h.count0.get()],
        wall_clock: [0; 2],
        entropy: machine.seed.unwrap_or([0; 32]),
        entropy_sources,
        cmdline: cmdline.0,
        cpus: cpus as u64,
        cpu_llc: &[],
        cpu_smt_sibling: &[],
        cpu_numa: &[],
        cpu_kind: &[],
        numa_ranges: &[],
        cpu_features: user,
        last_panic,
    };
    if let Err(e) = k.boot_root(&spec) {
        refuse(format_args!("cannot start the root task: {e:?}"));
    }
    unsafe { cpu::exit_to_user() }
}
