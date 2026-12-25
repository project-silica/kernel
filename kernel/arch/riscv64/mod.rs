mod aia;
mod cpu;
mod hal;
#[cfg(feature = "harness")]
mod harness;
mod iommu;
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
use kernel_core::boot::{BOOT_MAGIC, BOOT_VERSION, BootInfo, Cmdline, PHYS_MAP_BASE, Region, RegionKind, RegionTable};
use kernel_core::hal::Hal;
use kernel_core::riscv::{CAUSE_ECALL, CAUSE_ILLEGAL, Isa};
use kernel_core::riscv_acpi::{Hart, Machine};
use kernel_core::root::RootSpec;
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

global_asm!(
    r#"
.section .text.boot, "ax"
.global _start
_start:
    csrw sie, zero
    csrci sstatus, 2
    csrw sscratch, zero
    mv tp, zero
    lla sp, {stack}
    li t0, {size}
    add sp, sp, t0
    lla t0, trap_entry
    csrw stvec, t0
    mv s0, zero
    mv ra, zero
    call {kmain}
9:  j 9b
"#,
    stack = sym BOOT_STACK,
    size = const STACK_SIZE,
    kmain = sym kmain,
);

static IMAGE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static SLIDE: AtomicU64 = AtomicU64::new(0);

fn kernel_phys(v: u64) -> u64 {
    v - IMAGE[0].load(Ordering::Relaxed) + IMAGE[1].load(Ordering::Relaxed)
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
    let slide = SLIDE.load(Ordering::Relaxed);
    let _ = write!(Out, "  kernel slide {slide:#x}; backtrace (link addresses):\r\n#0 {:#018x}\r\n", first.wrapping_sub(slide));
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
        let _ = write!(Out, "#{n} {:#018x}\r\n", ret.wrapping_sub(slide));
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
    let (pc, fp, sp): (u64, u64, u64);
    unsafe { asm!("auipc {}, 0", "mv {}, s0", "mv {}, sp", out(reg) pc, out(reg) fp, out(reg) sp, options(nomem, nostack)) }
    backtrace(pc, fp, sp);
    after_panic(stopped)
}

extern "C" fn kernel_fault(cause: u64, pc: u64, value: u64, fp: u64, sp: u64) -> ! {
    let stopped = stop_others();
    RECORD.begin(crash_region(), |last| CONSOLE.recent(last));
    let _ = write!(Out, "\r\nPANIC: kernel exception (cause {cause:#x}) at {pc:#x}, value {value:#x}, stack {sp:#x}\r\n");
    backtrace(pc, fp, sp);
    after_panic(stopped)
}

extern "C" fn user_trap(cause: u64) -> ! {
    let k = kernel();
    handle_trap(k, cause);
    schedule_rust();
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
            k.interrupted();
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
            while let Some(line) = if aia::ready() { aia::take() } else { plic::take(context) } {
                if aia::own_line() == Some(line) {
                    refused_devices(k, locked);
                } else if locked {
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

#[cold]
fn refused_devices(k: &'static Kernel<Riscv>, locked: bool) {
    let refused = iommu::fault(&k.phys);
    if refused.devices().is_empty() {
        return;
    }
    if locked {
        k.device_faults(refused.devices(), iommu::space_of);
    } else {
        percpu().mode.enter_kernel();
        k.enter();
        k.device_faults(refused.devices(), iommu::space_of);
        percpu().mode.idle();
        k.leave();
    }
}

extern "C" fn schedule_rust() {
    let k = kernel();
    k.schedule();
    let me = percpu();
    me.mode.leave_to_user();
    hal::take_new_code(me);
    k.leave();
}

struct RegionCell(UnsafeCell<RegionTable>);
unsafe impl Sync for RegionCell {}
static REGIONS: RegionCell = RegionCell(UnsafeCell::new(RegionTable::new()));

struct BootCpu(UnsafeCell<PerCpu>);
unsafe impl Sync for BootCpu {}
static BOOT_CPU: BootCpu = BootCpu(UnsafeCell::new(PerCpu::new(0, 0, Hart::NONE)));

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
    if machine.messages.is_some() {
        aia::init(machine, machine.wires.and_then(|wires| paging::device(wires.base, wires.len)));
        return;
    }
    let Some(plic) = &machine.plic else {
        let _ = write!(Out, "kernel: the firmware describes no interrupt controller this kernel knows: devices have no interrupts\r\n");
        return;
    };
    let Some(registers) = paging::device(plic.base, plic.len) else {
        refuse(format_args!("the interrupt controller does not fit the kernel's device window"))
    };
    if !machine.harts().iter().all(|h| plic::fits(plic, h.context)) {
        refuse(format_args!("the interrupt controller has no supervisor context for a processor"));
    }
    plic::init(plic, registers);
}

struct Described(UnsafeCell<Machine>);
unsafe impl Sync for Described {}
static MACHINE: Described = Described(UnsafeCell::new(Machine::NONE));

fn phys_read(regions: &[Region], p: u64, len: u64) -> Option<*const u8> {
    let end = p.checked_add(len)?;
    let mut at = p;
    while at < end {
        at = regions.iter().find(|r| paging::held(r) && r.base <= at && at - r.base < r.len).map(|r| r.base + r.len)?;
    }
    Some((PHYS_MAP_BASE + p) as *const u8)
}

fn counter_frequency() -> u64 {
    unsafe { &*MACHINE.0.get() }.frequency
}

fn acpi_table(regions: &[Region], rsdp: u64, sig: &[u8; 4]) -> Option<&'static [u8]> {
    let mut read = |p: u64, buf: &mut [u8]| {
        let from = phys_read(regions, p, buf.len() as u64);
        if let Some(from) = from {
            unsafe { core::ptr::copy_nonoverlapping(from, buf.as_mut_ptr(), buf.len()) }
        }
        from.is_some()
    };
    let (t, len) = kernel_core::acpi::find_table(&mut read, rsdp, sig)?;
    phys_read(regions, t, len as u64).map(|at| unsafe { core::slice::from_raw_parts(at, len as usize) })
}

extern "C" fn kmain(info: u64, hart: u64) -> ! {
    CONSOLE_UP.store(sbi::has(sbi::DBCN), Ordering::Relaxed);
    let bi: BootInfo = unsafe { core::ptr::read((PHYS_MAP_BASE + info) as *const BootInfo) };
    if bi.magic != BOOT_MAGIC || bi.version != BOOT_VERSION {
        refuse(format_args!("the loader is of another version"));
    }
    IMAGE[0].store(bi.kernel_virt, Ordering::Relaxed);
    IMAGE[1].store(bi.kernel_phys, Ordering::Relaxed);
    SLIDE.store(bi.kernel_slide, Ordering::Relaxed);
    let cmdline = Cmdline(unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + bi.cmdline) as *const u8, bi.cmdline_len as usize) });
    #[cfg(feature = "harness")]
    harness::words(cmdline);
    let given = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + bi.regions) as *const Region, bi.region_count as usize) };
    let table = unsafe { &mut *REGIONS.0.get() };
    table.fill(given);
    if !table.reserve(paging::DIRECT_MAX, u64::MAX) {
        refuse(format_args!("the memory map has too many ranges"));
    }
    let last_panic = last_panic(bi.crash);
    let of_firmware = |sig| acpi_table(given, bi.rsdp, sig);
    let (Some(madt), Some(rhct)) = (of_firmware(b"APIC"), of_firmware(b"RHCT")) else {
        refuse(format_args!("the firmware has no ACPI tables that describe the processors (MADT and RHCT)"))
    };
    let machine = unsafe { &mut *MACHINE.0.get() };
    if let Err(why) = machine.read(madt, rhct, of_firmware(b"SPCR"), hart) {
        refuse(format_args!("{why}"));
    }
    let (major, minor) = sbi::version();
    let usable: u64 = table.as_slice().iter().filter(|r| r.kind == RegionKind::Usable as u32).map(|r| r.len).sum();
    let _ = write!(
        Out,
        "silica: riscv64, {} MiB free, counter {} Hz, hart {hart} of {}, SBI {major}.{minor}, kernel slide {:#x}\r\n",
        usable >> 20,
        machine.frequency,
        machine.harts().len(),
        bi.kernel_slide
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
    cpu::offer_vectors(&boot.hart);
    #[cfg(feature = "harness")]
    if last_panic.is_empty() {
        harness::deliberate(cmdline);
    }
    start_interrupts(machine);
    plic::init_processor(boot.hart.context);
    aia::init_processor();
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
    if cmdline.get("iommu") != Some(b"off") {
        iommu::init(of_firmware(b"RIMT"), &k.phys, table, &boot.hart);
        for (base, len) in iommu::registers() {
            if let Err(why) = machine.keep(base, len) {
                refuse(format_args!("{why}"));
            }
        }
    }
    k.enter();

    let regions = table.as_slice();
    let (archive, archive_len) = (bi.ramdisk, bi.ramdisk_len);
    if archive_len == 0
        || !regions.iter().any(|r| r.kind == RegionKind::Ramdisk as u32 && r.base <= archive && archive + archive_len <= r.base + r.len)
    {
        refuse(format_args!("no root task: SILICA\\RAMDISK.IMG is missing"));
    }
    let ramdisk = unsafe { core::slice::from_raw_parts((PHYS_MAP_BASE + archive) as *const u8, archive_len as usize) };
    if let Err(why) = kernel_core::ramdisk::check(ramdisk, kernel_core::ramdisk::crc32c_update) {
        refuse(format_args!("no root task: the boot archive is refused: {why}"));
    }
    let Some(image) = kernel_core::ramdisk::find(ramdisk, "root") else {
        refuse(format_args!("no root task: the boot archive has no entry named \"root\""));
    };
    match kernel_core::boot::entropy_verdict(bi.entropy_sources, cmdline.get("entropy")) {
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
    let user = (1..cpus).map(|i| smp::wait_online(i, freq).hart.isa).fold(boot.hart.isa, Isa::and);
    let user = if cpu::vector_bytes() == 0 { user.without_vectors() } else { user }.user;
    let _ = write!(Out, "kernel: boot: {cpus} processors started in {} us\r\n", h.now().saturating_sub(launch_start) / 1000);
    #[cfg(feature = "harness")]
    harness::ALL_ONLINE.store(true, Ordering::Release);
    let spec = RootSpec {
        regions,
        elf: image,
        machine: kernel_core::elf::EM_RISCV,
        reserved: machine.kept(),
        device_top: 1 << 48,
        ports: false,
        ramdisk: [bi.ramdisk, bi.ramdisk_len],
        rsdp: bi.rsdp,
        framebuffer: [bi.fb_base, bi.fb_width as u64, bi.fb_height as u64, bi.fb_stride as u64, bi.fb_format as u64],
        clock: [freq, bi.loader_tsc, h.count0.get()],
        wall_clock: [bi.wall_secs, ((bi.wall_tsc.wrapping_sub(h.count0.get()) as i64 as i128 * 1_000_000_000) / freq as i128) as u64],
        entropy: bi.entropy,
        entropy_sources: bi.entropy_sources,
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
