use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel_core::lock::Lock;
use kernel_core::riscv_acpi::{Hart, Machine};

pub const FIRST_LINE: usize = 128;
const LINES: usize = silica_abi::IRQ_LINES as usize;
const DELIVERY: u64 = 0x70;
const THRESHOLD: u64 = 0x72;
const PENDING: u64 = 0x80;
const ENABLED: u64 = 0xC0;

const DOMAIN: u64 = 0;
const DOMAIN_ON: u32 = 1 << 8;
const DOMAIN_SENDS: u32 = 1 << 2;
const SOURCE: u64 = 0;
const PEND_ONE: u64 = 0x1CDC;
const ENABLE_ONE: u64 = 0x1EDC;
const DISABLE_ONE: u64 = 0x1FDC;
const TARGET: u64 = 0x3000;
const INACTIVE: u32 = 0;
const RISING: u32 = 4;
const FALLING: u32 = 5;
const HIGH: u32 = 6;
const LOW: u32 = 7;

pub fn own_line() -> Option<usize> {
    (IDENTITIES.load(Ordering::Relaxed) as usize >= LINES).then_some(LINES)
}

static IDENTITIES: AtomicU32 = AtomicU32::new(0);
static BASE: AtomicU64 = AtomicU64::new(0);
static SOURCES: AtomicU32 = AtomicU32::new(0);
static WIRES: Lock = Lock::new();
static LEVEL: [AtomicBool; FIRST_LINE] = [const { AtomicBool::new(false) }; FIRST_LINE];

pub fn ready() -> bool {
    IDENTITIES.load(Ordering::Relaxed) != 0
}

fn write(at: u64, v: u32) {
    unsafe { ((BASE.load(Ordering::Relaxed) + at) as *mut u32).write_volatile(v) }
}

fn set(register: u64, value: u64) {
    unsafe { asm!("csrw 0x150, {}", "csrw 0x151, {}", in(reg) register, in(reg) value, options(nostack, preserves_flags)) }
}

pub fn init(machine: &Machine, registers: Option<u64>) {
    let Some(files) = machine.messages else { return };
    IDENTITIES.store(files.identities, Ordering::Release);
    if let (Some(wires), Some(registers)) = (&machine.wires, registers) {
        BASE.store(registers, Ordering::Relaxed);
        write(DOMAIN, 0);
        for source in 1..=wires.sources as u64 {
            write(DISABLE_ONE, source as u32);
            write(SOURCE + source * 4, INACTIVE);
        }
        write(DOMAIN, DOMAIN_ON | DOMAIN_SENDS);
        SOURCES.store(wires.sources.min(files.identities), Ordering::Release);
    }
}

pub fn init_processor() {
    let identities = IDENTITIES.load(Ordering::Acquire) as u64;
    if identities == 0 {
        return;
    }
    set(DELIVERY, 0);
    for word in 0..=identities / 64 {
        let known = (0..64).filter(|bit| (1..=LINES as u64).contains(&(word * 64 + bit)));
        set(PENDING + word * 2, 0);
        set(ENABLED + word * 2, known.fold(0, |all, bit| all | 1 << bit));
    }
    set(THRESHOLD, 0);
    set(DELIVERY, 1);
}

pub fn take() -> Option<usize> {
    let top: u64;
    unsafe { asm!("csrrw {}, 0x15C, zero", out(reg) top, options(nostack, preserves_flags)) }
    let line = (top >> 16) as usize;
    if is_level(line) {
        mask(line, true);
    }
    (line != 0).then_some(line)
}

fn has(line: usize) -> bool {
    line != 0 && line < FIRST_LINE && line as u32 <= SOURCES.load(Ordering::Relaxed)
}

pub fn is_level(line: usize) -> bool {
    LEVEL.get(line).is_some_and(|l| l.load(Ordering::Relaxed))
}

pub fn mask(line: usize, masked: bool) {
    if !has(line) {
        return;
    }
    write(if masked { DISABLE_ONE } else { ENABLE_ONE }, line as u32);
    if !masked && is_level(line) {
        write(PEND_ONE, line as u32);
    }
}

pub fn route(line: usize, hart: &Hart, level: bool, low: bool) -> bool {
    if !has(line) {
        return false;
    }
    WIRES.lock();
    write(DISABLE_ONE, line as u32);
    LEVEL[line].store(level, Ordering::Relaxed);
    write(SOURCE + line as u64 * 4, [[RISING, FALLING], [HIGH, LOW]][level as usize][low as usize]);
    aim(line, hart);
    WIRES.unlock();
    mask(line, false);
    true
}

pub fn retarget(line: usize, hart: &Hart) -> bool {
    if !has(line) {
        return false;
    }
    WIRES.lock();
    aim(line, hart);
    WIRES.unlock();
    true
}

fn aim(line: usize, hart: &Hart) {
    write(TARGET + line as u64 * 4, hart.message_index << 18 | line as u32);
}

pub fn message(line: usize, hart: &Hart) -> Option<(u64, u64)> {
    let known = (FIRST_LINE..LINES).contains(&line) && line as u32 <= IDENTITIES.load(Ordering::Relaxed);
    known.then_some((hart.messages, line as u64))
}
