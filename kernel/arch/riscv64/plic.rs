use super::machine::{NO_CONTEXT, Plic};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel_core::lock::Lock;

pub const SOURCES_MOST: u32 = 1023;
const LINES: usize = silica_abi::IRQ_LINES as usize;
const ENABLE: u64 = 0x2000;
const ENABLE_STRIDE: u64 = 0x80;
const CONTEXT: u64 = 0x20_0000;
const CONTEXT_STRIDE: u64 = 0x1000;
const CLAIM: u64 = 4;

static BASE: AtomicU64 = AtomicU64::new(0);
static SOURCES: AtomicU32 = AtomicU32::new(0);
static ROUTES: Lock = Lock::new();
static ROUTED: [AtomicU32; LINES] = [const { AtomicU32::new(NO_CONTEXT) }; LINES];
static LEVEL: [AtomicBool; LINES] = [const { AtomicBool::new(false) }; LINES];

fn read(at: u64) -> u32 {
    unsafe { ((BASE.load(Ordering::Relaxed) + at) as *const u32).read_volatile() }
}

fn write(at: u64, v: u32) {
    unsafe { ((BASE.load(Ordering::Relaxed) + at) as *mut u32).write_volatile(v) }
}

fn has(line: usize) -> bool {
    line != 0 && line < LINES && line as u32 <= SOURCES.load(Ordering::Relaxed)
}

fn enable(context: u32, line: usize, on: bool) {
    let at = ENABLE + context as u64 * ENABLE_STRIDE + line as u64 / 32 * 4;
    let bit = 1 << (line % 32);
    write(at, if on { read(at) | bit } else { read(at) & !bit });
}

pub fn init(plic: &Plic, registers: u64) {
    BASE.store(registers, Ordering::Relaxed);
    for source in 1..=plic.sources as u64 {
        write(source * 4, 0);
    }
    SOURCES.store(plic.sources, Ordering::Release);
}

pub fn fits(plic: &Plic, context: u32) -> bool {
    context != NO_CONTEXT && CONTEXT + (context as u64 + 1) * CONTEXT_STRIDE <= plic.len
}

pub fn init_processor(context: u32) {
    let sources = SOURCES.load(Ordering::Acquire);
    if sources == 0 || context == NO_CONTEXT {
        return;
    }
    for word in 0..=sources as u64 / 32 {
        write(ENABLE + context as u64 * ENABLE_STRIDE + word * 4, 0);
    }
    write(CONTEXT + context as u64 * CONTEXT_STRIDE, 0);
}

pub fn take(context: u32) -> Option<usize> {
    if context == NO_CONTEXT || SOURCES.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let register = CONTEXT + context as u64 * CONTEXT_STRIDE + CLAIM;
    ROUTES.lock();
    let line = read(register);
    if line != 0 {
        if is_level(line as usize) {
            mask(line as usize, true);
        }
        write(register, line);
    }
    ROUTES.unlock();
    (line != 0).then_some(line as usize)
}

pub fn mask(line: usize, masked: bool) {
    if has(line) {
        write(line as u64 * 4, !masked as u32);
    }
}

pub fn is_level(line: usize) -> bool {
    LEVEL.get(line).is_some_and(|l| l.load(Ordering::Relaxed))
}

pub fn route(line: usize, context: u32, level: bool) -> bool {
    if !retarget(line, context) {
        return false;
    }
    LEVEL[line].store(level, Ordering::Relaxed);
    mask(line, false);
    true
}

pub fn retarget(line: usize, context: u32) -> bool {
    if !has(line) || context == NO_CONTEXT {
        return false;
    }
    ROUTES.lock();
    let old = ROUTED[line].swap(context, Ordering::Relaxed);
    if old != context {
        if old != NO_CONTEXT {
            enable(old, line, false);
        }
        enable(context, line, true);
    }
    ROUTES.unlock();
    true
}
