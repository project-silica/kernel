use core::arch::asm;

const COM1: u16 = 0x3F8;

pub fn outb(port: u16, v: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) }
}

pub fn inb(port: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) }
    v
}

pub fn inw(port: u16) -> u16 {
    let v: u16;
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags)) }
    v
}

pub fn outw(port: u16, v: u16) {
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") v, options(nomem, nostack, preserves_flags)) }
}

static PRESENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

pub fn present() -> bool {
    PRESENT.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn init() {
    outb(COM1 + 7, 0x5A);
    let kept = inb(COM1 + 7) == 0x5A;
    outb(COM1 + 7, 0xA5);
    PRESENT.store(kept && inb(COM1 + 7) == 0xA5, core::sync::atomic::Ordering::Relaxed);
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x80);
    outb(COM1, 0x01);
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03);
    outb(COM1 + 2, 0xC7);
    outb(COM1 + 4, 0x03);
    DEPTH.store(if inb(COM1 + 2) & 0xC0 == 0xC0 { 16 } else { 1 }, core::sync::atomic::Ordering::Relaxed);
}

static DEPTH: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(1);

static WRITER: kernel_core::lock::Lock = kernel_core::lock::Lock::new();

static RING: kernel_core::log::TxRing<16384> = kernel_core::log::TxRing::new();

static DUE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

const DRAIN_NS: u64 = 1_400_000;

pub fn write_whole(bytes: &[u8], now: u64) {
    if !present() {
        return;
    }
    WRITER.lock();
    RING.put(bytes);
    feed(now);
    WRITER.unlock();
}

pub fn drain(now: u64) {
    if DUE.load(core::sync::atomic::Ordering::Relaxed) > now {
        return;
    }
    WRITER.lock();
    feed(now);
    WRITER.unlock();
}

pub fn due() -> u64 {
    DUE.load(core::sync::atomic::Ordering::Relaxed)
}

fn feed(now: u64) {
    while RING.pending() && inb(COM1 + 5) & 0x20 != 0 {
        for _ in 0..DEPTH.load(core::sync::atomic::Ordering::Relaxed) {
            match RING.take() {
                Some(b) => outb(COM1, b),
                None => break,
            }
        }
    }
    let due = if RING.pending() { now.saturating_add(DRAIN_NS) } else { u64::MAX };
    DUE.store(due, core::sync::atomic::Ordering::Relaxed);
}

pub fn write(bytes: &[u8]) {
    if !present() {
        return;
    }
    let send = |b: u8| {
        let mut spins = 0u32;
        while inb(COM1 + 5) & 0x20 == 0 && spins < 1_000_000 {
            spins += 1;
            core::hint::spin_loop();
        }
        outb(COM1, b);
    };
    while let Some(b) = RING.take() {
        send(b);
    }
    for &b in bytes {
        send(b);
    }
}

pub fn recent(out: &mut [u8]) -> usize {
    RING.recent(out)
}
