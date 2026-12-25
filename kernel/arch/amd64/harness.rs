use super::{AMD64, Cmdline, serial};
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_core::{ExitStatus, Kernel};

static LISTENS: AtomicBool = AtomicBool::new(false);
pub static PARK: AtomicBool = AtomicBool::new(false);

pub fn words(cmdline: &[u8]) {
    LISTENS.store(Cmdline(cmdline).get("exit") == Some(b"port"), Ordering::Relaxed);
    PARK.store(Cmdline(cmdline).get("panic") == Some(b"park"), Ordering::Relaxed);
}

pub fn listens() -> bool {
    LISTENS.load(Ordering::Relaxed)
}

pub fn exit(status: u64) {
    if listens() {
        serial::outb(0xF4, if status == 0 { ExitStatus::Success } else { ExitStatus::Failure }.code());
    }
}

pub fn deliberate(cmdline: &[u8], k: &'static Kernel<AMD64>) {
    match Cmdline(cmdline).get("panic") {
        Some(b"test") => deliberate_panic(),
        Some(b"null") => deliberate_null_access(k),
        _ => {}
    }
}

#[inline(never)]
fn deliberate_null_access(k: &'static Kernel<AMD64>) -> ! {
    let v = core::hint::black_box(k.regs(core::hint::black_box(0)))[0].get();
    panic!("physical page 0 is mapped: read {v:#x} through a null object address");
}

#[inline(never)]
fn deliberate_panic() {
    panic!("deliberate panic requested with panic=test");
}
