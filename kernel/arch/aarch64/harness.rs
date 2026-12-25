use super::{Arm, Cmdline};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_core::{ExitStatus, Kernel};

static LISTENS: AtomicBool = AtomicBool::new(false);
pub static SECONDARY: AtomicBool = AtomicBool::new(false);
pub static ALL_ONLINE: AtomicBool = AtomicBool::new(false);

pub fn words(cmdline: Cmdline<'_>) {
    LISTENS.store(cmdline.get("exit") == Some(b"semihosting"), Ordering::Relaxed);
    SECONDARY.store(cmdline.get("panic") == Some(b"secondary"), Ordering::Release);
}

pub fn listens() -> bool {
    LISTENS.load(Ordering::Relaxed)
}

pub fn exit(status: ExitStatus) {
    if listens() {
        let block = [0x2_0026u64, (status.code() as u64) << 1 | 1];
        unsafe { asm!("hlt #0xf000", in("w0") 0x20u32, in("x1") block.as_ptr(), options(nostack)) }
    }
}

pub fn deliberate_early(cmdline: Cmdline<'_>) {
    if cmdline.get("panic") == Some(b"test") {
        deliberate_panic(0);
    }
}

pub fn deliberate(cmdline: Cmdline<'_>, k: &'static Kernel<Arm>) {
    if cmdline.get("panic") == Some(b"null") {
        deliberate_null_access(k);
    }
}

#[inline(never)]
fn deliberate_null_access(k: &'static Kernel<Arm>) -> ! {
    let v = core::hint::black_box(k.regs(core::hint::black_box(0)))[0].get();
    panic!("physical page 0 is mapped: read {v:#x} through a null object address");
}

#[inline(never)]
pub fn deliberate_panic(cpu: usize) -> ! {
    panic!("deliberate panic on processor {cpu}, asked for with panic=");
}
