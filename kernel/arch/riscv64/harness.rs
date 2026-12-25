use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_core::ExitStatus;
use kernel_core::boot::{Cmdline, PHYS_MAP_BASE};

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
        unsafe {
            asm!(
                ".option push",
                ".option norvc",
                ".balign 16",
                "slli zero, zero, 0x1f",
                "ebreak",
                "srai zero, zero, 7",
                ".option pop",
                inout("a0") 0x20u64 => _,
                in("a1") block.as_ptr(),
                options(nostack)
            )
        }
    }
}

pub fn deliberate(cmdline: Cmdline<'_>) {
    match cmdline.get("panic") {
        Some(b"test") => deliberate_panic(0),
        Some(b"null") => deliberate_null_access(PHYS_MAP_BASE),
        Some(b"text") => deliberate_store(super::paging::image()[0]),
        Some(b"stack") => {
            core::hint::black_box(deliberate_overflow(1));
        }
        _ => {}
    }
}

#[inline(never)]
fn deliberate_null_access(at: u64) {
    let v = unsafe { (at as *const u64).read_volatile() };
    panic!("{at:#x} is mapped: read {v:#x}");
}

#[inline(never)]
fn deliberate_store(at: u64) {
    unsafe { (at as *mut u64).write_volatile(0) };
    panic!("the kernel's code at {at:#x} is writable");
}

#[inline(never)]
#[allow(unconditional_recursion)]
fn deliberate_overflow(n: u64) -> u64 {
    let pad = core::hint::black_box([n; 64]);
    deliberate_overflow(n + 1) + core::hint::black_box(pad)[(n % 64) as usize]
}

#[inline(never)]
pub fn deliberate_panic(cpu: usize) -> ! {
    panic!("deliberate panic on processor {cpu}, asked for with panic=");
}

pub fn outcome(status: u64) -> ExitStatus {
    if status == 0 { ExitStatus::Success } else { ExitStatus::Failure }
}
