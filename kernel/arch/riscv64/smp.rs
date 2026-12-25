use super::cpu::{self, PerCpu};
use super::hal::kernel;
use super::paging::{self, BLOCK, DEVICE_BASE, PAGE, WRITE, leaf, table};
use super::{Out, PHYS_MAP_BASE, STACK_SIZE, counter, kernel_phys, read_satp, sbi};
use core::arch::global_asm;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::boot::RegionTable;
use kernel_core::riscv_acpi::Hart;
use kernel_core::smp::{Admission, MAX_CPUS};

const STACK: u64 = STACK_SIZE as u64;
const EACH: u64 = STACK + PAGE;
const WINDOW: u64 = DEVICE_BASE + (1 << 30);
const _: () = assert!(EACH * MAX_CPUS as u64 <= 1 << 30);
const PERCPU_AT: u64 = 256;

#[repr(C)]
struct Context {
    satp: u64,
    resume: u64,
    stack_top: u64,
    entry: u64,
    slot: u64,
}

static PAGES: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static ADMISSION: Admission = Admission::new();

global_asm!(
    r#"
.section .text, "ax"
.balign 4
ap_entry:
    csrw sie, zero
    csrci sstatus, 2
    csrw sscratch, zero
    mv tp, zero
    ld t0, 0(a1)
    ld t1, 8(a1)
    ld sp, 16(a1)
    ld t2, 24(a1)
    ld a0, 32(a1)
    csrw stvec, t1
    sfence.vma
    csrw satp, t0
1:  wfi
    j 1b
.balign 4
ap_resume:
    lla t0, trap_entry
    csrw stvec, t0
    mv s0, zero
    mv ra, zero
    jr t2
"#
);

unsafe extern "C" {
    static ap_entry: u8;
    static ap_resume: u8;
}

pub fn prepare(harts: &[Hart], regions: &mut RegionTable) -> usize {
    let others = harts.get(1..).unwrap_or(&[]);
    if others.is_empty() {
        return 1;
    }
    if ![sbi::HSM, sbi::IPI].into_iter().all(sbi::has) {
        let _ = write!(Out, "kernel: the firmware cannot start or interrupt other processors: one processor\r\n");
        return 1;
    }
    let bytes = EACH * others.len() as u64;
    let leaf_tables = bytes.div_ceil(BLOCK);
    let Some(base) = regions.carve(bytes + PAGE * (1 + leaf_tables), PAGE, 0, paging::DIRECT_MAX) else {
        panic!("no contiguous memory for {} secondary kernel stacks", others.len());
    };
    let phys = &kernel().phys;
    let blocks = base + bytes;
    phys.zero(blocks, PAGE * (1 + leaf_tables));
    for i in 0..leaf_tables {
        phys.write_val(blocks + i * 8, &table(blocks + PAGE * (1 + i)));
    }
    for i in 0..others.len() as u64 {
        for offset in (0..STACK).step_by(PAGE as usize) {
            let index = (i * EACH + PAGE + offset) / PAGE;
            phys.write_val(blocks + PAGE + index * 8, &leaf(base + i * EACH + offset, WRITE));
        }
    }
    paging::stacks(blocks);
    for (i, &hart) in others.iter().enumerate() {
        let slot = i as u64 + 1;
        let page = base + i as u64 * EACH + STACK;
        let stack_top = WINDOW + slot * EACH;
        phys.zero(page, PAGE);
        unsafe {
            phys.ptr(page).cast::<Context>().write(Context {
                satp: read_satp(),
                resume: &raw const ap_resume as u64,
                stack_top,
                entry: ap_main as *const () as usize as u64,
                slot,
            });
            phys.ptr(page + PERCPU_AT).cast::<PerCpu>().write(PerCpu::new(slot as usize, stack_top, hart));
        }
        PAGES[slot as usize].store(PHYS_MAP_BASE + page + PERCPU_AT, Ordering::Release);
    }
    others.len() + 1
}

pub fn launch(slots: usize, frequency: u64) -> usize {
    let entry = kernel_phys(&raw const ap_entry as u64);
    let mut woken = 0;
    for page in PAGES.iter().take(slots).skip(1) {
        let p = page.load(Ordering::Acquire);
        let hart = unsafe { &*(p as *const PerCpu) }.hart.id;
        match sbi::start(hart, entry, p - PERCPU_AT - PHYS_MAP_BASE) {
            Ok(_) => woken += 1,
            Err(why) => {
                let _ = write!(Out, "kernel: the firmware did not start hart {hart}: {why}\r\n");
            }
        }
    }
    let mut last = (ADMISSION.arrived(), counter());
    while ADMISSION.arrived() < woken {
        let now = (ADMISSION.arrived(), counter());
        if now.0 != last.0 {
            last = now;
        } else if now.1.wrapping_sub(last.1) > frequency {
            break;
        }
        core::hint::spin_loop();
    }
    let cpus = ADMISSION.close();
    if cpus < slots {
        let _ = write!(Out, "kernel: {cpus} of the {slots} processors the firmware describes started; the others are not used\r\n");
    }
    cpus
}

pub fn wait_online(index: usize, frequency: u64) -> &'static PerCpu {
    let start = counter();
    loop {
        if let Some(p) = cpu::percpu_of(index).filter(|p| p.online.load(Ordering::Acquire)) {
            return p;
        }
        assert!(counter().wrapping_sub(start) <= frequency, "processor {index} did not finish its setup after admission");
        core::hint::spin_loop();
    }
}

extern "C" fn ap_main(slot: usize) -> ! {
    let Some(index) = ADMISSION.admit() else { super::halt() };
    let page = PAGES[slot].load(Ordering::Acquire) as *mut PerCpu;
    let p = unsafe {
        let (stack_top, hart) = ((*page).kstack_top.load(Ordering::Relaxed), (*page).hart);
        page.write(PerCpu::new(index, stack_top, hart));
        &*page
    };
    unsafe { cpu::install(p) };
    cpu::agree_on_vectors(&p.hart);
    paging::verify_stack(p.kstack_top.load(Ordering::Relaxed));
    let k = kernel();
    k.hal.load_kernel_root();
    super::hal::flush_all();
    k.hal.disarm();
    super::plic::init_processor(p.hart.context);
    super::aia::init_processor();
    p.online.store(true, Ordering::Release);
    #[cfg(feature = "harness")]
    if index == 1 && super::harness::SECONDARY.load(Ordering::Acquire) {
        while !super::harness::ALL_ONLINE.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        super::harness::deliberate_panic(index);
    }
    k.enter();
    unsafe { cpu::exit_to_user() }
}
