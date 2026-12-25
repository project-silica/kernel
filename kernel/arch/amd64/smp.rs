use super::cpu::{self, Tables, cpuid, rdtsc, wrmsr};
use super::{PTE_ADDR, PTE_P, PTE_W};
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use kernel_core::boot::BootInfo;
use kernel_core::boot::RegionTable;
use kernel_core::mem::Phys;
use kernel_core::smp::MAX_CPUS;

const PAGE: u64 = 4096;
const CHUNK: u64 = 2 << 20;
const KSTACK_PAGES: u64 = 8;
const IST_PAGES: u64 = 4;
const IST_STRIDE: u64 = 1 + IST_PAGES;
const ISTACK_PAGES: u64 = 3 * IST_STRIDE;
const SLOT_PAGES: u64 = 1 + KSTACK_PAGES + ISTACK_PAGES + 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct ApSlot {
    apic_id: u64,
    stack_top: u64,
    index: u64,
    stack_base: u64,
    ist_top: u64,
    tables: u64,
}

struct Slots(UnsafeCell<[ApSlot; MAX_CPUS]>);
unsafe impl Sync for Slots {}
static SLOTS: Slots =
    Slots(UnsafeCell::new([ApSlot { apic_id: 0, stack_top: 0, index: 0, stack_base: 0, ist_top: 0, tables: 0 }; MAX_CPUS]));
static SLOT_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);

global_asm!(
    r#"
.pushsection .rodata.ap_start, "a"
.global ap_start
ap_start:
    .code16
    cli
    cld
    mov ax, cs
    mov ds, ax
    lgdt [0xa0]
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, [0xb8]
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x900
    wrmsr
    mov eax, cr0
    or eax, 0x80010001
    mov cr0, eax
    # Far jump through the page's absolute offset and kernel selector.
    .byte 0x66, 0xff, 0x2e
    .short 0xb0
    .org 0x50
    .code64
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    jmp qword ptr [rip + .Lap_entry_ptr]
    .org 0xc0
.Lap_entry_ptr:
.popsection
"#
);

global_asm!(
    r#"
.section .text, "ax"
.global ap_entry
ap_entry:
    xor eax, eax
    cpuid
    cmp eax, 0xB
    jb 1f
    mov eax, 0xB
    xor ecx, ecx
    cpuid
    test ebx, ebx
    jnz 5f
1:
    mov eax, 1
    xor ecx, ecx
    cpuid
    shr ebx, 24
    mov edx, ebx
5:
    mov edx, edx
    lea rsi, [rip + {slots}]
    mov rcx, [rip + {count}]
2:
    test rcx, rcx
    jz 4f
    cmp [rsi], rdx
    je 3f
    add rsi, 48
    dec rcx
    jmp 2b
3:
    mov rsp, [rsi + 8]
    mov rdi, [rsi + 16]
    mov rax, [rip + {cr3}]
    mov cr3, rax
    xor ebp, ebp
    call {main}
4:
    cli
    hlt
    jmp 4b
"#,
    slots = sym SLOTS,
    count = sym SLOT_COUNT,
    cr3 = sym KERNEL_CR3,
    main = sym ap_main,
);

unsafe extern "C" {
    static ap_start: [u8; 0xC0];
    static ap_entry: u8;
}

static ADMISSION: kernel_core::smp::Admission = kernel_core::smp::Admission::new();

extern "C" fn ap_main(slot: usize) -> ! {
    VERIFYING.fetch_add(1, Ordering::SeqCst);
    if !tsc_agrees() {
        TSC_REJECTED.fetch_add(1, Ordering::Relaxed);
        VERIFYING.fetch_sub(1, Ordering::SeqCst);
        loop {
            unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) }
        }
    }
    let admitted = ADMISSION.admit();
    VERIFYING.fetch_sub(1, Ordering::SeqCst);
    let Some(index) = admitted else {
        loop {
            unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) }
        }
    };
    let slot = unsafe { (*SLOTS.0.get())[slot - 1] };
    unsafe { cpu::init(slot.tables as *mut Tables, index, slot.apic_id as u32, (slot.stack_base, slot.stack_top), ists(slot.ist_top)) };
    ap_on_cpu(index)
}

#[inline(never)]
fn ap_on_cpu(index: usize) -> ! {
    super::init_processor(false);
    cpu::percpu().online.store(true, Ordering::Release);
    let k = super::kernel();
    k.enter();
    #[cfg(not(feature = "harness"))]
    let _ = index;
    #[cfg(feature = "harness")]
    if index == 1 && super::harness::PARK.load(Ordering::Relaxed) {
        loop {
            core::hint::spin_loop();
        }
    }
    unsafe { cpu::exit_to_user() }
}

fn madt_processors(bi: &BootInfo, phys: &Phys, out: &mut [u32; MAX_CPUS]) -> usize {
    let Some(madt) = super::acpi_table(bi, phys, b"APIC") else { return 0 };
    let (mut n, mut o) = (0, 44);
    while o + 2 <= madt.len() && n < MAX_CPUS {
        let (ty, len) = (madt[o], madt[o + 1] as usize);
        if len < 2 || o + len > madt.len() {
            break;
        }
        let e = &madt[o..o + len];
        let u32_at = |i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
        match ty {
            0 if len >= 8 && u32_at(4) & 1 != 0 => {
                out[n] = e[3] as u32;
                n += 1;
            }
            9 if len >= 16 && u32_at(8) & 1 != 0 => {
                out[n] = u32_at(4);
                n += 1;
            }
            _ => {}
        }
        o += len;
    }
    n
}

#[cold]
#[inline(never)]
pub fn prepare(bi: &BootInfo, phys: &Phys, regions: &mut RegionTable, kernel_root: u64, boot_apic_id: u32) -> usize {
    let mut ids = [0u32; MAX_CPUS];
    let found = madt_processors(bi, phys, &mut ids);
    let others = ids[..found].iter().filter(|&&id| id != boot_apic_id).count().min(MAX_CPUS - 1);
    if others == 0 {
        return 1;
    }
    let (Some(low), Some(tables)) = (regions.carve(PAGE, PAGE, 0x1000, 1 << 20), regions.carve(3 * PAGE, PAGE, 1 << 20, 1 << 32)) else {
        return 1;
    };
    let per_chunk = (CHUNK / PAGE - 1) / SLOT_PAGES;
    let mut made = 0usize;
    let mut chunk = 0u64;
    unsafe {
        let slots = &mut *SLOTS.0.get();
        for &id in ids[..found].iter().filter(|&&id| id != boot_apic_id).take(others) {
            if (made as u64).is_multiple_of(per_chunk) {
                let Some(c) = regions.carve(CHUNK, CHUNK, 1 << 20, u64::MAX) else { break };
                chunk = c;
                let pt = phys.ptr(chunk).cast::<u64>();
                for i in 0..512u64 {
                    *pt.add(i as usize) = (chunk + i * PAGE) | PTE_P | PTE_W | 0x100 | 1 << 63;
                }
                let Some(pde) = super::kernel_pte(phys, super::PHYS_MAP_BASE + chunk, 1) else { break };
                *pde = chunk | PTE_P | PTE_W;
            }
            let base = chunk + PAGE + (made as u64 % per_chunk) * SLOT_PAGES * PAGE;
            let pt = phys.ptr(chunk).cast::<u64>();
            let page = |n: u64| ((base - chunk) / PAGE + n) as usize;
            *pt.add(page(0)) = 0;
            for i in 0..3 {
                *pt.add(page(1 + KSTACK_PAGES + i * IST_STRIDE)) = 0;
            }
            let virt = |p: u64| super::PHYS_MAP_BASE + p;
            let stack_base = base + PAGE;
            let stack_top = stack_base + KSTACK_PAGES * PAGE;
            let ist_top = stack_top + ISTACK_PAGES * PAGE;
            let t = phys.ptr(ist_top).cast::<Tables>();
            t.write(Tables::new());
            slots[made] = ApSlot {
                apic_id: id as u64,
                stack_top: virt(stack_top),
                index: made as u64 + 1,
                stack_base: virt(stack_base),
                ist_top: virt(ist_top),
                tables: t as u64,
            };
            made += 1;
        }
        super::flush_all();
        SLOT_COUNT.store(made as u64, Ordering::Release);
        KERNEL_CR3.store(kernel_root, Ordering::Release);

        let (pml4, pdpt, pd) = (tables, tables + PAGE, tables + 2 * PAGE);
        phys.zero(tables, 3 * PAGE);
        core::ptr::copy_nonoverlapping(phys.ptr(kernel_root + 2048), phys.ptr(pml4 + 2048), 2048);
        *phys.ptr(pml4).cast::<u64>() = pdpt | PTE_P | PTE_W;
        *phys.ptr(pdpt).cast::<u64>() = pd | PTE_P | PTE_W;
        *phys.ptr(pd).cast::<u64>() = PTE_P | PTE_W | 0x80;
        debug_assert!(pml4 & !PTE_ADDR == 0);

        let p = phys.ptr(low);
        core::ptr::write_bytes(p, 0, PAGE as usize);
        core::ptr::copy_nonoverlapping(ap_start.as_ptr(), p, ap_start.len());
        let gdt: [u64; 3] = [0, 0x00AF_9B00_0000_FFFF, 0x00CF_9300_0000_FFFF];
        p.add(0x80).cast::<[u64; 3]>().write_unaligned(gdt);
        p.add(0xA0).cast::<u16>().write_unaligned((core::mem::size_of_val(&gdt) - 1) as u16);
        p.add(0xA2).cast::<u32>().write_unaligned(low as u32 + 0x80);
        p.add(0xB0).cast::<u32>().write_unaligned(low as u32 + 0x50);
        p.add(0xB4).cast::<u16>().write_unaligned(0x08);
        p.add(0xB8).cast::<u32>().write_unaligned(pml4 as u32);
        p.add(0xC0).cast::<u64>().write_unaligned(&raw const ap_entry as u64);
        START_PAGE.store(low, Ordering::Release);
    }
    made + 1
}

static START_PAGE: AtomicU64 = AtomicU64::new(0);

pub fn start(tsc_hz: u64) {
    let page = START_PAGE.load(Ordering::Acquire);
    if page == 0 {
        return;
    }
    TSC_HZ.store(tsc_hz, Ordering::Relaxed);
    if cpuid(7, 0)[1] & 1 << 1 != 0 {
        BSP_ADJUST.store(cpu::rdmsr(MSR_TSC_ADJUST), Ordering::Relaxed);
        HAS_ADJUST.store(true, Ordering::Release);
    }
    let wait = |us: u64| {
        if cpuid(1, 0)[2] & 1 << 31 == 0 {
            let end = rdtsc() + tsc_hz / 1_000_000 * us;
            while rdtsc() < end {
                core::hint::spin_loop();
            }
        }
    };
    unsafe {
        wrmsr(0x830, 0xC_4500);
        wait(10_000);
        wrmsr(0x830, 0xC_4600 | page >> 12);
        wait(200);
        wrmsr(0x830, 0xC_4600 | page >> 12);
    }
}

pub fn wait(expected: usize, tsc_hz: u64) -> usize {
    let mut last = (ADMISSION.arrived(), rdtsc());
    while ADMISSION.arrived() + TSC_REJECTED.load(Ordering::Relaxed) + 1 < expected {
        BSP_TSC.store(ordered_tsc(), Ordering::Release);
        let now = (ADMISSION.arrived(), rdtsc());
        if now.0 != last.0 {
            last = now;
        } else if now.1.wrapping_sub(last.1) > tsc_hz && VERIFYING.load(Ordering::SeqCst) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let n = ADMISSION.close();
    let rejected = TSC_REJECTED.load(Ordering::Relaxed);
    if rejected != 0 {
        kernel_core::klog!(
            super::kernel(),
            "ERROR: kernel: could not verify timestamp synchronization on {rejected} processor(s); they are not used"
        );
    }
    n
}

const MSR_TSC_ADJUST: u32 = 0x3B;
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static HAS_ADJUST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static BSP_ADJUST: AtomicU64 = AtomicU64::new(0);
static BSP_TSC: AtomicU64 = AtomicU64::new(0);

fn ordered_tsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("lfence", "rdtsc", "lfence", out("eax") lo, out("edx") hi, options(nostack, preserves_flags)) };
    (hi as u64) << 32 | lo as u64
}

fn tsc_agrees() -> bool {
    if HAS_ADJUST.load(Ordering::Acquire) {
        unsafe { wrmsr(MSR_TSC_ADJUST, BSP_ADJUST.load(Ordering::Relaxed)) };
    }
    kernel_core::amd64::counters_agree(ordered_tsc, || BSP_TSC.load(Ordering::Acquire), TSC_HZ.load(Ordering::Relaxed))
}
static TSC_REJECTED: AtomicUsize = AtomicUsize::new(0);
static VERIFYING: AtomicUsize = AtomicUsize::new(0);

fn ists(top: u64) -> [u64; 3] {
    [top - 2 * IST_STRIDE * PAGE, top - IST_STRIDE * PAGE, top]
}
