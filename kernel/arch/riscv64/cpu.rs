use core::arch::{asm, global_asm};
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use kernel_core::lock::Presence;
use kernel_core::riscv_acpi::Hart;
use kernel_core::smp::MAX_CPUS;

pub const REG_SP: usize = 2;
pub const REG_TP: usize = 4;
pub const REG_FP: usize = 8;
pub const REG_A0: usize = 10;
pub const REG_A7: usize = 17;
pub const REG_PC: usize = 32;
pub const REG_FLAGS: usize = 33;
pub const REG_BY_ECALL: usize = 35;
pub const REG_FPCTL: usize = 36;

const TIMER: u64 = 1 << 5;
const SOFTWARE: u64 = 1 << 1;
const EXTERNAL: u64 = 1 << super::SUPERVISOR_EXTERNAL;
const COUNTER_TIME: u64 = 1 << 1;

const FS: u64 = 3 << 13;
const FS_CLEAN: u64 = 2 << 13;
const FS_DIRTY: u64 = 3 << 13;
const VS: u64 = 3 << 9;
const VS_CLEAN: u64 = 2 << 9;
const VS_DIRTY: u64 = 3 << 9;
const XS_SUM_MXR: u64 = 3 << 18;
const SPP: u64 = 1 << 8;
const SIE: u64 = 1 << 1;

#[repr(C)]
pub struct PerCpu {
    pub regs: Cell<u64>,
    pub kstack_top: AtomicU64,
    spare: Cell<u64>,
    pub index: usize,
    pub hart: Hart,
    pub mode: Presence,
    pub online: AtomicBool,
    pub deadline: Cell<u64>,
    pub asid_gen: Cell<u64>,
    pub asid_next: Cell<u64>,
    pub watch: kernel_core::sched::Watch,
    pub fpu_active: Cell<bool>,
    pub fpu_need_clear: Cell<bool>,
    pub code: Cell<u64>,
}

const SPARE: usize = 16;
const _: () = assert!(
    core::mem::offset_of!(PerCpu, regs) == 0
        && core::mem::offset_of!(PerCpu, kstack_top) == 8
        && core::mem::offset_of!(PerCpu, spare) == SPARE
);

impl PerCpu {
    pub const fn new(index: usize, kstack_top: u64, hart: Hart) -> PerCpu {
        PerCpu {
            regs: Cell::new(0),
            kstack_top: AtomicU64::new(kstack_top),
            spare: Cell::new(0),
            index,
            hart,
            mode: Presence::new(),
            online: AtomicBool::new(false),
            deadline: Cell::new(u64::MAX),
            asid_gen: Cell::new(1),
            asid_next: Cell::new(1),
            watch: kernel_core::sched::Watch::new(),
            fpu_active: Cell::new(false),
            fpu_need_clear: Cell::new(true),
            code: Cell::new(0),
        }
    }
}

unsafe impl Sync for PerCpu {}

static CPUS: [AtomicPtr<PerCpu>; MAX_CPUS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

#[inline(always)]
pub fn installed() -> u64 {
    let p: u64;
    unsafe { asm!("mv {}, tp", out(reg) p, options(nomem, nostack, preserves_flags)) }
    p
}

#[inline(always)]
pub fn percpu() -> &'static PerCpu {
    unsafe { &*(installed() as *const PerCpu) }
}

pub fn percpu_of(i: usize) -> Option<&'static PerCpu> {
    let p = CPUS.get(i)?.load(Ordering::Acquire);
    (!p.is_null()).then(|| unsafe { &*p })
}

pub unsafe fn install(p: &'static PerCpu) {
    CPUS[p.index].store(core::ptr::from_ref(p).cast_mut(), Ordering::Release);
    unsafe {
        asm!(
            "mv tp, {p}",
            "csrw sscratch, zero",
            "csrc sstatus, {off}",
            "csrw scounteren, {counters}",
            "csrw senvcfg, zero",
            "csrw sie, {lines}",
            p = in(reg) core::ptr::from_ref(p),
            off = in(reg) FS | VS | XS_SUM_MXR | SPP | SIE,
            counters = in(reg) COUNTER_TIME,
            lines = in(reg) TIMER | SOFTWARE | EXTERNAL,
            options(nostack),
        )
    }
}

pub struct Pending(u64);

impl Pending {
    pub fn read() -> Pending {
        let v: u64;
        unsafe { asm!("csrr {}, sip", out(reg) v, options(nomem, nostack, preserves_flags)) }
        Pending(v & (TIMER | SOFTWARE | EXTERNAL))
    }
    pub fn any(&self) -> bool {
        self.0 != 0
    }
    pub fn timer(&self) -> bool {
        self.0 & TIMER != 0
    }
    pub fn software(&self) -> bool {
        self.0 & SOFTWARE != 0
    }
    pub fn external(&self) -> bool {
        self.0 & EXTERNAL != 0
    }
}

pub fn clear_software() {
    unsafe { asm!("csrc sip, {}", "fence rw, rw", in(reg) SOFTWARE, options(nostack, preserves_flags)) }
}

pub fn set_compare(at: u64) {
    unsafe { asm!("csrw 0x14D, {}", in(reg) at, options(nostack, preserves_flags)) }
}

pub fn wait() {
    unsafe { asm!("fence rw, rw", "wfi", options(nostack, preserves_flags)) }
}

#[inline(always)]
pub fn float_off() {
    unsafe { asm!("csrc sstatus, {}", in(reg) FS | VS, options(nomem, nostack, preserves_flags)) }
}

#[inline(always)]
fn status() -> u64 {
    let v: u64;
    unsafe { asm!("csrr {}, sstatus", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

#[inline(always)]
pub fn float_changed() -> bool {
    status() & FS == FS_DIRTY
}

pub const VECTORS: usize = 512;
const VECTORS_LIVE: usize = 256;
const VECTOR_BYTES_MOST: u64 = (silica_abi::THREAD_FPU_BYTES - VECTORS) as u64 / 32;

static VECTOR_BYTES: AtomicU64 = AtomicU64::new(0);

pub fn vector_bytes() -> u64 {
    VECTOR_BYTES.load(Ordering::Relaxed)
}

fn measured_vectors(hart: &Hart) -> u64 {
    if !hart.isa.has_vectors() {
        return 0;
    }
    let bytes: u64;
    unsafe {
        asm!("csrs sstatus, {vs}", "csrr {bytes}, 0xC22", "csrc sstatus, {vs}", vs = in(reg) VS, bytes = out(reg) bytes, options(nomem, nostack))
    }
    if bytes <= VECTOR_BYTES_MOST { bytes } else { 0 }
}

pub fn offer_vectors(hart: &Hart) {
    VECTOR_BYTES.store(measured_vectors(hart), Ordering::Relaxed);
}

pub fn agree_on_vectors(hart: &Hart) {
    if measured_vectors(hart) != vector_bytes() {
        VECTOR_BYTES.store(0, Ordering::Relaxed);
    }
}

unsafe fn vectors_live(area: *mut u8) -> *mut u64 {
    unsafe { area.add(VECTORS_LIVE).cast() }
}

pub unsafe fn vectors_leave(area: *mut u8) {
    match status() & VS {
        VS_DIRTY => unsafe { silica_vector_save(area) },
        0 => unsafe { vectors_live(area).write(0) },
        _ => {}
    }
}

pub unsafe fn vectors_return(area: *mut u8) {
    if unsafe { vectors_live(area).read() } != 0 {
        unsafe {
            asm!("csrs sstatus, {}", in(reg) VS, options(nomem, nostack));
            silica_vector_load(area);
            asm!("csrc sstatus, {}", "csrs sstatus, {}", in(reg) VS, in(reg) VS_CLEAN, options(nomem, nostack));
        }
    }
}

pub fn vectors_start() -> bool {
    if vector_bytes() == 0 || status() & VS != 0 {
        return false;
    }
    unsafe {
        asm!("csrs sstatus, {}", in(reg) VS, options(nomem, nostack));
        silica_vector_clear();
    }
    true
}

pub unsafe fn float_load(area: *const u8, control: u64) {
    unsafe {
        asm!("csrs sstatus, {}", in(reg) FS, options(nomem, nostack));
        if area.is_null() {
            silica_float_clear();
        } else {
            silica_float_load(area);
        }
        asm!("fscsr zero, {}", in(reg) control, options(nomem, nostack));
        if !area.is_null() {
            asm!("csrc sstatus, {}", "csrs sstatus, {}", in(reg) FS, in(reg) FS_CLEAN, options(nomem, nostack));
        }
    }
}

#[inline(always)]
pub fn float_control() -> u64 {
    let v: u64;
    unsafe { asm!("frcsr {}", out(reg) v, options(nomem, nostack)) }
    v
}

unsafe extern "C" {
    pub fn exit_to_user() -> !;
    pub fn restore_user() -> !;
    pub fn silica_float_save(area: *mut u8);
    fn silica_float_load(area: *const u8);
    fn silica_float_clear();
    fn silica_vector_save(area: *mut u8);
    fn silica_vector_load(area: *const u8);
    fn silica_vector_clear();
}

global_asm!(
    r#"
.section .text.fast, "ax"
.balign 4
.global trap_entry
trap_entry:
    csrrw tp, sscratch, tp
    beqz tp, kernel_trap
    sd sp, {spare}(tp)
    ld sp, 0(tp)
    sd ra, 8(sp)
    sd gp, 24(sp)
    sd t0, 40(sp)
    sd t1, 48(sp)
    sd t2, 56(sp)
    sd s0, 64(sp)
    sd s1, 72(sp)
.irp n, 10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    sd x\n, 8*\n(sp)
.endr
    ld t0, {spare}(tp)
    sd t0, 16(sp)
    csrrw t0, sscratch, zero
    sd t0, 32(sp)
    csrr a0, scause
    csrr t0, sepc
    addi t1, a0, -8
    seqz t1, t1
    sd t1, {by_ecall}(sp)
    slli t1, t1, 2
    add t0, t0, t1
    sd t0, {pc}(sp)
    mv s0, zero
    mv ra, zero
    ld sp, 8(tp)
    call {user_trap}
    unimp

.global exit_to_user
exit_to_user:
    ld sp, 8(tp)
    call {schedule}
.global restore_user
restore_user:
    ld sp, 0(tp)
    csrw sscratch, tp
    addi t1, sp, {pc}
    ld t0, 0(t1)
    sc.d zero, t0, (t1)
    csrw sepc, t0
    ld ra, 8(sp)
    ld gp, 24(sp)
    ld tp, 32(sp)
    ld t0, 40(sp)
    ld t1, 48(sp)
    ld t2, 56(sp)
    ld s0, 64(sp)
    ld s1, 72(sp)
.irp n, 10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld x\n, 8*\n(sp)
.endr
    ld sp, 16(sp)
    sret

kernel_trap:
    csrrw tp, sscratch, tp
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    mv a3, s0
    mv a4, sp
    lla t0, {taken}
    li t1, 1
    amoswap.w.aqrl t1, t1, (t0)
    bnez t1, 1f
    lla sp, {stack}
    li t0, {size}
    add sp, sp, t0
    call {fault}
1:  wfi
    j 1b
"#,
    spare = const SPARE,
    by_ecall = const REG_BY_ECALL * 8,
    pc = const REG_PC * 8,
    user_trap = sym super::user_trap,
    schedule = sym super::schedule_rust,
    taken = sym super::FAULTED,
    stack = sym super::FAULT_STACK,
    size = const super::FAULT_STACK_SIZE,
    fault = sym super::kernel_fault,
);

global_asm!(
    r#"
.section .text, "ax"
.global silica_float_save
silica_float_save:
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fsd f\n, 8*\n(a0)
.endr
    ret
.global silica_float_load
silica_float_load:
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fld f\n, 8*\n(a0)
.endr
    ret
.global silica_float_clear
silica_float_clear:
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fmv.d.x f\n, zero
.endr
    ret
.option push
.option arch, +v
.global silica_vector_save
silica_vector_save:
    li t0, 1
    csrr t1, vl
    csrr t2, vtype
    csrr t3, vstart
    csrr t4, vcsr
    sd t0, {live}(a0)
    sd t1, {live}+8(a0)
    sd t2, {live}+16(a0)
    sd t3, {live}+24(a0)
    sd t4, {live}+32(a0)
    addi a0, a0, {vectors}
    csrr t0, vlenb
    slli t0, t0, 3
    csrw vstart, zero
    vs8r.v v0, (a0)
    add a0, a0, t0
    vs8r.v v8, (a0)
    add a0, a0, t0
    vs8r.v v16, (a0)
    add a0, a0, t0
    vs8r.v v24, (a0)
    ret
.global silica_vector_load
silica_vector_load:
    ld t1, {live}+8(a0)
    ld t2, {live}+16(a0)
    ld t3, {live}+24(a0)
    ld t4, {live}+32(a0)
    addi a0, a0, {vectors}
    csrr t0, vlenb
    slli t0, t0, 3
    csrw vstart, zero
    vl8re8.v v0, (a0)
    add a0, a0, t0
    vl8re8.v v8, (a0)
    add a0, a0, t0
    vl8re8.v v16, (a0)
    add a0, a0, t0
    vl8re8.v v24, (a0)
    vsetvl zero, t1, t2
    csrw vcsr, t4
    csrw vstart, t3
    ret
.global silica_vector_clear
silica_vector_clear:
    csrw vstart, zero
    csrw vcsr, zero
    vsetvli t0, zero, e8, m8, ta, ma
    vmv.v.i v0, 0
    vmv.v.i v8, 0
    vmv.v.i v16, 0
    vmv.v.i v24, 0
    vsetivli zero, 0, e8, m1, ta, ma
    ret
.option pop
"#,
    live = const VECTORS_LIVE,
    vectors = const VECTORS,
);
