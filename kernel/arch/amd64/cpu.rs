use core::arch::{asm, global_asm};
use core::cell::{Cell, UnsafeCell};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use kernel_core::lock::Presence;
use kernel_core::smp::MAX_CPUS;
use silica_abi::Fault;

pub const STACK_SIZE: usize = 64 * 1024;

#[repr(C)]
pub struct PerCpu {
    pub kstack: u64,
    pub regs: u64,
    pub scratch: u64,
    pub verw: u64,
    pub this: u64,
    pub index: usize,
    pub slot: usize,
    pub lock: u64,
    pub state: u64,
    pub apic_id: u32,
    pub mode: Presence,
    pub online: AtomicBool,
    pub stack: (u64, u64),
    pub deadline: Cell<u64>,
    pub polls: Cell<u32>,
    pub pcid_gen: Cell<u64>,
    pub pcid_next: Cell<u64>,
    pub wake_ns: Cell<u64>,
    pub watch: kernel_core::sched::Watch,
    pub cpu_kind: core::sync::atomic::AtomicU8,
    pub pke_on: Cell<bool>,
}
const _: () = assert!(core::mem::offset_of!(PerCpu, index) == 40 && core::mem::offset_of!(PerCpu, lock) < 64);

#[repr(C, packed)]
struct Tss {
    reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap: u16,
}

#[repr(C, align(4096))]
pub struct Stack(pub [u8; STACK_SIZE + 4096]);

#[repr(C, align(64))]
pub struct Tables {
    gdt: [u64; 7],
    tss: Tss,
    pub percpu: PerCpu,
}

const STAR: u64 = 0x13 << 48 | 0x08 << 32;
const USER_CS: u64 = 0x23;
const USER_SS: u64 = 0x1B;
const _: () = assert!((STAR >> 48) + 8 == USER_SS && (STAR >> 48) + 16 == USER_CS);

impl Tables {
    pub const fn new() -> Tables {
        Tables {
            gdt: [0, 0x00AF_9A00_0000_FFFF, 0x00CF_9200_0000_FFFF, 0x00CF_F200_0000_FFFF, 0x00AF_FA00_0000_FFFF, 0, 0],
            tss: Tss { reserved0: 0, rsp0: 0, rsp1: 0, rsp2: 0, reserved1: 0, ist: [0; 7], reserved2: 0, reserved3: 0, iomap: 104 },
            percpu: PerCpu {
                kstack: 0,
                regs: 0,
                scratch: 0,
                verw: 0,
                this: 0,
                index: 0,
                apic_id: 0,
                mode: Presence::new(),
                online: AtomicBool::new(false),
                stack: (0, 0),
                deadline: Cell::new(u64::MAX),
                polls: Cell::new(0),
                pcid_gen: Cell::new(0),
                pcid_next: Cell::new(1),
                wake_ns: Cell::new(0),
                watch: kernel_core::sched::Watch::new(),
                slot: 0,
                lock: 0,
                state: 0,
                cpu_kind: core::sync::atomic::AtomicU8::new(0),
                pke_on: Cell::new(false),
            },
        }
    }
}

struct Racy<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Racy<T> {}

static BOOT_TABLES: Racy<Tables> = Racy(UnsafeCell::new(Tables::new()));
static IDT: Racy<[[u64; 2]; 256]> = Racy(UnsafeCell::new([[0; 2]; 256]));
static CPUS: [AtomicPtr<Tables>; MAX_CPUS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

pub static KSTACK: Racy2 = Racy2(UnsafeCell::new(Stack([0; STACK_SIZE + 4096])));
static ISTACKS: [Racy2; 3] = [const { Racy2(UnsafeCell::new(Stack([0; STACK_SIZE + 4096]))) }; 3];

pub struct Racy2(UnsafeCell<Stack>);
unsafe impl Sync for Racy2 {}
impl Racy2 {
    pub fn base(&self) -> u64 {
        self.0.get() as u64
    }
    pub fn top(&self) -> u64 {
        self.base() + (STACK_SIZE + 4096) as u64
    }
}

pub fn percpu() -> &'static PerCpu {
    let p: u64;
    unsafe {
        asm!("mov {}, gs:[32]", out(reg) p, options(nostack, readonly, preserves_flags));
        &*(p as *const PerCpu)
    }
}

pub fn percpu_of(index: usize) -> Option<&'static PerCpu> {
    let t = CPUS.get(index)?.load(Ordering::Acquire);
    (!t.is_null()).then(|| unsafe { &(*t).percpu })
}

pub fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (hi as u64) << 32 | lo as u64
}

pub unsafe fn wrmsr(msr: u32, v: u64) {
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack, preserves_flags)) }
}

pub fn cpuid(leaf: u32, sub: u32) -> [u32; 4] {
    let (a, b, c, d): (u32, u32, u32, u32);
    unsafe {
        asm!("mov {t:r}, rbx", "cpuid", "xchg {t:r}, rbx", t = out(reg) b, inout("eax") leaf => a, inout("ecx") sub => c, out("edx") d, options(nomem, nostack, preserves_flags))
    }
    [a, b, c, d]
}

pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) }
    (hi as u64) << 32 | lo as u64
}

pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) }
    v
}

pub unsafe fn write_cr3(root: u64) {
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) }
}

pub fn enable_verw() {
    unsafe { asm!("mov qword ptr gs:[24], 1", options(nostack, preserves_flags)) }
}

static VERW_SELECTOR: u16 = 0x10;

pub fn set_regs(frame: u64) {
    unsafe { asm!("mov gs:[8], {}", in(reg) frame, options(nostack, preserves_flags)) }
}

pub fn boot_tables() -> *mut Tables {
    BOOT_TABLES.0.get()
}

pub fn boot_stacks() -> (u64, u64, [u64; 3]) {
    (KSTACK.base() + 4096, KSTACK.top(), [ISTACKS[0].top(), ISTACKS[1].top(), ISTACKS[2].top()])
}

pub fn boot_guards() -> [u64; 4] {
    [KSTACK.base(), ISTACKS[0].base(), ISTACKS[1].base(), ISTACKS[2].base()]
}

pub unsafe fn init_idt() {
    let stubs = &raw const trap_stubs as u64;
    for v in 0..256u64 {
        let h = if v == super::FORGET_VECTOR { &raw const forget_entry as u64 } else { stubs + v * 16 };
        let ist = match v {
            2 => 1,
            8 => 2,
            18 => 3,
            _ => 0,
        };
        unsafe { (*IDT.0.get())[v as usize] = [(h & 0xFFFF) | 0x08 << 16 | ist << 32 | 0x8E << 40 | (h >> 16 & 0xFFFF) << 48, h >> 32] };
    }
}

#[inline(never)]
pub unsafe fn init(t: *mut Tables, index: usize, apic_id: u32, stack: (u64, u64), ists: [u64; 3]) {
    unsafe {
        let tss = &raw const (*t).tss as u64;
        (*t).gdt[5] = 0x0000_8900_0000_0067 | (tss & 0xFF_FFFF) << 16 | (tss >> 24 & 0xFF) << 56;
        (*t).gdt[6] = tss >> 32;
        (*t).tss.rsp0 = stack.1;
        for (i, top) in ists.into_iter().enumerate() {
            let ist = (top - 16) & !15;
            *(ist as *mut u64).add(1) = &raw const (*t).percpu as u64;
            (*t).tss.ist[i] = ist;
        }
        (*t).percpu.kstack = stack.1;
        (*t).percpu.stack = stack;
        (*t).percpu.this = &raw const (*t).percpu as u64;
        (*t).percpu.index = index;
        (*t).percpu.slot = kernel_core::smp::cpu_slot(index);
        (*t).percpu.lock = super::kernel().cpu_lock(index) as *const kernel_core::lock::Lock as u64;
        (*t).percpu.state = core::ptr::from_ref(super::kernel().cpu_state_of(index)) as u64;
        (*t).percpu.apic_id = apic_id;
        CPUS[index].store(t, Ordering::Release);
        let gdtr: [u16; 5] = pseudo(&raw const (*t).gdt as u64, 7 * 8 - 1);
        let idtr: [u16; 5] = pseudo(IDT.0.get() as u64, 256 * 16 - 1);
        asm!(
            "lgdt [{gdtr}]",
            "lidt [{idtr}]",
            "push 0x08",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x28",
            "ltr ax",
            gdtr = in(reg) gdtr.as_ptr(),
            idtr = in(reg) idtr.as_ptr(),
            tmp = out(reg) _,
            out("rax") _,
        );
        wrmsr(0xC000_0101, &raw const (*t).percpu as u64);
        wrmsr(0xC000_0102, 0);
        wrmsr(0xC000_0080, rdmsr(0xC000_0080) | 1);
        wrmsr(0xC000_0081, STAR);
        wrmsr(0xC000_0082, &raw const syscall_entry as u64);
        wrmsr(0xC000_0084, 0x4_4700);
    }
}

fn pseudo(base: u64, limit: u16) -> [u16; 5] {
    [limit, base as u16, (base >> 16) as u16, (base >> 32) as u16, (base >> 48) as u16]
}

unsafe extern "C" {
    static trap_stubs: u8;
    static forget_entry: u8;
    static syscall_entry: u8;
    pub fn exit_to_user() -> !;
    static restore_user: u8;
}

extern "C" fn syscall_rust(contended: u64) -> ! {
    let k = super::kernel();
    percpu().mode.enter_kernel();
    if contended == 0 {
        k.entered();
    } else {
        k.enter();
    }
    k.syscall();
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
    unsafe { asm!("jmp {r}", r = sym restore_user, options(noreturn)) }
}

extern "C" fn schedule_rust() {
    let k = super::kernel();
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
}

extern "C" fn trap_user(vector: u64, err: u64) -> ! {
    let k = super::kernel();
    percpu().mode.enter_kernel();
    if vector == 2 {
        super::nmi();
        unblock_nmis();
    }
    k.enter();
    match vector {
        14 => {
            let cr2: u64;
            unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) }
            const _: () = assert!(silica_abi::FAULT_PRESENT == 1 && silica_abi::FAULT_WRITE == 2 && silica_abi::FAULT_FETCH == 4);
            let access = (err & 3) | ((err >> 2) & 4);
            k.fault(Fault::Page, cr2, access);
        }
        6 => {
            if !super::try_enable_pke_on_ud() {
                k.fault(Fault::Instruction, 0, 0);
            }
        }
        2 => {}
        18 => super::machine_check_user(k),
        8 => panic!("double fault (error {err:#x}) in user mode"),
        32.. => super::irq(vector, true),
        v => k.fault(Fault::Exception, v, err),
    }
    k.schedule();
    percpu().mode.leave_to_user();
    k.leave();
    unsafe { asm!("jmp {r}", r = sym restore_user, options(noreturn)) }
}

#[repr(C)]
pub struct KernelFrame {
    pub gpr: [u64; 15],
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

extern "C" fn trap_kernel(f: &KernelFrame) {
    match f.vector {
        2 => return super::nmi(),
        18 => return super::machine_check_kernel(),
        _ => {}
    }
    if f.vector >= 32 {
        super::irq(f.vector, false);
        return;
    }
    super::kernel_fault(f);
}

global_asm!(
    r#"
.section .text.boot, "ax"
.global _start
_start:
    cli
    lea rsp, [rip + {kstack} + {stack_size} + 4096]
    xor ebp, ebp
    call {kmain}
    ud2

.section .text.fast, "ax"
.global syscall_entry
.align 64
syscall_entry:
    swapgs
    mov gs:[16], rsp
    mov rsp, gs:[8]
    mov [rsp + 0], rax
    mov [rsp + 8], rbx
    // Try this processor's lock before the frame is saved, while few
    // stores wait to drain: XCHG is a full barrier and waits for them all.
    // Holding the lock, nobody can look at the frame while it is written.
    // bl is 0 when the lock was taken here, 1 when another processor holds
    // it (syscall_rust then follows the usual order: frame saved, presence
    // marked, lock awaited).
    mov rax, gs:[{lock}]
    mov bl, 1
    xchg [rax], bl
    // rcx and r11 hold the return address and flags (saved below as
    // rip and rflags): a thread that entered by `syscall` resumes by
    // `sysret`, which loads them from there, so their own slots (16, 80)
    // are not written. Only the `iret` way out reads those, for a thread
    // that entered by a trap (which writes them) or was started afresh
    // (all zero).
    mov [rsp + 24], rdx
    mov [rsp + 32], rsi
    mov [rsp + 40], rdi
    mov [rsp + 48], rbp
    mov [rsp + 56], r8
    mov [rsp + 64], r9
    mov [rsp + 72], r10
    mov [rsp + 88], r12
    mov [rsp + 96], r13
    mov [rsp + 104], r14
    mov [rsp + 112], r15
    mov [rsp + 120], rcx
    mov [rsp + 128], r11
    mov rax, gs:[16]
    mov [rsp + 136], rax
    mov qword ptr [rsp + 160], 1
    movzx edi, bl
    mov rsp, gs:[0]
    xor ebp, ebp
    call {syscall}
    ud2

.global exit_to_user
exit_to_user:
    mov rsp, gs:[0]
    call {schedule}
.global restore_user
restore_user:
    mov rax, gs:[8]
    cmp byte ptr gs:[24], 0
    je 5f
    verw word ptr [rip + {verw}]
5:
    cmp qword ptr [rax + 160], 0
    je 6f
    // The thread entered by `syscall`: rcx and r11 are dead, so `sysret`
    // can use them. Its rip is canonical: it was saved by `syscall` below
    // USER_TOP or checked by ThreadStart.
    mov rbx, [rax + 8]
    mov rdx, [rax + 24]
    mov rsi, [rax + 32]
    mov rdi, [rax + 40]
    mov rbp, [rax + 48]
    mov r8, [rax + 56]
    mov r9, [rax + 64]
    mov r10, [rax + 72]
    mov r12, [rax + 88]
    mov r13, [rax + 96]
    mov r14, [rax + 104]
    mov r15, [rax + 112]
    mov rcx, [rax + 120]
    mov r11, [rax + 128]
    mov rsp, [rax + 136]
    mov rax, [rax]
    swapgs
    sysretq
6:
    push {user_ss}
    push qword ptr [rax + 136]
    push qword ptr [rax + 128]
    push {user_cs}
    push qword ptr [rax + 120]
    mov rbx, [rax + 8]
    mov rcx, [rax + 16]
    mov rdx, [rax + 24]
    mov rsi, [rax + 32]
    mov rdi, [rax + 40]
    mov rbp, [rax + 48]
    mov r8, [rax + 56]
    mov r9, [rax + 64]
    mov r10, [rax + 72]
    mov r11, [rax + 80]
    mov r12, [rax + 88]
    mov r13, [rax + 96]
    mov r14, [rax + 104]
    mov r15, [rax + 112]
    mov rax, [rax]
    swapgs
    iretq

trap_common:
    cld
    test byte ptr [rsp + 24], 3
    jz 2f
    swapgs
    lfence
    push rax
    mov rax, gs:[8]
    mov qword ptr [rax + 160], 0
    mov [rax + 8], rbx
    mov [rax + 16], rcx
    mov [rax + 24], rdx
    mov [rax + 32], rsi
    mov [rax + 40], rdi
    mov [rax + 48], rbp
    mov [rax + 56], r8
    mov [rax + 64], r9
    mov [rax + 72], r10
    mov [rax + 80], r11
    mov [rax + 88], r12
    mov [rax + 96], r13
    mov [rax + 104], r14
    mov [rax + 112], r15
    pop rbx
    mov [rax], rbx
    mov rbx, [rsp + 16]
    mov [rax + 120], rbx
    mov rbx, [rsp + 32]
    mov [rax + 128], rbx
    mov rbx, [rsp + 40]
    mov [rax + 136], rbx
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    mov rsp, gs:[0]
    xor ebp, ebp
    call {trap_user}
    ud2
2:
    lfence
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rbp
    push rdi
    push rsi
    push rdx
    push rcx
    push rbx
    push rax
    mov rdi, rsp
    call {trap_kernel}
    pop rax
    pop rbx
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    pop rbp
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    add rsp, 16
    iretq

// Another processor asks this one to forget translations (`FORGET_VECTOR`),
// and waits. That takes neither this processor's lock nor its scheduler, so
// the program goes on where it was, its registers still in place: to the
// rest of the kernel it never left user mode. (Out of the idle wait too.)
.global forget_entry
.align 64
forget_entry:
    cld
    test byte ptr [rsp + 8], 3
    jz 2f
    swapgs
2:
    lfence
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    call {forget}
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    test byte ptr [rsp + 8], 3
    jz 4f
    cmp byte ptr gs:[24], 0
    je 3f
    verw word ptr [rip + {verw}]
3:
    swapgs
4:
    iretq

// NMI, double fault and machine check (on their own stack): from user mode
// the ordinary entry; in the kernel they may arrive where GS is still the
// user's (between `syscall` and its `swapgs`, or after the `swapgs` on the
// way out), so the GS base is compared with this processor's own PerCpu
// address, which `init` keeps in the word above this stack: the kernel's,
// or it is swapped in now and back on the way out. (It was told by the
// sign of the GS base, which a program can make negative with WRGSBASE:
// such an NMI ran the kernel on the program's GS base.) Ordinary
// interrupts never arrive there and keep the cheaper path.
paranoid_common:
    cld
    test byte ptr [rsp + 24], 3
    jnz trap_common
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rbp
    push rdi
    push rsi
    push rdx
    push rcx
    push rbx
    push rax
    mov ecx, 0xC0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    xor r12d, r12d
    // Above the 15 registers, the vector and error code, and the
    // processor's 5 words: the word `init` put above the stack.
    cmp rax, [rsp + 184]
    je 3f
    swapgs
    mov r12d, 1
3:
    lfence
    mov rdi, rsp
    call {trap_kernel}
    test r12d, r12d
    jz 4f
    swapgs
4:
    pop rax
    pop rbx
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    pop rbp
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    add rsp, 16
    iretq

// One 16-byte stub per vector: push a zero where the processor pushes no
// error code, push the vector, join the common path (NMI, double fault and
// machine check: the paranoid one).
.macro TRAP_STUB n
    .align 16
    .if (\n == 8) || (\n >= 10 && \n <= 14) || (\n == 17) || (\n == 21) || (\n == 29) || (\n == 30)
    .else
    push 0
    .endif
    push \n
    .if (\n == 2) || (\n == 8) || (\n == 18)
    jmp paranoid_common
    .else
    jmp trap_common
    .endif
.endm
.align 16
.global trap_stubs
trap_stubs:
.altmacro
.set vec, 0
.rept 256
    TRAP_STUB %vec
    .set vec, vec + 1
.endr
.noaltmacro
"#,
    kstack = sym KSTACK,
    stack_size = const STACK_SIZE,
    kmain = sym super::kmain,
    syscall = sym syscall_rust,
    schedule = sym schedule_rust,
    verw = sym VERW_SELECTOR,
    user_ss = const USER_SS,
    user_cs = const USER_CS,
    lock = const core::mem::offset_of!(PerCpu, lock),
    trap_user = sym trap_user,
    trap_kernel = sym trap_kernel,
    forget = sym super::forget,
);

fn unblock_nmis() {
    unsafe {
        asm!(
            "mov {t:e}, ss",
            "push {t}",
            "lea {t}, [rsp + 8]",
            "push {t}",
            "pushfq",
            "mov {t:e}, cs",
            "push {t}",
            "lea {t}, [rip + 2f]",
            "push {t}",
            "iretq",
            "2:",
            t = out(reg) _,
        );
    }
}
