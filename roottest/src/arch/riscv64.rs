use core::arch::asm;
use core::sync::atomic::Ordering::SeqCst;
use libsys::Message;
use libsys::*;

pub const HAS_PORTS: bool = false;
pub const HW_CAPS: u64 = 5;

pub fn raw_syscall(n: u64) -> u64 {
    let r: u64;
    unsafe {
        asm!("ecall", inout("a7") n => r, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"), options(nostack))
    }
    r
}

pub fn segments_kept() -> bool {
    true
}

fn host(operation: u64, argument: *const u8) {
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            ".balign 16",
            "slli zero, zero, 0x1f",
            "ebreak",
            "srai zero, zero, 7",
            ".option pop",
            inout("a0") operation => _,
            in("a1") argument,
            options(nostack, readonly)
        )
    }
}

pub fn console_write(bytes: &[u8]) {
    let mut buf = [0u8; 256];
    for chunk in bytes.chunks(buf.len() - 1) {
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 0;
        host(0x04, buf.as_ptr());
    }
}

pub fn exit_harness(ok: bool) {
    let block = [0x2_0026u64, if ok { 0x10 << 1 | 1 } else { 0x11 << 1 | 1 }];
    host(0x20, block.as_ptr().cast());
}

pub unsafe fn deliberate(what: u64) {
    unsafe {
        match what {
            2 => asm!(".4byte 0"),
            3 => asm!("csrci sstatus, 2"),
            6 => asm!("csrr {}, sstatus", out(reg) _),
            7 => asm!("csrr {}, satp", out(reg) _),
            8 => asm!("sret"),
            9 => asm!("ebreak"),
            _ => {}
        }
    }
}

pub fn privileged_fault(kind: u64, m: &Message) -> bool {
    kind == Fault::Instruction as u64 && m.words[1] == 0
}

pub fn breakpoint_fault(kind: u64, m: &Message) -> bool {
    kind == Fault::Exception as u64 && m.words[1] == 0 && m.words[2] == 3
}

pub const RET: &[u8] = &[0x67, 0x80, 0x00, 0x00];

pub fn returning(n: u8) -> [u8; 8] {
    let [a, b, c, d] = (0x0000_0513 | u32::from(n & 0x7F) << 20).to_le_bytes();
    [a, b, c, d, 0x67, 0x80, 0, 0]
}

pub fn sync_code(_at: usize, _len: usize) {
    unsafe { asm!("fence.i", options(nostack, preserves_flags)) }
}

pub fn counter() -> u64 {
    let v: u64;
    unsafe { asm!("fence", "rdtime {}", out(reg) v, options(nostack)) }
    v
}

pub const VECTOR: u64 = 1 << 21;

fn has_vectors() -> bool {
    unsafe { (*(crate::INFO.load(SeqCst) as *const crate::RootInfo)).cpu_features[0] & VECTOR != 0 }
}

pub fn vector_bits() -> u64 {
    if has_vectors() { vector_bytes() * 8 } else { 0 }
}

fn vector_bytes() -> u64 {
    let bytes: u64;
    unsafe { asm!(".option push", ".option arch, +v", "csrr {}, vlenb", ".option pop", out(reg) bytes, options(nomem, nostack)) }
    bytes
}

fn fill_vectors(v: u64) {
    unsafe {
        asm!(
            ".option push", ".option arch, +v",
            "vsetvli {all}, zero, e64, m8, ta, ma",
            "vmv.v.x v0, {v}", "vmv.v.x v8, {v}", "vmv.v.x v16, {v}", "vmv.v.x v24, {v}",
            "vsetivli zero, 3, e16, m2, ta, ma",
            "csrwi vcsr, 5",
            ".option pop",
            v = in(reg) v, all = out(reg) _, options(nostack),
        );
    }
}

fn vectors_unlike(v: u64) -> Option<u64> {
    let (vl, vtype, vcsr): (u64, u64, u64);
    let mut registers = [0u64; 32 * 64 / 8];
    unsafe {
        asm!(
            ".option push", ".option arch, +v",
            "csrr {vl}, vl", "csrr {vtype}, vtype", "csrr {vcsr}, vcsr", "csrr {step}, vlenb", "slli {step}, {step}, 3",
            "vs8r.v v0, ({at})", "add {at}, {at}, {step}", "vs8r.v v8, ({at})", "add {at}, {at}, {step}",
            "vs8r.v v16, ({at})", "add {at}, {at}, {step}", "vs8r.v v24, ({at})",
            ".option pop",
            vl = out(reg) vl, vtype = out(reg) vtype, vcsr = out(reg) vcsr, step = out(reg) _,
            at = inout(reg) registers.as_mut_ptr() => _, options(nostack),
        );
    }
    let held = &registers[..(vector_bytes() * 4) as usize];
    let control = if v == 0 { vl == 0 && vcsr == 0 } else { (vl, vtype, vcsr) == (3, 0xC9, 5) };
    held.iter().copied().find(|x| *x != v).or((!control).then_some(vl << 32 | vtype & 0xFF << 8 | vcsr | 1 << 63))
}

pub fn hold_in_vector_registers(v: u64, ticks: u64) -> [u64; 3] {
    if has_vectors() {
        fill_vectors(v);
    }
    let (a, b, c): (u64, u64, u64);
    unsafe {
        asm!(
            "fmv.d.x ft0, {v}", "fmv.d.x ft7, {v}", "fmv.d.x fa5, {v}",
            "rdtime {end}", "add {end}, {end}, {ticks}",
            "2: rdtime {now}", "bltu {now}, {end}, 2b",
            "fmv.x.d {a}, ft0", "fmv.x.d {b}, ft7", "fmv.x.d {c}, fa5",
            v = in(reg) v, ticks = in(reg) ticks, end = out(reg) _, now = out(reg) _, a = out(reg) a, b = out(reg) b, c = out(reg) c,
            out("ft0") _, out("ft7") _, out("fa5") _,
            options(nostack),
        );
    }
    [a, b, if has_vectors() { vectors_unlike(v).unwrap_or(c) } else { c }]
}

pub fn yield_holding_secret(v: u64) -> [u64; 2] {
    if has_vectors() {
        fill_vectors(v);
    }
    let (control, tp): (u64, u64);
    unsafe {
        asm!(
            "fmv.d.x ft0, {v}", "fmv.d.x ft1, {v}", "fmv.d.x ft7, {v}", "fmv.d.x fa5, {v}",
            "li a7, 4", "ecall",
            "frcsr s2", "mv s3, tp",
            v = in(reg) v, out("s2") control, out("s3") tp, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"), options(nostack),
        );
    }
    [control, tp]
}

pub const CONTROLS_DEFAULT: [u64; 2] = [0, 0];

pub fn vectors_after_yield() -> (u64, u64, bool) {
    let (a, b): (u64, u64);
    unsafe {
        asm!(
            "li a7, 4", "ecall",
            "fmv.x.d s2, fa5", "fmv.x.d s3, ft7",
            out("s2") a, out("s3") b, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"), options(nostack),
        );
    }
    if a != 0 || b != 0 {
        return (a, b, false);
    }
    if has_vectors()
        && let Some(found) = vectors_unlike(0)
    {
        return (found, 0, false);
    }
    let (late_a, late_b): (u64, u64);
    unsafe {
        asm!(
            "li a7, 4", "ecall",
            "rdtime s3", "add s2, s2, s3",
            "2: rdtime s3", "bltu s3, s2, 2b",
            "fmv.x.d s2, fa5", "fmv.x.d s3, ft7",
            inout("s2") crate::CLOCK_CELL[0].load(SeqCst) >> 7 => late_a, out("s3") late_b, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"), options(nostack),
        );
    }
    (late_a, late_b, false)
}

pub fn fp_control_across_yield() -> ([u64; 2], [u64; 2]) {
    let set = [2 << 5 | 0x11, 0x1234_5000];
    let (control, tp): (u64, u64);
    unsafe {
        asm!(
            "fscsr {f}", "mv tp, {t}", "li a7, 4", "ecall",
            "frcsr s2", "mv s3, tp", "fscsr zero", "mv tp, zero",
            f = in(reg) set[0], t = in(reg) set[1], out("s2") control, out("s3") tp, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"), options(nostack),
        );
    }
    (set, [control, tp])
}

pub fn timed_yield(v: u64) -> u64 {
    let t: u64;
    unsafe {
        asm!(
            "fmv.d.x fa5, {v}",
            "fence", "rdtime s2",
            "li a7, 4", "ecall",
            "fence", "rdtime s3", "sub s3, s3, s2",
            v = in(reg) v, out("s2") _, out("s3") t, out("fs0") _, out("fs1") _, out("fs2") _, out("fs3") _, out("fs4") _, out("fs5") _, out("fs6") _, out("fs7") _, out("fs8") _, out("fs9") _, out("fs10") _, out("fs11") _, clobber_abi("C"),
            options(nostack),
        );
    }
    t
}

core::arch::global_asm!(
    ".section .text.stubs, \"ax\"",
    ".global stub_echo, stub_echo_end, stub_yield, stub_yield_end, stub_spin, stub_spin_end, stub_notify, stub_notify_end",
    "stub_echo:",
    "mv s2, a0",
    "2: li a7, 3",
    "mv a0, s2",
    "ecall",
    "j 2b",
    "stub_echo_end:",
    "stub_yield:",
    "mv s2, a0",
    "3: fmv.d.x ft0, s2",
    "fmv.d.x fa5, s2",
    "li a7, 4",
    "ecall",
    "j 3b",
    "stub_yield_end:",
    "stub_spin:",
    "4: nop",
    "j 4b",
    "stub_spin_end:",
    "stub_notify:",
    "mv s2, a0",
    "slli s3, s2, 44",
    "srli s3, s3, 44",
    "slli s4, s2, 24",
    "srli s4, s4, 44",
    "slli s4, s4, 32",
    "or s3, s3, s4",
    "srli s4, s2, 40",
    "5: li a7, 23",
    "mv a0, s3",
    "mv a1, zero",
    "mv a2, zero",
    "mv a3, s4",
    "ecall",
    "j 5b",
    "stub_notify_end:",
);
