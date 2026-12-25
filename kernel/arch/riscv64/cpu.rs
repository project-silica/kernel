use core::arch::global_asm;

global_asm!(
    r#"
.section .text.fast, "ax"
.balign 4
.global trap_entry
trap_entry:
    csrrw tp, sscratch, tp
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
    taken = sym super::FAULTED,
    stack = sym super::FAULT_STACK,
    size = const super::FAULT_STACK_SIZE,
    fault = sym super::kernel_fault,
);
