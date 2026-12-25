#![no_std]
#![deny(unsafe_code)]

#[cfg(target_arch = "x86_64")]
#[path = "arch/amd64.rs"]
#[allow(unsafe_code)]
mod arch;
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64.rs"]
#[allow(unsafe_code)]
mod arch;
#[cfg(target_arch = "riscv64")]
#[path = "arch/riscv64.rs"]
#[allow(unsafe_code)]
mod arch;

mod buffer;

pub mod block {
    pub use crate::arch::{
        BLOCK_ABOVE, BLOCK_BELOW, BLOCK_WORD as WORD_AT, block_init as init, set_thread_pointer as set, thread_entry, thread_pointer,
    };
    pub const IPC_BUFFER: usize = 0;
    pub const RUNTIME: usize = 1;
    pub fn word(i: usize) -> usize {
        crate::arch::block_word(i)
    }
}

pub use buffer::{IpcBuffer, Pass};
use silica_abi::NONBLOCK;
pub use silica_abi::Syscall;
pub use silica_abi::root;
pub use silica_abi::{
    ARCH_AARCH64, ARCH_AMD64, ARCH_RISCV64, ASPACE_IO, ASPACE_ISOLATED, Error, FAULT_CONTINUE, FAULT_FETCH, FAULT_LABEL, FAULT_MAP,
    FAULT_PRESENT, FAULT_RESUME, FAULT_WRITE, FRAME_CACHED, Fault, GIGA_BITS, IPC_BUFFER_BITS, IRQ_ACTIVE_LOW, IRQ_LEVEL, IRQ_LINES,
    IRQ_MSI, KEEP, LARGE_BITS, LISTEN_SHIFT, MsgInfo, ObjectType, PAGE_BITS, REGS_HAS_FPU, REGS_INCLUDE_FPU, REGS_READ, REGS_VERSION,
    REGS_WRITE, Rights, SAME, SCHED_CPU_MASK, SCHED_DEADLINE, SCHED_DEFAULT_WEIGHT, SCHED_FAIR, SCHED_MAX_WEIGHT, THREAD_FPU_BYTES,
    THREAD_INACTIVE, THREAD_RECEIVING, THREAD_REGS_WORDS, THREAD_REPLY, THREAD_RUNNABLE, THREAD_SENDING, ThreadRegsBuf, sched_bits,
};

pub const API_LEVEL: u32 = 0;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap(pub u64);

impl Cap {
    pub const NONE: Cap = Cap(0);
    pub const KEEP: Cap = Cap(KEEP);
    pub const SAME: Cap = Cap(SAME);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub badge: u64,
    pub info: MsgInfo,
    pub words: [u64; 4],
}

impl Message {
    pub fn signals(&self) -> Option<u64> {
        (self.info == MsgInfo::NOTIFIED).then_some(self.badge)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Forever,
    Poll,
    Until(u64),
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
fn sys(n: Syscall, a: [u64; 6]) -> Result<[u64; 6]> {
    let (status, out) = arch::syscall(n as u64, a);
    Error::result(status).map(|()| out)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub fn raw(n: Syscall, a: [u64; 6]) -> Result<[u64; 6]> {
    sys(n, a)
}

fn message(r: [u64; 6]) -> Message {
    Message { badge: r[0], info: MsgInfo(r[1]), words: [r[2], r[3], r[4], r[5]] }
}

pub fn call(ep: Cap, info: MsgInfo, w: [u64; 4]) -> Result<Message> {
    sys(Syscall::Call, [ep.0, info.0, w[0], w[1], w[2], w[3]]).map(message)
}

pub fn call_within(ep: Cap, info: MsgInfo, w: [u64; 4], limit_ns: u64) -> Result<Message> {
    let us = limit_ns.div_ceil(1000).clamp(1, (1 << 31) - 1);
    let a0 = (ep.0 & silica_abi::CALL_SLOT) | us << silica_abi::CALL_TIMEOUT_SHIFT;
    sys(Syscall::Call, [a0, info.0, w[0], w[1], w[2], w[3]]).map(message)
}

pub fn send(to: Cap, info: MsgInfo, w: [u64; 4]) -> Result<()> {
    sys(Syscall::Send, [to.0, info.0, w[0], w[1], w[2], w[3]]).map(|_| ())
}

pub fn try_send(to: Cap, info: MsgInfo, w: [u64; 4]) -> Result<()> {
    sys(Syscall::Send, [to.0 | NONBLOCK, info.0, w[0], w[1], w[2], w[3]]).map(|_| ())
}

pub fn signal(notification: Cap) -> Result<()> {
    send(notification, MsgInfo(0), [0; 4])
}

pub fn recv(from: Cap, wait: Wait) -> Result<Message> {
    let deadline = match wait {
        Wait::Forever => 0,
        Wait::Poll => 1,
        Wait::Until(t) => t.max(2),
    };
    sys(Syscall::Recv, [from.0, deadline, 0, 0, 0, 0]).map(message)
}

pub fn recv_listening(from: Cap, notification: Cap, wait: Wait) -> Result<Message> {
    let deadline = match wait {
        Wait::Forever => 0,
        Wait::Poll => 1,
        Wait::Until(t) => t.max(2),
    };
    sys(Syscall::Recv, [from.0 | notification.0 << LISTEN_SHIFT, deadline, 0, 0, 0, 0]).map(message)
}

pub fn recv_with(from: Cap, notification: Cap, wait: Wait, park: Cap) -> Result<Message> {
    let deadline = match wait {
        Wait::Forever => 0,
        Wait::Poll => 1,
        Wait::Until(t) => t.max(2),
    };
    sys(Syscall::Recv, [from.0 | notification.0 << LISTEN_SHIFT, deadline, park.0, 0, 0, 0]).map(message)
}

pub fn signal_recv(wake: Cap, from: Cap, notification: Cap, wait: Wait) -> Result<Message> {
    let deadline = match wait {
        Wait::Forever => 0,
        Wait::Poll => 1,
        Wait::Until(t) => t.max(2),
    };
    let call = if wake == Cap::NONE { Syscall::Recv } else { Syscall::SignalRecv };
    sys(call, [from.0 | notification.0 << LISTEN_SHIFT, deadline, 0, wake.0, 0, 0]).map(message)
}

pub fn recv_parking(from: Cap, wait: Wait, park: Cap) -> Result<Message> {
    let deadline = match wait {
        Wait::Forever => 0,
        Wait::Poll => 1,
        Wait::Until(t) => t.max(2),
    };
    sys(Syscall::Recv, [from.0, deadline, park.0, 0, 0, 0]).map(message)
}

pub fn answer(parked: Cap, info: MsgInfo, w: [u64; 4]) -> Result<()> {
    send(parked, info, w)
}

pub fn reply(info: MsgInfo, w: [u64; 4]) -> Result<()> {
    sys(Syscall::ReplyRecv, [0, info.0, w[0], w[1], w[2], w[3]]).map(|_| ())
}

pub fn reply_recv(from: Cap, info: MsgInfo, w: [u64; 4]) -> Result<Message> {
    sys(Syscall::ReplyRecv, [from.0, info.0, w[0], w[1], w[2], w[3]]).map(message)
}

pub fn reply_recv_listening(from: Cap, notification: Cap, info: MsgInfo, w: [u64; 4]) -> Result<Message> {
    sys(Syscall::ReplyRecv, [from.0 | notification.0 << LISTEN_SHIFT, info.0, w[0], w[1], w[2], w[3]]).map(message)
}

pub fn fault_map_recv(from: Cap, aspace: Cap, frame: Cap, vaddr: usize, rights: Rights) -> Result<Message> {
    let at = (vaddr as u64 & !0xFFF) | rights.0 as u64;
    sys(Syscall::ReplyRecv, [from.0, MsgInfo::new(0, 4).0, FAULT_MAP, aspace.0, frame.0, at]).map(message)
}

pub fn fault_map(aspace: Cap, frame: Cap, vaddr: usize, rights: Rights) -> Result<()> {
    let at = (vaddr as u64 & !0xFFF) | rights.0 as u64;
    sys(Syscall::ReplyRecv, [0, MsgInfo::new(0, 4).0, FAULT_MAP, aspace.0, frame.0, at]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn fault_continue(ip: u64) -> Result<()> {
    sys(Syscall::ReplyRecv, [0, MsgInfo::new(0, 2).0, FAULT_CONTINUE, ip, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn fault_continue_regs(ip: u64, sp: u64, arg0: u64) -> Result<()> {
    sys(Syscall::ReplyRecv, [0, MsgInfo::new(0, 4).0, FAULT_CONTINUE, ip, sp, arg0]).map(|_| ())
}

pub fn yield_now() {
    let _ = sys(Syscall::Yield, [0; 6]);
}

pub fn retype(untyped: Cap, ty: ObjectType, bits: u8, space: Cap, first: u64, count: u64) -> Result<()> {
    sys(Syscall::Retype, [untyped.0, ty as u64, bits as u64, space.0, first, count]).map(|_| ())
}

pub fn retype_cached_frame(untyped: Cap, bits: u8, space: Cap, slot: u64) -> Result<()> {
    sys(Syscall::Retype, [untyped.0, ObjectType::Frame as u64, bits as u64 | FRAME_CACHED, space.0, slot, 1]).map(|_| ())
}

pub fn cap_derive(space: Cap, dst: u64, src: Cap, rights: Rights, badge: u64) -> Result<()> {
    sys(Syscall::CapCopy, [space.0, dst, src.0, rights.0 as u64, badge, 0]).map(|_| ())
}

pub fn cap_duplicate(space: Cap, dst: u64, src: Cap, rights: Rights, badge: u64) -> Result<()> {
    sys(Syscall::CapCopy, [space.0, dst, src.0, rights.0 as u64, badge, 1]).map(|_| ())
}

pub fn cap_move(space: Cap, dst: u64, src: Cap) -> Result<()> {
    sys(Syscall::CapMove, [space.0, dst, src.0, 0, 0, 0]).map(|_| ())
}

pub fn cap_move_from(space: Cap, dst: u64, from: Cap, index: u64) -> Result<()> {
    sys(Syscall::CapMove, [space.0, dst, index, from.0, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn cap_delete(cap: Cap) -> Result<()> {
    sys(Syscall::CapDelete, [cap.0, 0, 0, 0, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn cap_revoke(cap: Cap) -> Result<()> {
    sys(Syscall::CapRevoke, [cap.0, 0, 0, 0, 0, 0]).map(|_| ())
}

pub fn map(aspace: Cap, frame: Cap, vaddr: usize, rights: Rights) -> Result<()> {
    sys(Syscall::Map, [aspace.0, frame.0, vaddr as u64, rights.0 as u64, 0, 0]).map(|_| ())
}

pub fn map_wc(aspace: Cap, frame: Cap, vaddr: usize, rights: Rights) -> Result<()> {
    sys(Syscall::Map, [aspace.0, frame.0, vaddr as u64, rights.0 as u64 | silica_abi::MAP_WRITE_COMBINE, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn unmap(frame: Cap) -> Result<()> {
    sys(Syscall::Unmap, [frame.0, 0, 0, 0, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn unmap_range(space: Cap, at: usize, len: usize) -> Result<u64> {
    sys(Syscall::Unmap, [space.0, at as u64, len as u64, 0, 0, 0]).map(|r| r[0])
}

#[allow(unsafe_code)]
pub unsafe fn protect(aspace: Cap, vaddr: usize, len: usize, rights: Rights) -> Result<()> {
    sys(Syscall::Protect, [aspace.0, vaddr as u64, len as u64, rights.0 as u64, 0, 0]).map(|_| ())
}

pub fn grow(target: Cap, frame: Cap) -> Result<()> {
    sys(Syscall::Grow, [target.0, frame.0, 0, 0, 0, 0]).map(|_| ())
}

pub fn thread_regs_read(thread: Cap, frame: Cap, offset: usize, include_fpu: bool) -> Result<()> {
    let op = REGS_READ | if include_fpu { REGS_INCLUDE_FPU } else { 0 };
    sys(Syscall::ThreadRegs, [thread.0, op, frame.0, offset as u64, 0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn thread_regs_write(thread: Cap, frame: Cap, offset: usize, include_fpu: bool) -> Result<()> {
    let op = REGS_WRITE | if include_fpu { REGS_INCLUDE_FPU } else { 0 };
    sys(Syscall::ThreadRegs, [thread.0, op, frame.0, offset as u64, 0, 0]).map(|_| ())
}

pub fn cap_notice(watched: Cap, notification: Cap, notice: Cap, bits: u64) -> Result<()> {
    sys(Syscall::CapNotice, [watched.0, notification.0, notice.0, bits, 0, 0]).map(|_| ())
}

pub fn thread_configure(thread: Cap, space: Cap, aspace: Cap, fault: Cap, ipc_buffer: Cap) -> Result<()> {
    sys(Syscall::ThreadConfigure, [thread.0, space.0, aspace.0, fault.0, ipc_buffer.0, 0]).map(|_| ())
}

#[allow(unsafe_code)]
pub unsafe fn thread_start(thread: Cap, ip: usize, sp: usize, arg: u64, run: bool) -> Result<()> {
    sys(Syscall::ThreadStart, [thread.0, ip as u64, sp as u64, arg, run as u64, 0]).map(|_| ())
}

pub fn thread_suspend(thread: Cap) -> Result<()> {
    sys(Syscall::ThreadControl, [thread.0, 0, 0, 0, 0, 0]).map(|_| ())
}

pub fn thread_resume(thread: Cap) -> Result<()> {
    sys(Syscall::ThreadControl, [thread.0, 1, 0, 0, 0, 0]).map(|_| ())
}

pub fn thread_donate(thread: Cap) -> Result<()> {
    sys(Syscall::ThreadControl, [thread.0, 3, 0, 0, 0, 0]).map(|_| ())
}

pub fn thread_clear_boost(thread: Cap) -> Result<()> {
    sys(Syscall::ThreadControl, [thread.0, 4, 0, 0, 0, 0]).map(|_| ())
}

pub fn port_in(ports: Cap, port: u16, width: u8) -> Result<u32> {
    sys(Syscall::PortIo, [ports.0, port as u64, width as u64, 0, 0, 0]).map(|r| r[0] as u32)
}

pub fn console_write(console: Cap, bytes: &[u8]) -> Result<()> {
    let pieces = bytes.len().div_ceil(32);
    for (k, chunk) in bytes.chunks(32).enumerate() {
        let mut w = [0u64; 4];
        for (i, b) in chunk.iter().enumerate() {
            w[i / 8] |= (*b as u64) << (i % 8 * 8);
        }
        let more = if k + 1 < pieces { silica_abi::CONSOLE_MORE } else { 0 };
        sys(Syscall::Console, [console.0, chunk.len() as u64 | more, w[0], w[1], w[2], w[3]])?;
    }
    Ok(())
}

pub fn power_off(power: Cap, status: u64) -> Error {
    match sys(Syscall::PowerOff, [power.0, status, 0, 0, 0, 0]) {
        Ok(_) => Error::Unsupported,
        Err(e) => e,
    }
}

pub fn reboot(power: Cap, status: u64) -> Error {
    match sys(Syscall::PowerOff, [power.0, status, 1, 0, 0, 0]) {
        Ok(_) => Error::Unsupported,
        Err(e) => e,
    }
}

pub fn port_out(ports: Cap, port: u16, width: u8, value: u32) -> Result<()> {
    sys(Syscall::PortIo, [ports.0, port as u64, width as u64 | 0x100, value as u64, 0, 0]).map(|_| ())
}

pub fn irq_bind(lines: Cap, line: u32, notification: Cap, flags: u64) -> Result<()> {
    sys(Syscall::IrqBind, [lines.0, line as u64, notification.0, flags, 0, 0]).map(|_| ())
}

pub fn irq_bind_msi(lines: Cap, line: u32, notification: Cap, devices: Cap, device: u32) -> Result<(u64, u64)> {
    sys(Syscall::IrqBind, [lines.0, line as u64, notification.0, IRQ_MSI, devices.0, device as u64]).map(|r| (r[0], r[1]))
}

pub fn irq_watch(lines: Cap, line: u32, frame: Cap, offset: u64, mask: u32) -> Result<()> {
    sys(Syscall::IrqWatch, [lines.0, line as u64, frame.0, offset, mask as u64, 0]).map(|_| ())
}

pub fn irq_quiet(lines: Cap, line: u32, frame: Cap, offset: u64, bits: u32) -> Result<()> {
    sys(Syscall::IrqQuiet, [lines.0, line as u64, frame.0, offset, bits as u64, 0]).map(|_| ())
}

pub fn retype_io_space(untyped: Cap, bits: u8, space: Cap, slot: u64) -> Result<()> {
    sys(Syscall::Retype, [untyped.0, ObjectType::AddressSpace as u64, bits as u64 | ASPACE_IO, space.0, slot, 1]).map(|_| ())
}

pub fn retype_isolated_space(untyped: Cap, bits: u8, space: Cap, slot: u64) -> Result<()> {
    sys(Syscall::Retype, [untyped.0, ObjectType::AddressSpace as u64, bits as u64 | ASPACE_ISOLATED, space.0, slot, 1]).map(|_| ())
}

pub fn device_attach(devices: Cap, device: u32, io_space: Cap) -> Result<()> {
    sys(Syscall::DeviceAttach, [devices.0, device as u64, io_space.0, 0, 0, 0]).map(|_| ())
}

pub fn device_attach_noting(devices: Cap, device: u32, io_space: Cap, faults: Cap) -> Result<()> {
    sys(Syscall::DeviceAttach, [devices.0, device as u64, io_space.0, faults.0, 0, 0]).map(|_| ())
}

pub fn inspect_io_space(space: Cap) -> Result<(u64, u64)> {
    let r = sys(Syscall::Inspect, [space.0, 0, 0, 0, 0, 0])?;
    Ok((r[1], r[2]))
}

pub fn device_detach(devices: Cap, device: u32) -> Result<()> {
    sys(Syscall::DeviceAttach, [devices.0, device as u64, 0, 0, 0, 0]).map(|_| ())
}

pub fn frame_address(devices: Cap, frame: Cap) -> Result<u64> {
    sys(Syscall::Inspect, [devices.0, frame.0, 0, 0, 0, 0]).map(|r| r[0])
}

pub fn irq_unbind(lines: Cap, line: u32) -> Result<()> {
    sys(Syscall::IrqBind, [lines.0, line as u64, 0, 0, 0, 0]).map(|_| ())
}

pub fn irq_ack(lines: Cap, line: u32) -> Result<()> {
    sys(Syscall::IrqAck, [lines.0, line as u64, 0, 0, 0, 0]).map(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub ty: ObjectType,
    pub rights: Rights,
    pub bits: u8,
    pub object: u64,
    pub badge: u64,
    pub depth: u16,
    pub isolated: bool,
    pub derived: bool,
}

pub fn parked(notification: Cap) -> Result<bool> {
    sys(Syscall::Inspect, [notification.0, 0, 0, 0, 0, 0]).map(|r| r[0] != 0)
}

pub fn inspect_slot(space: Cap, index: u64) -> Result<Option<SlotInfo>> {
    let r = sys(Syscall::Inspect, [space.0, index, 0, 0, 0, 0])?;
    Ok(ObjectType::from_u64(r[0]).map(|ty| SlotInfo {
        ty,
        rights: Rights(r[1] as u8),
        bits: r[2] as u8,
        object: r[3],
        badge: r[4],
        depth: r[5] as u16,
        isolated: r[5] & silica_abi::INSPECT_ISOLATED != 0,
        derived: r[5] & silica_abi::INSPECT_DERIVED != 0,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadInfo {
    pub state: u64,
    pub cpu: usize,
    pub ip: u64,
    pub sp: u64,
    pub fp: u64,
    pub waits_on: u64,
}

pub fn inspect_irq(lines: Cap, line: u64) -> Result<IrqInfo> {
    let r = sys(Syscall::Inspect, [lines.0, line, 0, 0, 0, 0])?;
    Ok(IrqInfo {
        cpu: r[0].checked_sub(1).map(|c| c as usize),
        #[cfg(feature = "harness")]
        delivered: r[1],
        #[cfg(feature = "harness")]
        from_afar: r[2],
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqInfo {
    pub cpu: Option<usize>,
    #[cfg(feature = "harness")]
    pub delivered: u64,
    #[cfg(feature = "harness")]
    pub from_afar: u64,
}

pub fn inspect_thread(thread: Cap) -> Result<ThreadInfo> {
    let r = sys(Syscall::Inspect, [thread.0, 0, 0, 0, 0, 0])?;
    Ok(ThreadInfo { state: r[0], cpu: r[1] as usize, ip: r[2], sp: r[3], fp: r[5], waits_on: r[4] })
}

pub fn sched_fair(sc: Cap, weight: u64, cpu: usize, time: Cap) -> Result<()> {
    sys(Syscall::SchedConfigure, [sc.0, SCHED_FAIR, weight, 0, cpu as u64, time.0]).map(|_| ())
}

pub fn sched_fair_mask(sc: Cap, weight: u64, cpu_mask: u64, auth: Cap) -> Result<()> {
    sys(Syscall::SchedConfigure, [sc.0, SCHED_FAIR, weight, 0, SCHED_CPU_MASK | (cpu_mask & !SCHED_CPU_MASK), auth.0]).map(|_| ())
}

pub fn sched_deadline(sc: Cap, budget: u64, period: u64, cpu: usize, time: Cap) -> Result<()> {
    sys(Syscall::SchedConfigure, [sc.0, SCHED_DEADLINE, budget, period, cpu as u64, time.0]).map(|_| ())
}

pub fn thread_bind(thread: Cap, sc: Cap) -> Result<()> {
    sys(Syscall::ThreadControl, [thread.0, 2, sc.0, 0, 0, 0]).map(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedInfo {
    pub class: u64,
    pub weight_or_budget: u64,
    pub period: u64,
    pub remaining: u64,
    pub consumed: u64,
    pub cpu: usize,
}

pub fn inspect_sched(sc: Cap) -> Result<SchedInfo> {
    let r = sys(Syscall::Inspect, [sc.0, 0, 0, 0, 0, 0])?;
    Ok(SchedInfo { class: r[0], weight_or_budget: r[1], period: r[2], remaining: r[3], consumed: r[4], cpu: r[5] as usize })
}

pub fn inspect_thread_in(space: Cap, index: u64) -> Result<ThreadInfo> {
    let r = sys(Syscall::Inspect, [space.0, index, 1, 0, 0, 0])?;
    Ok(ThreadInfo { state: r[0], cpu: r[1] as usize, ip: r[2], sp: r[3], fp: r[5], waits_on: r[4] })
}

#[derive(Clone, Copy, Debug)]
pub struct Clock {
    hz: u64,
    zero: u64,
}

impl Clock {
    pub const fn new(clock: [u64; 3]) -> Clock {
        Clock { hz: clock[0], zero: clock[2] }
    }
    pub fn since(&self, from: u64) -> u64 {
        let ticks = arch::timestamp().wrapping_sub(from);
        (ticks as u128 * 1_000_000_000 / self.hz.max(1) as u128) as u64
    }
    pub fn now(&self) -> u64 {
        self.since(self.zero)
    }
}
