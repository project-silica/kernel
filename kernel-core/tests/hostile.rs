mod support;

use kernel_core::hal::Hal as _;
use kernel_core::thread::{REPLY, RUNNABLE};
use silica_abi::root::*;
use silica_abi::{Error, Fault, IRQ_LEVEL, IRQ_MSI, KEEP, MsgInfo, ObjectType as T, Rights, Syscall as S};
use support::*;

const FREE: u64 = 2000;
const HOSTILE_MIB: u64 = if cfg!(miri) { 16 } else { 64 };

fn narrowed(m: &Machine, from: u64, to: u64, rights: Rights) {
    m.ok(S::CapCopy, [SLOT_CAPSPACE, to, from, rights.0 as u64, 0, 0]);
}

#[test]
fn thread_configure_takes_only_capabilities_that_carry_the_use_it_makes() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Thread, 0, FREE, 1);
    m.retype(ut, T::Endpoint, 0, FREE + 1, 1);
    let t = m.cap(FREE).unwrap().obj;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    narrowed(&m, SLOT_CAPSPACE, FREE + 2, Rights::READ);
    narrowed(&m, SLOT_ASPACE, FREE + 3, Rights::READ);
    narrowed(&m, FREE + 1, FREE + 4, Rights::READ);
    narrowed(&m, SLOT_CAPSPACE, FREE + 5, rw);
    narrowed(&m, SLOT_ASPACE, FREE + 6, rw);
    narrowed(&m, FREE + 1, FREE + 7, Rights::WRITE);
    assert_eq!(m.err(S::ThreadConfigure, [FREE, FREE + 2, KEEP, KEEP, KEEP, 0]), Error::NoRights, "a read-only CapSpace");
    assert_eq!(m.err(S::ThreadConfigure, [FREE, KEEP, FREE + 3, KEEP, KEEP, 0]), Error::NoRights, "a read-only address space");
    assert_eq!(m.err(S::ThreadConfigure, [FREE, KEEP, KEEP, FREE + 4, KEEP, 0]), Error::NoRights, "a fault endpoint it may not send to");
    let slots = m.k.thread_view(t).slots;
    assert!(slots[..3].iter().all(|s| m.k.view(*s).is_none()), "something was installed");
    m.ok(S::ThreadConfigure, [FREE, FREE + 5, FREE + 6, FREE + 7, KEEP, 0]);
    assert_eq!(m.k.view(slots[2]).unwrap().cap.rights, Rights::WRITE);
}

#[test]
fn inspect_needs_the_read_right() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.retype(ut, T::Notification, 0, FREE + 1, 1);
    narrowed(&m, SLOT_THREAD, FREE + 2, Rights::WRITE);
    narrowed(&m, SLOT_CAPSPACE, FREE + 3, Rights::WRITE);
    narrowed(&m, FREE, FREE + 4, Rights::WRITE);
    narrowed(&m, FREE + 1, FREE + 5, Rights::WRITE);
    narrowed(&m, SLOT_DEVICES, FREE + 6, Rights::WRITE);
    narrowed(&m, SLOT_CAPSPACE, FREE + 7, Rights::READ);
    assert_eq!(m.err(S::Inspect, [FREE + 2, 0, 0, 0, 0, 0]), Error::NoRights, "a thread's registers");
    assert_eq!(m.err(S::Inspect, [FREE + 3, SLOT_THREAD, 0, 0, 0, 0]), Error::NoRights, "a CapSpace's slots");
    assert_eq!(m.err(S::Inspect, [FREE + 3, SLOT_THREAD, 1, 0, 0, 0]), Error::NoRights, "a thread through a CapSpace");
    assert_eq!(m.err(S::Inspect, [FREE + 4, 0, 0, 0, 0, 0]), Error::NoRights, "a scheduling context");
    assert_eq!(m.err(S::Inspect, [FREE + 5, 0, 0, 0, 0, 0]), Error::NoRights, "a notification");
    assert_eq!(m.err(S::Inspect, [FREE + 6, SLOT_IPCBUF, 0, 0, 0, 0]), Error::NoRights, "a frame's physical address");
    m.ok(S::Inspect, [FREE + 7, SLOT_THREAD, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), T::Thread as u64);
}

#[test]
fn signal_recv_does_not_answer_a_parked_call_with_its_deadline() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    let t = m.spawn(ut, FREE + 2);
    let u = m.spawn(ut, FREE + 3);
    m.retype(ut, T::Notification, 0, FREE + 5, 1);
    let n = m.cap(FREE + 5).unwrap().obj;
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 5, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, MsgInfo::new(1, 1).0, 7, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(m.root).blocked_on, n, "the call is parked");
    let forged = MsgInfo::with_caps(0x77, 2, 1).0;
    assert!(m.sys_as(t, S::SignalRecv, [FREE, forged, 0, FREE + 5, 0, 0]).blocked);
    let v = m.k.thread_view(m.root);
    assert_eq!((v.state, v.blocked_on), (REPLY, n), "the signal answered the parked call");
    assert!(!m.sys_as(u, S::Send, [FREE + 5, MsgInfo::new(3, 1).0, 9, 0, 0, 0]).blocked);
    m.sys_as(u, S::Yield, [0; 6]);
    while m.k.current() != m.root {
        m.sys_as(u, S::Yield, [0; 6]);
    }
    assert_eq!((m.status(m.root), MsgInfo(m.arg(m.root, 1)).label(), m.arg(m.root, 2)), (0, 3, 9));
    m.ok(S::Recv, [FREE + 5, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1, "the signal was lost");
}

#[test]
fn a_failed_irq_bind_keeps_the_binding_it_would_have_replaced() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    let poll = || match m.sys(S::Recv, [FREE, 1, 0, 0, 0, 0]) {
        r if r.status == 0 => Some(m.arg(m.root, 0)),
        _ => None,
    };
    m.ok(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x18]);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, FREE, 0, 0, 0]);
    let log = m.k.hal.irq_log.borrow().len();
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI | IRQ_LEVEL, FREE + 1, 0x18]), Error::BadArg);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x20]), Error::BadArg);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 5, FREE, IRQ_MSI, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 5, FREE + 1, 0, 0, 0]), Error::WrongType);
    assert_eq!(m.k.hal.irq_log.borrow().len(), log, "a failed bind touched the controller: {:?}", m.k.hal.irq_log.borrow());
    m.irq(70);
    assert_eq!(poll(), Some(1), "the message line lost its binding");
    m.irq(5);
    assert_eq!(poll(), Some(1), "the wire lost its binding");
}

#[test]
fn a_watch_does_not_reach_past_a_smaller_frame_put_in_its_slot() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    m.retype(ut, T::Untyped, 21, FREE + 10, 1);
    m.retype(FREE + 10, T::Frame, 20, FREE + 11, 1);
    let big = m.cap(FREE + 11).unwrap().obj;
    m.ok(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x18]);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, FREE + 11, 0xF_FF00, 0xFFFF, 0]);
    m.ok(S::IrqQuiet, [SLOT_IRQS, 70, FREE + 11, 0xF_FF04, 1, 0]);
    m.ok(S::CapDelete, [FREE + 11, 0, 0, 0, 0, 0]);
    m.retype(FREE + 10, T::Frame, 12, FREE + 11, 1);
    assert_eq!(m.cap(FREE + 11).unwrap().obj, big, "the small frame is at the same address");
    let past = big + 0xF_FF04;
    m.k.phys.write_val(past, &0u32);
    m.k.hal.spy.set(m.k.phys.ptr(past).cast::<u32>().cast_const());
    m.k.hal.spied.set(0xDEAD);
    assert!(m.sys(S::Recv, [FREE, m.k.hal.now() + 1_000_000, 0, 0, 0, 0]).blocked);
    m.idle();
    assert_eq!(m.k.hal.spied.get(), 0xDEAD, "the kernel watched a word past the frame");
    assert_eq!(u32::from_le_bytes(m.mem(past, 4).try_into().unwrap()), 0, "the kernel wrote past the frame");
    m.irq(70);
    m.irq(70);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
}

#[test]
fn faults_with_nobody_to_tell_write_nothing_on_the_console() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let t = m.spawn(ut, FREE);
    for _ in 0..if cfg!(miri) { 10 } else { 1000 } {
        m.sys_as(t, S::Yield, [0; 6]);
        while m.k.current() != t {
            m.sys(S::Yield, [0; 6]);
        }
        m.fault(Fault::Exception, 0, 13);
        assert_ne!(m.k.thread_view(t).state, RUNNABLE);
        m.ok(S::ThreadStart, [FREE, 0x40_0000, 0, 0, 1, 0]);
    }
    let said = || String::from_utf8_lossy(&m.k.hal.console.borrow()).matches("no fault endpoint").count();
    assert_eq!(said(), 0, "console lines for a program's faults");
    while m.k.current() != m.root {
        m.sys_as(t, S::Yield, [0; 6]);
    }
    m.fault(Fault::Exception, 0, 13);
    assert_eq!(said(), 1, "the root task stopped and the kernel did not say so");
}

#[test]
fn thread_start_resets_the_extended_state() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let t = m.spawn(ut, FREE);
    let area = t + kernel_core::thread::FPU_OFFSET as u64;
    let len = 4096 - kernel_core::thread::FPU_OFFSET as u64;
    for i in 0..len / 8 {
        m.k.phys.write_val(area + i * 8, &0x5EC2_E75E_C2E7_5EC2u64);
    }
    m.sys_as(t, S::Yield, [0; 6]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.raw(S::ThreadStart as u64, [FREE, 0x40_1000, 0, 0, 1, 0]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    let (from, to) = m.k.hal.last_switch.get();
    assert_eq!(to, t);
    assert_eq!(from, 0, "the old program's live state was saved over the new one's");
    assert_eq!(u64::from_le_bytes(m.mem(area, 8).try_into().unwrap()), 0x1F80, "not the initial image");
    assert!(m.is_zero(area + 8, len - 8), "the previous program's state is still in the save area");
}

#[test]
fn processor_time_takes_a_capability_to_processor_time() {
    use silica_abi::{SCHED_DEADLINE, SCHED_DEFAULT_WEIGHT, SCHED_FAIR, SCHED_MAX_WEIGHT};
    const MS: u64 = 1_000_000;
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 2);
    let (sc, other) = (FREE, FREE + 1);
    for weight in [SCHED_MAX_WEIGHT, SCHED_DEFAULT_WEIGHT + 1, SCHED_DEFAULT_WEIGHT, 1] {
        assert_eq!(m.err(S::SchedConfigure, [sc, SCHED_FAIR, weight, 0, 0, 0]), Error::NoRights);
    }
    assert_eq!(m.err(S::SchedConfigure, [sc, SCHED_DEADLINE, 9 * MS, 10 * MS, 0, 0]), Error::NoRights);
    assert_eq!(m.err(S::SchedConfigure, [sc, SCHED_FAIR, SCHED_MAX_WEIGHT, 0, 0, SLOT_IRQS]), Error::WrongType);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, SLOT_SCHED, 15, 1 | 2 << 32, 0]);
    assert_eq!(m.err(S::SchedConfigure, [sc, SCHED_DEADLINE, 9 * MS, 10 * MS, 0, FREE + 2]), Error::NoRights);
    assert_eq!(m.err(S::SchedConfigure, [sc, SCHED_FAIR, 1, 0, 0, FREE + 2]), Error::NoRights);
    m.ok(S::SchedConfigure, [sc, SCHED_FAIR, SCHED_MAX_WEIGHT, 0, 1, FREE + 2]);
    m.ok(S::SchedConfigure, [sc, SCHED_DEADLINE, 9 * MS, 10 * MS, 1, FREE + 2]);
    m.ok(S::SchedConfigure, [other, SCHED_FAIR, SCHED_MAX_WEIGHT, 0, 0, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [other, SCHED_FAIR, 1, 0, 1, SLOT_SCHED]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, SLOT_SCHED, Rights::READ.0 as u64, 0, 0]);
    assert_eq!(m.err(S::SchedConfigure, [other, SCHED_FAIR, SCHED_MAX_WEIGHT, 0, 0, FREE + 3]), Error::NoRights);
}

#[test]
fn destroying_a_large_capspace_is_preemptible_and_finished_before_anything_else() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    let (bits, slots) = if cfg!(miri) { (8, [1u64, 40, 120, 255]) } else { (16, [1u64, 1000, 30_000, 65_535]) };
    m.retype(ut, T::CapSpace, bits, FREE + 1, 1);
    let n = m.k.slot_addr(&m.cs, FREE).unwrap();
    for i in slots {
        m.ok(S::CapCopy, [FREE + 1, i, FREE, 15, 0, 0]);
    }
    let held = || {
        let v = m.k.view(n).unwrap();
        v.next != 0 && m.k.view(v.next).is_some_and(|c| c.depth > v.depth)
    };
    assert!(held());
    let t = m.root;
    let r = m.k.regs(t);
    r[TestHal::IP].set(0x40_0002);
    r[TestHal::SYS].set(S::CapDelete as u64);
    r[TestHal::ARG[0]].set(FREE + 1);
    m.k.hal.pending.set(1);
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    assert_eq!(r[TestHal::IP].get(), 0x40_0000, "the whole CapSpace was emptied in one go");
    assert!(m.cap(FREE + 1).is_none(), "the capability itself is gone at once");
    assert!(held(), "nothing was left for later");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, 15, 0, 0]);
    assert!(m.k.view(m.k.slot_addr(&m.cs, FREE + 2).unwrap()).is_some());
    let v = m.k.view(n).unwrap();
    assert_eq!(v.next, m.k.slot_addr(&m.cs, FREE + 2).unwrap(), "the destroyed CapSpace's capabilities are still there");
    assert!(m.k.view(v.next).unwrap().next == 0 || m.k.view(m.k.view(v.next).unwrap().next).unwrap().depth <= v.depth);
}

#[test]
fn a_mapping_too_large_for_one_call_is_refused() {
    let m = Machine::new(if cfg!(miri) { 16 } else { 1024 });
    m.k.hal.io_large.set(false);
    let (ut, _) = m.big_untyped();
    let (as_bits, max_bits) = if cfg!(miri) { (16, 21) } else { (20, 27) };
    m.retype(ut, T::AddressSpace, as_bits | silica_abi::ASPACE_IO, FREE, 1);
    m.retype(ut, T::Frame, max_bits, FREE + 2, 1);
    m.retype(ut, T::Frame, max_bits + 1, FREE + 1, 1);
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    assert_eq!(m.err(S::Map, [FREE, FREE + 1, 0, rw, 0, 0]), Error::BadArg, "over MAP_MAX_ENTRIES in 4 KiB pages");
    m.ok(S::Map, [FREE, FREE + 2, 0, rw, 0, 0]);
    m.ok(S::Unmap, [FREE + 2, 0, 0, 0, 0, 0]);
}

#[test]
fn page_tables_are_given_back_when_their_mappings_go_16k() {
    tables_given_back(14, false);
}

#[test]
fn page_tables_are_given_back_when_their_mappings_go_1m() {
    tables_given_back(20, false);
}

#[test]
fn page_tables_are_given_back_when_their_mappings_go_4m() {
    tables_given_back(22, false);
}

#[test]
fn page_tables_are_given_back_when_their_mappings_go_for_devices() {
    tables_given_back(20, true);
}

fn tables_given_back(bits: u64, io: bool) {
    {
        let m = Machine::new(if cfg!(miri) { 16 } else { 64 });
        let (ut, _) = m.big_untyped();
        let (as_bits, cycles) = if cfg!(miri) { (16, 20u64) } else { (18, 5000) };
        m.retype(ut, T::AddressSpace, as_bits | if io { silica_abi::ASPACE_IO } else { 0 }, FREE + 10, 1);
        m.retype(ut, T::Frame, bits, FREE, 1);
        let space = m.cap(FREE + 10).unwrap().obj;
        let step = 1u64 << bits.max(21);
        let mut at: u64 = if io { 0x40_0000 } else { 0x80_0000_0000 };
        for cycle in 0..cycles {
            let r = m.sys(S::Map, [FREE + 10, FREE, at, 3, 0, 0]);
            assert_eq!(r.status, 0, "2^{bits} (io {io}): {:?} after {cycle} cycles", Error::result(r.status));
            assert!(m.k.translate(space, at).is_some() || io);
            m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
            assert!(m.k.translate(space, at).is_none());
            at = if io { (at + step) % (1 << 38) } else { 0x80_0000_0000 + (at + step * 1031) % (1 << 46) };
            at &= !(step - 1);
        }
    }
}

#[test]
fn the_boot_secret_is_in_no_frame_the_root_task_lends() {
    let m = Machine::new(16);
    let words = kernel_core::ident::root_secret(&support::BOOT_SECRET);
    let info = m.mem(m.info, 4096);
    assert!(!info.windows(8).any(|w| words.iter().any(|s| s.to_le_bytes() == w)), "the RootInfo frame holds the boot secret");
    assert_eq!(m.start_args[1..5], words[..], "the root thread does not start with the boot secret");
}

#[test]
fn acknowledging_an_interrupt_takes_only_its_processors_lock() {
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, FREE, IRQ_LEVEL, 0, 0]);
    for _ in 0..10 {
        m.irq(5);
        m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
        let before = m.k.global_entries();
        m.ok(S::IrqAck, [SLOT_IRQS, 5, 0, 0, 0, 0]);
        assert_eq!(m.k.global_entries(), before, "an acknowledgement took every lock");
    }
    assert_eq!(m.k.hal.irq_log.borrow().last().map(String::as_str), Some("unmask 5"));
    assert_eq!(m.err(S::IrqAck, [SLOT_IRQS, 300, 0, 0, 0, 0]), Error::BadArg);
}

#[test]
fn processors_are_counted_as_they_arrive_and_latecomers_are_turned_away() {
    use kernel_core::smp::Admission;
    let a = std::sync::Arc::new(Admission::new());
    let got: Vec<usize> = (0..7)
        .map(|_| {
            let a = a.clone();
            std::thread::spawn(move || a.admit().unwrap())
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let mut sorted = got.clone();
    sorted.sort();
    assert_eq!(sorted, (1..=7).collect::<Vec<_>>(), "indices are not 1 to 7");
    assert_eq!(a.arrived(), 7);
    assert_eq!(a.close(), 8, "the boot processor and the seven that came");
    assert_eq!(a.admit(), None, "a latecomer was admitted after the count was closed");
    assert_eq!(a.close(), 8);
}

#[test]
fn unbinding_a_message_line_releases_its_routing() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x18]);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().last().map(String::as_str), Some("release 70"));
    m.ok(S::IrqBind, [SLOT_IRQS, 71, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().iter().filter(|l| l.as_str() == "release 71").count(), 0);
}

#[test]
fn destroying_a_notification_bound_to_an_msi_releases_its_routing() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.retype(ut, T::Notification, 0, FREE + 2, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    m.ok(S::IrqBind, [SLOT_IRQS, 72, FREE, IRQ_MSI, FREE + 1, 0x18]);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, FREE + 2, 0, 0, 0]);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(
        m.k.hal.irq_log.borrow().iter().filter(|l| l.as_str() == "release 72").count(),
        1,
        "destroying last cap to MSI-bound Notification must call Hal::msi_release(72)"
    );
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().iter().filter(|l| l.as_str() == "release 5").count(), 0);
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::IrqBind, [SLOT_IRQS, 72, FREE, IRQ_MSI, FREE + 1, 0x18]);
}

#[test]
fn io_aspace_edits_call_io_clean_and_boot_root_syncs_icache() {
    use silica_abi::ASPACE_IO;
    let m = Machine::new(16);
    assert!(m.k.hal.icache_syncs.get() >= 1, "boot_root must sync icache for executable root ELF pages");
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 1);
    assert_eq!(m.k.hal.io_cleans.get(), 0);
    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x1000_0000, (Rights::READ.0 | Rights::WRITE.0) as u64, 0, 0]);
    m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.io_cleans.get(), 0, "CPU mappings must not call io_clean");
    m.retype(ut, T::AddressSpace, 16 | ASPACE_IO, FREE + 1, 1);
    let after_init = m.k.hal.io_cleans.get();
    assert!(after_init >= 1, "init_io_space must call io_clean");
    m.ok(S::Map, [FREE + 1, FREE, 0x2000_0000, (Rights::READ.0 | Rights::WRITE.0) as u64, 0, 0]);
    let after_map = m.k.hal.io_cleans.get();
    assert!(after_map > after_init, "IO map must call io_clean for new tables and leaf PTEs");
    m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
    let after_unmap = m.k.hal.io_cleans.get();
    assert!(after_unmap > after_map, "IO unmap/prune must call io_clean");
}

#[test]
fn switching_into_and_out_of_an_isolated_address_space_flushes_predictors() {
    use silica_abi::ASPACE_ISOLATED;
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    let in_space = |slot: u64, bits: u64| {
        m.retype(ut, T::AddressSpace, bits, slot + 1, 1);
        m.retype(ut, T::Thread, 0, slot, 1);
        m.ok(S::ThreadConfigure, [slot, SLOT_CAPSPACE, slot + 1, 0, 0, 0]);
        m.ok(S::ThreadControl, [slot, 2, silica_abi::root::SLOT_CONTEXT, 0, 0, 0]);
        m.ok(S::ThreadStart, [slot, 0x40_0000, 0, 0, 1, 0]);
        m.cap(slot).unwrap().obj
    };
    assert_eq!(
        m.err(S::Retype, [ut, T::AddressSpace as u64, 16 | ASPACE_ISOLATED | silica_abi::ASPACE_IO, SLOT_CAPSPACE, FREE + 9, 1]),
        Error::BadArg
    );
    let plain = in_space(FREE, 16);
    let isolations = || m.k.hal.irq_log.borrow().iter().filter(|l| l.starts_with("isolate")).cloned().collect::<Vec<_>>();
    m.sys_as(plain, S::Yield, [0; 6]);
    m.sys(S::Yield, [0; 6]);
    assert!(isolations().is_empty(), "ordinary switches paid for isolation: {:?}", isolations());
    let secret = in_space(FREE + 2, 16 | ASPACE_ISOLATED);
    m.sys_as(secret, S::Yield, [0; 6]);
    m.sys(S::Yield, [0; 6]);
    assert_eq!(isolations(), ["isolate true", "isolate false"], "into and out of the isolated space");
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    let doomed = in_space(FREE + 4, 16 | ASPACE_ISOLATED);
    m.sys_as(doomed, S::CapDelete, [FREE + 5, 0, 0, 0, 0, 0]);
    let before = isolations().len();
    assert_eq!(isolations()[before - 1], "isolate true");
    m.sys_as(doomed, S::CapDelete, [FREE + 4, 0, 0, 0, 0, 0]);
    m.sys(S::Yield, [0; 6]);
    assert_eq!(isolations()[before..], ["isolate false"], "leaving a destroyed isolated space did not flush");
}

#[test]
fn many_queued_threads_do_not_slow_a_processors_wake_ups_or_timed_waits() {
    const SLEEPERS: u64 = if cfg!(miri) { 4 } else { 48 };
    fn fastest_wake_ns(hogs: u64) -> u128 {
        let m = Machine::new(HOSTILE_MIB);
        let (ut, _) = m.big_untyped();
        m.retype(ut, T::Notification, 0, FREE, SLEEPERS);
        let sleepers: Vec<_> = (0..SLEEPERS)
            .map(|i| {
                let t = m.spawn(ut, FREE + 100 + i);
                assert!(m.sys_as(t, S::Recv, [FREE + i, 0, 0, 0, 0, 0]).blocked);
                t
            })
            .collect();
        m.k.hal.now.set(m.k.hal.now.get() + 10_000_000);
        m.ok(S::Yield, [0; 6]);
        for i in 0..hogs {
            m.spawn(ut, FREE + 200 + i);
        }
        let (mut best, mut waker) = (u128::MAX, m.root);
        for (i, s) in sleepers.into_iter().enumerate() {
            let start = std::time::Instant::now();
            let r = m.sys_as(waker, S::Send, [FREE + i as u64, 0, 0, 0, 0, 0]);
            best = best.min(start.elapsed().as_nanos());
            assert_eq!(r.status, 0);
            waker = s;
        }
        m.k.check_runqueues().unwrap();
        best
    }
    fn fastest_timed_wait_ns(hogs: u64) -> u128 {
        let m = Machine::new(HOSTILE_MIB);
        let (ut, _) = m.big_untyped();
        m.retype(ut, T::Notification, 0, FREE, SLEEPERS);
        let walkers: Vec<_> = (0..SLEEPERS).map(|i| m.spawn(ut, FREE + 100 + i)).collect();
        let far = m.k.hal.now.get() + 1_000_000_000_000;
        for i in 0..hogs {
            let t = m.spawn(ut, FREE + 200 + i);
            m.retype(ut, T::Notification, 0, FREE + 900 + i, 1);
            assert!(m.sys_as(t, S::Recv, [FREE + 900 + i, far - 1_000_000 + i, 0, 0, 0, 0]).blocked);
        }
        let mut best = u128::MAX;
        for (i, w) in walkers.into_iter().enumerate() {
            let start = std::time::Instant::now();
            assert!(m.sys_as(w, S::Recv, [FREE + i as u64, far, 0, 0, 0, 0]).blocked);
            best = best.min(start.elapsed().as_nanos());
        }
        m.k.check_timers().unwrap();
        best
    }
    if cfg!(miri) {
        fastest_wake_ns(6);
        fastest_timed_wait_ns(6);
        return;
    }
    let (few, many) = (fastest_wake_ns(10), fastest_wake_ns(1700));
    assert!(many < few * 3, "a wake-up beside 1,700 runnable threads took {many} ns, beside 10 {few} ns");
    let (few, many) = (fastest_timed_wait_ns(10), fastest_timed_wait_ns(600));
    assert!(many < few * 3, "a timed wait beside 600 others took {many} ns, beside 10 {few} ns");
}

#[test]
fn unmapping_a_range_clears_every_mapping_in_it_with_the_write_right_only() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 18, FREE + 10, 1);
    m.retype(ut, T::Frame, 12, FREE, 3);
    m.retype(ut, T::Frame, 21, FREE + 3, 1);
    let space = m.cap(FREE + 10).unwrap().obj;
    let base: u64 = 0x80_0000_0000;
    m.ok(S::Map, [FREE + 10, FREE, base, 3, 0, 0]);
    m.ok(S::Map, [FREE + 10, FREE + 1, base + 0x5000, 3, 0, 0]);
    m.ok(S::Map, [FREE + 10, FREE + 3, base + 0x20_0000, 3, 0, 0]);
    m.ok(S::Map, [FREE + 10, FREE + 2, base + 0x60_0000, 3, 0, 0]);
    narrowed(&m, FREE + 10, FREE + 11, Rights::READ);
    assert_eq!(m.err(S::Unmap, [FREE + 11, base, 0x30_0000, 0, 0, 0]), Error::NoRights);
    assert_eq!(m.err(S::Unmap, [FREE + 10, u64::MAX, 2, 0, 0, 0]), Error::BadArg);
    assert!(m.k.translate(space, base).is_some());
    m.ok(S::Unmap, [FREE + 10, base, 0x30_0000, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 3, "three mappings overlapped the range");
    for at in [base, base + 0x5000, base + 0x20_0000, base + 0x3F_F000] {
        assert!(m.k.translate(space, at).is_none(), "{at:#x} still mapped");
    }
    assert!(m.k.translate(space, base + 0x60_0000).is_some(), "a page past the range went");
    m.ok(S::Map, [FREE + 10, FREE, base, 3, 0, 0]);
    m.ok(S::Map, [FREE + 10, FREE + 3, base + 0x20_0000, 3, 0, 0]);
    assert!(m.k.translate(space, base + 0x20_0000).is_some());
}

#[test]
fn a_program_with_many_threads_takes_one_share() {
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    use std::collections::HashMap;
    const MS: u64 = 1_000_000;
    fn next_timer(m: &Machine) -> u64 {
        let t = m.k.hal.timer();
        if m.k.hal.armed[0].get() && t > m.k.hal.now.get() { t } else { u64::MAX }
    }
    let share = |n: u64| -> (u64, u64) {
        let m = Machine::with_cpus(HOSTILE_MIB, 2);
        m.on(0);
        let (ut, _) = m.big_untyped();
        m.retype(ut, T::SchedContext, 0, FREE, 2);
        let (gs, gh) = (FREE, FREE + 1);
        for g in [gs, gh] {
            m.ok(S::SchedConfigure, [g, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
        }
        let service = m.spawn(ut, FREE + 2);
        m.ok(S::ThreadControl, [FREE + 2, 2, gs, 0, 0, 0]);
        let first = m.spawn(ut, FREE + 3);
        m.ok(S::ThreadControl, [FREE + 3, 2, gh, 0, 0, 0]);
        m.retype(ut, T::SchedContext, 0, FREE + 4, 1);
        let own = FREE + 4;
        for weight in [SCHED_DEFAULT_WEIGHT, 1] {
            assert_eq!(m.sys_as(first, S::SchedConfigure, [own, SCHED_FAIR, weight, 0, 0, 0]).status, Error::NoRights as u64);
        }
        let mut threads = vec![first];
        for i in 1..n {
            let slot = FREE + 10 + i;
            assert_eq!(m.sys_as(first, S::Retype, [ut, T::Thread as u64, 0, SLOT_CAPSPACE, slot, 1]).status, 0);
            assert_eq!(m.sys_as(first, S::ThreadConfigure, [slot, SLOT_CAPSPACE, SLOT_ASPACE, 0, 0, 0]).status, 0);
            let refused = match i % 3 {
                0 => m.sys_as(first, S::ThreadStart, [slot, 0x40_0000, 0, 0, 1, 0]),
                1 => m.sys_as(first, S::ThreadControl, [slot, 2, own, 0, 0, 0]),
                _ => m.sys_as(first, S::ThreadControl, [slot, 1, 0, 0, 0, 0]),
            };
            assert_eq!(refused.status, Error::NoTime as u64);
            assert_eq!(m.sys_as(first, S::ThreadControl, [slot, 2, gh, 0, 0, 0]).status, 0);
            assert_eq!(m.sys_as(first, S::ThreadStart, [slot, 0x40_0000, 0, 0, 1, 0]).status, 0);
            threads.push(m.cap(slot).unwrap().obj);
        }
        assert!(m.sys(S::ThreadControl, [SLOT_THREAD, 0, 0, 0, 0, 0]).blocked);
        m.k.check_runqueues().unwrap();
        let (mut ran, mut last, mut worst) = (HashMap::<u64, u64>::new(), m.k.hal.now.get(), 0);
        let duration_ms = if cfg!(miri) { 40 } else { 1000 };
        let until = m.k.hal.now.get() + duration_ms * MS;
        let mut steps = 0;
        while m.k.hal.now.get() < until {
            let now = m.k.hal.now.get();
            let next = next_timer(&m).min(until);
            let cur = m.k.current();
            if cur == service {
                worst = worst.max(now - last);
                last = next;
            }
            *ran.entry(cur).or_insert(0) += next - now;
            m.k.hal.now.set(next);
            m.tick();
            steps += 1;
            assert!(steps < 1_000_000);
        }
        m.k.check_runqueues().unwrap();
        (ran.get(&service).copied().unwrap_or(0) / MS, worst / MS)
    };
    let duration_ms = if cfg!(miri) { 40 } else { 1000 };
    let counts: &[u64] = if cfg!(miri) { &[1, 4] } else { &[1, 10, 100] };
    for &n in counts {
        let (ran, worst) = share(n);
        println!("a service beside a program of {n} threads: {ran} ms of {duration_ms}, waits of at most {worst} ms");
        assert!(ran >= duration_ms * 45 / 100, "beside a program of {n} threads the service ran {ran} ms of {duration_ms}");
        assert!(worst <= 7, "beside a program of {n} threads the service waited {worst} ms");
    }
}

#[test]
fn a_thread_runs_only_on_time_it_was_bound_to_through_a_capability() {
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR, SCHED_MAX_WEIGHT};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Thread, 0, FREE, 1);
    let t = m.cap(FREE).unwrap().obj;
    m.ok(S::ThreadConfigure, [FREE, SLOT_CAPSPACE, SLOT_ASPACE, 0, 0, 0]);
    assert_eq!(m.err(S::ThreadStart, [FREE, 0x40_0000, 0, 0, 1, 0]), Error::NoTime);
    m.ok(S::ThreadStart, [FREE, 0x40_0000, 0, 0, 0, 0]);
    assert_eq!(m.err(S::ThreadControl, [FREE, 1, 0, 0, 0, 0]), Error::NoTime);
    m.retype(ut, T::SchedContext, 0, FREE + 1, 2);
    assert_eq!(m.err(S::ThreadControl, [FREE, 2, FREE + 1, 0, 0, 0]), Error::NoTime);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, SCHED_FAIR, 1, 0, 0, 0]), Error::NoRights);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, SLOT_SCHED, 15, 1 | 2 << 32, 0]);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, SCHED_FAIR, 1, 0, 0, FREE + 3]), Error::NoRights);
    assert_eq!(m.k.thread_view(t).state, 0);
    for _ in 0..50 {
        m.k.hal.now.set(m.k.hal.now.get() + 1_000_000);
        m.tick();
        assert_ne!(m.k.current(), t, "a thread bound to no context ran");
    }
    m.k.check_runqueues().unwrap();
    let (own, others) = (FREE + 1, FREE + 2);
    for g in [own, others] {
        m.ok(S::SchedConfigure, [g, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    }
    m.retype(ut, T::CapSpace, 8, FREE + 4, 1);
    m.retype(ut, T::Thread, 0, FREE + 5, 2);
    m.ok(S::CapCopy, [FREE + 4, 1, FREE + 6, 15, 0, 0]);
    m.ok(S::CapCopy, [FREE + 4, 2, own, Rights::READ.0 as u64, 0, 0]);
    m.ok(S::CapCopy, [FREE + 4, 3, others, Rights::WRITE.0 as u64, 0, 0]);
    m.ok(S::ThreadConfigure, [FREE + 5, FREE + 4, SLOT_ASPACE, 0, 0, 0]);
    m.ok(S::ThreadConfigure, [FREE + 6, FREE + 4, SLOT_ASPACE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 5, 2, own, 0, 0, 0]);
    m.ok(S::ThreadStart, [FREE + 5, 0x40_0000, 0, 0, 1, 0]);
    let p = m.cap(FREE + 5).unwrap().obj;
    let second = m.cap(FREE + 6).unwrap().obj;
    let as_p = |n: S, a: [u64; 6]| Error::result(m.sys_as(p, n, a).status);
    assert_eq!(as_p(S::ThreadControl, [1, 2, others, 0, 0, 0]), Err(Error::BadCap), "bound to a context it cannot name");
    assert_eq!(as_p(S::ThreadControl, [1, 2, SLOT_CONTEXT, 0, 0, 0]), Err(Error::BadCap), "bound to the root task's own context");
    assert_eq!(as_p(S::ThreadControl, [1, 2, 3, 0, 0, 0]), Err(Error::NoRights), "bound to a context it holds without the read right");
    assert_eq!(as_p(S::ThreadStart, [1, 0x40_0000, 0, 0, 1, 0]), Err(Error::NoTime));
    assert_eq!(as_p(S::SchedConfigure, [2, SCHED_FAIR, SCHED_MAX_WEIGHT, 0, 0, 0]), Err(Error::NoRights), "raised its own share");
    assert_eq!(as_p(S::ThreadControl, [1, 2, 2, 0, 0, 0]), Ok(()));
    assert_eq!(as_p(S::ThreadStart, [1, 0x40_0000, 0, 0, 1, 0]), Ok(()));
    assert_eq!(m.k.thread_view(second).state, RUNNABLE);
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_flood_of_lock_taking_calls_holds_back_its_own_context_only() {
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE, 2);
    for g in [FREE, FREE + 1] {
        m.ok(S::SchedConfigure, [g, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    }
    let flood = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    let victim = m.spawn(ut, FREE + 3);
    m.ok(S::ThreadControl, [FREE + 3, 2, FREE + 1, 0, 0, 0]);
    m.retype(ut, T::SchedContext, 0, FREE + 4, 1);
    let step = if cfg!(miri) { 250_000 } else { 10_000 };
    m.k.hal.now_step.set(step);
    let mut calls = 0;
    while m.k.thread_view(flood).state != THROTTLED {
        let slot = FREE + 5;
        let call = if m.cap(slot).is_none() {
            (S::CapCopy, [SLOT_CAPSPACE, slot, FREE + 4, 15, 0, 0])
        } else {
            (S::CapDelete, [slot, 0, 0, 0, 0, 0])
        };
        let r = m.sys_as(flood, call.0, call.1);
        assert!(r.blocked || r.status == 0, "{:?}", Error::result(r.status));
        calls += 1;
        assert!(calls < 100_000, "a flood of calls that take every lock was never held back");
    }
    for i in 0..if cfg!(miri) { 8 } else { 100 } {
        let slot = FREE + 6;
        let call = if i % 2 == 0 { (S::CapCopy, [SLOT_CAPSPACE, slot, FREE + 4, 15, 0, 0]) } else { (S::CapDelete, [slot, 0, 0, 0, 0, 0]) };
        let r = m.sys_as(victim, call.0, call.1);
        assert!(
            !r.blocked,
            "call {i} of a program on the flood's processor waited for the flood's share (after {calls} calls of the flood)"
        );
        assert_eq!(r.status, 0);
    }
    m.k.hal.now_step.set(0);
    m.k.hal.now.set(m.k.hal.now.get() + 1_000_000_000);
    m.tick();
    assert_eq!(m.k.thread_view(flood).state, RUNNABLE);
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_flood_beside_idle_processors_pays_the_whole_time_it_holds_every_lock() {
    use kernel_core::smp::GLOBAL_BURST_NS;
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 4);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let flood = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    m.retype(ut, T::SchedContext, 0, FREE + 4, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 5, FREE + 4, 15, 0, 0]);
    let step = if cfg!(miri) { 250_000 } else { 10_000 };
    m.k.hal.now_step.set(step);
    let mut calls = 0u64;
    while m.k.thread_view(flood).state != THROTTLED {
        let call = if m.cap(FREE + 5).is_some() {
            (S::CapMove, [SLOT_CAPSPACE, FREE + 6, FREE + 5, 0, 0, 0])
        } else {
            (S::CapMove, [SLOT_CAPSPACE, FREE + 5, FREE + 6, 0, 0, 0])
        };
        let r = m.sys_as(flood, call.0, call.1);
        assert!(r.blocked || r.status == 0, "{:?}", Error::result(r.status));
        calls += 1;
        assert!(calls < 100_000, "a flood of calls that take every lock was never held back");
    }
    assert!(
        calls * step <= 2 * GLOBAL_BURST_NS,
        "a flood beside two idle processors and one busy one held every lock for {} calls of at least {} us before it was held back, its burst being {} us",
        calls,
        step / 1000,
        GLOBAL_BURST_NS / 1000
    );
}

fn check_flood_before_dispatch(policy: u64, sleeping: bool) {
    use kernel_core::smp::GLOBAL_BURST_NS;
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 2, 2);
    let (budget, period) = if policy == SCHED_FAIR { (SCHED_DEFAULT_WEIGHT, 0) } else { (1_000_000, 10_000_000) };
    m.ok(S::SchedConfigure, [FREE + 2, policy, budget, period, 1, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE + 3, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let remote = m.spawn(ut, FREE + 4);
    m.ok(S::ThreadControl, [FREE + 4, 2, FREE + 2, 0, 0, 0]);
    if sleeping {
        m.retype(ut, T::Endpoint, 0, FREE + 7, 1);
        let spare = m.spawn(ut, FREE + 6);
        m.move_to(FREE + 6, 1);
        m.settle(1);
        assert!(m.sys_as(remote, S::Recv, [FREE + 7, 1_000_000_000, 0, 0, 0, 0]).blocked);
        assert_eq!(m.k.current(), spare);
        m.on(0);
        m.move_to(FREE + 6, 0);
    }
    let caller = m.spawn(ut, FREE + 5);
    m.ok(S::ThreadControl, [FREE + 5, 2, FREE + 3, 0, 0, 0]);
    m.on(1);
    assert_eq!(m.k.current(), 0);
    assert!(m.k.can_run());
    assert_eq!(m.k.thread_view(remote).state == RUNNABLE, !sleeping);
    m.k.check_timers().unwrap();
    m.on(0);
    m.k.hal.now_step.set(GLOBAL_BURST_NS / 8 + 1);
    for i in 0..16 {
        let r = m.sys_as(caller, S::CapMove, [SLOT_CAPSPACE, FREE + 1 - i % 2, FREE + i % 2, 0, 0, 0]);
        if r.blocked {
            break;
        }
        assert_eq!(r.status, 0);
    }
    m.k.hal.now_step.set(0);
    if sleeping {
        assert_eq!(m.k.thread_view(caller).state, RUNNABLE, "a future timer alone cost global share");
    } else {
        assert_eq!(m.k.thread_view(caller).state, THROTTLED, "global calls went uncharged while remote work was queued");
    }
    m.settle(1);
    assert_eq!(m.k.current(), remote);
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_flood_pays_for_delay_before_fair_dispatch() {
    check_flood_before_dispatch(silica_abi::SCHED_FAIR, false);
}

#[test]
fn a_flood_pays_for_delay_before_deadline_dispatch() {
    check_flood_before_dispatch(silica_abi::SCHED_DEADLINE, false);
}

#[test]
fn a_future_timer_alone_does_not_cost_global_share() {
    check_flood_before_dispatch(silica_abi::SCHED_FAIR, true);
}

#[test]
fn a_remote_shootdown_spends_the_unmapping_contexts_share() {
    use kernel_core::smp::{ENTRY_MOST_NS, GLOBAL_BURST_NS, GLOBAL_SHARE};
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let caller = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    m.retype(ut, T::Frame, 12, FREE + 4, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 4, 0x3000_0000, 3, 0, 0]);
    m.retype(ut, T::Endpoint, 0, FREE + 5, 2);
    m.k.hal.answer_ns.set(ENTRY_MOST_NS / 2);
    let (unmap, delete) = ([FREE + 4, 0, 0, 0, 0, 0], [FREE + 5, 0, 0, 0, 0, 0]);
    for _ in 0..2 * GLOBAL_BURST_NS / ENTRY_MOST_NS + 1 {
        let before = m.k.hal.interrupts.borrow().len();
        let r = m.sys_as(caller, S::Unmap, unmap);
        assert!(!r.blocked && r.status == 0);
        assert_eq!(m.k.hal.interrupts.borrow()[before..], [1]);
        m.ok(S::Map, [SLOT_ASPACE, FREE + 4, 0x3000_0000, 3, 0, 0]);
    }
    m.k.hal.answer_ns.set(0);
    let r = m.sys_as(caller, S::CapDelete, delete);
    assert!(r.blocked && m.k.thread_view(caller).state == THROTTLED, "the shootdown wait was free");
    assert!(m.cap(FREE + 5).is_some());
    m.ok(S::CapDelete, [FREE + 6, 0, 0, 0, 0, 0]);
    m.k.hal.now.set(m.k.hal.now.get() + ENTRY_MOST_NS * 1000 * 2 / GLOBAL_SHARE + 1);
    m.tick();
    assert_eq!(m.k.thread_view(caller).state, RUNNABLE);
    let r = m.sys_as(caller, S::CapDelete, delete);
    assert!(!r.blocked && r.status == 0);
    assert!(m.cap(FREE + 5).is_none());
    m.k.check_runqueues().unwrap();
}

#[test]
fn an_entry_a_stopped_processor_held_up_costs_what_an_entry_can() {
    use kernel_core::smp::{ENTRY_MOST_NS, GLOBAL_BURST_NS, GLOBAL_SHARE};
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let slow = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    m.retype(ut, T::SchedContext, 0, FREE + 4, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 6, FREE + 4, 15, 0, 0]);
    let (there, back) = ([SLOT_CAPSPACE, FREE + 5, FREE + 6, 0, 0, 0], [SLOT_CAPSPACE, FREE + 6, FREE + 5, 0, 0, 0]);
    m.k.hal.now_step.set(8 * GLOBAL_BURST_NS);
    let r = m.sys_as(slow, S::CapMove, there);
    assert!(!r.blocked && r.status == 0);
    m.k.hal.now_step.set(0);
    let r = m.sys_as(slow, S::CapMove, back);
    assert!(!r.blocked && r.status == 0, "a program waited for what a processor that did not run took");
    m.k.hal.now_step.set(2 * ENTRY_MOST_NS);
    let mut calls = 0;
    while m.k.thread_view(slow).state != THROTTLED {
        let r = m.sys_as(slow, S::CapMove, if m.cap(FREE + 6).is_some() { there } else { back });
        assert!(r.blocked || r.status == 0, "{:?}", Error::result(r.status));
        calls += 1;
        assert!(calls <= 4 * GLOBAL_BURST_NS / ENTRY_MOST_NS, "calls that hold every lock for long are not held back");
    }
    m.k.hal.now_step.set(0);
    m.k.hal.now.set(m.k.hal.now.get() + ENTRY_MOST_NS * 1000 * 2 / GLOBAL_SHARE + 1);
    m.tick();
    assert_eq!(m.k.thread_view(slow).state, RUNNABLE);
    let r = m.sys_as(slow, S::CapMove, if m.cap(FREE + 6).is_some() { there } else { back });
    assert!(!r.blocked && r.status == 0, "held back again after waiting for the longest entry there is");
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_context_holds_its_threads_on_its_processor() {
    use silica_abi::{SCHED_DEADLINE, SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    m.on(0);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 2);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 1, SLOT_SCHED]);
    let t = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).cpu, 1, "binding took it to the context's processor");
    m.k.check_runqueues().unwrap();
    m.ok(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 1_000_000, 10_000_000, 0, SLOT_SCHED]);
    let d = m.spawn(ut, FREE + 3);
    m.ok(S::ThreadControl, [FREE + 3, 2, FREE, 0, 0, 0]);
    assert_eq!(m.k.thread_view(d).cpu, 1);
    m.ok(S::ThreadControl, [FREE + 3, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 3, 2, FREE + 1, 0, 0, 0]);
    assert_eq!((m.k.thread_view(d).cpu, m.k.thread_view(d).state), (0, 0));
    m.k.check_runqueues().unwrap();
    assert_eq!(m.err(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]), Error::InUse);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, SCHED_DEADLINE, 1_000_000, 10_000_000, 1, SLOT_SCHED]), Error::InUse);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, 0, "a thread whose context is gone still runs");
    assert_eq!(m.err(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]), Error::NoTime);
    m.k.check_runqueues().unwrap();
    m.move_to(FREE + 2, 0);
    m.ok(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).cpu, m.k.thread_view(t).state), (0, RUNNABLE));
    m.k.check_runqueues().unwrap();
}

#[test]
fn a_line_that_fires_with_its_news_pending_is_held_off_until_its_waiter_receives() {
    let m = Machine::with_cpus(16, 1);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 2);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, 15, 0b10, 0]);
    m.ok(S::IrqBind, [silica_abi::root::SLOT_IRQS, 5, FREE + 2, 0, 0, 0]);
    let log = || m.k.hal.irq_log.borrow().clone();
    let held = || log().iter().filter(|l| l.as_str() == "mask 5").count();
    let let_go = || log().iter().filter(|l| l.as_str() == "unmask 5").count();
    m.irq(5);
    assert_eq!(held(), 0, "the first interrupt is news");
    m.irq(5);
    assert_eq!(held(), 1, "the second found the news pending: it holds the line off: {:?}", log());
    for _ in 0..100 {
        m.irq(5);
    }
    assert_eq!(held(), 1, "held once: {:?}", log());
    m.ok(S::Send, [FREE + 1, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 1, 1, 0, 0, 0, 0]);
    assert_eq!(let_go(), 0);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b10);
    assert_eq!((let_go(), m.k.line_held(5)), (1, false), "taking the news lets the line interrupt again");
    let before = held();
    for _ in 0..10 {
        m.irq(5);
        m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    }
    assert_eq!(held(), before);
    m.irq(5);
    m.irq(5);
    assert_eq!(held(), before + 1);
    m.ok(S::IrqBind, [silica_abi::root::SLOT_IRQS, 5, FREE + 2, 0, 0, 0]);
    assert!(!m.k.line_held(5));
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    m.irq(5);
    assert_eq!(held(), before + 1, "a hold of the old binding does not outlive it");
    assert_eq!(let_go(), 1, "the new binding is not released twice");
}

#[test]
fn a_held_line_does_not_outlive_its_notification() {
    let m = Machine::with_cpus(16, 1);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::IrqBind, [silica_abi::root::SLOT_IRQS, 5, FREE, 0, 0, 0]);
    m.ok(S::IrqBind, [silica_abi::root::SLOT_IRQS, 6, FREE, 0, 0, 0]);
    for _ in 0..70 {
        m.irq(5);
        m.irq(6);
    }
    assert!(m.k.line_held(5) && m.k.line_held(6));
    m.ok(S::IrqBind, [silica_abi::root::SLOT_IRQS, 5, 0, 0, 0, 0]);
    assert!(!m.k.line_held(5) && m.k.line_held(6));
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert!(!m.k.line_held(6), "a line is still held off for a notification that is gone");
}

#[test]
fn watching_many_lines_takes_no_watch_from_anyone() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    let frame = m.cap(FREE + 2).unwrap().obj;
    for line in 70..110u64 {
        m.ok(S::IrqBind, [SLOT_IRQS, line, FREE, IRQ_MSI, FREE + 1, 0x18]);
        m.ok(S::IrqWatch, [SLOT_IRQS, line, FREE + 2, (line - 70) * 4, 0xFFFF, 0]);
    }
    m.k.phys.write_val(frame + 39 * 4, &7u32);
    m.irq(70);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock, "an interrupt with its word unchanged is no news");
    m.irq(109);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, 0, 0, 0, 0]);
    m.irq(70);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    m.irq(71);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock);
}

fn one_entry_beside_a_waiter(m: &Machine, n: S, a: [u64; 6]) -> bool {
    m.k.hal.contender.set(m.k.lock_wait_turns(1));
    let r = m.k.regs(m.root);
    r[TestHal::IP].set(0x40_0002);
    r[TestHal::SYS].set(n as u64);
    r[TestHal::BY_SYSCALL].set(1);
    for (i, v) in a.iter().enumerate() {
        r[TestHal::ARG[i]].set(*v);
    }
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    m.k.hal.contender.set(core::ptr::null());
    r[TestHal::IP].get() == 0x40_0000
}

fn children(m: &Machine, s: u64) -> usize {
    let at = m.k.slot_addr(&m.cs, s).unwrap();
    let Some(v) = m.k.view(at) else { return 0 };
    let (mut n, mut next) = (0, v.next);
    while let Some(c) = (next != 0).then(|| m.k.view(next)).flatten().filter(|c| c.depth > v.depth) {
        n += 1;
        next = c.next;
    }
    n
}

#[test]
fn a_delete_of_many_children_stops_for_a_processor_waiting() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    let (cs_bits, many) = if cfg!(miri) { (7, 48) } else { (14, 10_000) };
    m.retype(ut, T::CapSpace, cs_bits, FREE + 1, 1);
    for i in 1..=many {
        m.ok(S::CapCopy, [FREE + 1, i, FREE, 15, 0, 0]);
    }
    assert_eq!(children(&m, FREE), many as usize);
    assert!(one_entry_beside_a_waiter(&m, S::CapDelete, [FREE, 0, 0, 0, 0, 0]), "one entry deleted all {many} children");
    let left = children(&m, FREE);
    assert!(left > 0 && (many as usize - left) <= 1024, "one entry deleted {} children", many as usize - left);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE).is_none() && m.cap(FREE + 1).is_some());
    assert!(m.k.view(m.k.slot_addr(&m.cs, FREE + 1).unwrap()).is_some());
}

#[test]
fn emptying_a_capspace_stops_inside_one_slot_for_a_processor_waiting() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.retype(ut, T::CapSpace, 4, FREE + 1, 1);
    let (cs_bits, many) = if cfg!(miri) { (7, 48) } else { (14, 10_000) };
    m.retype(ut, T::CapSpace, cs_bits, FREE + 3, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, 15, 0, 0]);
    for i in 1..=many {
        m.ok(S::CapCopy, [FREE + 3, i, FREE + 2, 15, 0, 0]);
    }
    m.ok(S::CapMove, [FREE + 1, 1, FREE + 2, 0, 0, 0]);
    assert_eq!(children(&m, FREE), many as usize + 1);
    assert!(one_entry_beside_a_waiter(&m, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]), "one entry emptied the slot's {many} descendants");
    let left = children(&m, FREE);
    assert!(left > 0 && (many as usize + 1 - left) <= 1024, "one entry deleted {} capabilities", many as usize + 1 - left);
    m.ok(S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!(children(&m, FREE), 0, "the emptying was finished");
}

#[test]
fn an_unmap_of_many_frames_tells_each_processor_once() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 1);
    let frames = if cfg!(miri) { 16u64 } else { 64u64 };
    for k in (0..frames).step_by(250) {
        m.retype(ut, T::Frame, 12, FREE + 1 + k, 250.min(frames - k));
    }
    for i in 0..frames {
        m.ok(S::Map, [FREE, FREE + 1 + i, 0x10_0000 + i * 0x1000, 3, 0, 0]);
    }
    let before = m.k.hal.forgets.get();
    m.ok(S::Unmap, [FREE, 0x10_0000, frames * 0x1000, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), frames, "every frame was unmapped");
    let told = m.k.hal.forgets.get() - before;
    assert!(told <= 1, "the other processor was told {told} times for one unmap of {frames} frames");
    for i in 0..frames {
        m.ok(S::Map, [FREE, FREE + 1 + i, 0x10_0000 + i * 0x1000, 3, 0, 0]);
    }
    let before = m.k.hal.forgets.get();
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    let told = m.k.hal.forgets.get() - before;
    assert!(told <= 2, "the other processor was told {told} times when the address space went");
}

#[test]
fn an_unmap_of_a_large_range_stops_for_a_processor_waiting_and_goes_on() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 20, FREE, 1);
    let frames = if cfg!(miri) { 48 } else { 2000 };
    for k in (0..frames).step_by(250) {
        m.retype(ut, T::Frame, 12, FREE + 1 + k, 250.min(frames - k));
    }
    let at = |i: u64| 0x10_0000 + i * 0x1000;
    for i in 0..frames {
        m.ok(S::Map, [FREE, FREE + 1 + i, at(i), 3, 0, 0]);
    }
    let mapped = |m: &Machine| {
        (0..frames).filter(|&i| m.k.view(m.k.slot_addr(&m.cs, FREE + 1 + i).unwrap()).unwrap().mapped.is_some()).count() as u64
    };
    let range = [FREE, at(1), (frames - 1) * 0x1000, 0, 0, 0];
    assert!(one_entry_beside_a_waiter(&m, S::Unmap, range), "one entry unmapped all of {frames} frames");
    let left = mapped(&m);
    assert!(left > 1 && frames - left <= 1024, "one entry unmapped {} frames", frames - left);
    m.k.hal.contender.set(core::ptr::null());
    let gone = (1..frames).find(|&i| m.k.view(m.k.slot_addr(&m.cs, FREE + 1 + i).unwrap()).unwrap().mapped.is_some()).unwrap();
    m.ok(S::CapDelete, [FREE + 1 + gone, 0, 0, 0, 0, 0]);
    m.ok(S::Unmap, range);
    let still: Vec<u64> = (0..frames)
        .filter(|&i| m.cap(FREE + 1 + i).is_some() && m.k.view(m.k.slot_addr(&m.cs, FREE + 1 + i).unwrap()).unwrap().mapped.is_some())
        .collect();
    assert_eq!(still, [0], "exactly the frame out of range is still mapped");
}

#[test]
fn destroying_an_address_space_of_many_mappings_stops_for_a_processor_waiting() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 20, FREE, 1);
    m.retype(ut, T::AddressSpace, 16, FREE + 1, 1);
    let frames = if cfg!(miri) { 48 } else { 2000 };
    for k in (0..frames).step_by(250) {
        m.retype(ut, T::Frame, 12, FREE + 2 + k, 250.min(frames - k));
    }
    for i in 0..frames {
        m.ok(S::Map, [FREE, FREE + 2 + i, 0x10_0000 + i * 0x1000, 3, 0, 0]);
    }
    let mapped = |m: &Machine| {
        (0..frames).filter(|&i| m.k.view(m.k.slot_addr(&m.cs, FREE + 2 + i).unwrap()).unwrap().mapped.is_some()).count() as u64
    };
    assert!(one_entry_beside_a_waiter(&m, S::CapDelete, [FREE, 0, 0, 0, 0, 0]), "one entry let go of all {frames} mappings");
    assert!(m.cap(FREE).is_none(), "the address space itself is gone at once");
    let left = mapped(&m);
    assert!(left > 0 && frames - left <= 1024, "one entry let go of {} mappings", frames - left);
    let last = FREE + 2 + frames - 1;
    m.ok(S::Map, [FREE + 1, last, 0x20_0000, 3, 0, 0]);
    let v = m.k.view(m.k.slot_addr(&m.cs, last).unwrap()).unwrap();
    assert_eq!(v.mapped.map(|(a, _)| a), Some(m.cap(FREE + 1).unwrap().obj), "mapped in the new space");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2050, FREE + 1, 15, 0, 0]);
    assert_eq!(mapped(&m), 1, "only the frame mapped again is mapped");
}

#[test]
fn a_flood_of_faults_that_take_every_lock_is_held_back() {
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    m.retype(ut, T::Endpoint, 0, FREE + 1, 1);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [FREE + 1, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    let mut faults = 0;
    let mut throttled = false;
    for i in 0..1800u64 {
        let slot = FREE + 100 + i;
        let t = m.spawn(ut, slot);
        m.ok(S::ThreadConfigure, [slot, KEEP, KEEP, FREE + 1, KEEP, 0]);
        m.ok(S::ThreadControl, [slot, 2, FREE, 0, 0, 0]);
        m.sys_as(t, S::Yield, [0; 6]);
        while m.k.current() != t {
            m.sys(S::Yield, [0; 6]);
        }
        m.k.hal.now_step.set(if cfg!(miri) { 500_000 } else { 100_000 });
        m.fault(Fault::Page, 0xdead_0000, 6);
        m.k.hal.now_step.set(0);
        faults += 1;
        if m.k.thread_view(t).state == THROTTLED {
            throttled = true;
            break;
        }
    }
    assert!(throttled, "{faults} faults that took every lock were never held back");
}

#[test]
fn inspect_shows_identities_not_physical_addresses() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 2);
    m.retype(ut, T::Endpoint, 0, FREE + 2, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, FREE + 2, 15, 9, 0]);
    let shown = |m: &Machine, s: u64| {
        m.ok(S::Inspect, [SLOT_CAPSPACE, s, 0, 0, 0, 0]);
        m.arg(m.root, 3)
    };
    let [f0, f1, e, e2, u] = [shown(&m, FREE), shown(&m, FREE + 1), shown(&m, FREE + 2), shown(&m, FREE + 3), shown(&m, ut)];
    let addr = |s: u64| m.cap(s).unwrap().obj;
    for (id, s) in [(f0, FREE), (f1, FREE + 1), (e, FREE + 2), (u, ut)] {
        assert_ne!(id, addr(s), "Inspect showed the physical address of slot {s}'s object");
    }
    assert_eq!(e, e2, "two capabilities to one endpoint show one identity");
    assert!(f0 != f1 && f0 != e && f1 != e, "different objects show different identities");
    assert_ne!(f1.wrapping_sub(f0), addr(FREE + 1).wrapping_sub(addr(FREE)));
    let t = m.spawn(ut, FREE + 4);
    assert!(m.sys_as(t, S::Recv, [FREE + 2, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Inspect, [FREE + 4, 0, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 4), e, "what it waits on, by identity");
}

#[test]
fn deleting_many_address_space_capabilities_kicks_each_processor_once() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 1);
    m.retype(ut, T::CapSpace, 10, FREE + 1, 1);
    let copies = if cfg!(miri) { 24 } else { 500 };
    for i in 1..=copies {
        m.ok(S::CapCopy, [FREE + 1, i, FREE, 15, 0, 0]);
    }
    let before = m.k.hal.kicks.borrow().len();
    m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    let kicks = m.k.hal.kicks.borrow()[before..].iter().filter(|k| k.0 == 1).count();
    assert!(kicks <= 1, "processor 1 was kicked {kicks} times for one revoke of {copies} copies");
}

#[test]
fn a_table_given_back_is_not_reused_before_the_others_are_told() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let (cs_bits, slot) = if cfg!(miri) { (7, 96) } else { (12, 3000) };
    m.retype(ut, T::CapSpace, cs_bits, FREE + 1, 1);
    m.retype(ut, T::Frame, 12, FREE + 2, 2);
    let asp = m.cap(SLOT_ASPACE).unwrap().obj;
    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, 0x6000_0000, 3, 0, 0]);
    m.ok(S::CapMove, [FREE + 1, slot, FREE + 2, 0, 0, 0]);
    let t = m.spawn(ut, FREE + 4);
    m.ok(S::ThreadConfigure, [FREE + 4, KEEP, KEEP, FREE, KEEP, 0]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.fault(Fault::Page, 0x7000_0123, 6);
    m.ok(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(one_entry_beside_a_waiter(&m, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]));
    assert!(m.k.translate(asp, 0x6000_0000).is_some(), "the emptying reached the frame in its first entry");
    m.ok(S::ReplyRecv, [0, MsgInfo::with_caps(0, 4, 1).0, silica_abi::FAULT_MAP, SLOT_ASPACE, FREE + 3, 0x7000_0000 | 3]);
    assert!(m.k.translate(asp, 0x6000_0000).is_none());
    assert_eq!(m.k.translate(asp, 0x7000_0123), Some(m.cap(FREE + 3).unwrap().obj + 0x123));
}

fn one_entry_as_beside_a_waiter(m: &Machine, t: u64, n: S, a: [u64; 6]) -> bool {
    while m.k.current() != t {
        let c = m.k.current();
        m.k.regs(c)[TestHal::SYS].set(S::Yield as u64);
        m.k.enter();
        m.k.syscall();
        m.k.schedule();
        m.k.leave();
    }
    m.k.hal.contender.set(m.k.lock_wait_turns(1));
    let r = m.k.regs(t);
    r[TestHal::IP].set(0x40_0002);
    r[TestHal::SYS].set(n as u64);
    r[TestHal::BY_SYSCALL].set(1);
    for (i, v) in a.iter().enumerate() {
        r[TestHal::ARG[i]].set(*v);
    }
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    m.k.hal.contender.set(core::ptr::null());
    r[TestHal::IP].get() == 0x40_0000
}

#[test]
fn two_holders_unmapping_ranges_of_one_space_both_finish() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 20, FREE, 1);
    let (a_n, b_n, c_n) = if cfg!(miri) { (16u64, 16u64, 48u64) } else { (300, 300, 600) };
    let total = a_n + b_n + c_n;
    for k in (0..total).step_by(250) {
        m.retype(ut, T::Frame, 12, FREE + 1 + k, 250.min(total - k));
    }
    let at = |i: u64| 0x10_0000 + i * 0x1000;
    for i in 0..total {
        m.ok(S::Map, [FREE, FREE + 1 + i, at(i), 3, 0, 0]);
    }
    let a_range = [FREE, at(0), a_n * 0x1000, 0, 0, 0];
    let b_range = [FREE, at(a_n), b_n * 0x1000, 0, 0, 0];
    let a = m.spawn(ut, FREE + 1990);
    let b = m.spawn(ut, FREE + 1991);
    let (mut a_done, mut b_done) = (None, None);
    for _ in 0..200 {
        if a_done.is_none() && !one_entry_as_beside_a_waiter(&m, a, S::Unmap, a_range) {
            a_done = Some(m.arg(a, 0));
        }
        if b_done.is_none() && !one_entry_as_beside_a_waiter(&m, b, S::Unmap, b_range) {
            b_done = Some(m.arg(b, 0));
        }
    }
    assert_eq!((a_done, b_done), (Some(a_n), Some(b_n)), "the two unmaps, alternating, did not both finish with their counts");
}

#[test]
fn an_unmap_of_a_range_finishes_while_frames_are_moved() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 20, FREE, 1);
    let (a_n, b_n, c_n) = if cfg!(miri) { (16u64, 16u64, 48u64) } else { (300, 300, 600) };
    let total = a_n + b_n + c_n;
    for k in (0..total).step_by(250) {
        m.retype(ut, T::Frame, 12, FREE + 1 + k, 250.min(total - k));
    }
    let at = |i: u64| 0x10_0000 + i * 0x1000;
    for i in 0..total {
        m.ok(S::Map, [FREE, FREE + 1 + i, at(i), 3, 0, 0]);
    }
    let a_range = [FREE, at(0), a_n * 0x1000, 0, 0, 0];
    let a = m.spawn(ut, FREE + 1990);
    let mut a_done = None;
    for round in 0..200u64 {
        if !one_entry_as_beside_a_waiter(&m, a, S::Unmap, a_range) {
            a_done = Some(m.arg(a, 0));
            break;
        }
        for i in a_n + b_n..total {
            let (from, to) = if round % 2 == 0 { (FREE + 1 + i, FREE + 1 + i + 700) } else { (FREE + 1 + i + 700, FREE + 1 + i) };
            if to < 4096 {
                m.ok(S::CapMove, [SLOT_CAPSPACE, to, from, 0, 0, 0]);
            }
        }
    }
    assert_eq!(a_done, Some(a_n), "an unmap whose place a frame's holder moved meanwhile did not finish with its count");
}

#[test]
fn every_timeout_that_takes_every_lock_is_paid_for_by_its_own_context() {
    use kernel_core::thread::{RECEIVING, THROTTLED};
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE + 1, 2);
    for g in [FREE + 1, FREE + 2] {
        m.ok(S::SchedConfigure, [g, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    }
    let bind = |slot: u64, g: u64| {
        let t = m.spawn(ut, slot);
        m.ok(S::ThreadControl, [slot, 2, g, 0, 0, 0]);
        t
    };
    let victim = bind(FREE + 3, FREE + 1);
    let flooder = bind(FREE + 4, FREE + 2);
    let flood = bind(FREE + 5, FREE + 2);
    let deadline = m.k.hal.now.get() + 1_000;
    assert!(m.sys_as(victim, S::Recv, [FREE, deadline, 0, 0, 0, 0]).blocked);
    assert!(m.sys_as(flooder, S::Recv, [FREE, deadline + 1, 0, 0, 0, 0]).blocked);
    m.on(1);
    assert!(m.sys_as(m.cap(FREE + 20).unwrap().obj, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.k.hal.now_step.set(if cfg!(miri) { 250_000 } else { 10_000 });
    m.retype(ut, T::SchedContext, 0, FREE + 6, 1);
    let mut calls = 0;
    while m.k.thread_view(flood).state != THROTTLED {
        let call = if m.cap(FREE + 7).is_none() {
            (S::CapCopy, [SLOT_CAPSPACE, FREE + 7, FREE + 6, 15, 0, 0])
        } else {
            (S::CapDelete, [FREE + 7, 0, 0, 0, 0, 0])
        };
        m.sys_as(flood, call.0, call.1);
        calls += 1;
        assert!(calls < 100_000);
    }
    m.k.hal.now_step.set(0);
    m.k.hal.now.set(m.k.hal.now.get().max(deadline + 2));
    m.tick();
    assert_eq!(m.k.thread_view(victim).state, RUNNABLE, "the victim's timeout was delivered");
    assert_eq!(m.k.thread_view(flooder).state, RECEIVING, "a timeout whose context had used its share rode on another's");
}

#[test]
fn a_fault_that_does_not_recur_is_sent_when_its_context_has_no_share_left() {
    use kernel_core::thread::{SENDING, THROTTLED};
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 20);
    m.move_to(FREE + 20, 1);
    m.settle(1);
    m.on(0);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    m.retype(ut, T::Endpoint, 0, FREE + 1, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 2, 1);
    let bind = |slot: u64| {
        let t = m.spawn(ut, slot);
        m.ok(S::ThreadControl, [slot, 2, FREE, 0, 0, 0]);
        t
    };
    let flood = bind(FREE + 3);
    let x = bind(FREE + 4);
    m.ok(S::ThreadConfigure, [FREE + 4, KEEP, KEEP, FREE + 1, KEEP, 0]);
    m.ok(S::ThreadControl, [FREE + 4, 0, 0, 0, 0, 0]);
    m.k.hal.now_step.set(if cfg!(miri) { 250_000 } else { 10_000 });
    let mut calls = 0;
    while m.k.thread_view(flood).state != THROTTLED {
        let call = if m.cap(FREE + 5).is_none() {
            (S::CapCopy, [SLOT_CAPSPACE, FREE + 5, FREE + 2, 15, 0, 0])
        } else {
            (S::CapDelete, [FREE + 5, 0, 0, 0, 0, 0])
        };
        m.sys_as(flood, call.0, call.1);
        calls += 1;
        assert!(calls < 100_000);
    }
    m.k.hal.now_step.set(0);
    m.ok(S::ThreadControl, [FREE + 4, 1, 0, 0, 0, 0]);
    m.sys_as(x, S::Yield, [0; 6]);
    while m.k.current() != x {
        m.sys(S::Yield, [0; 6]);
    }
    m.fault(Fault::Exception, 3, 0);
    assert_eq!(m.k.thread_view(x).state, SENDING, "a breakpoint was held back, to be lost when the share came back");
}

#[test]
fn a_capdelete_made_again_does_not_delete_what_came_into_its_slot() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let (cs_bits, many) = if cfg!(miri) { (7, 48) } else { (12, 2000) };
    m.retype(ut, T::CapSpace, cs_bits, FREE + 1, 1);
    for i in 1..many {
        m.ok(S::CapCopy, [FREE + 1, i, FREE, 15, 0, 0]);
    }
    let other = m.spawn(ut, FREE + 2);
    assert!(one_entry_beside_a_waiter(&m, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]));
    assert!(m.cap(FREE + 1).is_none());
    assert_eq!(m.sys_as(other, S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 7, 0]).status, 0);
    assert!(!one_entry_as_beside_a_waiter(&m, m.root, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]));
    assert!(m.cap(FREE + 1).is_some(), "the CapDelete made again deleted a capability that came into its slot meanwhile");
}

#[test]
fn the_root_task_cannot_work_out_the_identities_key_from_its_secret() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let mut given = [0u8; 32];
    for (i, w) in m.start_args[1..5].iter().enumerate() {
        given[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let key = kernel_core::ident::key_from(&given);
    let predicted = kernel_core::ident::permute(key, m.cap(FREE).unwrap().obj);
    m.ok(S::Inspect, [SLOT_CAPSPACE, FREE, 0, 0, 0, 0]);
    assert_ne!(m.arg(m.root, 3), predicted, "the root task worked out an identity from its own boot secret");
}

#[test]
fn irq_watch_follows_moved_line() {
    use silica_abi::IRQ_MSI;
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    let (n, frame) = (FREE, FREE + 2);
    let word = m.cap(frame).unwrap().obj + 8;
    let set = |v: u32| m.k.phys.write_val(word, &v);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, n, IRQ_MSI, FREE + 1, 0x18]);
    set(1);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF, 0]);
    let drv = m.spawn(ut, FREE + 3);
    m.move_to(FREE + 3, 1);
    m.on(1);
    m.k.enter();
    m.k.schedule();
    m.k.leave();
    assert!(m.sys_as(drv, S::Recv, [n, 0, 0, 0, 0, 0]).blocked);
    set(2);
    m.on(0);
    m.irq(70);
    assert_eq!(m.status(drv), 0);
    m.on(1);
    m.k.enter();
    m.k.schedule();
    m.k.leave();
    assert!(m.sys_as(drv, S::Recv, [n, 0, 0, 0, 0, 0]).blocked);
    set(3);
    m.idle();
    assert_eq!(m.k.hal.watch_wakes.get(), 1, "CPU 1 idle watch did not wake the driver after irq_move");
    assert_eq!(m.status(drv), 0, "driver on CPU 1 was not woken by moved watch");
}

#[test]
fn retype_zeroing_stops_for_a_processor_waiting() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    assert!(
        one_entry_beside_a_waiter(&m, S::Retype, [ut, T::Frame as u64, 21, SLOT_CAPSPACE, FREE, 1]),
        "one entry zeroed an entire 2 MiB Frame without pausing for a waiting processor"
    );
    m.ok(S::Retype, [ut, T::Frame as u64, 21, SLOT_CAPSPACE, FREE, 1]);
    assert!(m.cap(FREE).is_some());
}

#[test]
fn destroying_an_endpoint_with_many_waiters_stops_for_a_processor_waiting() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let many = if cfg!(miri) { 48 } else { 600 };
    let mut waiters = Vec::with_capacity(many);
    for i in 0..many {
        let t = m.spawn(ut, FREE + 2 + i as u64);
        assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
        waiters.push(t);
    }
    assert!(
        one_entry_beside_a_waiter(&m, S::CapDelete, [FREE, 0, 0, 0, 0, 0]),
        "one entry drained all {many} endpoint waiters without pausing"
    );
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    for t in waiters {
        assert_eq!(m.status(t), Error::Gone as u64);
    }
}

#[test]
fn destroying_a_sched_context_with_many_threads_stops_for_a_processor_waiting() {
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let many = if cfg!(miri) { 48 } else { 600 };
    for i in 0..many {
        let slot = FREE + 2 + i as u64;
        m.retype(ut, T::Thread, 0, slot, 1);
        m.ok(S::ThreadControl, [slot, 2, FREE, 0, 0, 0]);
    }
    assert!(
        one_entry_beside_a_waiter(&m, S::CapDelete, [FREE, 0, 0, 0, 0, 0]),
        "one entry unlinked all {many} SchedContext threads without pausing"
    );
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE).is_none());
}

#[test]
fn local_inspect_and_private_unmap_avoid_global_lock() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 15, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    m.retype(ut, T::Thread, 0, FREE + 2, 1);
    m.ok(S::ThreadConfigure, [FREE + 2, SLOT_CAPSPACE, FREE, 0, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 1, 0x3000_0000, 3, 0, 0]);
    let before = m.k.global_entries();
    m.ok(S::Inspect, [SLOT_CAPSPACE, FREE + 1, 0, 0, 0, 0]);
    m.ok(S::Inspect, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::Inspect, [SLOT_CONTEXT, 0, 0, 0, 0, 0]);
    m.ok(S::Unmap, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.global_entries(), before, "local Inspect and private single-frame Unmap took every lock");
}

#[test]
fn map_write_combine_is_refused_for_ram_io_and_unknown_flags() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 1);
    m.retype(ut, T::AddressSpace, 15 | silica_abi::ASPACE_IO, FREE + 1, 1);
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw | (1 << 8), 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw | (1 << 16), 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [FREE + 1, FREE, 0x1000_0000, rw | (1 << 8), 0, 0]), Error::BadArg);
}

#[test]
fn device_frame_maps_write_combine_and_refuses_exec() {
    let m = Machine::with_device(16, 0xE000_0000);
    let (dev_ut, _) = m.untyped().into_iter().find(|(_, d)| d.kind == KIND_DEVICE).expect("device untyped");
    m.retype(dev_ut, T::Frame, 12, FREE, 2);
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    let rx = (Rights::READ.0 | Rights::EXEC.0) as u64;
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rx | silica_abi::MAP_WRITE_COMBINE, 0, 0]), Error::BadArg);
    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw | silica_abi::MAP_WRITE_COMBINE, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 1, 0x3000_1000, rw, 0, 0]);
    let asp = m.cap(SLOT_ASPACE).unwrap().obj;
    assert!(m.k.translate(asp, 0x3000_0000).is_some());
    assert!(m.k.translate(asp, 0x3000_1000).is_some());
}

#[test]
fn device_memory_is_cacheable_only_as_its_frame_was_made() {
    const CACHED: u64 = 1 << 8;
    let (wc, uc) = (0x08, 0x10);
    let m = Machine::with_device(16, 0xE000_0000);
    let (ut, _) = m.big_untyped();
    let (dev, _) = m.untyped().into_iter().find(|(_, d)| d.kind == KIND_DEVICE).expect("device untyped");
    let (r, rw) = (Rights::READ.0 as u64, (Rights::READ.0 | Rights::WRITE.0) as u64);
    let rx = r | Rights::EXEC.0 as u64;
    let asp = m.cap(SLOT_ASPACE).unwrap().obj;
    let cache = |va: u64| m.leaf(asp, va) & (wc | uc);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 12 | CACHED, SLOT_CAPSPACE, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [dev, T::Untyped as u64, 13 | CACHED, SLOT_CAPSPACE, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [dev, T::Frame as u64, 12 | CACHED | 1 << 9, SLOT_CAPSPACE, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [dev, T::Frame as u64, 11 | CACHED, SLOT_CAPSPACE, FREE, 1]), Error::BadArg);

    m.retype(dev, T::Frame, 12 | CACHED, FREE, 1);
    m.retype(dev, T::Frame, 12, FREE + 1, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, r, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 1, 0x3000_1000, rw, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, 0x3000_2000, r, 0, 0]);
    assert_eq!([cache(0x3000_0000), cache(0x3000_1000), cache(0x3000_2000)], [0, uc, 0], "only the frame made so, however it is held");
    m.ok(S::Unmap, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE + 2, 0x3000_2000, r | silica_abi::MAP_WRITE_COMBINE, 0, 0]), Error::BadArg);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, FREE, Rights::ALL.0 as u64, 0, 0]);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE + 3, 0x3000_3000, rx, 0, 0]), Error::NoRights);
    m.retype(ut, T::Thread, 0, FREE + 4, 1);
    assert_eq!(m.err(S::ThreadConfigure, [FREE + 4, SLOT_CAPSPACE, SLOT_ASPACE, KEEP, FREE, 0]), Error::BadArg);
    m.ok(S::CapRevoke, [dev, 0, 0, 0, 0, 0]);
    m.retype(dev, T::Frame, 12, FREE, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw, 0, 0]);
    assert_eq!(cache(0x3000_0000), uc);
}

#[test]
fn map_exec_syncs_icache_and_rw_or_io_does_not() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 3);
    m.retype(ut, T::AddressSpace, 15 | silica_abi::ASPACE_IO, FREE + 3, 1);
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    let rx = (Rights::READ.0 | Rights::EXEC.0) as u64;
    let base = m.k.hal.icache_syncs.get();

    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rw, 0, 0]);
    assert_eq!(m.k.hal.icache_syncs.get(), base, "RW mapping must not sync icache");

    m.ok(S::Map, [FREE + 3, FREE + 1, 0x1000_0000, rw, 0, 0]);
    assert_eq!(m.k.hal.icache_syncs.get(), base, "IO mapping must not sync icache");

    m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE, 0x3000_0000, rx, 0, 0]);
    assert_eq!(m.k.hal.icache_syncs.get(), base + 1, "RX mapping must invoke Hal::sync_icache");

    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, 0x3000_1000, rx, 0, 0]);
    assert_eq!(m.k.hal.icache_syncs.get(), base + 2, "second RX mapping must invoke Hal::sync_icache");
}

#[test]
fn unmap_range_handles_straddling_large_frames_and_sparse_ranges() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 18, FREE, 1);
    m.retype(ut, T::Frame, 16, FREE + 1, 1);
    m.retype(ut, T::Frame, 21, FREE + 2, 1);
    m.retype(ut, T::Frame, 12, FREE + 3, 1);
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    m.ok(S::Map, [FREE, FREE + 1, 0x1F_F000, rw, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 2, 0x40_0000, rw, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 3, 0x80_0000_1000, rw, 0, 0]);

    m.ok(S::Unmap, [FREE, 0x100_0000, 100u64 << 30, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0);

    m.ok(S::Unmap, [FREE, 0x20_0000, 0x1000, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1);
    let asp = m.cap(FREE).unwrap().obj;
    assert!(m.k.translate(asp, 0x1F_F000).is_none());
    assert!(m.k.translate(asp, 0x20_E000).is_none());

    m.ok(S::Unmap, [FREE, 0x41_2000, 0x1000, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1);
    assert!(m.k.translate(asp, 0x40_0000).is_none());
    assert!(m.k.translate(asp, 0x5F_F000).is_none());

    assert!(m.k.translate(asp, 0x80_0000_1000).is_some());
}

#[test]
fn an_idle_wait_ended_by_a_device_leaves_the_next_turns_timer_to_be_set() {
    use silica_abi::IRQ_MSI;
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 2);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    let (device, other, frame) = (FREE, FREE + 1, FREE + 2);
    let word = m.cap(frame).unwrap().obj + 8;
    let set = |v: u32| m.k.phys.write_val(word, &v);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, device, IRQ_MSI, FREE + 3, 0x18]);
    set(1);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF, 0]);
    let t = m.spawn(ut, FREE + 4);
    let far = m.k.hal.now.get() + 70_000_000_000;
    assert!(m.sys_as(t, S::Recv, [other, far, 0, 0, 0, 0]).blocked);
    m.k.hal.now.set(m.k.hal.timer());
    m.k.hal.armed[0].set(false);
    m.tick();
    assert_eq!(m.k.hal.timer(), far, "the only thing to wait for");
    let near = m.k.hal.now.get() + 1_000_000;
    set(2);
    assert!(m.sys(S::Recv, [device, near, 0, 0, 0, 0]).blocked);
    m.idle();
    assert_eq!((m.status(m.root), m.k.hal.watch_wakes.get()), (0, 1));
    m.k.hal.now.set(near + 1_000_000);
    m.ok(S::Send, [other, 0, 0, 0, 0, 0]);
    let waits = if m.k.current() == m.root { t } else { m.root };
    assert_eq!((m.k.thread_view(t).state, m.k.thread_view(m.root).state), (RUNNABLE, RUNNABLE));
    while m.k.current() != waits {
        let timer = m.k.hal.timer_at();
        assert!(
            timer < near + 11_000_000,
            "the turn of the waiting thread has not come, and the timer is set to {} s later",
            (timer - near) / 1_000_000_000
        );
        m.k.hal.now.set(m.k.hal.now.get().max(timer));
        m.k.hal.armed[0].set(false);
        m.tick();
    }
}

fn one_retype_interrupted(m: &Machine, a: [u64; 6]) -> bool {
    m.k.hal.pending.set(u32::MAX);
    let r = m.k.regs(m.root);
    r[TestHal::IP].set(0x40_0002);
    r[TestHal::SYS].set(S::Retype as u64);
    r[TestHal::BY_SYSCALL].set(1);
    for (i, v) in a.iter().enumerate() {
        r[TestHal::ARG[i]].set(*v);
    }
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    m.k.hal.pending.set(0);
    r[TestHal::IP].get() == 0x40_0000
}

#[test]
fn an_interrupted_retype_makes_no_capabilities_of_what_a_program_wrote() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, d) = m.big_untyped();
    let bits: u64 = if cfg!(miri) { 14 } else { 20 };
    m.retype(ut, T::Frame, bits, FREE, 1);
    let real = m.k.slot_addr(&m.cs, SLOT_CAPSPACE).unwrap();
    let frame = m.cap(FREE).unwrap();
    assert_eq!(frame.obj, d.base);
    for at in (frame.obj..frame.obj + (1 << bits)).step_by(64) {
        for w in (0..64).step_by(8) {
            m.k.phys.write_val(at + w, &m.k.phys.read_word(real + w));
        }
    }
    m.ok(S::CapRevoke, [ut, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE).is_none());
    m.retype(ut, T::Frame, 12, FREE, 1);
    assert!(one_retype_interrupted(&m, [ut, T::Frame as u64, bits, SLOT_CAPSPACE, FREE + 1, 1]));
    m.retype(ut, T::CapSpace, 6, FREE + 2, 1);
    let cs = m.cap(FREE + 2).unwrap();
    assert!(m.is_zero(cs.obj, 4096), "a CapSpace made of memory a program wrote, with what it wrote in its slots");
}

#[test]
fn a_large_retype_interrupted_without_end_is_done_all_the_same() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    let bits: u64 = if cfg!(miri) { 15 } else { 22 };
    let mut entries = 1;
    while one_retype_interrupted(&m, [ut, T::Frame as u64, bits, SLOT_CAPSPACE, FREE, 1]) {
        entries += 1;
        assert!(entries <= 20, "the memory is cleared again from the start each time");
    }
    assert!(m.is_zero(m.cap(FREE).unwrap().obj, 1 << bits));
}

#[test]
fn clearing_memory_stops_no_other_processor() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    let bits: u64 = if cfg!(miri) { 15 } else { 22 };
    let before = m.k.global_entries();
    let mut entries = 1;
    while one_retype_interrupted(&m, [ut, T::Frame as u64, bits, SLOT_CAPSPACE, FREE, 1]) {
        entries += 1;
        assert!(entries <= 20, "never done");
    }
    assert!(m.is_zero(m.cap(FREE).unwrap().obj, 1 << bits));
    let took = m.k.global_entries() - before;
    assert!(took <= 1, "clearing one object's memory took every lock {took} times");
}

#[test]
fn wave1_cap_notice_works_on_mapped_frame() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 1);
    m.retype(ut, T::Notification, 0, FREE + 1, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, Rights::READ.0 as u64, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, 0x2000_0000, Rights::READ.0 as u64, 0, 0]);
    m.ok(S::CapNotice, [FREE + 2, FREE + 1, FREE + 3, 0x42, 0, 0]);
    m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 1, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0x42, "CapNotice on mapped Frame did not signal on revocation");
}

#[test]
fn wave1_cap_copy_and_retype_avoid_go_global() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let before = m.k.global_entries();
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, Rights::ALL.0 as u64, 0, 0]);
    m.ok(S::Retype, [ut, T::Frame as u64, 12, SLOT_CAPSPACE, FREE + 2, 1]);
    let took = m.k.global_entries() - before;
    assert_eq!(took, 0, "CapCopy/Retype took go_global() {took} times");
}

#[test]
fn memory_taken_lent_and_given_back_never_stops_the_machine() {
    const AT: u64 = 0x3000_0000;
    let m = Machine::with_cpus(HOSTILE_MIB, 4);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Untyped, 16, FREE, 1);
    m.retype(ut, T::CapSpace, 4, FREE + 1, 1);
    m.retype(ut, T::Endpoint, 0, FREE + 2, 1);
    m.retype(ut, T::Frame, 13, FREE + 3, 1);
    let srv = m.spawn(ut, FREE + 4);
    m.ok(S::ThreadConfigure, [FREE + 4, silica_abi::SAME, silica_abi::SAME, 0, FREE + 3, 0]);
    m.move_to(FREE + 4, 1);
    m.settle(1);
    m.on(1);
    let (srv_buf, cli_buf) = (m.cap(FREE + 3).unwrap().obj, m.cap(SLOT_IPCBUF).unwrap().obj);
    m.k.phys.write_val(srv_buf + silica_abi::IPC_RECV as u64, &(FREE + 10));
    assert!(m.sys_as(srv, S::Recv, [FREE + 2, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    let globals = m.k.global_entries();
    for round in 0..4 {
        let first = round % 2 == 0;
        m.ok(S::Retype, [FREE, T::Untyped as u64, 14, SLOT_CAPSPACE, FREE + 5, 1]);
        m.ok(S::Retype, [FREE + 5, T::Frame as u64, 13, SLOT_CAPSPACE, FREE + 6, 1]);
        m.ok(S::Map, [SLOT_ASPACE, FREE + 6, AT, 3, 0, 0]);
        let frame = m.cap(FREE + 6).unwrap().obj;
        m.k.phys.write_val(frame, &round);
        m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 7, FREE + 6, Rights::READ.0 as u64, 0, 0]);
        m.k.phys.write_val(cli_buf + silica_abi::IPC_CAPS as u64, &((silica_abi::IPC_CAP_MOVE << 60) | (FREE + 7)));
        assert!(m.sys(S::Call, [FREE + 2, MsgInfo::with_caps(0, 0, 1).0, 0, 0, 0, 0]).blocked);
        assert!(m.cap(FREE + 7).is_none(), "the moved capability is still here");
        m.on(1);
        m.settle(1);
        assert_eq!(m.cap(FREE + 10).unwrap().obj, frame);
        assert_eq!(m.sys_as(srv, S::Map, [SLOT_ASPACE, FREE + 10, AT + 0x10_0000, 1, 0, 0]).status, 0);
        assert_eq!(m.sys_as(srv, S::CapDelete, [FREE + 10, 0, 0, 0, 0, 0]).status, 0);
        assert_eq!(m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, AT + 0x10_0000), None, "deleted and still mapped");
        assert!(m.sys_as(srv, S::ReplyRecv, [FREE + 2, 0, 0, 0, 0, 0]).blocked);
        m.on(0);
        m.settle(0);
        m.ok(S::CapMove, [FREE + 1, 1 + round, FREE + 6, 0, 0, 0]);
        assert_eq!(m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, AT), Some(frame), "a move ended the mapping");
        m.ok(S::CapMove, [SLOT_CAPSPACE, FREE + 6, 1 + round, FREE + 1, 0, 0]);
        m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 7, FREE + 6, Rights::READ.0 as u64, 0, 0]);
        m.ok(S::Map, [SLOT_ASPACE, FREE + 7, AT + 0x20_0000, 1, 0, 0]);
        m.ok(S::CapRevoke, [FREE + 6, 0, 0, 0, 0, 0]);
        assert_eq!((m.cap(FREE + 7), m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, AT + 0x20_0000)), (None, None));
        if first {
            m.ok(S::CapDelete, [FREE + 6, 0, 0, 0, 0, 0]);
        } else {
            m.ok(S::CapRevoke, [FREE + 5, 0, 0, 0, 0, 0]);
        }
        assert_eq!((m.cap(FREE + 6), m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, AT)), (None, None));
        m.ok(S::CapDelete, [FREE + 5, 0, 0, 0, 0, 0]);
        assert_eq!(m.stale(), None);
        m.ok(S::Retype, [FREE, T::Frame as u64, 13, SLOT_CAPSPACE, FREE + 8, 1]);
        assert_eq!((m.cap(FREE + 8).unwrap().obj, m.k.phys.read_word(frame)), (frame, 0));
        m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    }
    assert_eq!(m.k.global_entries() - globals, 0, "it took every lock");
}

#[test]
fn a_flood_of_calls_that_wait_for_every_processor_is_held_back() {
    use kernel_core::thread::THROTTLED;
    use silica_abi::{SCHED_DEFAULT_WEIGHT, SCHED_FAIR};
    let m = Machine::with_cpus(HOSTILE_MIB, 4);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, SCHED_FAIR, SCHED_DEFAULT_WEIGHT, 0, 0, SLOT_SCHED]);
    let flood = m.spawn(ut, FREE + 1);
    m.ok(S::ThreadControl, [FREE + 1, 2, FREE, 0, 0, 0]);
    m.retype(ut, T::Endpoint, 0, FREE + 2, 1);
    let globals = m.k.global_entries();
    let mut calls = 0;
    while m.k.thread_view(flood).state != THROTTLED && !(cfg!(miri) && calls == 50) {
        let call = if m.cap(FREE + 3).is_none() {
            (S::CapCopy, [SLOT_CAPSPACE, FREE + 3, FREE + 2, 15, 0, 0])
        } else {
            (S::CapDelete, [FREE + 3, 0, 0, 0, 0, 0])
        };
        let r = m.sys_as(flood, call.0, call.1);
        assert!(r.blocked || r.status == 0, "{:?}", Error::result(r.status));
        m.k.hal.now.set(m.k.hal.now.get() + 300);
        calls += 1;
        assert!(calls < 100_000, "{calls} calls and never held back");
    }
    assert_eq!(m.k.global_entries(), globals);
}

#[test]
fn wave1_fault_continue_updates_sp_and_arg0() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Thread, 0, FREE, 1);
    m.retype(ut, T::Endpoint, 0, FREE + 1, 1);
    let child = m.cap(FREE).unwrap().obj;
    m.ok(S::ThreadConfigure, [FREE, silica_abi::SAME, silica_abi::SAME, FREE + 1, 0, 0]);
    m.ok(S::ThreadControl, [FREE, 2, SLOT_CONTEXT, 0, 0, 0]);
    m.ok(S::ThreadStart, [FREE, 0x10_0000, 0x20_0000, 0, 1, 0]);
    m.sys(S::Recv, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.current(), child);
    m.k.enter();
    m.k.fault(Fault::Page, 0xDEAD_0000, 0);
    m.k.schedule();
    m.k.leave();
    let info = MsgInfo::new(0, 4).0;
    m.ok(S::ReplyRecv, [0, info, silica_abi::FAULT_CONTINUE, 0x30_0000, 0x40_0000, 0x1234]);
    let r = m.k.regs(child);
    assert_eq!(r[TestHal::IP].get(), 0x30_0000);
    assert_eq!(r[TestHal::SP].get(), 0x40_0000, "FAULT_CONTINUE ignored SP in word 2");
    assert_eq!(r[TestHal::ARG[0]].get(), 0x1234, "FAULT_CONTINUE ignored ARG[0] in word 3");
}

#[test]
fn wave1_protect_enforces_wx_and_frame_rights_and_splits_2m() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    let rx = (Rights::READ.0 | Rights::EXEC.0) as u64;
    let rwx = (Rights::READ.0 | Rights::WRITE.0 | Rights::EXEC.0) as u64;

    m.retype(ut, T::Frame, 12, FREE, 1);
    narrowed(&m, FREE, FREE + 1, Rights::READ);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 1, 0x2000_0000, Rights::READ.0 as u64, 0, 0]);
    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, 0x2000_0000, 4096, rw, 0, 0]), Error::NoRights, "escalated RO frame to RW");
    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, 0x2000_0000, 4096, rx, 0, 0]), Error::NoRights, "escalated RO frame to RX");
    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, 0x2000_0000, 4096, rwx, 0, 0]), Error::BadArg, "W^X violation");
    m.ok(S::Protect, [SLOT_ASPACE, 0x2000_0000, 4096, Rights::NONE.0 as u64, 0, 0]);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, 0x2000_0000, rw, 0, 0]), Error::Overlap, "PROT_NONE page must stay reserved");
    m.ok(S::Protect, [SLOT_ASPACE, 0x2000_0000, 4096, Rights::READ.0 as u64, 0, 0]);

    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, 0x2001_0000, rw, 0, 0]);
    let syncs = m.k.hal.icache_syncs.get();
    m.ok(S::Protect, [SLOT_ASPACE, 0x2001_0000, 4096, rx, 0, 0]);
    assert_eq!(m.k.hal.icache_syncs.get(), syncs + 1, "Protect granting EXEC must sync icache");
    m.ok(S::Protect, [SLOT_ASPACE, 0x2001_0000, 4096, rw, 0, 0]);

    m.retype(ut, T::Frame, 21, FREE + 3, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 3, 0x2200_0000, rw, 0, 0]);
    m.ok(S::Protect, [SLOT_ASPACE, 0x2200_1000, 4096, rx, 0, 0]);
    assert!(m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, 0x2200_0000).is_some());
    assert!(m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, 0x2200_1000).is_some());
    m.ok(S::Unmap, [FREE + 3, 0, 0, 0, 0, 0]);
    assert!(m.k.translate(m.cap(SLOT_ASPACE).unwrap().obj, 0x2200_1000).is_none());
}

#[test]
fn wave1_grow_aspace_and_cspace_and_revocation_safety() {
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Untyped, 18, FREE, 2);
    let (u_obj, u_chunk) = (FREE, FREE + 1);

    m.retype(u_obj, T::AddressSpace, 14, FREE + 2, 1);
    m.retype(u_obj, T::Frame, 12, FREE + 3, 1);
    assert_eq!(m.err(S::Map, [FREE + 2, FREE + 3, 0x1000_0000, 3, 0, 0]), Error::NoMemory);

    m.retype(u_chunk, T::Frame, 14, FREE + 4, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 5, FREE + 4, 3, 0, 0]);
    assert_eq!(m.err(S::Grow, [FREE + 2, FREE + 4, 0, 0, 0, 0]), Error::InUse);
    m.ok(S::CapDelete, [FREE + 5, 0, 0, 0, 0, 0]);

    m.ok(S::Grow, [FREE + 2, FREE + 4, 0, 0, 0, 0]);
    assert!(m.cap(FREE + 4).is_none(), "Grow must consume caller's Frame slot");
    m.ok(S::Map, [FREE + 2, FREE + 3, 0x1000_0000, 3, 0, 0]);
    assert!(m.k.translate(m.cap(FREE + 2).unwrap().obj, 0x1000_0000).is_some());

    m.ok(S::CapRevoke, [u_chunk, 0, 0, 0, 0, 0]);
    assert!(m.k.translate(m.cap(FREE + 2).unwrap().obj, 0x1000_0000).is_none());

    m.retype(u_obj, T::CapSpace, 4, FREE + 6, 1);
    m.retype(u_chunk, T::Frame, 13, FREE + 7, 1);
    m.retype(u_obj, T::Endpoint, 0, FREE + 8, 1);
    assert_eq!(m.err(S::CapCopy, [FREE + 6, 20, FREE + 8, 15, 0, 0]), Error::BadCap);
    m.ok(S::Grow, [FREE + 6, FREE + 7, 0, 0, 0, 0]);
    m.ok(S::CapCopy, [FREE + 6, 20, FREE + 8, 15, 0, 0]);
    m.ok(S::CapCopy, [FREE + 6, 140, FREE + 8, 15, 0, 0]);
    m.ok(S::CapRevoke, [u_chunk, 0, 0, 0, 0, 0]);
    assert_eq!(m.err(S::CapCopy, [FREE + 6, 20, FREE + 8, 15, 0, 0]), Error::BadCap);
}

#[test]
fn wave1_thread_regs_reads_writes_and_blocks_escalation() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Thread, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    let child = m.cap(FREE).unwrap().obj;
    let buf_pa = m.cap(FREE + 1).unwrap().obj;
    m.ok(S::ThreadConfigure, [FREE, silica_abi::SAME, silica_abi::SAME, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE, 2, SLOT_CONTEXT, 0, 0, 0]);
    m.ok(S::ThreadStart, [FREE, 0x10_0000, 0x20_0000, 0xABCD, 1, 0]);
    assert_eq!(m.err(S::ThreadRegs, [FREE, silica_abi::REGS_READ, FREE + 1, 0, 0, 0]), Error::InUse);

    m.ok(S::ThreadControl, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadRegs, [FREE, silica_abi::REGS_READ | silica_abi::REGS_INCLUDE_FPU, FREE + 1, 0, 0, 0]);
    let regs_off = core::mem::offset_of!(silica_abi::ThreadRegsBuf, regs) as u64;
    assert_eq!(m.k.phys.read_word(buf_pa + regs_off + TestHal::IP as u64 * 8), 0x10_0000);
    assert_eq!(m.k.phys.read_word(buf_pa + regs_off + TestHal::ARG[0] as u64 * 8), 0xABCD);

    m.k.phys.write_val(buf_pa + regs_off + TestHal::IP as u64 * 8, &0xFFFF_8000_0000_0000u64);
    assert_eq!(m.err(S::ThreadRegs, [FREE, silica_abi::REGS_WRITE, FREE + 1, 0, 0, 0]), Error::BadArg);

    m.k.phys.write_val(buf_pa + regs_off + TestHal::IP as u64 * 8, &0x55_0000u64);
    m.k.phys.write_val(buf_pa + regs_off + TestHal::FLAGS as u64 * 8, &0x3001u64);
    m.k.phys.write_val(buf_pa + 40, &0x70_0000u64);
    m.ok(S::ThreadRegs, [FREE, silica_abi::REGS_WRITE, FREE + 1, 0, 0, 0]);
    assert_eq!(m.k.regs(child)[TestHal::IP].get(), 0x55_0000);
    assert_eq!(m.k.regs(child)[TestHal::TLS_REG].get(), 0x70_0000);
    let fl = m.k.regs(child)[TestHal::FLAGS].get();
    assert_eq!(fl & 0x3000, 0, "IOPL must be stripped");
    assert_eq!(fl & 0x200, 0x200, "IF must remain set");
    assert_eq!(fl & 1, 1, "user CF preserved");
}

#[test]
fn wave1_cap_passing_ipc_avoids_go_global() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    m.retype(ut, T::Frame, 13, FREE + 2, 1);
    let srv = m.spawn(ut, FREE + 3);
    m.ok(S::ThreadConfigure, [FREE + 3, silica_abi::SAME, silica_abi::SAME, 0, FREE + 2, 0]);
    m.move_to(FREE + 3, 1);
    m.settle(1);
    m.on(1);
    let srv_buf = m.cap(FREE + 2).unwrap().obj;
    m.k.phys.write_val(srv_buf + silica_abi::IPC_RECV as u64, &(FREE + 10));
    assert!(m.sys_as(srv, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);

    m.on(0);
    let cli_buf = m.cap(SLOT_IPCBUF).unwrap().obj;
    m.k.phys.write_val(cli_buf + silica_abi::IPC_CAPS as u64, &((silica_abi::IPC_CAP_DERIVE << 60) | (FREE + 1)));
    let before = m.k.global_entries();
    let info = MsgInfo::with_caps(0, 0, 1).0;
    assert!(m.sys(S::Call, [FREE, info, 0, 0, 0, 0]).blocked);
    m.on(1);
    m.settle(1);
    assert!(m.cap(FREE + 10).is_some(), "derived frame capability was not received");
    assert!(m.sys_as(srv, S::ReplyRecv, [FREE, 0, 0, 0, 0, 0]).blocked);
    let took = m.k.global_entries() - before;
    assert_eq!(took, 0, "cap-passing Call/ReplyRecv took go_global() {took} times");
}

#[test]
fn wave2_attenuated_sched_configure_refuses_escalation() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, silica_abi::SCHED_FAIR, 100, 0, 0, SLOT_SCHED]);
    m.retype(ut, T::SchedContext, 0, FREE + 1, 1);

    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, Rights::READ.0 as u64 | Rights::WRITE.0 as u64, 0, 0]);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_FAIR, 50, 0, 0, FREE + 2]), Error::NoRights);

    m.ok(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_FAIR, 50, 0, 0, FREE]);

    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_FAIR, 150, 0, 0, FREE]), Error::NoRights);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_DEADLINE, 100_000, 1_000_000, 0, FREE]), Error::NoRights);
    assert_eq!(m.err(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_FAIR, 50, 0, 1, FREE]), Error::NoRights);
}

#[test]
fn wave2_multi_cpu_work_stealing_balances_idle_cpu() {
    const SCHED_CPU_MASK: u64 = 1u64 << 63;
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, silica_abi::sched_bits(2) as u64, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, silica_abi::SCHED_FAIR, 100, 0, SCHED_CPU_MASK | 0b11, SLOT_SCHED]);
    let t1 = m.spawn(ut, FREE + 1);
    let t2 = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 1, 2, FREE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 1, 1, 0, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);

    let before = m.k.global_entries();
    m.on(1);
    m.k.enter();
    m.k.schedule();
    m.k.leave();
    let stolen = m.k.current();
    assert!(stolen == t1 || stolen == t2, "idle CPU 1 did not steal a runnable multi-CPU thread (got {stolen:#x})");
    assert_eq!(m.k.global_entries(), before, "idle-pull work stealing must not call go_global()");
}

#[test]
fn an_unmap_takes_what_lies_right_behind_a_large_frame() {
    const LARGE: u64 = 1 << 21;
    let m = Machine::new(HOSTILE_MIB);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 1);
    m.retype(ut, T::Frame, 21, FREE + 1, 1);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::Map, [FREE, FREE + 1, LARGE, 3, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 2, 2 * LARGE, 3, 0, 0]);
    let space = m.cap(FREE).unwrap().obj;
    assert_ne!(m.leaf(space, 2 * LARGE), 0);
    let r = m.sys(S::Unmap, [FREE, LARGE + 4096, LARGE, 0, 0, 0]);
    assert_eq!(r.status, 0);
    assert_eq!(m.leaf(space, 2 * LARGE), 0, "a page in the range is mapped after its unmap returned");
    assert_eq!(m.leaf(space, LARGE), 0);
}

#[test]
fn a_context_names_no_processor_it_has_no_room_for() {
    use silica_abi::{SCHED_CPU_MASK, SCHED_FAIR, SCHED_MAX_BITS, sched_bits};
    let m = Machine::with_cpus(HOSTILE_MIB, 4);
    let (ut, _) = m.big_untyped();
    let named = |slot: u64, mask: u64| m.sys(S::SchedConfigure, [slot, SCHED_FAIR, 100, 0, SCHED_CPU_MASK | mask, SLOT_SCHED]);
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.retype(ut, T::SchedContext, sched_bits(3) as u64, FREE + 1, 1);
    m.retype(ut, T::SchedContext, sched_bits(4) as u64, FREE + 2, 1);
    let refused = |slot: u64, mask: u64| assert_eq!(named(slot, mask).status, Error::BadArg as u64, "{slot} {mask:#b}");
    refused(FREE, 0b11);
    refused(FREE, 0);
    refused(FREE + 1, 0b1001);
    refused(FREE + 1, 0);
    for (slot, mask) in [(FREE, 0b1000), (FREE + 1, 0b111), (FREE + 2, 0b1111), (FREE + 2, 0)] {
        assert_eq!(named(slot, mask).status, 0, "{slot} {mask:#b}");
    }
    for cpus in 1..=63 {
        assert!(128 * (cpus as u64 + 1) <= 1 << sched_bits(cpus), "{cpus} processors");
    }
    assert_eq!(sched_bits(63), SCHED_MAX_BITS);
    for bits in [1, 7, SCHED_MAX_BITS as u64 + 1, 1 << 32 | 8] {
        assert_eq!(m.err(S::Retype, [ut, T::SchedContext as u64, bits, SLOT_CAPSPACE, FREE + 3, 1]), Error::BadArg);
    }
}

#[test]
fn an_unmap_reaches_a_thread_stolen_with_the_address_space_it_got_last() {
    const SCHED_CPU_MASK: u64 = 1u64 << 63;
    const AT: u64 = 0x3000_0000;
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, silica_abi::sched_bits(2) as u64, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, silica_abi::SCHED_FAIR, 100, 0, SCHED_CPU_MASK | 0b11, SLOT_SCHED]);
    m.retype(ut, T::AddressSpace, 16, FREE + 1, 1);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::Map, [FREE + 1, FREE + 2, AT, 3, 0, 0]);
    m.retype(ut, T::Thread, 0, FREE + 3, 1);
    m.ok(S::ThreadControl, [FREE + 3, 2, FREE, 0, 0, 0]);
    m.ok(S::ThreadConfigure, [FREE + 3, SLOT_CAPSPACE, FREE + 1, 0, 0, 0]);
    m.ok(S::ThreadStart, [FREE + 3, 0x40_0000, 0, 0, 1, 0]);
    let t = m.cap(FREE + 3).unwrap().obj;
    m.on(1);
    m.k.enter();
    m.k.schedule();
    m.k.leave();
    assert_eq!(m.k.current(), t, "the idle processor took the thread");
    assert_ne!(m.touch(AT), 0);
    m.on(0);
    m.ok(S::Unmap, [FREE + 2, 0, 0, 0, 0, 0]);
    m.on(1);
    m.tick();
    assert_eq!(m.k.current(), t);
    assert_eq!(m.touch(AT), 0, "a page is used after its unmap returned");
}

#[test]
fn no_processor_keeps_a_translation_a_call_changed() {
    const AT: u64 = 0x3000_0000;
    const PAGES: u64 = 24;
    let m = Machine::with_cpus(HOSTILE_MIB, 3);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 2);
    m.retype(ut, T::Frame, 12, FREE + 10, 2 * PAGES);
    for cpu in 0..3 {
        for space in 0..2 {
            let slot = FREE + 2 + cpu * 2 + space;
            m.retype(ut, T::Thread, 0, slot, 1);
            m.ok(S::ThreadConfigure, [slot, SLOT_CAPSPACE, FREE + space, 0, 0, 0]);
            m.move_to(slot, cpu);
            m.ok(S::ThreadStart, [slot, 0x40_0000, 0, 0, 1, 0]);
        }
    }
    let globals = m.k.global_entries();
    let mut rng = Rng(0x51_11_CA);
    let (mut used, mut asked) = (0, 0);
    for _ in 0..if cfg!(miri) { 60 } else { 4000 } {
        for cpu in 1..3 {
            m.on(cpu);
            if rng.below(3) == 0 {
                m.settle(cpu);
                m.raw(S::Yield as u64, [0; 6]);
            }
            for _ in 0..4 {
                used += (m.touch(AT + rng.below(PAGES) * 0x1000) != 0) as u32;
            }
        }
        m.on(0);
        let (space, page) = (rng.below(2), rng.below(PAGES));
        let (asp, frame, va) = (FREE + space, FREE + 10 + space * PAGES + page, AT + page * 0x1000);
        let count = (1 + rng.below(PAGES - page)) * 0x1000;
        let before = m.k.hal.interrupts.borrow().len();
        match rng.below(8) {
            0 => m.sys(S::Unmap, [asp, va, count, 0, 0, 0]),
            1 => m.sys(S::Unmap, [frame, 0, 0, 0, 0, 0]),
            2 => m.sys(S::Protect, [asp, va, 0x1000, rng.pick(&[0, 1, 3]), 0, 0]),
            _ => m.sys(S::Map, [asp, frame, va, 3, 0, 0]),
        };
        asked += m.k.hal.interrupts.borrow().len() - before;
        assert_eq!(m.stale(), None, "(processor, root, page) may still be used so");
    }
    assert!(used > 0 && asked > 0, "used {used} pages, interrupted {asked} times: nothing was tried");
    assert_eq!(m.k.global_entries(), globals, "an unmap or a protection took every lock");
}

#[test]
fn an_unmap_disturbs_only_processors_running_in_the_space() {
    const AT: u64 = 0x3000_0000;
    let m = std::rc::Rc::new(Machine::with_cpus(HOSTILE_MIB, 4));
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    m.ok(S::Map, [FREE, FREE + 1, AT, 3, 0, 0]);
    m.retype(ut, T::Endpoint, 0, FREE + 2, 1);
    for cpu in 1..4 {
        let slot = FREE + 2 + cpu;
        m.retype(ut, T::Thread, 0, slot, 1);
        m.ok(S::ThreadConfigure, [slot, SLOT_CAPSPACE, FREE, 0, 0, 0]);
        m.move_to(slot, cpu);
        m.ok(S::ThreadStart, [slot, 0x40_0000, 0, 0, 1, 0]);
        m.settle(cpu as usize);
        assert_ne!(m.touch(AT), 0);
        m.on(0);
    }
    m.spawn(ut, FREE + 10);
    m.move_to(FREE + 10, 2);
    m.ok(S::ThreadControl, [FREE + 4, 0, 0, 0, 0, 0]);
    m.settle(2);
    m.on(0);
    m.on(3);
    let deadline = m.k.hal.now.get() + 1_000_000;
    let other = m.clone();
    *m.k.hal.in_idle.borrow_mut() = Some(Box::new(move || {
        let m = &other;
        m.on(0);
        let globals = m.k.global_entries();
        m.ok(S::Unmap, [FREE + 1, 0, 0, 0, 0, 0]);
        assert_eq!(m.k.global_entries(), globals, "the unmap took every lock");
        assert_eq!(m.stale().map(|k| k.0), Some(3), "only the idle processor has yet to forget the page");
        m.on(3);
    }));
    assert!(m.raw(S::Recv as u64, [FREE + 2, deadline, 0, 0, 0, 0]).blocked);
    assert!(m.k.hal.in_idle.borrow().is_none(), "it never idled");
    assert_eq!(*m.k.hal.interrupts.borrow(), [1], "the one processor running in the space");
    assert_eq!(m.touch(AT), 0, "a page is used after its unmap returned");
    assert_eq!(m.stale(), None);
}

#[test]
fn a_ranges_unmap_pays_for_every_processor_it_interrupts() {
    const AT: u64 = 0x3000_0000;
    const PAGES: u64 = 8 * 64;
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    for i in 0..PAGES {
        m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 10 + i, FREE + 1, 7, 0, 0]);
        m.ok(S::Map, [FREE, FREE + 10 + i, AT + i * 4096, 3, 0, 0]);
    }
    m.retype(ut, T::Thread, 0, FREE + 2, 1);
    m.ok(S::ThreadConfigure, [FREE + 2, SLOT_CAPSPACE, FREE, 0, 0, 0]);
    m.move_to(FREE + 2, 1);
    m.ok(S::ThreadStart, [FREE + 2, 0x40_0000, 0, 0, 1, 0]);
    m.settle(1);
    m.on(0);
    m.k.hal.answer_ns.set(kernel_core::smp::ENTRY_MOST_NS);
    let r = m.raw(S::Unmap as u64, [FREE, AT, PAGES * 4096, 0, 0, 0]);
    let asked = m.k.hal.interrupts.borrow().len();
    assert!(r.blocked, "it interrupted another processor {asked} times without waiting for its share");
    assert_eq!(asked, 6, "asked on 5 ms in hand");
    m.k.hal.answer_ns.set(0);
    m.k.hal.now.set(m.k.hal.now.get() + 1_000_000_000);
    m.tick();
    m.ok(S::Unmap, [FREE, AT, PAGES * 4096, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), PAGES);
    let space = m.cap(FREE).unwrap().obj;
    assert!((0..PAGES).all(|i| m.k.translate(space, AT + i * 4096).is_none()));
}

#[test]
fn wave2_deadline_priority_inheritance_across_call() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 1, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 2, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 3, 1);
    m.ok(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_FAIR, 10, 0, 1, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE + 2, silica_abi::SCHED_FAIR, 1000, 0, 1, SLOT_SCHED]);
    m.ok(S::SchedConfigure, [FREE + 3, silica_abi::SCHED_DEADLINE, 500_000, 2_000_000, 0, SLOT_SCHED]);

    let srv = m.spawn(ut, FREE + 4);
    let spin = m.spawn(ut, FREE + 5);
    let cli = m.spawn(ut, FREE + 6);
    m.ok(S::ThreadControl, [FREE + 4, 2, FREE + 1, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 5, 2, FREE + 2, 0, 0, 0]);

    m.on(1);
    m.settle(1);
    assert!(m.sys_as(srv, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);

    m.settle(1);
    assert_eq!(m.k.current(), spin);

    m.on(0);
    m.ok(S::ThreadControl, [FREE + 6, 2, FREE + 3, 0, 0, 0]);
    assert!(m.sys_as(cli, S::Call, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(1);
    m.settle(1);
    assert_eq!(m.k.current(), srv, "deadline caller did not boost fair server ahead of fair spinner");
}

#[test]
fn wave2_multi_thread_deadline_context_round_robins() {
    let m = Machine::with_cpus(HOSTILE_MIB, 1);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::SchedContext, 0, FREE, 1);
    m.ok(S::SchedConfigure, [FREE, silica_abi::SCHED_DEADLINE, 1_000_000, 5_000_000, 0, SLOT_SCHED]);
    let t1 = m.spawn(ut, FREE + 1);
    let t2 = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 1, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 1, 2, FREE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 1, 1, 0, 0, 0, 0]);
    m.sys_as(t1, S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);

    m.settle(0);
    let first = m.k.current();
    assert!(first == t1 || first == t2, "expected deadline thread, got {first:#x}");
    m.k.hal.now.set(m.k.hal.now.get() + 200_000);
    m.tick();
    m.settle(0);
    let second = m.k.current();
    assert_ne!(second, first, "second thread in the same deadline context starved instead of rotating");
}

#[test]
fn wave2_smt_isolated_aspace_excludes_sibling_cpu() {
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    m.k.set_cpu_topology(0, 0, 1, 0, silica_abi::root::CPU_KIND_STANDARD);
    m.k.set_cpu_topology(1, 0, 0, 0, silica_abi::root::CPU_KIND_STANDARD);
    let (ut, _) = m.big_untyped();

    m.retype(ut, T::AddressSpace, 15 | silica_abi::ASPACE_ISOLATED, FREE, 1);
    m.retype(ut, T::SchedContext, 0, FREE + 1, 1);
    m.ok(S::SchedConfigure, [FREE + 1, silica_abi::SCHED_DEADLINE, 500_000, 2_000_000, 0, SLOT_SCHED]);
    let iso = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadConfigure, [FREE + 2, silica_abi::SAME, FREE, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 2, 2, FREE + 1, 0, 0, 0]);

    let sib = m.spawn(ut, FREE + 3);
    m.move_to(FREE + 3, 1);

    m.ok(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);
    m.settle(0);
    assert_eq!(m.k.current(), iso);

    m.on(1);
    assert!(
        m.k.smt_blocked_for(m.k.cpu_state_of(1), sib),
        "sibling thread in different address space must be SMT-blocked while CPU 0 runs ASPACE_ISOLATED"
    );
    assert!(!m.k.smt_blocked_for(m.k.cpu_state_of(1), iso), "same isolated address space may co-schedule on SMT sibling");
}

#[test]
fn wave3_pkey_and_bti_guarded_map_protect_enforcement() {
    use silica_abi::{MAP_GUARDED, MAP_PKEY_SHIFT, Rights};
    let m = Machine::with_cpus(HOSTILE_MIB, 1);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE, 2);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE + 1, Rights::READ.0 as u64, 0, 0]);
    let va = 0x2000_0000u64;
    let rw = (Rights::READ.0 | Rights::WRITE.0) as u64;
    let rx = (Rights::READ.0 | Rights::EXEC.0) as u64;

    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, va, rw | (5 << MAP_PKEY_SHIFT), 0, 0]), Error::Unsupported);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, FREE, va, rx | MAP_GUARDED, 0, 0]), Error::Unsupported);

    m.k.hal.has_pke.set(true);
    m.k.hal.has_bti.set(true);
    let asp_pa = m.cap(SLOT_ASPACE).unwrap().obj;
    m.ok(S::Map, [SLOT_ASPACE, FREE, va, rw | (5 << MAP_PKEY_SHIFT), 0, 0]);
    let pte1 = m.leaf(asp_pa, va);
    assert_eq!((pte1 >> 59) & 0xF, 5, "Map did not install protection key 5 in PTE");

    m.ok(S::Protect, [SLOT_ASPACE, va, 4096, rx | (9 << MAP_PKEY_SHIFT) | MAP_GUARDED, 0, 0]);
    let pte2 = m.leaf(asp_pa, va);
    assert_eq!((pte2 >> 59) & 0xF, 9, "Protect did not update protection key to 9");
    assert_ne!(pte2 & (1u64 << 50), 0, "Protect did not set BTI GP bit");

    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, va, 4096, rw | MAP_GUARDED, 0, 0]), Error::BadArg);

    m.ok(S::Map, [SLOT_ASPACE, FREE + 2, va + 4096, (Rights::READ.0 as u64) | (3 << MAP_PKEY_SHIFT), 0, 0]);
    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, va + 4096, 4096, rw | (3 << MAP_PKEY_SHIFT), 0, 0]), Error::NoRights);

    assert_eq!(m.err(S::Protect, [SLOT_ASPACE, va, 4096, rw | (1 << 20), 0, 0]), Error::BadArg);
}

#[test]
fn a_receive_slot_that_is_full_holds_up_no_sender_and_no_reply() {
    use silica_abi::{IPC_CAPS, IPC_RECV};
    let m = Machine::with_cpus(HOSTILE_MIB, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    m.retype(ut, T::Frame, 13, FREE + 2, 1);
    let srv = m.spawn(ut, FREE + 3);
    m.ok(S::ThreadConfigure, [FREE + 3, silica_abi::SAME, silica_abi::SAME, 0, FREE + 2, 0]);
    m.move_to(FREE + 3, 1);
    m.settle(1);
    let (client, server) = (m.cap(SLOT_IPCBUF).unwrap().obj, m.cap(FREE + 2).unwrap().obj);
    for buffer in [client, server] {
        m.k.phys.write_val(buffer + IPC_CAPS as u64, &(FREE + 1));
        m.k.phys.write_val(buffer + IPC_RECV as u64, &FREE);
    }
    let globals = m.k.global_entries();
    let one = MsgInfo::with_caps(1, 1, 1).0;
    m.on(1);
    assert!(m.sys_as(srv, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    let call = m.raw(S::Call as u64, [FREE, one, 7, 0, 0, 0]);
    assert_eq!(
        (call.thread, call.unfinished, m.k.thread_view(m.root).state),
        (m.root, false, kernel_core::thread::REPLY),
        "the receiver held up its caller"
    );
    m.settle(1);
    m.on(1);
    assert_eq!((m.k.current(), m.arg(srv, 2), MsgInfo(m.arg(srv, 1)).caps()), (srv, 7, 0));
    let reply = m.raw(S::ReplyRecv as u64, [FREE, one, 8, 0, 0, 0]);
    assert_eq!(
        (reply.thread, reply.unfinished, m.k.thread_view(srv).state),
        (srv, false, kernel_core::thread::RECEIVING),
        "the caller held up its server"
    );
    m.settle(0);
    assert_eq!((m.status(m.root), m.arg(m.root, 2), MsgInfo(m.arg(m.root, 1)).caps()), (0, 8, 0));
    assert_eq!(m.k.global_entries(), globals);
}
