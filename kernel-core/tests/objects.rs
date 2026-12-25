mod support;

use kernel_core::elf::{Elf, ElfError};
use kernel_core::hal::Hal as _;
use kernel_core::thread::{INACTIVE, RECEIVING, REPLY, RUNNABLE, SENDING};
use silica_abi::root::*;
use silica_abi::{Error, FAULT_LABEL, FAULT_RESUME, Fault, KEEP, MsgInfo, NONBLOCK, ObjectType as T, Rights, SAME, Syscall as S};
use support::*;

const FREE: u64 = 2000;

#[test]
fn root_task_starts_with_documented_layout() {
    let m = Machine::new(16);
    let i = m.info();
    assert_eq!(i.magic, ROOT_MAGIC);
    assert_eq!(i.capspace_slots, 4096);
    assert_eq!(&i.cmdline[..i.cmdline_len as usize], b"test=host");
    assert_eq!(m.start_args[1..5], kernel_core::ident::root_secret(&BOOT_SECRET)[..]);
    assert_eq!(m.cap(SLOT_THREAD).unwrap().ty, T::Thread);
    assert_eq!(m.cap(SLOT_THREAD).unwrap().obj, m.root);
    assert_eq!(m.cap(SLOT_CAPSPACE).unwrap().ty, T::CapSpace);
    assert_eq!(m.cap(SLOT_ASPACE).unwrap().ty, T::AddressSpace);
    assert_eq!(m.cap(SLOT_PORTS).unwrap().ty, T::Hw);
    assert_eq!(m.cap(SLOT_IPCBUF).unwrap().ty, T::Frame);
    assert_eq!(m.cap(SLOT_BOOT_UNTYPED).unwrap().ty, T::Untyped);
    let klog = m.cap(SLOT_KLOG).expect("SLOT_KLOG frame present");
    assert_eq!(klog.ty, T::Frame);
    assert_eq!(klog.bits, KLOG_BITS);
    assert_eq!(klog.rights, Rights(Rights::READ.0 | Rights::GRANT.0));
    assert_eq!(m.k.phys.read_word(klog.obj), KLOG_MAGIC);
    assert_eq!(m.k.phys.read_word(klog.obj + 8) as u32, KLOG_DATA as u32);
    kernel_core::klog!(m.k, "klog-test-marker");
    let head = m.k.phys.read_word(klog.obj + 16) as usize;
    assert!(head >= "klog-test-marker\r\n".len());
    let mut ring = Vec::new();
    for off in (0..head.min(KLOG_DATA)).step_by(8) {
        ring.extend_from_slice(&m.k.phys.read_word(klog.obj + KLOG_HEADER as u64 + off as u64).to_le_bytes());
    }
    ring.truncate(head.min(KLOG_DATA));
    assert!(std::str::from_utf8(&ring).unwrap().contains("klog-test-marker"), "klog! line missing from SLOT_KLOG ring");
    assert!(m.cap(i.first_free_slot).is_none());
    assert!(m.cap(i.first_free_slot - 1).is_some());
    let mut covered = 1u64 << m.cap(SLOT_BOOT_UNTYPED).unwrap().bits;
    for (slot, d) in m.untyped() {
        let c = m.cap(slot).unwrap();
        assert_eq!((c.ty, c.obj, c.bits), (T::Untyped, d.base, d.bits));
        assert!(d.base != 0 || d.kind != KIND_RAM);
        assert_eq!(d.base % (1 << d.bits), 0);
        if d.base >= RAM_BASE {
            covered += 1 << d.bits;
        }
    }
    let untyped = m.untyped();
    for page in (0..RAM_BASE).step_by(4096) {
        let owners = untyped.iter().filter(|(_, d)| d.base <= page && page < d.base + (1 << d.bits)).count();
        let reserved = (0x3000..0x8000).contains(&page) || (0xA000..0xD000).contains(&page);
        assert_eq!(owners, usize::from(!reserved), "wrong coverage at {page:#x}");
    }
    assert_eq!(covered, 16 << 20);
    assert!(m.untyped().iter().any(|(_, d)| d.kind == KIND_RAMDISK && d.bits == 14));
    let asp = m.cap(SLOT_ASPACE).unwrap().obj;
    assert!(m.k.translate(asp, 0x40_0000).is_some());
    assert!(m.k.translate(asp, 0x60_2000).is_some());
    assert!(m.k.translate(asp, 0x60_3000).is_none());
}

#[test]
fn the_root_task_leaves_the_largest_blocks_whole() {
    let m = Machine::with_usable_from(264, 64 << 20);
    let big: Vec<_> = m.untyped().into_iter().filter(|(_, d)| d.kind == KIND_RAM && d.bits >= 26).map(|(_, d)| (d.base, d.bits)).collect();
    assert_eq!(big, [(64 << 20, 26), (128 << 20, 27)], "a block of 64 MiB or more was split");
    let m = Machine::with_usable_from(256, 64 << 20);
    assert!(m.untyped().iter().any(|(_, d)| d.kind == KIND_RAM && d.bits == 27));
}

#[test]
fn bad_syscalls_and_capabilities_are_errors() {
    let m = Machine::new(16);
    let r = m.raw(999, [0; 6]);
    assert_eq!(Error::result(r.status), Err(Error::BadSyscall));
    assert_eq!(m.err(S::Call, [0, 0, 0, 0, 0, 0]), Error::BadCap);
    assert_eq!(m.err(S::Call, [5000, 0, 0, 0, 0, 0]), Error::BadCap);
    assert_eq!(m.err(S::Call, [FREE, 0, 0, 0, 0, 0]), Error::BadCap);
    assert_eq!(m.err(S::Call, [SLOT_THREAD, 0, 0, 0, 0, 0]), Error::WrongType);
    assert_eq!(m.err(S::Map, [SLOT_ASPACE, SLOT_THREAD, 0, 1, 0, 0]), Error::WrongType);
    assert_eq!(m.err(S::ReplyRecv, [0; 6]), Error::NoCaller);
}

#[test]
fn retype_checks_and_untyped_balances() {
    let m = Machine::new(16);
    let (ut, d) = m.big_untyped();
    let cs = SLOT_CAPSPACE;
    assert_eq!(m.err(S::Retype, [ut, 99, 0, cs, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Hw as u64, 0, cs, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Vcpu as u64, 0, cs, FREE, 1]), Error::Unsupported);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 11, cs, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 12, cs, FREE, 0]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 12, cs, FREE, 257]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 12, cs, 4095, 2]), Error::BadCap);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, d.bits as u64 + 1, cs, FREE, 1]), Error::NoMemory);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 48, cs, FREE, 1]), Error::BadArg);
    assert_eq!(m.err(S::Retype, [ut, T::Frame as u64, 12, cs, SLOT_THREAD, 1]), Error::SlotFull);
    assert_eq!(m.err(S::Retype, [SLOT_THREAD, T::Frame as u64, 12, cs, FREE, 1]), Error::WrongType);
    m.retype(ut, T::Frame, d.bits as u64 - 1, FREE, 2);
    assert_eq!(m.err(S::Retype, [ut, T::Endpoint as u64, 0, cs, FREE + 2, 1]), Error::NoMemory);
    assert!(m.cap(FREE + 2).is_none());
    let (a, b) = (m.cap(FREE).unwrap(), m.cap(FREE + 1).unwrap());
    assert_eq!((a.obj, b.obj), (d.base, d.base + (1 << (d.bits - 1))));
    assert!(m.is_zero(a.obj, 4096));
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.err(S::Retype, [ut, T::Endpoint as u64, 0, cs, FREE, 1]), Error::NoMemory);
    m.ok(S::CapRevoke, [ut, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE + 1).is_none());
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    assert_eq!(m.cap(FREE).unwrap().obj, d.base);
    assert_eq!(m.err(S::CapCopy, [cs, FREE + 5, ut, 15, 0, 0]), Error::InUse);
    assert_eq!(m.err(S::Retype, [ut, T::Untyped as u64, d.bits as u64, cs, FREE + 5, 1]), Error::NoMemory);
}

#[test]
fn large_retype_is_preempted_and_restarted_without_repeating_work() {
    let m = Machine::new(16);
    let (ut, d) = m.big_untyped();
    let bits: u64 = if cfg!(miri) { 15 } else { 22 };
    assert!(d.bits as u64 >= bits);
    m.k.hal.pending.set(5);
    m.retype(ut, T::Frame, bits, FREE, 1);
    assert_eq!(m.k.hal.pending.get(), 0, "the retype polled for interrupts while zeroing");
    let f = m.cap(FREE).unwrap();
    assert!(m.is_zero(f.obj, 1 << bits));
}

#[test]
fn copy_narrows_rights_and_revoke_deletes_descendants() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let cs = SLOT_CAPSPACE;
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [cs, FREE + 1, FREE, 3, 42, 0]);
    let c = m.cap(FREE + 1).unwrap();
    assert_eq!((c.rights, c.badge), (Rights(3), 42));
    assert_eq!(m.err(S::CapCopy, [cs, FREE + 2, FREE + 1, 15, 43, 0]), Error::BadArg);
    m.ok(S::CapCopy, [cs, FREE + 2, FREE + 1, 15, 0, 0]);
    assert_eq!(m.cap(FREE + 2).unwrap().rights, Rights(3));
    assert_eq!(m.err(S::CapCopy, [cs, FREE + 2, FREE, 15, 0, 0]), Error::SlotFull);
    assert_eq!(m.err(S::CapCopy, [cs, FREE + 3, FREE + 9, 15, 0, 0]), Error::BadCap);
    m.ok(S::CapMove, [cs, FREE + 7, FREE + 2, 0, 0, 0]);
    assert!(m.cap(FREE + 2).is_none());
    assert_eq!(m.err(S::CapMove, [cs, FREE + 7, FREE + 1, 0, 0, 0]), Error::SlotFull);
    assert_eq!(m.err(S::CapMove, [cs, FREE + 8, FREE + 2, 0, 0, 0]), Error::BadCap);
    m.ok(S::CapMove, [cs, FREE + 8, FREE + 7, cs, 0, 0]);
    assert!(m.cap(FREE + 7).is_none() && m.cap(FREE + 8).is_some());
    m.ok(S::CapCopy, [cs, FREE + 9, cs, 1, 0, 0]);
    assert_eq!(m.err(S::CapMove, [cs, FREE + 7, FREE + 8, FREE + 9, 0, 0]), Error::NoRights, "a CapSpace it may only read");
    assert_eq!(m.err(S::CapMove, [cs, FREE + 7, FREE + 8, FREE, 0, 0]), Error::WrongType);
    m.ok(S::CapDelete, [FREE + 9, 0, 0, 0, 0, 0]);
    m.ok(S::CapMove, [cs, FREE + 7, FREE + 8, 0, 0, 0]);
    m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE).is_some());
    assert!(m.cap(FREE + 1).is_none() && m.cap(FREE + 7).is_none());
    assert_eq!(m.err(S::CapRevoke, [FREE + 1, 0, 0, 0, 0, 0]), Error::BadCap);
    m.ok(S::CapCopy, [cs, FREE + 1, SLOT_PORTS, 15, 0x3F8 | 0x400 << 32, 0]);
    assert_eq!(m.err(S::CapCopy, [cs, FREE + 2, FREE + 1, 15, 0x3F0 | 0x400 << 32, 0]), Error::BadArg);
    assert_eq!(m.err(S::PortIo, [FREE + 1, 0x3F7, 1, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::PortIo, [FREE + 1, 0x3FF, 2, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::PortIo, [FREE + 1, 0x3F8, 3, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::PortIo, [SLOT_IRQS, 0x3F8, 1, 0, 0, 0]), Error::WrongType);
    m.ok(S::PortIo, [FREE + 1, 0x3F8, 1, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0x3F8);
}

#[test]
fn deleting_a_capspace_deletes_what_it_holds_without_recursion() {
    let m = Machine::new(if cfg!(miri) { 16 } else { 64 });
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::CapSpace, 1, FREE, 1);
    for _ in 0..if cfg!(miri) { 30 } else { 300 } {
        m.retype(ut, T::CapSpace, 1, FREE + 1, 1);
        m.ok(S::CapMove, [FREE + 1, 1, FREE, 0, 0, 0]);
        m.ok(S::CapMove, [SLOT_CAPSPACE, FREE, FREE + 1, 0, 0, 0]);
    }
    m.retype(ut, T::Endpoint, 0, FREE + 2, 1);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    let v = m.k.view(m.k.slot_addr(&m.cs, ut).unwrap()).unwrap();
    assert_eq!(v.next, 0, "no capability derived from the Untyped remains");
}

#[test]
fn map_enforces_rights_alignment_and_w_xor_x() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let (cs, asp) = (SLOT_CAPSPACE, SLOT_ASPACE);
    m.retype(ut, T::Frame, 12, FREE, 2);
    m.retype(ut, T::Frame, 21, FREE + 2, 1);
    let a = m.cap(asp).unwrap().obj;
    assert_eq!(m.err(S::Map, [asp, FREE, 0x1000_0000, 7, 0, 0]), Error::BadArg, "writable and executable");
    assert_eq!(m.err(S::Map, [asp, FREE, 0x1000_0000, 2, 0, 0]), Error::BadArg, "write without read");
    assert_eq!(m.err(S::Map, [asp, FREE, 0x1000_0800, 3, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [asp, FREE, 0x7FFF_FFFF_F000, 3, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [asp, FREE, 0xFFFF_8000_0000_0000, 3, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [asp, FREE + 2, 0x1000_1000, 3, 0, 0]), Error::BadArg, "large frame alignment");
    m.ok(S::Map, [asp, FREE, 0x1000_0000, 3, 0, 0]);
    assert_eq!(m.k.translate(a, 0x1000_0123), Some(m.cap(FREE).unwrap().obj + 0x123));
    assert_eq!(m.err(S::Map, [asp, FREE, 0x1000_1000, 3, 0, 0]), Error::Mapped);
    assert_eq!(m.err(S::Map, [asp, FREE + 1, 0x1000_0000, 3, 0, 0]), Error::Overlap);
    assert_eq!(m.err(S::Map, [asp, FREE + 2, 0x1000_0000, 3, 0, 0]), Error::Overlap, "large page over a table");
    m.ok(S::Map, [asp, FREE + 2, 0x4000_0000, 1, 0, 0]);
    assert_eq!(m.k.translate(a, 0x4010_0000), Some(m.cap(FREE + 2).unwrap().obj + 0x10_0000));
    assert_eq!(m.err(S::Map, [asp, FREE + 1, 0x4000_1000, 3, 0, 0]), Error::Overlap, "page under a large page");
    m.ok(S::CapCopy, [cs, FREE + 3, FREE + 1, 1, 0, 0]);
    assert_eq!(m.err(S::Map, [asp, FREE + 3, 0x1000_2000, 3, 0, 0]), Error::NoRights);
    m.ok(S::Map, [asp, FREE + 3, 0x1000_2000, 1, 0, 0]);
    m.ok(S::CapMove, [cs, FREE + 4, FREE + 3, 0, 0, 0]);
    assert!(m.k.translate(a, 0x1000_2000).is_some());
    let flushes = m.k.hal.flushes.get();
    m.ok(S::CapDelete, [FREE + 4, 0, 0, 0, 0, 0]);
    assert!(m.k.translate(a, 0x1000_2000).is_none());
    assert_eq!(m.k.hal.flushes.get(), flushes + 1, "unmapping flushes the TLB");
    m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
    assert!(m.k.translate(a, 0x1000_0000).is_none());
    m.ok(S::Unmap, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::CapRevoke, [ut, 0, 0, 0, 0, 0]);
    assert!(m.k.translate(a, 0x4010_0000).is_none());
}

#[test]
fn address_space_table_pool_runs_out_cleanly_and_destroying_it_unmaps_frames() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 14, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 2);
    assert_eq!(m.err(S::Map, [FREE, FREE + 1, 0x1000_0000, 3, 0, 0]), Error::NoMemory);
    m.retype(ut, T::Frame, 21, FREE + 4, 1);
    m.ok(S::Map, [FREE, FREE + 4, 1 << 39, 3, 0, 0]);
    assert_eq!(m.k.translate(m.cap(FREE).unwrap().obj, (1 << 39) + 15), Some(m.cap(FREE + 4).unwrap().obj + 15));
    m.retype(ut, T::AddressSpace, 15, FREE + 3, 1);
    m.ok(S::Map, [FREE + 3, FREE + 1, 0x1000_0000, 3, 0, 0]);
    m.ok(S::Map, [FREE + 3, FREE + 2, 0x1000_1000, 1, 0, 0]);
    m.retype(ut, T::Frame, 13, FREE + 5, 1);
    let space = m.cap(FREE + 3).unwrap().obj;
    assert_eq!(m.err(S::Map, [FREE + 3, FREE + 5, 0x0FFF_F000, 3, 0, 0]), Error::Overlap);
    assert_eq!(m.k.translate(space, 0x0FFF_F000), None);
    assert_eq!(m.k.translate(space, 0x1000_0000), Some(m.cap(FREE + 1).unwrap().obj));
    m.ok(S::Map, [FREE + 3, FREE + 5, 1 << 39, 3, 0, 0]);
    let root = m.cap(FREE + 3).unwrap().obj + 4096;
    m.ok(S::CapDelete, [FREE + 3, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.left.get(), root, "the processor is told to leave the dead address space");
    m.ok(S::Map, [SLOT_ASPACE, FREE + 1, 0x2000_0000, 3, 0, 0]);
}

#[test]
fn an_address_space_is_reused_only_after_every_processor_has_left_it() {
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Untyped, 14, FREE, 1);
    m.retype(FREE, T::AddressSpace, 14, FREE + 1, 1);
    let root = m.cap(FREE + 1).unwrap().obj + 4096;
    m.retype(ut, T::Thread, 0, FREE + 2, 1);
    m.ok(S::ThreadConfigure, [FREE + 2, SLOT_CAPSPACE, FREE + 1, 0, 0, 0]);
    m.move_to(FREE + 2, 1);
    m.ok(S::ThreadStart, [FREE + 2, 0x40_0000, 0, 0, 1, 0]);
    m.settle(1);
    assert_eq!(m.k.hal.roots[1].get(), root, "processor 1 runs on the new address space");
    m.on(0);
    let answers = m.k.hal.answers.get();
    m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.answers.get(), answers + 1, "processor 1 was asked to leave it, and answered");
    assert_eq!(m.k.hal.roots[1].get(), 0, "processor 1 is on the kernel's root");
    m.retype(FREE, T::AddressSpace, 14, FREE + 1, 1);
    assert_eq!(m.cap(FREE + 1).unwrap().obj + 4096, root, "the memory was reused");
}

fn pair() -> (Machine, u64) {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    let t = m.spawn(ut, FREE + 2);
    (m, t)
}

#[test]
fn call_and_reply_carry_message_badge_and_buffer_words() {
    let (m, t) = pair();
    let r = m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(r.blocked);
    assert_eq!(m.k.thread_view(t).state, RECEIVING);
    let r = m.sys(S::Call, [FREE + 1, MsgInfo::new(9, 3).0, 11, 22, 33, 44]);
    assert!(r.blocked);
    assert_eq!(m.k.thread_view(m.root).state, REPLY);
    assert_eq!(m.k.current(), t);
    assert_eq!(m.status(t), 0);
    assert_eq!((m.arg(t, 0), MsgInfo(m.arg(t, 1)).label(), MsgInfo(m.arg(t, 1)).words()), (77, 9, 3));
    assert_eq!([m.arg(t, 2), m.arg(t, 3), m.arg(t, 4)], [11, 22, 33]);
    let r = m.sys_as(t, S::ReplyRecv, [FREE, MsgInfo::new(5, 1).0, 99, 0, 0, 0]);
    assert!(r.blocked, "the server waits for the next request");
    assert_eq!(m.k.thread_view(m.root).state, RUNNABLE);
    assert_eq!((m.status(m.root), MsgInfo(m.arg(m.root, 1)).label(), m.arg(m.root, 2)), (0, 5, 99));
    m.sys(S::Call, [FREE, MsgInfo::new(1, 10).0, 1, 2, 3, 4]);
    assert_eq!(MsgInfo(m.arg(t, 1)).words(), 4);
    let full = MsgInfo::with_caps(0xABCD, 1000, 4);
    assert_eq!((full.label(), full.words(), full.caps()), (0xABCD, 1000, 4));
    assert_eq!(MsgInfo::with_caps(1, 1023, 7).words(), 1000);
    assert_eq!(MsgInfo::with_caps(1, 1023, 7).caps(), 4);
}

#[test]
fn sender_queues_until_receiver_arrives_and_nonblocking_send_refuses() {
    let (m, t) = pair();
    assert_eq!(m.err(S::Send, [FREE | NONBLOCK, 0, 0, 0, 0, 0]), Error::WouldBlock);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock);
    let r = m.sys(S::Send, [FREE + 1, MsgInfo::new(3, 1).0, 5, 0, 0, 0]);
    assert!(r.blocked);
    assert_eq!(m.k.thread_view(m.root).state, SENDING);
    let r = m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(!r.blocked && r.status == 0);
    assert_eq!((m.arg(t, 0), m.arg(t, 2)), (77, 5));
    assert_eq!(m.k.thread_view(m.root).state, RUNNABLE);
    assert_eq!(m.status(m.root), 0);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, FREE, 1, 0, 0]);
    assert_eq!(m.err(S::Send, [FREE + 3, 0, 0, 0, 0, 0]), Error::NoRights);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 4, FREE, 2, 0, 0]);
    assert_eq!(m.err(S::Recv, [FREE + 4, 0, 0, 0, 0, 0]), Error::NoRights);
}

#[test]
fn destroying_an_endpoint_or_a_server_fails_waiters_with_gone() {
    let (m, t) = pair();
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(Error::result(m.status(t)), Err(Error::Gone));

    let (m, t) = pair();
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE, 0, 0, 0, 0, 0]).blocked);
    let r = m.sys_as(t, S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    assert!(r.blocked);
    assert_eq!(m.k.thread_view(m.root).state, RUNNABLE);
    assert_eq!(Error::result(m.status(m.root)), Err(Error::Gone));
    assert_eq!(m.k.current(), m.root);
}

#[test]
fn a_second_call_received_before_replying_fails_the_first_caller() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let t2 = m.spawn(ut, FREE + 5);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE, 0, 1, 0, 0, 0]).blocked);
    assert!(m.sys_as(t2, S::Call, [FREE, 0, 2, 0, 0, 0]).blocked);
    let r = m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(!r.blocked);
    assert_eq!(m.arg(t, 2), 2);
    assert_eq!(Error::result(m.status(m.root)), Err(Error::Gone));
    assert_eq!(m.k.thread_view(t).caller, t2);
}

#[test]
fn notification_accumulates_badges_and_wait_honours_deadlines() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 0b01, 0]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE, 15, 0b10, 0]);
    let t = m.spawn(ut, FREE + 3);
    m.ok(S::Send, [FREE + 1, 0, 0, 0, 0, 0]);
    m.ok(S::Send, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b11);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock);
    m.ok(S::Send, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1, "a capability without a badge signals bit 0");
    assert_eq!(m.err(S::Recv, [FREE, 500, 0, 0, 0, 0]), Error::Timeout, "a deadline in the past");
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).state, m.status(t), m.arg(t, 0)), (RUNNABLE, 0, 0b10));
    let at = m.k.hal.now.get() + 5_000_000;
    assert!(m.sys_as(t, S::Recv, [FREE, at, 0, 0, 0, 0]).blocked);
    assert!(m.k.hal.timer() <= at);
    m.k.hal.now.set(at);
    m.k.on_timer();
    m.k.schedule();
    assert_eq!(Error::result(m.status(t)), Err(Error::Timeout));
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    let at = m.k.hal.now.get() + 1_000_000;
    assert!(m.sys_as(t, S::Recv, [FREE, at + 7, 0, 0, 0, 0]).blocked);
    let r = m.sys(S::Recv, [FREE, at, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.now.get(), at);
    assert_eq!(Error::result(m.status(r.thread)), Err(Error::Timeout));
}

#[test]
fn time_slices_rotate_runnable_threads() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let t = m.spawn(ut, FREE);
    assert_eq!(m.k.current(), m.root);
    assert!(m.k.hal.timer() != u64::MAX, "a second runnable thread arms the slice timer");
    m.k.hal.now.set(m.k.hal.timer());
    m.k.on_timer();
    m.k.schedule();
    assert_eq!(m.k.current(), t);
    m.sys_as(t, S::Yield, [0; 6]);
    assert_eq!(m.k.current(), m.root);
    m.ok(S::ThreadControl, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, INACTIVE);
    m.ok(S::ThreadControl, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(m.err(S::ThreadControl, [FREE, 9, 0, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::ThreadControl, [FREE, 2, 0, 0, 0, 0]), Error::BadCap, "binding takes a scheduling context");
    assert_eq!(m.err(S::ThreadStart, [FREE, 0xFFFF_8000_0000_0000, 0, 0, 1, 0]), Error::BadArg);
}

#[test]
fn fault_is_delivered_as_a_call_and_the_reply_decides() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 5, 0]);
    let t = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadConfigure, [FREE + 2, KEEP, KEEP, FREE + 1, KEEP, 0]);
    m.sys_as(t, S::Yield, [0; 6]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.k.regs(t)[0].set(0x1234);
    m.k.fault(Fault::Page, 0xdead_b000, 6);
    m.k.schedule();
    assert_eq!(m.k.thread_view(t).state, SENDING);
    let r = m.sys(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(!r.blocked);
    let info = MsgInfo(m.arg(m.root, 1));
    assert_eq!((m.arg(m.root, 0), info.label(), info.words()), (5, FAULT_LABEL + Fault::Page as u64, 4));
    assert_eq!([m.arg(m.root, 2), m.arg(m.root, 3), m.arg(m.root, 4)], [0x1234, 0xdead_b000, 6]);
    assert_eq!(m.k.thread_view(t).state, REPLY);
    m.ok(S::ReplyRecv, [0, 0, FAULT_RESUME, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(m.k.regs(t)[0].get(), 0x1234);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.k.fault(Fault::Instruction, 0, 0);
    m.k.schedule();
    m.ok(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    m.ok(S::ReplyRecv, [0, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, INACTIVE);
}

#[test]
fn fault_without_an_endpoint_stops_the_thread_and_only_the_root_tasks_is_said() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let t = m.spawn(ut, FREE);
    m.sys_as(t, S::Yield, [0; 6]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.k.fault(Fault::Exception, 0, 13);
    m.k.schedule();
    assert_eq!(m.k.thread_view(t).state, INACTIVE);
    assert_eq!(m.k.current(), m.root);
    let log = || String::from_utf8_lossy(&m.k.hal.console.borrow()).into_owned();
    assert!(!log().contains("no fault endpoint"), "a program's fault on the kernel's console: {}", log());
    m.k.fault(Fault::Exception, 0, 13);
    assert!(log().contains("Exception fault") && log().contains("no fault endpoint"), "{}", log());
}

#[test]
fn thread_configure_validates_before_changing_anything() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Thread, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    let t = m.cap(FREE).unwrap().obj;
    assert_eq!(m.err(S::ThreadConfigure, [FREE, SLOT_CAPSPACE, SLOT_THREAD, 0, 0, 0]), Error::WrongType);
    assert!(m.k.view(m.k.thread_view(t).slots[0]).is_none(), "nothing was configured");
    assert_eq!(m.err(S::ThreadConfigure, [FREE, KEEP, KEEP, KEEP, FREE + 1, 0]), Error::BadArg, "IPC buffer is two pages");
    m.ok(S::ThreadConfigure, [FREE, SLOT_CAPSPACE, SLOT_ASPACE, KEEP, SLOT_IPCBUF, 0]);
    assert_eq!(m.k.view(m.k.thread_view(t).slots[3]).unwrap().cap.ty, T::Frame);
    m.ok(S::ThreadConfigure, [FREE, 0, KEEP, KEEP, KEEP, 0]);
    assert!(m.k.view(m.k.thread_view(t).slots[0]).is_none());
    m.move_to(FREE, 0);
    m.ok(S::ThreadStart, [FREE, 0x40_0000, 0, 0, 1, 0]);
    let r = m.sys_as(t, S::Send, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(Error::result(r.status), Err(Error::BadCap));
}

#[test]
fn elf_reader_rejects_malformed_images() {
    use kernel_core::elf::ElfError as E;
    let good = tiny_elf(&[1, 2, 3], 10);
    let e = Elf::parse(&good, 62).unwrap();
    assert_eq!(e.span(), Some((0x40_0000, 0x60_1000)));
    assert_eq!(e.segments().count(), 2);
    assert_eq!(Elf::parse(&good, 183).err(), Some(E::WrongMachine));
    assert_eq!(Elf::parse(&good[..40], 62).err(), Some(E::NotElf));
    let mut bad = good.clone();
    bad[64 + 32..64 + 40].copy_from_slice(&1000u64.to_le_bytes());
    assert_eq!(Elf::parse(&bad, 62).err(), Some(E::BadSegment));
    let mut bad = good.clone();
    bad[64 + 8..64 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(Elf::parse(&bad, 62).err(), Some(E::Truncated));
    let mut bad = good.clone();
    bad[56..58].copy_from_slice(&500u16.to_le_bytes());
    assert_eq!(Elf::parse(&bad, 62).err(), Some(E::Truncated));
    for n in 0..good.len() {
        let _ = Elf::parse(&good[..n], 62).map(|e| (e.span(), e.segments().count(), e.relative_relocs().count()));
    }
}

#[test]
fn command_line_lookup() {
    let c = kernel_core::boot::Cmdline(b"test=boot.x  quiet panic=1\n");
    assert_eq!(c.get("test"), Some(&b"boot.x"[..]));
    assert_eq!(c.get("quiet"), Some(&b""[..]));
    assert_eq!(c.get("panic"), Some(&b"1"[..]));
    assert_eq!(c.get("tes"), None);
    assert_eq!(kernel_core::boot::Cmdline(b"").get("x"), None);
}

#[test]
fn destroying_a_capspace_deletes_capabilities_derived_from_its_contents() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::CapSpace, 3, FREE, 1);
    m.retype(ut, T::Notification, 0, FREE + 1, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE + 1, 1, 0, 0]);
    m.ok(S::CapMove, [FREE, 1, FREE + 1, 0, 0, 0]);
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE + 2).is_none(), "a capability outlived the one it was derived from");
}

#[test]
fn random_syscall_sequences_keep_the_kernel_invariants() {
    random_syscall_sequences(0x5EED);
}

#[test]
fn random_syscall_sequences_keep_the_kernel_invariants_2() {
    random_syscall_sequences(0x5EED_0002);
}

#[test]
fn random_syscall_sequences_keep_the_kernel_invariants_3() {
    random_syscall_sequences(0x5EED_0003);
}

fn random_syscall_sequences(seed: u64) {
    let mut r = Rng(seed);
    for _ in 0..if cfg!(miri) { 1 } else { 100 } {
        let len = 16 + r.below(if cfg!(miri) { 64 } else { 3000 }) as usize;
        let data: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        support::fuzz::run(&data);
    }
}

#[test]
#[should_panic(expected = "idle with no timer armed")]
fn an_idle_system_has_no_timer_armed() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    let t = m.spawn(ut, FREE + 1);
    assert!(m.k.hal.timer() != u64::MAX);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(!m.k.can_run());
    m.k.schedule();
}

#[test]
fn a_call_hands_the_processor_to_the_receiver_and_the_reply_hands_it_back() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let other = m.spawn(ut, FREE + 6);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    while m.k.current() != m.root {
        m.raw(S::Yield as u64, [0; 6]);
    }
    let switches = m.k.hal.switches.get();
    assert!(m.raw(S::Call as u64, [FREE, 0, 1, 0, 0, 0]).blocked);
    assert_eq!(m.k.current(), t, "the receiver runs at once, ahead of the queue");
    assert!(m.raw(S::ReplyRecv as u64, [FREE, 0, 2, 0, 0, 0]).blocked);
    assert_eq!(m.k.current(), m.root, "the caller runs at once after the reply");
    assert_eq!(m.k.hal.switches.get(), switches + 2);
    assert_eq!(m.k.thread_view(other).state, RUNNABLE);
    assert_eq!(m.arg(m.root, 2), 2);
}

#[test]
fn elf_reader_survives_a_dynamic_segment_at_the_end_of_the_address_space() {
    let mut f = tiny_elf(&[1, 2, 3], 10);
    let o = 64 + 56;
    f[o..o + 4].copy_from_slice(&2u32.to_le_bytes());
    f[o + 8..o + 16].copy_from_slice(&(u64::MAX - 7).to_le_bytes());
    f[o + 32..o + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    let e = Elf::parse(&f, 62).unwrap();
    assert_eq!(e.relative_relocs().collect::<Vec<_>>(), [Err(ElfError::Truncated)]);
    let crash = include_bytes!("../fuzz/corpus/elf/dynamic-offset-overflow");
    for machine in [62, 183, 243] {
        if let Ok(e) = Elf::parse(crash, machine) {
            let _ = e.relative_relocs().count();
        }
    }
}

#[test]
fn a_fault_reply_can_map_the_missing_page_and_resume_in_one_call() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 2);
    let t = m.spawn(ut, FREE + 3);
    m.ok(S::ThreadConfigure, [FREE + 3, KEEP, KEEP, FREE, KEEP, 0]);
    while m.k.current() != t {
        m.sys(S::Yield, [0; 6]);
    }
    m.k.fault(Fault::Page, 0x5000_0123, 6);
    m.k.schedule();
    m.ok(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    let asp = m.cap(SLOT_ASPACE).unwrap().obj;
    assert_eq!(m.err(S::ReplyRecv, [0, 0, silica_abi::FAULT_MAP, SLOT_ASPACE, FREE + 1, 0x5000_0000 | 7]), Error::BadArg);
    assert_eq!(m.err(S::ReplyRecv, [0, 0, silica_abi::FAULT_MAP, SLOT_THREAD, FREE + 1, 0x5000_0000 | 3]), Error::WrongType);
    assert_eq!(m.k.thread_view(t).state, REPLY);
    assert_eq!(m.k.thread_view(m.root).caller, t);
    m.ok(S::ReplyRecv, [0, 0, silica_abi::FAULT_MAP, SLOT_ASPACE, FREE + 1, 0x5000_0000 | 3]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(m.k.translate(asp, 0x5000_0123), Some(m.cap(FREE + 1).unwrap().obj + 0x123));
    assert_eq!(m.err(S::ReplyRecv, [0; 6]), Error::NoCaller);
}

#[test]
fn a_fault_reply_can_have_the_thread_go_on_elsewhere() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let t = m.spawn(ut, FREE + 1);
    m.ok(S::ThreadConfigure, [FREE + 1, KEEP, KEEP, FREE, KEEP, 0]);
    let regs = |m: &Machine| m.k.regs(t).iter().map(|r| r.get()).collect::<Vec<_>>();
    let fault = |m: &Machine| {
        while m.k.current() != t {
            m.sys(S::Yield, [0; 6]);
        }
        for (i, r) in m.k.regs(t).iter().enumerate() {
            r.set(0x1000 + i as u64);
        }
        m.k.fault(Fault::Instruction, 6, 0);
        m.k.schedule();
        m.ok(S::Recv, [FREE, 0, 0, 0, 0, 0]);
        regs(m)
    };
    let was = fault(&m);
    m.ok(S::Inspect, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!([2, 3, 5].map(|i| m.arg(m.root, i)), [TestHal::IP, TestHal::SP, TestHal::FP].map(|r| was[r]));
    for nowhere in [TestHal::USER_TOP, 0x0000_8000_0000_0000, 0xFFFF_8000_0000_0000, u64::MAX] {
        assert_eq!(m.err(S::ReplyRecv, [0, 0, silica_abi::FAULT_CONTINUE, nowhere, 0, 0]), Error::BadArg);
        assert_eq!(m.k.thread_view(t).state, REPLY);
        assert_eq!(m.k.thread_view(m.root).caller, t);
        assert_eq!(regs(&m), was);
    }
    m.ok(S::ReplyRecv, [0, 0, silica_abi::FAULT_CONTINUE, 0x7654_3210, 0xBAD, 0xBAD]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    let mut want = was;
    want[TestHal::IP] = 0x7654_3210;
    assert_eq!(regs(&m), want);
    let mut want = fault(&m);
    assert!(m.sys(S::ReplyRecv, [FREE, 0, silica_abi::FAULT_CONTINUE, 0x1000, 0, 0]).blocked);
    want[TestHal::IP] = 0x1000;
    assert_eq!(regs(&m), want);
}

#[test]
fn an_answer_to_a_call_is_never_taken_for_one_to_a_fault() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let t = m.spawn(ut, FREE + 1);
    m.sys_as(t, S::Call, [FREE, MsgInfo::new(7, 0).0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    let ip = m.k.regs(t)[TestHal::IP].get();
    m.ok(S::ReplyRecv, [0, MsgInfo::new(0, 2).0, silica_abi::FAULT_CONTINUE, 0x7654_3210, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(m.k.regs(t)[TestHal::IP].get(), ip);
    assert_eq!([m.arg(t, 2), m.arg(t, 3)], [silica_abi::FAULT_CONTINUE, 0x7654_3210]);
}

fn two_processors() -> (Machine, u64) {
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    let t = m.spawn(ut, FREE + 2);
    m.move_to(FREE + 2, 1);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE, "a moved runnable thread stays runnable");
    assert_eq!(m.k.hal.kicks.borrow().last(), Some(&(1, false)), "the other processor is told it has work");
    m.settle(1);
    assert_eq!(m.k.current(), t, "the thread runs on processor 1");
    m.on(0);
    assert_eq!(m.k.current(), m.root);
    (m, t)
}

#[test]
fn a_thread_moved_while_it_waits_for_a_reply_is_answered_on_its_new_processor() {
    let (m, t) = two_processors();
    m.on(0);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(1);
    assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!((m.k.current(), m.arg(m.root, 2)), (m.root, 10));
    m.move_to(FREE + 2, 0);
    let v = m.k.thread_view(t);
    assert_eq!((v.state, v.cpu), (REPLY, 0), "the call survives the move");
    assert!(m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(0, 1).0, 11, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!(m.k.current(), t);
    assert_eq!((m.status(t), m.arg(t, 2)), (0, 11));
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn a_thread_moved_while_it_waits_to_receive_makes_its_receive_again_there() {
    let (m, t) = two_processors();
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    let ip = m.k.regs(t)[0].get();
    m.on(0);
    m.move_to(FREE + 2, 0);
    let v = m.k.thread_view(t);
    assert_eq!((v.state, v.cpu, v.blocked_on), (RUNNABLE, 0, 0), "off the endpoint, runnable on its new processor");
    assert_eq!(m.k.regs(t)[0].get(), ip - 2, "set to make the same system call again");
    assert_eq!(m.k.check_runqueues(), Ok(()));
    assert_eq!(m.err(S::Send, [(FREE + 1) | NONBLOCK, MsgInfo::new(1, 0).0, 0, 0, 0, 0]), Error::WouldBlock);
}

#[test]
fn a_server_stopped_in_reply_recv_after_replying_only_receives_when_it_runs_again() {
    let (m, t) = two_processors();
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    assert!(m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(0, 1).0, 11, 0, 0, 0]).blocked);
    let ip = m.k.regs(t)[0].get();
    m.settle(0);
    assert_eq!((m.k.current(), m.status(m.root), m.arg(m.root, 2)), (m.root, 0, 11));
    m.move_to(FREE + 2, 0);
    let r = m.k.regs(t);
    assert_eq!(r[0].get(), ip - 2);
    assert_eq!((r[3].get(), m.arg(t, 0), m.arg(t, 1), m.arg(t, 2)), (S::Recv as u64, FREE, 0, 0));
}

#[test]
fn a_signal_recv_made_again_only_receives() {
    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE + 3, 1);
    m.on(1);
    assert!(m.raw(S::SignalRecv as u64, [FREE, 0, 0, FREE + 3, 0, 0]).blocked);
    let ip = m.k.regs(t)[0].get();
    m.on(0);
    m.ok(S::Recv, [FREE + 3, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1, "signalled once");
    m.move_to(FREE + 2, 0);
    let r = m.k.regs(t);
    assert_eq!((r[0].get(), r[3].get(), m.arg(t, 0)), (ip - 2, S::Recv as u64, FREE));
    assert_eq!(m.arg(t, 3), FREE + 3, "the notification is still in its registers");
    for _ in 0..1000 {
        if m.k.current() == t {
            break;
        }
        m.k.regs(m.k.current())[TestHal::SYS].set(S::Yield as u64);
        m.k.enter();
        m.k.syscall();
        m.k.schedule();
        m.k.leave();
    }
    assert_eq!(m.k.current(), t);
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    assert_ne!(m.k.thread_view(t).blocked_on, 0, "waiting on the endpoint again");
    m.on(0);
    assert_eq!(m.err(S::Recv, [FREE + 3, 1, 0, 0, 0, 0]), Error::WouldBlock, "not signalled a second time");
}

#[test]
fn a_system_call_overtaken_while_it_waits_for_a_lock_is_made_again() {
    let (m, t) = two_processors();
    let r = m.k.regs(t);
    r[0].set(0x40_0002);
    r[3].set(S::Recv as u64);
    r[10].set(1);
    m.on(0);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!((r[0].get(), r[3].get()), (0x40_0000, S::Recv as u64), "set to make the call again");
    m.ok(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    r[0].set(0x40_1234);
    r[10].set(0);
    m.on(0);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!(r[0].get(), 0x40_1234);
}

#[test]
fn a_suspended_thread_moved_stays_suspended_and_a_thread_may_move_itself() {
    let (m, t) = two_processors();
    m.on(0);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    m.move_to(FREE + 2, 0);
    let v = m.k.thread_view(t);
    assert_eq!((v.state, v.cpu), (INACTIVE, 0));
    let time = m.time_on(1);
    let r = m.raw(S::ThreadControl as u64, [SLOT_THREAD, 2, time, 0, 0, 0]);
    assert_eq!(r.status, 0);
    assert_ne!(m.k.current(), m.root, "processor 0 no longer runs it");
    let v = m.k.thread_view(m.root);
    assert_eq!((v.state, v.cpu), (RUNNABLE, 1));
    m.settle(1);
    assert_eq!((m.k.current(), m.status(m.root)), (m.root, 0));
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn a_call_across_processors_wakes_the_server_there_and_the_reply_comes_back() {
    let (m, t) = two_processors();
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    let kicks = m.k.hal.kicks.borrow().len();
    let (globals, pairs) = (m.k.global_entries(), m.k.pair_entries());
    assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(3, 2).0, 10, 20, 0, 0]).blocked);
    assert_eq!(m.k.hal.kicks.borrow()[kicks..], [(1, false)], "processor 1 is kicked to run the server");
    assert_eq!(m.k.thread_view(m.root).state, REPLY);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    assert_eq!((m.arg(t, 0), m.arg(t, 2), m.arg(t, 3)), (77, 10, 20));
    assert!(m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(4, 1).0, 30, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!(m.k.current(), m.root);
    assert_eq!((m.status(m.root), m.arg(m.root, 2)), (0, 30));
    assert_eq!((m.k.global_entries(), m.k.pair_entries()), (globals, pairs + 2));
}

#[test]
fn a_receive_timing_out_on_a_queue_another_processor_owns_takes_every_lock() {
    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 3);
    m.spawn(ut, FREE + 4);
    m.move_to(FREE + 4, 1);
    m.ok(S::ThreadControl, [FREE + 4, 1, 0, 0, 0, 0]);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    m.on(0);
    assert_eq!(m.k.current(), m.root);
    let at = m.k.hal.now.get() + 1_000_000;
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, at, 0, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.raw(S::Recv as u64, [FREE, at + 9_000_000, 0, 0, 0, 0]).blocked);
    let globals = m.k.global_entries();
    m.k.hal.now.set(at);
    m.on(1);
    m.tick();
    assert_eq!(m.k.global_entries(), globals + 1);
    assert_eq!((m.k.thread_view(t).state, Error::result(m.status(t))), (RUNNABLE, Err(Error::Timeout)));
    m.sys_as(t, S::Yield, [0; 6]);
    assert!(!m.raw(S::Send as u64, [FREE + 1, MsgInfo::new(1, 1).0, 42, 0, 0, 0]).blocked);
    assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 0), m.arg(m.root, 2)), (RUNNABLE, 0, 77, 42));
}

#[test]
fn a_call_is_parked_on_a_notification_last_used_from_a_third_processor() {
    let m = Machine::with_cpus(16, 3);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    m.retype(ut, T::Notification, 0, FREE + 9, 1);
    let place = |slot: u64, cpu: u64| {
        let t = m.spawn(ut, slot);
        m.move_to(slot, cpu);
        m.ok(S::ThreadControl, [slot, 1, 0, 0, 0, 0]);
        m.settle(cpu as usize);
        assert_eq!(m.k.current(), t);
        m.on(0);
        t
    };
    let (a, b) = (place(FREE + 2, 1), place(FREE + 3, 2));
    let n = m.cap(FREE + 9).unwrap().obj;
    m.on(2);
    assert!(m.raw(S::Recv as u64, [FREE, 0, FREE + 9, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(0, 1).0, 1, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(m.root).blocked_on, n);
    m.settle(2);
    assert_eq!(m.k.current(), b);
    assert!(!m.raw(S::Send as u64, [FREE + 9, MsgInfo::new(0, 1).0, 2, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!((m.k.current(), m.status(m.root), m.arg(m.root, 2)), (m.root, 0, 2));
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, FREE + 9, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(0, 1).0, 3, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(m.root).blocked_on, n, "the call is parked");
    assert_eq!(m.k.thread_view(a).caller, 0);
    m.settle(1);
    assert_eq!((m.k.current(), m.arg(a, 2)), (a, 3));
    assert!(!m.raw(S::Send as u64, [FREE + 9, MsgInfo::new(0, 1).0, 4, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!((m.k.current(), m.status(m.root), m.arg(m.root, 2)), (m.root, 0, 4));
}

fn a_thread_on_each(m: &Machine, ut: u64, cpus: u64) -> Vec<u64> {
    (1..cpus)
        .map(|cpu| {
            let t = m.spawn(ut, FREE + 9 + cpu);
            m.move_to(FREE + 9 + cpu, cpu);
            m.settle(cpu as usize);
            assert_eq!(m.k.current(), t);
            m.on(0);
            t
        })
        .collect()
}

#[test]
fn callers_from_every_processor_queue_for_a_service_without_stopping_the_machine() {
    let m = Machine::with_cpus(16, 4);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    let t = a_thread_on_each(&m, ut, 4);
    let server = t[0];
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    let globals = m.k.global_entries();
    let call = |cpu: usize, x: u64| {
        m.settle(cpu);
        assert!(m.raw(S::Call as u64, [FREE + 1, MsgInfo::new(0, 1).0, x, 0, 0, 0]).blocked);
    };
    let who = [m.root, t[1], t[2]];
    let cpus = [0, 2, 3];
    for (i, cpu) in cpus.into_iter().enumerate() {
        call(cpu, i as u64);
    }
    for i in 0..40u64 {
        let at = (i % 3) as usize;
        m.settle(1);
        assert_eq!((m.k.current(), m.arg(server, 0), m.arg(server, 2)), (server, 77, i), "in the order they called");
        m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(0, 1).0, i + 1000, 0, 0, 0]);
        m.settle(cpus[at]);
        assert_eq!((m.k.current(), m.status(who[at]), m.arg(who[at], 2)), (who[at], 0, i + 1000));
        call(cpus[at], i + 3);
        assert_eq!(m.k.check_queue(m.cap(FREE).unwrap().obj, false), Ok(()));
    }
    assert_eq!(m.k.global_entries(), globals, "a call or its answer took every lock");
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn a_service_calls_another_for_its_caller_without_stopping_the_machine() {
    let m = Machine::with_cpus(16, 4);
    let (ut, _) = m.big_untyped();
    for ep in [FREE, FREE + 2] {
        m.retype(ut, T::Endpoint, 0, ep, 1);
        m.ok(S::CapCopy, [SLOT_CAPSPACE, ep + 1, ep, 15, 77, 0]);
    }
    let t = a_thread_on_each(&m, ut, 4);
    let (first, second, other) = (t[0], t[1], t[2]);
    for (cpu, ep) in [(1, FREE), (2, FREE + 2)] {
        m.on(cpu);
        assert!(m.raw(S::Recv as u64, [ep, 0, 0, 0, 0, 0]).blocked);
    }
    let globals = m.k.global_entries();
    for busy in [false, true] {
        let call = |cpu: usize, ep: u64, x: u64| {
            m.settle(cpu);
            assert!(m.raw(S::Call as u64, [ep, MsgInfo::new(0, 1).0, x, 0, 0, 0]).blocked);
        };
        if busy {
            call(3, FREE + 3, 5);
        }
        call(0, FREE + 1, 6);
        call(1, FREE + 3, 7);
        if busy {
            m.settle(2);
            assert_eq!(m.arg(second, 2), 5);
            m.raw(S::ReplyRecv as u64, [FREE + 2, MsgInfo::new(0, 1).0, 50, 0, 0, 0]);
            m.settle(3);
            assert_eq!((m.k.current(), m.arg(other, 2)), (other, 50));
        }
        m.settle(2);
        assert_eq!((m.k.current(), m.arg(second, 2)), (second, 7));
        assert!(m.raw(S::ReplyRecv as u64, [FREE + 2, MsgInfo::new(0, 1).0, 70, 0, 0, 0]).blocked);
        m.settle(1);
        assert_eq!((m.k.current(), m.arg(first, 2)), (first, 70));
        assert!(m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(0, 1).0, 60, 0, 0, 0]).blocked);
        m.settle(0);
        assert_eq!((m.k.current(), m.status(m.root), m.arg(m.root, 2)), (m.root, 0, 60));
    }
    assert_eq!(m.k.global_entries(), globals, "a call or its answer took every lock");
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn a_service_waits_for_its_device_without_stopping_the_machine() {
    let m = Machine::with_cpus(16, 4);
    let (ut, _) = m.big_untyped();
    let (ep, done, work) = (FREE, FREE + 1, FREE + 2);
    m.retype(ut, T::Endpoint, 0, ep, 1);
    m.retype(ut, T::Notification, 0, done, 2);
    let t = a_thread_on_each(&m, ut, 4);
    let (service, driver) = (t[0], t[1]);
    m.on(1);
    assert!(m.raw(S::Recv as u64, [ep, 0, 0, 0, 0, 0]).blocked);
    m.on(2);
    assert!(m.raw(S::Recv as u64, [work, 0, 0, 0, 0, 0]).blocked);
    let globals = m.k.global_entries();
    for i in 0..9u64 {
        if i % 3 == 1 {
            m.settle(3);
            assert!(m.raw(S::Recv as u64, [done, 0, 0, 0, 0, 0]).blocked);
            m.settle(0);
            assert_eq!(m.raw(S::Send as u64, [done, 0, 0, 0, 0, 0]).status, 0);
            m.settle(3);
            assert_eq!(m.k.current(), t[2]);
        }
        m.settle(0);
        assert!(m.raw(S::Call as u64, [ep, MsgInfo::new(0, 1).0, i, 0, 0, 0]).blocked);
        m.settle(1);
        assert_eq!((m.k.current(), m.arg(service, 2)), (service, i));
        assert!(m.raw(S::SignalRecv as u64, [done, 0, 0, work, 0, 0]).blocked);
        m.settle(2);
        assert_eq!((m.k.current(), m.arg(driver, 0)), (driver, 1), "the driver is told, once");
        assert!(m.raw(S::SignalRecv as u64, [work, 0, 0, done, 0, 0]).blocked, "and told no more");
        m.settle(1);
        assert_eq!((m.k.current(), m.status(service), m.arg(service, 0)), (service, 0, 1));
        assert!(m.raw(S::ReplyRecv as u64, [ep, MsgInfo::new(0, 1).0, i + 100, 0, 0, 0]).blocked);
        m.settle(0);
        assert_eq!((m.k.current(), m.status(m.root), m.arg(m.root, 2)), (m.root, 0, i + 100));
        for q in [ep, done, work] {
            assert_eq!(m.k.check_queue(m.cap(q).unwrap().obj, q != ep), Ok(()));
        }
    }
    assert_eq!(m.k.global_entries(), globals, "a wait or a signal took every lock");
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn deleting_a_copy_does_not_stop_the_machine() {
    let m = Machine::with_cpus(16, 4);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    let t = a_thread_on_each(&m, ut, 2)[0];
    m.on(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    let at = FREE + 100;
    let globals = m.k.global_entries();
    for round in 0..4 {
        for i in 0..100 {
            let sibling = u64::from(i % 3 == 0);
            m.ok(S::CapCopy, [SLOT_CAPSPACE, at + i, FREE + i % 2, 15, 0, sibling]);
        }
        for i in 0..100 {
            m.ok(S::CapDelete, [at + i, 0, 0, 0, 0, 0]);
            assert!(m.cap(at + i).is_none());
        }
        assert!(m.k.global_entries() - globals <= round, "{} entries took every lock", m.k.global_entries() - globals);
    }
    assert!(m.k.thread_view(t).state == RECEIVING, "whoever waits through another capability still does");
    assert_eq!(m.k.check_queue(m.cap(FREE).unwrap().obj, false), Ok(()));
}

#[test]
fn deleting_a_copy_still_ends_what_goes_with_it() {
    let m = Machine::with_cpus(16, 4);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 1);
    m.retype(ut, T::Notification, 0, FREE + 2, 1);
    let copy = |to: u64, from: u64| m.ok(S::CapCopy, [SLOT_CAPSPACE, to, from, 15, 0, 1]);
    let delete = |slot: u64| m.ok(S::CapDelete, [slot, 0, 0, 0, 0, 0]);
    let (a, b) = (FREE + 100, FREE + 101);
    let t = a_thread_on_each(&m, ut, 4);
    copy(a, FREE);
    for cpu in [2, 3] {
        m.on(cpu);
        assert!(m.raw(S::Call as u64, [a, 0, 0, 0, 0, 0]).blocked);
    }
    m.on(1);
    m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]);
    m.on(0);
    delete(a);
    for i in [1, 2] {
        assert_eq!((m.k.thread_view(t[i]).state, m.status(t[i])), (RUNNABLE, Error::Gone as u64), "a call outlived its capability");
    }
    assert_eq!(m.k.check_queue(m.cap(FREE).unwrap().obj, false), Ok(()));
    copy(a, FREE + 2);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [listening(FREE, a), 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    delete(a);
    assert_eq!((m.k.thread_view(t[0]).state, m.status(t[0])), (RUNNABLE, Error::Gone as u64), "it listens through a slot that is empty");
    copy(a, FREE + 1);
    let va = 0x5000_0000;
    m.ok(S::Map, [SLOT_ASPACE, a, va, 3, 0, 0]);
    delete(a);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 1, va, 3, 0, 0]);
    m.ok(S::Unmap, [FREE + 1, 0, 0, 0, 0, 0]);
    copy(a, FREE);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, b, a, 15, 7, 0]);
    delete(a);
    assert!(m.cap(b).is_none(), "a capability outlived what it was derived from");
    copy(a, FREE);
    m.ok(S::CapNotice, [a, FREE + 2, b, 4, 0, 0]);
    delete(a);
    m.ok(S::Recv, [FREE + 2, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 4, "the notice of a deleted capability");
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    delete(FREE);
    assert_eq!((m.k.thread_view(t[0]).state, m.status(t[0])), (RUNNABLE, Error::Gone as u64), "the endpoint is gone");
    assert_eq!(m.k.check_runqueues(), Ok(()));
}

#[test]
fn a_capability_arrives_in_a_slot_just_emptied() {
    use silica_abi::{IPC_CAP_DUPLICATE, IPC_CAPS, IPC_RECV};
    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    let (frame, here, there) = (FREE + 5, FREE + 6, FREE + 7);
    m.retype(ut, T::Frame, 12, frame, 1);
    m.retype(ut, T::Frame, 13, FREE + 8, 1);
    m.ok(S::ThreadConfigure, [FREE + 2, KEEP, KEEP, KEEP, FREE + 8, 0]);
    let (mine, its) = (m.cap(SLOT_IPCBUF).unwrap().obj, m.cap(FREE + 8).unwrap().obj);
    for (buffer, slot) in [(mine, here), (its, there)] {
        poke(&m, buffer, IPC_RECV, 0, slot);
        poke(&m, buffer, IPC_CAPS, 0, frame | IPC_CAP_DUPLICATE << 60);
    }
    let with_one = MsgInfo::with_caps(0, 0, 1).0;
    let empty_again = |slot: u64| {
        m.on(0);
        if m.cap(slot).is_none() {
            m.ok(S::CapCopy, [SLOT_CAPSPACE, slot, frame, 15, 0, 1]);
        }
        m.ok(S::CapDelete, [slot, 0, 0, 0, 0, 0]);
    };
    for waits in [true, false, true, false] {
        empty_again(there);
        let call = || {
            m.on(0);
            assert!(m.raw(S::Call as u64, [FREE + 1, with_one, 0, 0, 0, 0]).blocked);
        };
        let receive = || {
            m.settle(1);
            m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]);
        };
        if waits {
            receive();
            call();
        } else {
            call();
            receive();
        }
        assert_eq!(MsgInfo(m.arg(t, 1)).caps(), 1, "the capability was dropped on the way");
        assert_eq!(m.cap(there).unwrap().obj, m.cap(frame).unwrap().obj);
        m.settle(1);
        if m.cap(here).is_none() {
            assert_eq!(m.raw(S::CapCopy as u64, [SLOT_CAPSPACE, here, frame, 15, 0, 1]).status, 0);
        }
        assert_eq!(m.raw(S::CapDelete as u64, [here, 0, 0, 0, 0, 0]).status, 0);
        assert_eq!(m.raw(S::ReplyRecv as u64, [0, with_one, 0, 0, 0, 0]).status, 0);
        m.settle(0);
        assert_eq!((m.status(m.root), MsgInfo(m.arg(m.root, 1)).caps()), (0, 1), "the answer's capability was dropped");
    }
}

#[test]
fn calls_between_threads_of_one_processor_take_only_that_processors_lock() {
    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE + 5, 1);
    let c = m.spawn(ut, FREE + 6);
    m.move_to(FREE + 6, 1);
    m.ok(S::ThreadControl, [FREE + 6, 1, 0, 0, 0, 0]);
    m.on(1);
    assert!(m.sys_as(t, S::Recv, [FREE + 5, 0, 0, 0, 0, 0]).blocked);
    let before = m.k.global_entries();
    for i in 0..100 {
        assert!(m.sys_as(c, S::Call, [FREE + 5, 0, i, 0, 0, 0]).blocked);
        assert_eq!(m.k.current(), t);
        assert!(m.raw(S::ReplyRecv as u64, [FREE + 5, 0, i + 1, 0, 0, 0]).blocked);
        assert_eq!((m.k.current(), m.arg(c, 2)), (c, i + 1));
    }
    assert_eq!(m.k.global_entries(), before, "a call and its reply on one processor never take every lock");
    let pairs = m.k.pair_entries();
    m.on(0);
    assert!(m.raw(S::Call as u64, [FREE + 5, 0, 5, 0, 0, 0]).blocked);
    assert_eq!((m.k.global_entries(), m.k.pair_entries()), (before, pairs + 1));
}

#[test]
fn unmapping_has_a_processor_running_in_that_address_space_forget_the_page() {
    let (m, _t) = two_processors();
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Frame, 12, FREE + 5, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 5, 0x3000_0000, 3, 0, 0]);
    m.on(1);
    assert_ne!(m.touch(0x3000_0000), 0);
    m.on(0);
    let (globals, kicks, flushes) = (m.k.global_entries(), m.k.hal.kicks.borrow().len(), m.k.hal.flushes.get());
    m.ok(S::Unmap, [FREE + 5, 0, 0, 0, 0, 0]);
    assert_eq!(*m.k.hal.interrupts.borrow(), [1], "processor 1 is interrupted, and has answered when the call returns");
    assert_eq!(m.stale(), None);
    assert_eq!(m.k.hal.flushes.get(), flushes + 2, "both processors flush the unmapped page");
    assert_eq!((m.k.global_entries(), m.k.hal.kicks.borrow().len()), (globals, kicks), "no other lock was taken");
    m.settle(1);
    assert_eq!(m.k.hal.resets.get(), 0, "it goes on with its root loaded");
    m.on(0);
    m.retype(ut, T::AddressSpace, 15, FREE + 6, 1);
    m.ok(S::Map, [FREE + 6, FREE + 5, 0x3000_0000, 3, 0, 0]);
    let (globals, kicks, forgets) = (m.k.global_entries(), m.k.hal.kicks.borrow().len(), m.k.hal.forgets.get());
    m.ok(S::Unmap, [FREE + 5, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.global_entries(), m.k.hal.kicks.borrow().len(), m.k.hal.forgets.get()), (globals, kicks, forgets));
    m.retype(ut, T::Thread, 0, FREE + 7, 1);
    m.move_to(FREE + 7, 1);
    m.ok(S::ThreadConfigure, [FREE + 7, SLOT_CAPSPACE, FREE + 6, 0, 0, 0]);
    m.ok(S::Map, [FREE + 6, FREE + 5, 0x3000_0000, 3, 0, 0]);
    let forgets = m.k.hal.forgets.get();
    m.ok(S::Unmap, [FREE + 5, 0, 0, 0, 0, 0]);
    assert_eq!(*m.k.hal.interrupts.borrow(), [1], "nobody was interrupted for the second space");
    assert_eq!(m.k.hal.forgets.get(), forgets + 1);
}

#[test]
fn destroying_or_stopping_a_thread_running_on_another_processor_waits_for_it() {
    let (m, t) = two_processors();
    let kicks = m.k.hal.kicks.borrow().len();
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.kicks.borrow()[kicks..], [(1, true)], "its registers must be final before the call returns");
    assert_eq!(m.k.thread_view(t).state, INACTIVE);
    m.ok(S::ThreadControl, [FREE + 2, 1, 0, 0, 0, 0]);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    m.on(0);
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    assert!(m.k.hal.kicks.borrow()[kicks..].contains(&(1, true)));
    m.on(1);
    assert_eq!(m.k.current(), 0);
    assert!(!m.k.can_run());
}

#[test]
fn a_thread_stopped_while_its_processor_waited_for_the_lock_does_not_run_its_syscall() {
    let (m, t) = two_processors();
    m.k.regs(t)[TestHal::SYS].set(S::CapDelete as u64);
    m.k.regs(t)[TestHal::ARG[0]].set(FREE);
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    m.on(1);
    m.k.enter();
    m.k.syscall();
    m.k.leave();
    assert!(m.cap(FREE).is_some(), "the stopped thread's syscall must not take effect");
}

fn pair_with_buffers() -> (Machine, u64, u64, u64) {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 3, 0, 0]);
    let t = m.spawn(ut, FREE + 2);
    m.retype(ut, T::Frame, 13, FREE + 3, 1);
    m.ok(S::ThreadConfigure, [FREE + 2, KEEP, KEEP, KEEP, FREE + 3, 0]);
    let (rb, tb) = (m.cap(SLOT_IPCBUF).unwrap().obj, m.cap(FREE + 3).unwrap().obj);
    (m, t, rb, tb)
}

fn poke(m: &Machine, buffer: u64, offset: usize, index: usize, v: u64) {
    m.k.phys.write_val(buffer + (offset + index * 8) as u64, &v);
}

#[test]
fn a_message_passes_capabilities_derived_duplicated_or_moved() {
    use silica_abi::{IPC_CAP_DUPLICATE, IPC_CAP_MOVE, IPC_CAPS, IPC_RECV};
    let (m, t, rb, tb) = pair_with_buffers();
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE + 10, 3);
    for i in 0..3 {
        poke(&m, tb, IPC_RECV, i, FREE + 40 + i as u64);
    }
    poke(&m, rb, IPC_CAPS, 0, FREE + 10);
    poke(&m, rb, IPC_CAPS, 1, (FREE + 11) | (IPC_CAP_DUPLICATE << 60));
    poke(&m, rb, IPC_CAPS, 2, (FREE + 12) | (IPC_CAP_MOVE << 60));
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [FREE + 1, MsgInfo::with_caps(1, 1, 3).0, 7, 0, 0, 0]);
    assert_eq!(MsgInfo(m.arg(t, 1)).caps(), 0);
    assert!(m.cap(FREE + 40).is_none());
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [FREE, MsgInfo::with_caps(1, 1, 3).0, 7, 0, 0, 0]);
    assert_eq!((MsgInfo(m.arg(t, 1)).caps(), m.arg(t, 2)), (3, 7));
    let types = m.k.phys.read_word(tb + silica_abi::IPC_RECV_TYPES as u64);
    let nt = T::Notification as u64;
    assert_eq!(types, nt | (nt << 8) | (nt << 16), "received_types carries each arriving capability's ObjectType");
    let slot = |i| m.k.view(m.k.slot_addr(&m.cs, i).unwrap());
    assert_eq!(slot(FREE + 40).unwrap().depth, slot(FREE + 10).unwrap().depth + 1, "derived: a child of the sender's");
    assert_eq!(slot(FREE + 41).unwrap().depth, slot(FREE + 11).unwrap().depth, "duplicated: beside the sender's");
    assert!(slot(FREE + 12).is_none() && slot(FREE + 42).is_some(), "moved: the sender no longer has it");
    m.ok(S::CapRevoke, [FREE + 10, 0, 0, 0, 0, 0]);
    assert!(slot(FREE + 40).is_none() && slot(FREE + 41).is_some());
    poke(&m, rb, IPC_CAPS, 0, FREE + 10);
    poke(&m, rb, IPC_CAPS, 1, FREE + 11);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [FREE, MsgInfo::with_caps(1, 0, 2).0, 0, 0, 0, 0]);
    assert_eq!(MsgInfo(m.arg(t, 1)).caps(), 1, "slot 41 is occupied");
    assert!(slot(FREE + 40).is_some());
    m.ok(S::CapDelete, [FREE + 40, 0, 0, 0, 0, 0]);
    poke(&m, rb, IPC_RECV, 0, FREE + 50);
    poke(&m, tb, IPC_CAPS, 0, FREE + 42);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 0, 0, 0, 0]).blocked);
    m.sys_as(t, S::ReplyRecv, [0, MsgInfo::with_caps(2, 0, 1).0, 0, 0, 0, 0]);
    assert_eq!(MsgInfo(m.arg(m.root, 1)).caps(), 1);
    assert!(slot(FREE + 50).is_some());
}

#[test]
fn a_reply_mints_a_badged_narrower_capability_and_a_moved_one_is_cleared_from_the_senders_list() {
    use silica_abi::{IPC_BADGES, IPC_CAP_MINT, IPC_CAP_MOVE, IPC_CAP_RIGHTS_SHIFT, IPC_CAPS, IPC_RECV};
    let (m, t, rb, tb) = pair_with_buffers();
    let slot = |i| m.k.view(m.k.slot_addr(&m.cs, i).unwrap());
    let call = |caps: usize, entry: u64, badge: u64| {
        poke(&m, tb, IPC_CAPS, 0, entry);
        poke(&m, tb, IPC_BADGES, 0, badge);
        assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
        assert!(m.sys(S::Call, [FREE + 1, 0, 0, 0, 0, 0]).blocked);
        m.sys_as(t, S::ReplyRecv, [0, MsgInfo::with_caps(2, 0, caps).0, 0, 0, 0, 0]);
        MsgInfo(m.arg(m.root, 1)).caps()
    };
    poke(&m, rb, IPC_RECV, 0, FREE + 50);
    let mint = FREE | IPC_CAP_MINT << 60 | u64::from(Rights::WRITE.0 | Rights::GRANT.0) << IPC_CAP_RIGHTS_SHIFT;
    assert_eq!(call(1, mint, 0x55), 1);
    let got = slot(FREE + 50).unwrap();
    assert_eq!((got.cap.ty, got.cap.badge, got.cap.rights.0), (T::Endpoint, 0x55, Rights::WRITE.0 | Rights::GRANT.0));
    assert_eq!(got.depth, slot(FREE).unwrap().depth, "minted: beside the sender's, not under it");
    assert_eq!(m.k.phys.read_word(tb + IPC_CAPS as u64), mint, "a minted entry stays: the sender's capability is still there");
    poke(&m, rb, IPC_RECV, 0, FREE + 51);
    let wide = (FREE + 50) | IPC_CAP_MINT << 60 | u64::from(Rights::ALL.0) << IPC_CAP_RIGHTS_SHIFT;
    assert_eq!(call(1, wide, 0), 1);
    assert_eq!(slot(FREE + 51).unwrap().cap.rights.0, Rights::WRITE.0 | Rights::GRANT.0);
    assert_eq!(slot(FREE + 51).unwrap().cap.badge, 0x55);
    poke(&m, rb, IPC_RECV, 0, FREE + 52);
    assert_eq!(call(1, wide, 0x66), 0, "badging a badged capability fails, as CapCopy does");
    assert!(slot(FREE + 52).is_none());
    let moved = (FREE + 51) | IPC_CAP_MOVE << 60;
    assert_eq!(call(1, moved, 0), 1);
    assert_eq!(m.k.phys.read_word(tb + IPC_CAPS as u64), 0);
    assert!(slot(FREE + 51).is_none() && slot(FREE + 52).is_some());
    poke(&m, rb, IPC_RECV, 0, FREE + 52);
    let stuck = (FREE + 50) | IPC_CAP_MOVE << 60;
    assert_eq!(call(1, stuck, 0), 0);
    assert_eq!(m.k.phys.read_word(tb + IPC_CAPS as u64), stuck);
    assert!(slot(FREE + 50).is_some());
}

#[test]
fn destroying_an_endpoint_fails_the_calls_in_progress_through_it_on_both_sides() {
    let (m, t) = pair();
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 1, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(t).caller, m.root);
    let r = m.sys_as(t, S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    assert_eq!(Error::result(m.status(m.root)), Err(Error::Gone), "the caller's call fails");
    assert_eq!(m.k.thread_view(m.root).state, RUNNABLE);
    assert_eq!(m.k.thread_view(t).caller, 0);
    let r = m.sys_as(t, S::ReplyRecv, [0, 0, 2, 0, 0, 0]);
    assert_eq!(Error::result(r.status), Err(Error::NoCaller), "the server's reply finds no caller");
}

#[test]
fn a_parked_call_is_answered_later_through_its_notification() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let t2 = m.spawn(ut, FREE + 5);
    m.retype(ut, T::Notification, 0, FREE + 10, 2);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 10, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 100, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(t).caller, 0, "the call is parked, not held by the server thread");
    assert_eq!(m.arg(t, 2), 100);
    let r = m.sys_as(t, S::Recv, [FREE, 0, FREE + 11, 0, 0, 0]);
    assert!(r.blocked);
    assert!(m.sys_as(t2, S::Call, [FREE + 1, 0, 200, 0, 0, 0]).blocked);
    assert_eq!(m.arg(t, 2), 200);
    let r = m.sys_as(t, S::Recv, [FREE + 10, 1, 0, 0, 0, 0]);
    assert_eq!(Error::result(r.status), Err(Error::InUse));
    m.sys_as(t, S::Send, [FREE + 11, MsgInfo::new(9, 1).0, 201, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t2).state, m.status(t2), m.arg(t2, 2)), (RUNNABLE, 0, 201));
    assert_eq!(m.k.thread_view(m.root).state, REPLY);
    m.sys_as(t, S::Send, [FREE + 10, MsgInfo::new(9, 1).0, 101, 0, 0, 0]);
    assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 2)), (RUNNABLE, 0, 101));
    m.ok(S::Send, [FREE + 10, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 10, 1, 0, 0, 0, 0]);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 10, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 1, 0, 0, 0]).blocked);
    let r = m.sys_as(t, S::CapDelete, [FREE + 10, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0);
    assert_eq!(Error::result(m.status(m.root)), Err(Error::Gone));
    m.ok(S::Inspect, [FREE + 11, 0, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0, "nothing parked yet");
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 11, 0, 0, 0]).blocked);
    assert!(m.sys_as(t2, S::Call, [FREE + 1, 0, 1, 0, 0, 0]).blocked);
    m.ok(S::Inspect, [FREE + 11, 0, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1, "the caller waits");
    m.ok(S::CapDelete, [FREE + 5, 0, 0, 0, 0, 0]);
    m.ok(S::Inspect, [FREE + 11, 0, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0, "the caller has gone");
    m.ok(S::Send, [FREE + 11, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 11, 1, 0, 0, 0, 0]);
}

#[test]
fn an_interrupt_line_signals_the_notification_it_is_bound_to() {
    use silica_abi::IRQ_LEVEL;
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 0b100, 0]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, SLOT_IRQS, 15, 4 | 6 << 32, 0]);
    assert_eq!(m.err(S::IrqBind, [FREE + 2, 6, FREE + 1, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::IrqBind, [SLOT_PORTS, 4, FREE + 1, 0, 0, 0]), Error::WrongType);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 30, FREE + 1, 0, 0, 0]), Error::Unsupported);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 400, FREE + 1, 0, 0, 0]), Error::BadArg);
    m.ok(S::IrqBind, [FREE + 2, 5, FREE + 1, IRQ_LEVEL, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "route 5 cpu0 level=true low=false");
    m.irq(5);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b100);
    m.ok(S::IrqAck, [FREE + 2, 5, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "unmask 5");
    let t = m.spawn(ut, FREE + 3);
    m.move_to(FREE + 3, 1);
    m.ok(S::ThreadControl, [FREE + 3, 1, 0, 0, 0, 0]);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.irq(5);
    assert_eq!((m.k.thread_view(t).state, m.arg(t, 0)), (RUNNABLE, 0b100));
    m.irq(7);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "mask 7");
    m.ok(S::CapDelete, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "mask 5");
    m.irq(5);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "mask 5");
}

#[test]
fn an_interrupt_line_follows_the_thread_waiting_on_it() {
    let m = Machine::with_cpus(16, 2);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    let t = m.spawn(ut, FREE + 3);
    m.move_to(FREE + 3, 1);
    m.settle(1);
    assert_eq!(m.k.current(), t);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, FREE, 0, 0, 0]);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "route 5 cpu1 level=false low=false", "bound where its waiter is");
    let stat = |m: &Machine| {
        m.on(0);
        m.ok(S::Inspect, [SLOT_IRQS, 5, 0, 0, 0, 0]);
        [m.arg(m.root, 0), m.arg(m.root, 1), m.arg(m.root, 2)]
    };
    assert_eq!(stat(&m), [2, 0, 0], "routed to processor 1, nothing delivered yet");
    m.on(1);
    let globals = m.k.global_entries();
    m.irq(5);
    assert_eq!(m.k.global_entries(), globals, "an interrupt on its waiter's processor took every lock");
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.move_to(FREE + 3, 0);
    m.ok(S::Yield, [0; 6]);
    assert_eq!(m.k.current(), t);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(t).cpu, 0);
    m.on(1);
    let globals = m.k.global_entries();
    m.irq(5);
    assert_eq!(m.k.global_entries(), globals + 1);
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "move 5 cpu0", "the line did not follow its waiter");
    assert_eq!(stat(&m), [1, 2, 1], "routed to processor 0; two delivered, one of them from afar");
    m.settle(0);
    m.on(0);
    if m.k.current() == t {
        assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    }
    let globals = m.k.global_entries();
    m.irq(5);
    assert_eq!(m.k.global_entries(), globals, "after following its waiter, the line still took every lock");
    assert_eq!(stat(&m), [1, 3, 1]);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, 0, 0, 0, 0]);
    assert_eq!(stat(&m)[0], 0);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 4, SLOT_IRQS, 15, 4 | 6 << 32, 0]);
    assert_eq!(m.err(S::Inspect, [FREE + 4, 6, 0, 0, 0, 0]), Error::BadArg);
}

#[test]
fn inspect_shows_slots_and_threads_without_changing_them() {
    let (m, t) = pair();
    m.ok(S::Inspect, [SLOT_CAPSPACE, FREE, 0, 0, 0, 0]);
    let id = m.arg(m.root, 3);
    m.ok(S::Inspect, [SLOT_CAPSPACE, FREE + 1, 0, 0, 0, 0]);
    let ep = m.cap(FREE).unwrap();
    assert_eq!(
        [m.arg(m.root, 0), m.arg(m.root, 1), m.arg(m.root, 3), m.arg(m.root, 4), m.arg(m.root, 5)],
        [T::Endpoint as u64, 15, id, 77, 2]
    );
    assert_ne!(id, ep.obj, "Inspect showed the endpoint's physical address");
    m.ok(S::Inspect, [SLOT_CAPSPACE, FREE + 30, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0, "an empty slot");
    assert_eq!(m.err(S::Inspect, [SLOT_CAPSPACE, 5000, 0, 0, 0, 0]), Error::BadCap);
    assert_eq!(m.err(S::Inspect, [FREE, 0, 0, 0, 0, 0]), Error::WrongType);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Inspect, [FREE + 2, 0, 0, 0, 0, 0]);
    assert_eq!([m.arg(m.root, 0), m.arg(m.root, 1), m.arg(m.root, 4)], [silica_abi::THREAD_RECEIVING, 0, id], "it waits on that identity");
}

#[test]
fn revoking_a_capability_fails_what_waits_through_it_and_nothing_else() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let t2 = m.spawn(ut, FREE + 5);
    let regrant = |m: &Machine| m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 77, 0]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 20, FREE, 15, 78, 0]);

    assert!(m.sys(S::Call, [FREE + 1, 0, 1, 0, 0, 0]).blocked);
    assert!(m.sys_as(t2, S::Call, [FREE + 20, 0, 2, 0, 0, 0]).blocked);
    assert_eq!(m.sys_as(t, S::CapRevoke, [FREE, 0, 0, 0, 0, 0]).status, 0);
    for c in [m.root, t2] {
        assert_eq!((m.k.thread_view(c).state, Error::result(m.status(c))), (RUNNABLE, Err(Error::Gone)));
    }
    assert_eq!(Error::result(m.sys_as(t, S::Recv, [FREE, 1, 0, 0, 0, 0]).status), Err(Error::WouldBlock));

    regrant(&m);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 20, FREE, 15, 78, 0]);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 3, 0, 0, 0]).blocked);
    assert!(m.sys_as(t2, S::Call, [FREE + 20, 0, 4, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(t).caller, m.root);
    assert_eq!(m.sys_as(t, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]).status, 0);
    assert_eq!((m.k.thread_view(m.root).state, Error::result(m.status(m.root))), (RUNNABLE, Err(Error::Gone)));
    assert_eq!(m.k.thread_view(t).caller, 0);
    assert_eq!(Error::result(m.sys_as(t, S::ReplyRecv, [0, 0, 9, 0, 0, 0]).status), Err(Error::NoCaller));
    assert_eq!(m.k.thread_view(t2).state, SENDING, "a call through another capability still waits");
    let r = m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!((r.status, m.arg(t, 0), m.arg(t, 2)), (0, 78, 4));
    m.sys_as(t, S::ReplyRecv, [0, 0, 5, 0, 0, 0]);
    assert_eq!((m.status(t2), m.arg(t2, 2)), (0, 5));

    regrant(&m);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 6, 0, 0, 0]).blocked);
    m.sys_as(t, S::ReplyRecv, [0, 0, 7, 0, 0, 0]);
    assert_eq!((m.status(m.root), m.arg(m.root, 2)), (0, 7));

    m.retype(ut, T::Notification, 0, FREE + 10, 1);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 10, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 8, 0, 0, 0]).blocked);
    assert_eq!(m.sys_as(t, S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]).status, 0);
    assert_eq!((m.k.thread_view(m.root).state, Error::result(m.status(m.root))), (RUNNABLE, Err(Error::Gone)));
    m.ok(S::Send, [FREE + 10, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 10, 1, 0, 0, 0, 0]);
    regrant(&m);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 30, FREE, 15, 0, 1]);
    m.retype(ut, T::Notification, 0, FREE + 12, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 13, FREE + 12, 15, 0, 0]);
    let t3 = m.spawn(ut, FREE + 40);
    assert!(m.sys_as(t, S::Recv, [FREE, 0, FREE + 10, 0, 0, 0]).blocked);
    assert!(m.sys(S::Call, [FREE + 1, 0, 8, 0, 0, 0]).blocked);

    assert!(m.sys_as(t, S::Recv, [FREE + 30, 0, 0, 0, 0, 0]).blocked);
    assert!(m.sys_as(t2, S::Recv, [FREE + 13, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.sys_as(t3, S::CapDelete, [FREE + 13, 0, 0, 0, 0, 0]).status, 0);
    assert_eq!((m.k.thread_view(t2).state, Error::result(m.status(t2))), (RUNNABLE, Err(Error::Gone)));
    assert_eq!(m.k.thread_view(t).state, RECEIVING);
    assert_eq!(m.sys_as(t3, S::CapDelete, [FREE + 30, 0, 0, 0, 0, 0]).status, 0);
    assert_eq!((m.k.thread_view(t).state, Error::result(m.status(t))), (RUNNABLE, Err(Error::Gone)));

    assert_eq!(m.k.thread_view(m.root).state, REPLY);
    m.sys_as(t3, S::CapRevoke, [FREE, 0, 0, 0, 0, 0]);
    assert_eq!(
        (m.k.thread_view(m.root).state, Error::result(m.status(m.root))),
        (RUNNABLE, Err(Error::Gone)),
        "its capability was revoked"
    );
    m.ok(S::Send, [FREE + 10, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [FREE + 10, 1, 0, 0, 0, 0]);
}

#[test]
fn syscall_sequences_the_fuzzer_found_keep_the_kernel_invariants() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/root-moved-to-the-other-processor"));
}

#[test]
fn deadline_max_waits_for_ever() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/recv-deadline-max-spins-idle"));
}

#[test]
fn slice_end_saturates_near_the_end_of_time() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/slice-end-overflows-near-time-max"));
}

#[test]
fn a_revoked_ipc_buffer_is_not_written_by_its_thread() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/buffer-written-after-its-frame-was-revoked"));
}

#[test]
fn a_revoke_held_back_for_its_share_is_finished_later() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/revoke-held-back-for-its-share"));
}

#[cfg(not(miri))]
#[test]
fn runqueue_tree_stays_ordered_on_fuzz_reproducer() {
    support::fuzz::run(include_bytes!("../fuzz/corpus/syscalls/crash-078d37f9e5280a0b9d54a398b4041ffb032ff42b"));
}

#[test]
fn charge_reorders_queued_donor_in_schedctx() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let cs = SLOT_CAPSPACE;
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    let ep = FREE;
    let donor = m.spawn(ut, FREE + 1);
    let peer = m.spawn(ut, FREE + 2);
    let server = m.spawn(ut, FREE + 3);
    m.sys_as(server, S::Recv, [ep, 0, 0, 0, 0, 0]);
    m.sys_as(donor, S::Call, [ep, 0, 0, 0, 0, 0]);
    m.k.hal.now.set(m.k.hal.now.get() + 5_000_000);
    m.sys_as(server, S::ReplyRecv, [ep, 0, 0, 0, 0, 0]);
    m.k.hal.now.set(m.k.hal.now.get() + 5_000_000);
    m.tick();
    let _ = (cs, peer);
    m.k.check_runqueues().unwrap();
}

#[test]
fn selective_tlb_shootdown_flushes_range_without_full_reset() {
    let (m, _t1) = two_processors();
    let (ut, _) = m.big_untyped();
    m.on(0);
    m.retype(ut, T::Frame, 12, FREE + 10, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 10, 0x2000_0000, Rights::READ.0 as u64, 0, 0]);
    m.retype(ut, T::Frame, 21, FREE + 11, 1);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 11, 0x4000_0000, Rights::READ.0 as u64, 0, 0]);
    let flushes0 = m.k.hal.flushes.get();
    let resets0 = m.k.hal.resets.get();
    m.ok(S::Unmap, [FREE + 10, 0, 0, 0, 0, 0]);
    m.on(1);
    m.tick();
    assert_eq!(m.k.hal.resets.get(), resets0, "1-page shootdown must not do a full TLB reset");
    assert!(m.k.hal.flushes.get() >= flushes0 + 2, "both CPUs must flush the 1-page range");
    m.touch(0x4000_0000);
    m.touch(0x40_0000);
    m.on(0);
    m.ok(S::Unmap, [FREE + 11, 0, 0, 0, 0, 0]);
    assert!(m.k.hal.tlb.borrow().keys().all(|k| k.0 != 1), "everything it cached of the root is dropped");
    m.on(1);
    m.tick();
    assert_eq!(m.k.hal.resets.get(), resets0);
}

#[test]
fn a_device_reaches_exactly_what_is_mapped_in_the_address_space_it_is_attached_to() {
    use silica_abi::ASPACE_IO;
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let (io, frame, large) = (FREE, FREE + 1, FREE + 3);
    assert_eq!(m.err(S::Retype, [ut, T::AddressSpace as u64, 13 | ASPACE_IO, SLOT_CAPSPACE, io, 1]), Error::BadArg);
    m.retype(ut, T::AddressSpace, 16 | ASPACE_IO, io, 1);
    m.retype(ut, T::Frame, 12, frame, 2);
    m.retype(ut, T::Frame, 21, large, 1);
    let space = m.cap(io).unwrap().obj;
    assert_eq!(m.err(S::Map, [io, frame, 1 << 48, 3, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Map, [io, frame, 0x10_0000, 5, 0, 0]), Error::BadArg, "a device executes nothing");
    assert_eq!(m.err(S::Map, [io, large, 0x10_1000, 3, 0, 0]), Error::BadArg, "large frame alignment");
    m.ok(S::Map, [io, frame, 0xFFFF_FFFF_F000, 3, 0, 0]);
    m.ok(S::Unmap, [frame, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.io_flushes.get(), 0, "nothing is cached of an address space no device uses");
    m.ok(S::Map, [io, frame, 0x10_0000, 3, 0, 0]);
    m.ok(S::Map, [io, large, 0x4000_0000, 1, 0, 0]);
    assert_eq!(m.k.translate(space, 0x10_0123), Some(m.cap(frame).unwrap().obj + 0x123));
    assert_eq!(m.k.translate(space, 0x4012_3456), Some(m.cap(large).unwrap().obj + 0x12_3456));
    assert_eq!(m.err(S::ThreadConfigure, [SLOT_THREAD, KEEP, io, KEEP, KEEP, 0]), Error::BadArg);
    assert_eq!(m.err(S::DeviceAttach, [SLOT_DEVICES, 0x18, SLOT_ASPACE, 0, 0, 0]), Error::WrongType);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 4, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    assert_eq!(m.err(S::DeviceAttach, [FREE + 4, 0x20, io, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::DeviceAttach, [SLOT_IRQS, 0x18, io, 0, 0, 0]), Error::WrongType);
    assert_eq!(m.err(S::DeviceAttach, [SLOT_DEVICES, 0x1_0018, io, 0, 0, 0]), Error::Unsupported, "a segment the IOMMU does not cover");
    m.ok(S::DeviceAttach, [FREE + 4, 0x18, io, 0, 0, 0]);
    m.ok(S::DeviceAttach, [SLOT_DEVICES, 0x20, io, 0, 0, 0]);
    assert_eq!(m.k.hal.attached.borrow().get(&0x18), Some(&(space + 4096)));
    assert_eq!(m.k.attached_to(space), 2);
    let flushes = m.k.hal.io_flushes.get();
    m.ok(S::Unmap, [frame, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.hal.io_flushes.get(), flushes + 1);
    assert_eq!(m.k.translate(space, 0x10_0000), None);
    m.retype(ut, T::AddressSpace, 14 | ASPACE_IO, FREE + 5, 1);
    m.ok(S::DeviceAttach, [SLOT_DEVICES, 0x20, FREE + 5, 0, 0, 0]);
    assert_eq!((m.k.attached_to(space), m.k.attached_to(m.cap(FREE + 5).unwrap().obj)), (1, 1));
    m.ok(S::DeviceAttach, [SLOT_DEVICES, 0x20, 0, 0, 0, 0]);
    assert_eq!(m.k.attached_to(m.cap(FREE + 5).unwrap().obj), 0);
    m.ok(S::DeviceAttach, [SLOT_DEVICES, 0x20, 0, 0, 0, 0]);
    m.ok(S::CapRevoke, [ut, 0, 0, 0, 0, 0]);
    assert!(m.k.hal.attached.borrow().is_empty());
    m.retype(ut, T::Frame, 12, frame, 1);
    assert_eq!(m.err(S::Inspect, [SLOT_DEVICES, frame, 0, 0, 0, 0]), Error::Unsupported);
    m.k.hal.io_top.set(0);
    assert_eq!(m.err(S::Retype, [ut, T::AddressSpace as u64, 16 | ASPACE_IO, SLOT_CAPSPACE, io, 1]), Error::Unsupported);
    m.ok(S::Inspect, [SLOT_DEVICES, frame, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), m.cap(frame).unwrap().obj);
    assert_eq!(m.err(S::Inspect, [SLOT_DEVICES, SLOT_ASPACE, 0, 0, 0, 0]), Error::WrongType);
}

#[test]
fn an_iommu_is_told_of_the_page_tables_freed_with_a_mapping() {
    use silica_abi::ASPACE_IO;
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16 | ASPACE_IO, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 1, 3);
    m.ok(S::DeviceAttach, [SLOT_DEVICES, 0x18, FREE, 0, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 1, 0x10_0000, 3, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 2, 0x10_5000, 3, 0, 0]);
    m.ok(S::Map, [FREE, FREE + 3, 0x80_0000_0000, 3, 0, 0]);
    let unmapped = |frame| {
        m.ok(S::Unmap, [frame, 0, 0, 0, 0, 0]);
        m.k.hal.io_forgot.get()
    };
    assert_eq!(unmapped(FREE + 1), (0x10_0000, 12, 0), "the table still maps the other page");
    assert_eq!(unmapped(FREE + 2), (0x10_5000, 12, 30), "and the table above it");
    assert_eq!(unmapped(FREE + 3), (0x80_0000_0000, 12, 39));
}

#[test]
fn a_large_frame_is_mapped_for_devices_page_by_page_where_the_iommu_has_no_large_pages() {
    use silica_abi::ASPACE_IO;
    let m = Machine::new(16);
    m.k.hal.io_large.set(false);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::AddressSpace, 16 | ASPACE_IO, FREE, 1);
    m.retype(ut, T::Frame, 21, FREE + 1, 1);
    let space = m.cap(FREE).unwrap().obj;
    m.ok(S::Map, [FREE, FREE + 1, 0x40_3000, 3, 0, 0]);
    assert_eq!(m.k.translate(space, 0x60_2FFF), Some(m.cap(FREE + 1).unwrap().obj + 0x1F_FFFF));
    m.ok(S::Unmap, [FREE + 1, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.translate(space, 0x40_3000), m.k.translate(space, 0x60_2FFF)), (None, None));
}

#[test]
fn a_message_interrupt_line_is_bound_for_one_device_and_returns_its_message() {
    use silica_abi::{IRQ_LEVEL, IRQ_MSI};
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, 0, SLOT_DEVICES, 0x18]), Error::BadArg, "a message line bound as a wire");
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI | IRQ_LEVEL, SLOT_DEVICES, 0x18]), Error::BadArg);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 5, FREE, IRQ_MSI, SLOT_DEVICES, 0x18]), Error::BadArg, "a wire bound as a message");
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, SLOT_IRQS, 0x18]), Error::WrongType, "no authority over the device");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    assert_eq!(m.err(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x20]), Error::BadArg);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, FREE, IRQ_MSI, FREE + 1, 0x18]);
    assert_eq!((m.arg(m.root, 0), m.arg(m.root, 1)), (0xFEE0_0000, 0x30 + 70));
    assert_eq!(m.k.hal.irq_log.borrow().last().unwrap(), "message 70 cpu0 from 0x18");
    m.irq(70);
    m.ok(S::Recv, [FREE, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1);
    m.ok(S::IrqBind, [SLOT_IRQS, 70, 0, 0, 0, 0]);
    m.irq(70);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock);
}

#[test]
fn a_watched_line_delivers_its_word_once_whichever_sees_it_first() {
    use silica_abi::IRQ_MSI;
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    m.retype(ut, T::Frame, 12, FREE + 2, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, SLOT_DEVICES, 15, 0x18 | 0x19 << 32, 0]);
    let (n, frame) = (FREE, FREE + 2);
    let word = m.cap(frame).unwrap().obj + 8;
    let set = |v: u32| m.k.phys.write_val(word, &v);
    let poll = || match m.sys(S::Recv, [n, 1, 0, 0, 0, 0]) {
        r if r.status == 0 => Some(m.arg(m.root, 0)),
        _ => None,
    };
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF_0000, 0]), Error::BadArg, "a line not bound");
    m.ok(S::IrqBind, [SLOT_IRQS, 70, n, IRQ_MSI, FREE + 1, 0x18]);
    m.ok(S::IrqBind, [SLOT_IRQS, 5, n, 0, 0, 0]);
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 5, frame, 8, 0xFFFF_0000, 0]), Error::BadArg, "a wire");
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 70, frame, 6, 0xFFFF_0000, 0]), Error::BadArg, "a word not aligned");
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 70, frame, 4096, 0xFFFF_0000, 0]), Error::BadArg, "a word past the frame");
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0, 0]), Error::BadArg, "no bits to watch");
    assert_eq!(m.err(S::IrqWatch, [SLOT_IRQS, 70, n, 8, 0xFFFF_0000, 0]), Error::WrongType, "not a frame");
    set(0x0001_0007);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF_0000, 0]);
    m.irq(70);
    set(0x0001_0000);
    m.irq(70);
    assert_eq!(poll(), None, "an interrupt with no news woke the driver");
    set(0x0002_0000);
    m.irq(70);
    m.irq(70);
    assert_eq!(poll(), Some(1));
    assert_eq!(poll(), None, "one news, two signals");
    set(0x0003_0000);
    assert!(m.sys(S::Recv, [n, 0, 0, 0, 0, 0]).blocked);
    m.idle();
    assert_eq!(m.status(m.root), 0, "the watch did not wake the waiter");
    assert_eq!((m.arg(m.root, 0), m.k.hal.watch_wakes.get()), (1, 1));
    m.irq(70);
    assert_eq!(poll(), None, "the interrupt after the watch woke the driver again");
    m.ok(S::IrqBind, [SLOT_IRQS, 70, n, IRQ_MSI, FREE + 1, 0x18]);
    m.irq(70);
    assert_eq!(poll(), Some(1));
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF_0000, 0]);
    m.irq(70);
    assert_eq!(poll(), None);
    m.ok(S::CapDelete, [frame, 0, 0, 0, 0, 0]);
    m.irq(70);
    assert_eq!(poll(), Some(1), "a watch outlived its frame");
    m.retype(ut, T::Frame, 12, frame + 1, 1);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame + 1, 8, 0xFFFF_0000, 0]);
    m.ok(S::IrqBind, [SLOT_IRQS, 71, n, IRQ_MSI, FREE + 1, 0x18]);
    assert_eq!(m.err(S::IrqQuiet, [SLOT_IRQS, 71, frame + 1, 16, 1, 0]), Error::BadArg, "a line not watched");
    assert_eq!(m.err(S::IrqQuiet, [SLOT_IRQS, 70, frame + 1, 18, 1, 0]), Error::BadArg, "a word not aligned");
    assert_eq!(m.err(S::IrqQuiet, [SLOT_IRQS, 70, frame + 1, 16, 0, 0]), Error::BadArg, "no bits");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, frame + 3, frame + 1, Rights::READ.0 as u64, 0, 0]);
    assert_eq!(m.err(S::IrqQuiet, [SLOT_IRQS, 70, frame + 3, 16, 1, 0]), Error::NoRights, "a frame it may not write");
    let word2 = m.cap(frame + 1).unwrap().obj + 16;
    m.k.phys.write_val(word2, &0x0005_0000u32);
    m.ok(S::IrqQuiet, [SLOT_IRQS, 70, frame + 1, 16, 1, 0]);
    let read = |p: u64| u32::from_le_bytes(m.mem(p, 4).try_into().unwrap());
    assert_eq!(read(word2), 0x0005_0000, "quiet with nobody watching, or the program's bits lost");
    m.k.hal.spy.set(m.k.phys.ptr(word2).cast::<u32>().cast_const());
    let ends = m.k.hal.watch_ends.get();
    let deadline = m.k.hal.now() + 1_000_000;
    assert!(m.sys(S::Recv, [n, deadline, 0, 0, 0, 0]).blocked);
    m.idle();
    assert_eq!(Error::result(m.status(m.root)), Err(Error::Timeout));
    assert_eq!((m.k.hal.spied.get(), read(word2), m.k.hal.watch_ends.get()), (0x0005_0001, 0x0005_0000, ends + 1));
    m.k.hal.spy.set(core::ptr::null());
    m.ok(S::CapDelete, [frame + 3, 0, 0, 0, 0, 0]);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, 0, 0, 0, 0]);
    assert_eq!(read(word2), 0x0005_0000);
    m.retype(ut, T::Frame, 12, frame, 1);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, frame, 8, 0xFFFF_0000, 0]);
    m.ok(S::IrqWatch, [SLOT_IRQS, 70, 0, 0, 0, 0]);
    m.irq(70);
    assert_eq!(poll(), Some(1));
}

fn listening(endpoint: u64, notification: u64) -> u64 {
    endpoint | notification << silica_abi::LISTEN_SHIFT
}

#[test]
fn a_receive_listens_on_a_notification_while_it_waits_for_messages() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let (ep, send, n) = (FREE, FREE + 1, FREE + 5);
    m.retype(ut, T::Notification, 0, n, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, n + 1, n, 15, 0b100, 0]);
    let notified = MsgInfo::NOTIFIED.0;
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    let r = m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]);
    assert!(!r.blocked && r.status == 0);
    assert_eq!((m.arg(t, 0), m.arg(t, 1)), (0b100, notified));
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.k.thread_view(t).state, RECEIVING);
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).state, m.status(t), m.arg(t, 0), m.arg(t, 1)), (RUNNABLE, 0, 0b100, notified));
    assert_eq!(m.err(S::Send, [send | NONBLOCK, MsgInfo::new(1, 1).0, 5, 0, 0, 0]), Error::WouldBlock);
    assert_eq!(m.k.check_queue(m.cap(ep).unwrap().obj, false), Ok(()));
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [send, MsgInfo(MsgInfo::new(9, 1).0 | notified).0, 5, 0, 0, 0]);
    assert_eq!((m.arg(t, 0), m.arg(t, 1), m.arg(t, 2)), (77, MsgInfo::new(9, 1).0, 5));
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    m.ok(S::Recv, [n, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b100);
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [send, MsgInfo::new(1, 1).0, 6, 0, 0, 0]);
    assert!(m.sys_as(t, S::Recv, [ep, 0, 0, 0, 0, 0]).blocked);
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    assert_eq!(m.k.thread_view(t).state, RECEIVING, "a plain receive is not ended by a signal");
    m.ok(S::Send, [send, MsgInfo::new(1, 1).0, 7, 0, 0, 0]);
    assert_eq!(m.arg(t, 2), 7);
    assert_eq!(m.k.check_queue(m.cap(n).unwrap().obj, true), Ok(()));
    assert_eq!(m.err(S::Recv, [listening(n, n), 1, 0, 0, 0, 0]), Error::BadArg);
    assert_eq!(m.err(S::Recv, [listening(ep, ep), 1, 0, 0, 0, 0]), Error::WrongType);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, n + 2, n, 2, 0, 0]);
    assert_eq!(m.err(S::Recv, [listening(ep, n + 2), 1, 0, 0, 0, 0]), Error::NoRights);
    assert_eq!(m.err(S::Recv, [listening(ep, n + 3), 1, 0, 0, 0, 0]), Error::BadCap);
}

#[test]
fn a_notification_has_one_listener_and_no_waiter_beside_it() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let (ep, n) = (FREE, FREE + 5);
    m.retype(ut, T::Notification, 0, n, 1);
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.err(S::Recv, [n, 0, 0, 0, 0, 0]), Error::InUse, "a wait beside a listener");
    assert_eq!(m.err(S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]), Error::InUse, "a second listener");
    m.retype(ut, T::Notification, 0, n + 1, 1);
    let t2 = m.spawn(ut, n + 2);
    assert!(m.sys_as(t2, S::Recv, [n + 1, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.err(S::Recv, [listening(ep, n + 1), 0, 0, 0, 0, 0]), Error::InUse);
}

#[test]
fn revoking_or_destroying_the_notification_ends_a_listening_receive() {
    let (m, t) = pair();
    let (ut, _) = m.big_untyped();
    let (ep, n) = (FREE, FREE + 5);
    m.retype(ut, T::Notification, 0, n, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, n + 1, n, 15, 0, 0]);
    assert!(m.sys_as(t, S::Recv, [listening(ep, n + 1), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::CapRevoke, [n, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).state, m.status(t)), (RUNNABLE, Error::Gone as u64));
    assert_eq!(m.k.check_queue(m.cap(ep).unwrap().obj, false), Ok(()));
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::CapMove, [SLOT_CAPSPACE, n + 2, n, 0, 0, 0]);
    assert_eq!(m.status(t), Error::Gone as u64);
    assert!(m.sys_as(t, S::Recv, [listening(ep, n + 2), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::CapDelete, [n + 2, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).state, m.status(t)), (RUNNABLE, Error::Gone as u64));
    m.retype(ut, T::Notification, 0, n, 1);
    assert!(m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::Send, [n, 0, 0, 0, 0, 0]);
    m.ok(S::Recv, [listening(ep, n), 1, 0, 0, 0, 0]);
    assert_eq!((m.arg(m.root, 0), m.arg(m.root, 1)), (1, MsgInfo::NOTIFIED.0));
    assert_eq!(m.k.check_queue(m.cap(n).unwrap().obj, true), Ok(()));
}

#[test]
fn a_server_loop_replies_receives_and_hears_interrupts_in_one_call() {
    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    let (ep, send, n) = (FREE, FREE + 1, FREE + 5);
    m.retype(ut, T::Notification, 0, n, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, n + 1, n, 15, 0b10, 0]);
    m.on(1);
    assert_eq!(m.raw(S::IrqBind as u64, [SLOT_IRQS, 5, n + 1, 0, 0, 0]).status, 0);
    assert!(m.raw(S::Recv as u64, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    let globals = m.k.global_entries();
    m.irq(5);
    assert_eq!((m.status(t), m.arg(t, 0), m.arg(t, 1)), (0, 0b10, MsgInfo::NOTIFIED.0));
    assert_eq!(m.k.global_entries(), globals, "an interrupt on the listener's processor takes no other lock");
    assert!(m.raw(S::Recv as u64, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.raw(S::Call as u64, [send, MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(1);
    assert_eq!((m.k.current(), m.arg(t, 2)), (t, 10));
    assert!(m.raw(S::ReplyRecv as u64, [listening(ep, n), MsgInfo::new(0, 1).0, 11, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!((m.status(m.root), m.arg(m.root, 2)), (0, 11));
    assert_eq!(m.k.thread_view(t).state, RECEIVING);
    let (globals, pairs) = (m.k.global_entries(), m.k.pair_entries());
    m.on(0);
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(t).state, m.arg(t, 0), m.arg(t, 1)), (RUNNABLE, 0b10, MsgInfo::NOTIFIED.0));
    assert_eq!((m.k.global_entries(), m.k.pair_entries()), (globals, pairs + 1), "a signal across processors takes two locks");
    m.on(1);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.irq(5);
    assert_eq!((m.k.thread_view(t).state, m.arg(t, 1)), (RUNNABLE, MsgInfo::NOTIFIED.0));
    m.on(1);
    m.settle(1);
    assert!(m.raw(S::Recv as u64, [listening(ep, n), 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    m.move_to(FREE + 2, 0);
    m.ok(S::Send, [n + 1, 0, 0, 0, 0, 0]);
    let r = m.sys_as(t, S::Recv, [listening(ep, n), 0, 0, 0, 0, 0]);
    assert!(!r.blocked);
    assert_eq!((m.arg(t, 0), m.arg(t, 1)), (0b10, MsgInfo::NOTIFIED.0));
    assert_eq!(m.k.check_runqueues(), Ok(()));
    assert_eq!(m.k.check_queue(m.cap(n).unwrap().obj, true), Ok(()));
}

#[test]
fn a_receive_can_signal_a_notification_first() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let (mine, theirs) = (FREE, FREE + 1);
    m.retype(ut, T::Notification, 0, mine, 2);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, theirs, 2, 0b100, 0]);
    let peer = m.spawn(ut, FREE + 3);
    assert!(m.sys_as(peer, S::Recv, [theirs, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.err(S::SignalRecv, [mine, 1, 0, FREE + 2, 0, 0]), Error::WouldBlock, "then the receive found nothing");
    assert_eq!((m.k.thread_view(peer).state, m.arg(peer, 0)), (RUNNABLE, 0b100), "the peer was woken first");
    assert!(m.sys(S::SignalRecv, [mine, 0, 0, FREE + 2, 0, 0]).blocked);
    m.sys_as(peer, S::Send, [mine, 0, 0, 0, 0, 0]);
    assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 0)), (RUNNABLE, 0, 1));
    m.ok(S::Recv, [theirs, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b100, "the second wait signalled the peer's notification too");
    m.ok(S::Send, [mine, 0, 0, 0, 0, 0]);
    m.ok(S::SignalRecv, [mine, 1, 0, FREE + 2, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1);
    m.ok(S::Recv, [theirs, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b100);
    m.ok(S::Send, [mine, 0, 0, 0, 0, 0]);
    assert_eq!(m.err(S::SignalRecv, [mine, 1, 0, FREE + 9, 0, 0]), Error::BadCap);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 9, theirs, 1, 0, 0]);
    assert_eq!(m.err(S::SignalRecv, [mine, 1, 0, FREE + 9, 0, 0]), Error::NoRights);
    m.ok(S::Recv, [mine, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 1, "the failed receives took nothing");
}

#[test]
fn hand_offs_through_notifications_agree_on_every_path() {
    let (m, _) = two_processors();
    let (ut, _) = m.big_untyped();
    let (mine, theirs) = (FREE + 10, FREE + 11);
    m.retype(ut, T::Notification, 0, mine, 2);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 12, theirs, 2, 0b100, 0]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 13, mine, 2, 0b10, 0]);
    let peer = m.spawn(ut, FREE + 14);
    let (n_mine, n_theirs) = (m.cap(mine).unwrap().obj, m.cap(theirs).unwrap().obj);
    let check = |m: &Machine| {
        assert_eq!(m.k.check_runqueues(), Ok(()));
        assert_eq!(m.k.check_queue(n_mine, true), Ok(()));
        assert_eq!(m.k.check_queue(n_theirs, true), Ok(()));
    };
    assert!(m.sys_as(peer, S::Recv, [theirs, 0, 0, 0, 0, 0]).blocked);
    for round in 0..4 {
        assert!(m.sys(S::SignalRecv, [mine, 0, 0, FREE + 12, 0, 0]).blocked, "round {round}");
        assert_eq!((m.k.thread_view(peer).state, m.status(peer), m.arg(peer, 0)), (RUNNABLE, 0, 0b100));
        check(&m);
        assert!(m.sys_as(peer, S::SignalRecv, [theirs, 0, 0, FREE + 13, 0, 0]).blocked);
        assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 0)), (RUNNABLE, 0, 0b10));
        check(&m);
    }
    m.ok(S::Send, [FREE + 13, 0, 0, 0, 0, 0]);
    m.ok(S::SignalRecv, [mine, 0, 0, FREE + 12, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b10);
    assert_eq!((m.k.thread_view(peer).state, m.arg(peer, 0)), (RUNNABLE, 0b100));
    let past = m.k.hal.now.get().max(2);
    m.k.hal.now.set(past + 10);
    assert!(m.sys_as(peer, S::Recv, [theirs, 0, 0, 0, 0, 0]).blocked);
    assert_eq!(m.err(S::SignalRecv, [mine, past, 0, FREE + 12, 0, 0]), Error::Timeout);
    assert_eq!((m.k.thread_view(peer).state, m.arg(peer, 0)), (RUNNABLE, 0b100));
    check(&m);
    m.move_to(FREE + 14, 1);
    m.on(1);
    assert!(m.sys_as(peer, S::Recv, [theirs, 0, 0, 0, 0, 0]).blocked);
    m.on(0);
    assert!(m.sys_as(m.root, S::SignalRecv, [mine, 0, 0, FREE + 12, 0, 0]).blocked);
    assert_eq!((m.k.thread_view(peer).state, m.arg(peer, 0)), (RUNNABLE, 0b100));
    check(&m);
    m.on(1);
    assert!(m.sys_as(peer, S::SignalRecv, [theirs, 0, 0, FREE + 13, 0, 0]).blocked);
    m.on(0);
    m.settle(0);
    assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 0)), (RUNNABLE, 0, 0b10));
    check(&m);
}

#[test]
fn a_server_loop_and_its_client_hand_off_through_notifications() {
    let (m, _) = two_processors();
    let (ut, _) = m.big_untyped();
    let (ep, mine, theirs) = (FREE + 20, FREE + 21, FREE + 22);
    m.retype(ut, T::Endpoint, 0, ep, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 23, ep, 15, 9, 0]);
    m.retype(ut, T::Notification, 0, mine, 2);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 24, theirs, 2, 0b100, 0]);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 25, mine, 2, 0b10, 0]);
    let server = m.spawn(ut, FREE + 26);
    let (n_mine, n_theirs, e) = (m.cap(mine).unwrap().obj, m.cap(theirs).unwrap().obj, m.cap(ep).unwrap().obj);
    let check = |m: &Machine| {
        assert_eq!(m.k.check_runqueues(), Ok(()));
        assert_eq!(m.k.check_queue(n_mine, true), Ok(()));
        assert_eq!(m.k.check_queue(n_theirs, true), Ok(()));
        assert_eq!(m.k.check_queue(e, false), Ok(()));
    };
    let serve = listening(ep, theirs);
    assert!(m.sys_as(server, S::Recv, [serve, 0, 0, 0, 0, 0]).blocked);
    for round in 0..4 {
        assert!(m.sys_as(m.root, S::SignalRecv, [mine, 0, 0, FREE + 24, 0, 0]).blocked, "round {round}");
        let v = m.k.thread_view(server);
        assert_eq!((v.state, m.status(server), m.arg(server, 0), m.arg(server, 1)), (RUNNABLE, 0, 0b100, MsgInfo::NOTIFIED.0));
        check(&m);
        assert!(m.sys_as(server, S::SignalRecv, [serve, 0, 0, FREE + 25, 0, 0]).blocked);
        assert_eq!((m.k.thread_view(m.root).state, m.status(m.root), m.arg(m.root, 0)), (RUNNABLE, 0, 0b10));
        assert_eq!((m.k.thread_view(server).state, m.k.thread_view(server).blocked_on), (RECEIVING, e));
        check(&m);
    }
    m.sys_as(m.root, S::SignalRecv, [mine, 0, 0, FREE + 24, 0, 0]);
    m.sys_as(server, S::Send, [FREE + 24, 0, 0, 0, 0, 0]);
    let r = m.sys_as(server, S::SignalRecv, [serve, 0, 0, FREE + 25, 0, 0]);
    assert!(!r.blocked);
    assert_eq!((m.status(server), m.arg(server, 0), m.arg(server, 1)), (0, 0b100, MsgInfo::NOTIFIED.0));
    check(&m);
    assert!(!m.sys_as(server, S::SignalRecv, [serve, 1, 0, FREE + 25, 0, 0]).blocked);
    assert_eq!(Error::result(m.status(server)), Err(Error::WouldBlock));
    m.ok(S::Recv, [mine, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b10, "the poll signalled the client");
    let r = m.sys_as(server, S::SignalRecv, [serve, 0, 0, FREE + 24, 0, 0]);
    assert!(!r.blocked);
    assert_eq!((m.status(server), m.arg(server, 0), m.arg(server, 1)), (0, 0b100, MsgInfo::NOTIFIED.0));
    check(&m);
    let past = m.k.hal.now.get().max(2);
    m.k.hal.now.set(past + 10);
    assert!(!m.sys_as(server, S::SignalRecv, [serve, past, 0, FREE + 25, 0, 0]).blocked);
    assert_eq!(Error::result(m.status(server)), Err(Error::Timeout));
    m.ok(S::Recv, [mine, 1, 0, 0, 0, 0]);
    assert_eq!(m.arg(m.root, 0), 0b10, "the timed-out receive signalled the client");
    check(&m);
    assert!(m.sys_as(server, S::SignalRecv, [serve, 0, 0, FREE + 25, 0, 0]).blocked);
    m.ok(S::Recv, [mine, 1, 0, 0, 0, 0]);
    assert!(!m.sys_as(m.root, S::Send, [FREE + 23, MsgInfo::new(5, 1).0, 77, 0, 0, 0]).blocked);
    let info = MsgInfo(m.arg(server, 1));
    assert_eq!((m.k.thread_view(server).state, m.arg(server, 0), info.label(), m.arg(server, 2)), (RUNNABLE, 9, 5, 77));
    check(&m);
}

fn watch_of(m: &Machine, i: u64) -> (u64, u64) {
    let v = m.k.view(m.k.slot_addr(&m.cs, i).unwrap()).expect("a capability");
    let index = |p: u64| if p == 0 { 0 } else { (p - m.cs.obj) >> silica_abi::SLOT_BITS };
    (index(v.watched_by), index(v.notice_of))
}

#[test]
fn a_notice_is_signalled_once_whenever_its_capability_goes_and_never_otherwise() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    let (n, ep, mine, notice) = (FREE, FREE + 1, FREE + 2, FREE + 3);
    m.retype(ut, T::Notification, 0, n, 1);
    m.retype(ut, T::Endpoint, 0, ep, 1);
    let pending = || match m.sys(S::Recv, [n, 1, 0, 0, 0, 0]) {
        r if r.status == 0 => m.arg(m.root, 0),
        _ => 0,
    };

    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    m.ok(S::CapNotice, [mine, n, notice, 0b100, 0, 0]);
    assert_eq!((watch_of(&m, mine), watch_of(&m, notice)), ((notice, 0), (0, mine)));
    assert_eq!(m.cap(notice).map(|c| (c.ty, c.badge)), Some((T::Notification, 0b100)), "the notice is the notification, badged");
    m.ok(S::CapRevoke, [ep, 0, 0, 0, 0, 0]);
    assert!(m.cap(mine).is_none() && m.cap(notice).is_none());
    assert_eq!(pending(), 0b100);
    assert_eq!(pending(), 0, "signalled once");

    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    m.ok(S::CapNotice, [mine, n, notice, 0b1, 0, 0]);
    m.ok(S::CapDelete, [mine, 0, 0, 0, 0, 0]);
    assert!(m.cap(notice).is_none());
    assert_eq!(pending(), 0b1);

    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    m.ok(S::CapNotice, [mine, n, notice, 0b1000, 0, 0]);
    m.ok(S::CapDelete, [notice, 0, 0, 0, 0, 0]);
    assert_eq!(watch_of(&m, mine), (0, 0));
    m.ok(S::CapDelete, [mine, 0, 0, 0, 0, 0]);
    assert_eq!(pending(), 0, "a watch ended by deleting its notice signals nothing");

    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    m.ok(S::CapNotice, [mine, n, notice, 0b1_0000, 0, 0]);
    m.ok(S::CapMove, [SLOT_CAPSPACE, FREE + 5, notice, 0, 0, 0]);
    m.ok(S::CapMove, [SLOT_CAPSPACE, FREE + 6, mine, 0, 0, 0]);
    assert_eq!((watch_of(&m, FREE + 6), watch_of(&m, FREE + 5)), ((FREE + 5, 0), (0, FREE + 6)));
    m.ok(S::CapDelete, [FREE + 6, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE + 5).is_none());
    assert_eq!(pending(), 0b1_0000);

    m.retype(ut, T::Notification, 0, FREE + 7, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    m.ok(S::CapNotice, [mine, FREE + 7, notice, 0b1, 0, 0]);
    m.ok(S::CapDelete, [FREE + 7, 0, 0, 0, 0, 0]);
    assert!(m.cap(notice).is_none());
    assert_eq!(watch_of(&m, mine), (0, 0));
    m.ok(S::CapDelete, [mine, 0, 0, 0, 0, 0]);

    m.ok(S::CapCopy, [SLOT_CAPSPACE, mine, ep, 15, 0, 0]);
    let frame = FREE + 8;
    m.retype(ut, T::Frame, 12, frame, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 13, frame, 3, 0, 0]);
    m.ok(S::Map, [SLOT_ASPACE, FREE + 13, 0x2200_0000, 3, 0, 0]);
    m.ok(S::CapNotice, [FREE + 13, n, notice, 0b10_0000, 0, 0]);
    m.ok(S::CapMove, [SLOT_CAPSPACE, FREE + 14, FREE + 13, 0, 0, 0]);
    m.ok(S::CapRevoke, [frame, 0, 0, 0, 0, 0]);
    assert!(m.cap(FREE + 14).is_none() && m.cap(notice).is_none());
    assert_eq!(pending(), 0b10_0000, "mapped and moved Frame triggers CapNotice on revoke");
    assert_eq!(m.err(S::CapNotice, [mine, ep, notice, 1, 0, 0]), Error::WrongType, "not a notification");
    assert_eq!(m.err(S::CapNotice, [mine, n, notice, 0, 0, 0]), Error::BadArg, "no bits");
    assert_eq!(m.err(S::CapNotice, [mine, n, mine, 1, 0, 0]), Error::BadArg, "the notice in the watched slot");
    assert_eq!(m.err(S::CapNotice, [FREE + 9, n, notice, 1, 0, 0]), Error::BadCap, "an empty slot");
    assert_eq!(m.err(S::CapNotice, [mine, n, ep, 1, 0, 0]), Error::SlotFull, "a full notice slot");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 10, n, 15, 0b1, 0]);
    assert_eq!(m.err(S::CapNotice, [mine, FREE + 10, notice, 1, 0, 0]), Error::BadArg, "a badged notification");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 11, n, 1, 0, 0]);
    assert_eq!(m.err(S::CapNotice, [mine, FREE + 11, notice, 1, 0, 0]), Error::NoRights, "a notification it may not signal");
    m.ok(S::CapNotice, [mine, n, notice, 1, 0, 0]);
    assert_eq!(m.err(S::CapNotice, [mine, n, FREE + 12, 1, 0, 0]), Error::InUse, "watched already");
    assert_eq!(m.err(S::CapNotice, [notice, n, FREE + 12, 1, 0, 0]), Error::InUse, "a notice is not watched");
    assert_eq!(m.err(S::CapCopy, [SLOT_CAPSPACE, FREE + 12, notice, 15, 0, 0]), Error::InUse, "a notice is not copied");
    assert_eq!(pending(), 0, "nothing signalled by any refusal");
}

#[test]
fn a_call_with_a_time_limit_ends_at_it() {
    use silica_abi::CALL_TIMEOUT_SHIFT;
    let within = |slot: u64, us: u64| slot | us << CALL_TIMEOUT_SHIFT;
    let check = |m: &Machine| {
        assert_eq!(m.k.check_runqueues(), Ok(()));
        assert_eq!(m.k.check_timers(), Ok(()));
        assert_eq!(m.k.check_queue(m.cap(FREE).unwrap().obj, false), Ok(()));
    };
    let (m, t) = two_processors();
    m.on(0);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(1);
    let called = m.k.hal.now.get();
    assert!(m.raw(S::Call as u64, [within(FREE + 1, 1000), MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(0);
    assert_eq!((m.k.current(), m.arg(m.root, 2)), (m.root, 10), "the call was delivered");
    m.k.hal.now.set(m.k.hal.now.get().max(called + 1_000_000));
    m.on(1);
    m.tick();
    m.settle(1);
    assert_eq!(m.k.current(), t);
    assert_eq!(Error::result(m.status(t)), Err(Error::Timeout));
    assert!(m.k.hal.now.get() >= called + 1_000_000, "it ended before its limit");
    check(&m);
    m.on(0);
    let r = m.raw(S::ReplyRecv as u64, [0, MsgInfo::new(0, 1).0, 11, 0, 0, 0]);
    assert_eq!((Error::result(r.status), r.blocked), (Err(Error::NoCaller), false));
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked, "the server takes its next call");
    check(&m);

    let (m, t) = two_processors();
    m.on(1);
    assert!(m.raw(S::Call as u64, [within(FREE + 1, 50), MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.k.hal.now.set(m.k.hal.now.get() + 51_000);
    m.tick();
    m.settle(1);
    assert_eq!(Error::result(m.status(t)), Err(Error::Timeout));
    check(&m);
    m.on(0);
    assert_eq!(m.err(S::Recv, [FREE, 1, 0, 0, 0, 0]), Error::WouldBlock, "the call that timed out is still queued");

    let (m, t) = two_processors();
    m.on(0);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(1);
    assert!(m.raw(S::Call as u64, [within(FREE + 1, 1000), MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(0);
    m.move_to(FREE + 2, 0);
    check(&m);
    m.k.hal.now.set(m.k.hal.now.get() + 1_001_000);
    m.on(0);
    m.tick();
    assert_eq!(m.k.thread_view(t).state, RUNNABLE);
    assert_eq!(Error::result(m.status(t)), Err(Error::Timeout));
    check(&m);

    let (m, t) = two_processors();
    let (ut, _) = m.big_untyped();
    m.spawn(ut, FREE + 3);
    m.move_to(FREE + 3, 1);
    m.on(0);
    assert!(m.raw(S::Recv as u64, [FREE, 0, 0, 0, 0, 0]).blocked);
    m.on(1);
    assert!(m.raw(S::Call as u64, [within(FREE + 1, 1000), MsgInfo::new(3, 1).0, 10, 0, 0, 0]).blocked);
    m.settle(0);
    assert!(m.raw(S::ReplyRecv as u64, [FREE, MsgInfo::new(0, 1).0, 11, 0, 0, 0]).blocked);
    m.settle(1);
    assert_eq!((m.status(t), m.arg(t, 2)), (0, 11));
    check(&m);
    m.k.hal.now.set(m.k.hal.now.get() + 2_000_000);
    m.tick();
    assert_eq!((m.status(t), m.arg(t, 2)), (0, 11));
    let r = m.sys_as(t, S::Call, [(FREE + 1) | NONBLOCK, MsgInfo::new(3, 0).0, 0, 0, 0, 0]);
    assert_eq!((Error::result(r.status), r.blocked), (Err(Error::BadArg), false));
}

#[test]
fn inspect_says_whether_derived_capabilities_exist() {
    use silica_abi::INSPECT_DERIVED;
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Notification, 0, FREE, 1);
    let derived = |m: &Machine, i: u64| {
        m.ok(S::Inspect, [SLOT_CAPSPACE, i, 0, 0, 0, 0]);
        m.arg(m.root, 5) & INSPECT_DERIVED != 0
    };
    assert!(!derived(&m, FREE), "a capability nothing was derived from");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 5, 0]);
    assert!(derived(&m, FREE));
    assert!(!derived(&m, FREE + 1), "the child has nothing derived from it");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 2, FREE + 1, 15, 0, 1]);
    m.ok(S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]);
    assert!(derived(&m, FREE), "the child's duplicate is still derived from it");
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 3, FREE, 15, 0, 1]);
    m.ok(S::CapDelete, [FREE + 2, 0, 0, 0, 0, 0]);
    assert!(!derived(&m, FREE), "every derived capability is gone");
    assert!(!derived(&m, FREE + 3));
}

#[test]
fn a_thread_made_by_a_program_reports_its_faults_where_the_program_does() {
    let m = Machine::new(16);
    let (ut, _) = m.big_untyped();
    m.retype(ut, T::Endpoint, 0, FREE, 1);
    m.ok(S::CapCopy, [SLOT_CAPSPACE, FREE + 1, FREE, 15, 5, 0]);
    let t = m.spawn(ut, FREE + 2);
    m.ok(S::ThreadConfigure, [FREE + 2, KEEP, KEEP, FREE + 1, KEEP, 0]);
    m.ok(S::CapDelete, [FREE + 1, 0, 0, 0, 0, 0]);
    m.retype(ut, T::Thread, 0, FREE + 3, 1);
    let r = m.sys_as(t, S::ThreadConfigure, [FREE + 3, SAME, SAME, SAME, KEEP, 0]);
    assert_eq!(r.status, 0);
    assert_eq!(m.sys_as(t, S::ThreadConfigure, [FREE + 2, KEEP, KEEP, SAME, KEEP, 0]).status, 0);
    let u = m.cap(FREE + 3).unwrap().obj;
    let (ut_view, tv) = (m.k.thread_view(u), m.k.thread_view(t));
    for i in 0..3 {
        assert_eq!(m.k.view(ut_view.slots[i]).map(|v| v.cap), m.k.view(tv.slots[i]).map(|v| v.cap), "field {i}");
    }
    m.ok(S::ThreadControl, [FREE + 2, 0, 0, 0, 0, 0]);
    m.ok(S::ThreadControl, [FREE + 3, 2, silica_abi::root::SLOT_CONTEXT, 0, 0, 0]);
    m.ok(S::ThreadStart, [FREE + 3, 0x40_0000, 0, 0, 1, 0]);
    while m.k.current() != u {
        m.sys(S::Yield, [0; 6]);
    }
    m.k.fault(Fault::Page, 0xdead_b000, 6);
    m.k.schedule();
    let r = m.sys(S::Recv, [FREE, 0, 0, 0, 0, 0]);
    assert!(!r.blocked);
    let info = MsgInfo(m.arg(m.root, 1));
    assert_eq!((m.arg(m.root, 0), info.label()), (5, FAULT_LABEL + Fault::Page as u64), "the program's badge");
    m.ok(S::ThreadConfigure, [FREE + 3, KEEP, KEEP, SAME, KEEP, 0]);
    assert_eq!(m.k.view(m.k.thread_view(u).slots[2]).map(|v| v.cap), None);
}
