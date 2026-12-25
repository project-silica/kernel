use super::*;
use silica_abi::root::*;
use silica_abi::{Fault, KEEP, NONBLOCK, ObjectType as T, Syscall as S};

const WINDOW: u64 = 2000;
const NWIN: u64 = 16;
const THREADS: u64 = 1990;
const SYSCALL_SPACE: u64 = 32;
const _: () = assert!(S::COUNT <= SYSCALL_SPACE, "more syscalls than the fuzzer's SYSCALL_SPACE: double it and carry the corpus across");
const VADDRS: [u64; 6] = [0x10000, 0x11000, 0x20_0000, 0x4000_0000, 0x7FFF_FFE0_0000, 0xFFFF_8000_0000_0000];

struct Src<'a>(&'a [u8]);
impl Src<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn arg(&mut self, ut: u64) -> Option<u64> {
        let b = self.byte()?;
        Some(match b >> 4 {
            0..=6 => WINDOW + (b & 15) as u64,
            7 => [SLOT_CAPSPACE, SLOT_ASPACE, SLOT_PORTS, SLOT_IPCBUF, SLOT_DEVICES, SLOT_IRQS, SLOT_DEVICES, SLOT_ASPACE][b as usize & 7],
            8 => ut,
            9 => THREADS + (b & 3) as u64,
            10 => (b & 15) as u64,
            11 => [12, 13, 16, 21, 6, 3, 2, 1][b as usize & 7],
            12 => VADDRS[b as usize % VADDRS.len()],
            13 => [KEEP, 0, 1, 3, 5, 7, 15, 0x105, 0x401, 0x800, 0x9f4, 0x10e, 0x110, 64, 65][b as usize % 15],
            14 if b & 8 == 0 => (WINDOW + (b & 7) as u64) | NONBLOCK,
            14 => (WINDOW + (b & 7) as u64) | (WINDOW + 8 + (b & 7) as u64) << silica_abi::LISTEN_SHIFT,
            _ => {
                let mut v = 0u64;
                for _ in 0..(b & 7) + 1 {
                    v = v << 8 | self.byte()? as u64;
                }
                v
            }
        })
    }
}

fn check_devices(m: &Machine) {
    let attached = m.k.hal.attached.borrow();
    if attached.is_empty() {
        return;
    }
    for i in 1..4096 {
        if let Some(c) = m.cap(i).filter(|c| c.ty == T::AddressSpace && c.flags & kernel_core::cap::FLAG_IO != 0) {
            let n = attached.values().filter(|r| **r == c.obj + 4096).count() as u64;
            assert_eq!(m.k.attached_to(c.obj), n, "the device count of the address space at {:#x}", c.obj);
        }
    }
}

pub fn run(data: &[u8]) {
    let m = Machine::with_cpus(8, 2);
    let (ut, d) = m.big_untyped();
    let mut threads = vec![m.root];
    for i in 0..3 {
        threads.push(m.spawn(ut, THREADS + i));
    }
    for i in 0..3 {
        m.retype(ut, T::Frame, silica_abi::IPC_BUFFER_BITS as u64, THREADS + 4 + i, 1);
        m.ok(S::ThreadConfigure, [THREADS + i, KEEP, KEEP, KEEP, THREADS + 4 + i, 0]);
    }
    m.move_to(THREADS + 2, 1);
    m.ok(S::ThreadControl, [THREADS + 2, 1, 0, 0, 0, 0]);
    let ut_addr = m.k.slot_addr(&m.cs, ut).unwrap();
    let mut src = Src(data);
    let mut steps = 0;
    while steps < 4096 {
        steps += 1;
        if !cfg!(miri) || steps % 8 == 1 {
            if let Err(what) = m.k.check_runqueues() {
                panic!("run queues: {what}");
            }
            if let Err(what) = m.k.check_timers() {
                panic!("before step {steps}: {what}");
            }
        }
        let Some(sel) = src.byte() else { break };
        m.on((sel & 1) as usize);
        if !m.k.can_run() {
            m.on(1 - (sel & 1) as usize);
            if !m.k.can_run() {
                break;
            }
        }
        m.settle(m.k.hal.cpu.get());
        let t = m.k.current();
        if t == 0 {
            continue;
        }
        let Some(op) = src.byte() else { break };
        match op {
            240..=243 => {
                m.fault([Fault::Page, Fault::Instruction, Fault::Exception][op as usize % 3], 0xdead_0000, op as u64);
                continue;
            }
            244..=247 => {
                m.k.hal.now.set(m.k.hal.now.get().saturating_add(3_000_000 * (op as u64 - 243)));
                m.tick();
                continue;
            }
            248..=251 => {
                m.k.hal.pending.set(op as u32 - 247);
                continue;
            }
            252..=255 => {
                let (Some(b), Some(v)) = (src.byte(), src.arg(ut)) else { break };
                let base = if b & 4 == 0 { silica_abi::IPC_CAPS } else { silica_abi::IPC_RECV };
                let t = threads[op as usize & 3];
                let alive = (0..4)
                    .any(|i| m.cap(if i == 0 { SLOT_THREAD } else { THREADS + i - 1 }).is_some_and(|c| c.ty == T::Thread && c.obj == t));
                if alive && let Some(f) = m.k.view(m.k.thread_view(t).slots[3]).filter(|f| f.cap.ty == T::Frame) {
                    m.k.phys.write_val(f.cap.obj + (base + (b as usize >> 3 & 3) * 8) as u64, &(v | (b as u64 >> 6) << 60));
                }
                continue;
            }
            _ => {}
        }
        let mut n = op as u64 % SYSCALL_SPACE;
        let mut a = [0u64; 6];
        for x in &mut a {
            let Some(v) = src.arg(ut) else { break };
            *x = v;
        }
        if n == S::ThreadControl as u64 && a[1] == 2 {
            a[2] = if a[2] & 1 == 0 { SLOT_CONTEXT } else { 1901 };
        } else if n == S::ThreadControl as u64 && a[1] == 3 {
            a[1] = 2;
        } else if n == S::SchedConfigure as u64 && a[1] == 2 {
            a[1] = 0;
        }
        if t == m.root {
            match S::from_u64(n) {
                Some(S::Call) => n = S::Send as u64,
                Some(S::Recv | S::SignalRecv) => a[1] = 1,
                Some(S::ReplyRecv) => a[0] = 0,
                Some(S::ThreadStart | S::ThreadControl) if a[0] == SLOT_THREAD => continue,
                _ => {}
            }
            if n == S::Send as u64 {
                a[0] |= NONBLOCK;
            }
        }
        m.raw(n, a);
        if !cfg!(miri) || steps % 8 == 0 {
            if !cfg!(miri) {
                check_devices(&m);
            }
            if let Err(what) = m.k.check_runqueues() {
                panic!("run queues: {what}");
            }
            if let Err(what) = m.k.check_timers() {
                panic!("after step {steps} (syscall {n} {a:x?}): {what}");
            }
        }
    }
    check_devices(&m);
    if let Err(what) = m.k.check_runqueues() {
        panic!("run queues: {what}");
    }
    if let Err(what) = m.k.check_timers() {
        panic!("after loop: {what}");
    }

    let home = m.k.thread_view(m.root).cpu;
    m.settle(1 - home);
    m.settle(home);
    let rv = m.k.thread_view(m.root);
    let root_ok = m.cap(SLOT_THREAD).is_some_and(|c| c.obj == m.root)
        && m.k.view(rv.slots[0]).is_some_and(|v| v.cap.obj == m.cs.obj && v.cap.bits == 12)
        && m.k.view(ut_addr).is_some_and(|v| v.cap.ty == T::Untyped && v.cap.obj == d.base)
        && m.cap(SLOT_BOOT_UNTYPED).is_some()
        && m.cap(SLOT_CAPSPACE).is_some_and(|c| c.obj == m.cs.obj && c.rights.0 & 2 != 0)
        && rv.state == 1
        && (rv.sched < d.base || rv.sched >= d.base + (1u64 << d.bits));
    if !root_ok {
        return;
    }
    for i in 1..4096 {
        let s = m.k.slot_addr(&m.cs, i).unwrap();
        let Some(v) = m.k.view(s) else { continue };
        if matches!(v.cap.ty, T::Endpoint | T::Notification)
            && let Err(what) = m.k.check_queue(v.cap.obj, v.cap.ty == T::Notification)
        {
            panic!("slot {i}, {:?}: {what}", v.cap);
        }
        if v.next != 0 {
            let n = m.k.view(v.next).expect("next link points at an empty slot");
            assert_eq!(n.prev, s, "slot {i}: next.prev");
            assert!(n.depth <= v.depth + 1, "slot {i}: a child more than one level deeper");
        }
        if v.prev != 0 {
            assert_eq!(m.k.view(v.prev).expect("prev link points at an empty slot").next, s, "slot {i}: prev.next");
        } else {
            assert_eq!(v.depth, 0, "slot {i}: a derived capability with no predecessor");
        }
        if v.watched_by != 0 {
            let n = m.k.view(v.watched_by).expect("a watched capability's notice slot is empty");
            assert_eq!((n.notice_of, n.cap.ty), (s, T::Notification), "slot {i}: its notice");
            assert!(v.notice_of == 0, "slot {i}: watched and a notice");
        }
        if v.notice_of != 0 {
            assert_eq!(m.k.view(v.notice_of).expect("a notice watches an empty slot").watched_by, s, "slot {i}: what its notice watches");
        }
    }
    let r = m.finish(S::CapRevoke, [ut, 0, 0, 0, 0, 0]);
    assert_eq!(r.status, 0, "the root task cannot revoke its Untyped");
    let (lo, hi) = (d.base, d.base + (1u64 << d.bits));
    for i in 1..4096 {
        if i == ut {
            continue;
        }
        if let Some(c) = m.cap(i) {
            assert!(c.ty == T::Hw || c.obj < lo || c.obj >= hi, "slot {i} still holds {c:?} after its Untyped was revoked");
        }
    }
    for s in rv.slots {
        if let Some(v) = m.k.view(s) {
            assert!(v.cap.obj < lo || v.cap.obj >= hi, "the root thread still uses {:?} from the revoked Untyped", v.cap);
        }
    }
    for (id, root) in m.k.hal.attached.borrow().iter() {
        assert!(*root < lo || *root >= hi, "device {id:#x} still reaches memory through tables in the revoked Untyped");
    }
    let v = m.k.view(ut_addr).unwrap();
    assert_eq!((v.watermark.0, v.next == 0 || m.k.view(v.next).unwrap().depth == 0), (0, true), "the revoked Untyped is not empty");
    let free = (1..4096).find(|&i| m.cap(i).is_none()).expect("a free slot");
    let r = m.finish(S::Retype, [ut, T::Frame as u64, d.bits as u64, SLOT_CAPSPACE, free, 1]);
    assert_eq!(r.status, 0, "the revoked Untyped cannot be used again");
    assert!(m.k.can_run());
    m.on(1 - home);
    assert_eq!(m.k.current(), 0, "a thread from the revoked Untyped still runs on the other processor");
}
