use std::vec::Vec;

struct Fenced(*mut u8);
const LEN: usize = 8192;
#[cfg(all(target_os = "linux", not(miri)))]
impl Fenced {
    fn new() -> Fenced {
        const PAGE: usize = 4096;
        unsafe extern "C" {
            fn mmap(at: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
            fn mprotect(at: *mut u8, len: usize, prot: i32) -> i32;
        }
        unsafe {
            let p = mmap(core::ptr::null_mut(), LEN + 2 * PAGE, 3, 0x22, -1, 0);
            assert_ne!(p as isize, -1);
            assert_eq!((mprotect(p, PAGE, 0), mprotect(p.add(PAGE + LEN), PAGE, 0)), (0, 0));
            Fenced(p.add(PAGE))
        }
    }
}
#[cfg(not(all(target_os = "linux", not(miri))))]
impl Fenced {
    fn new() -> Fenced {
        Fenced(Vec::leak(std::vec![0u8; LEN]).as_mut_ptr())
    }
}
impl Fenced {
    #[allow(clippy::mut_from_ref, reason = "a test holds one at a time")]
    fn all(&self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.0, LEN) }
    }
    fn at(&self, end: bool, off: usize, n: usize) -> usize {
        if end { LEN - off - n } else { off }
    }
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let next = |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..n).map(next).collect()
}

const LENGTHS: usize = if cfg!(miri) { 140 } else { 600 };
const STEP: usize = if cfg!(miri) { 13 } else { 1 };

#[test]
fn copies() {
    let (from, to, bytes) = (Fenced::new(), Fenced::new(), noise(LEN));
    from.all().copy_from_slice(&bytes);
    for n in 0..LENGTHS {
        for s in (0..33).step_by(5) {
            for d in (0..33).step_by(STEP) {
                for end in [false, true] {
                    let (s, d) = (from.at(end, s, n), to.at(end, d, n));
                    let around = d.saturating_sub(64)..(d + n + 64).min(LEN);
                    to.all()[around.clone()].fill(0xA5);
                    unsafe { copy(to.0.add(d), from.0.add(s), n) };
                    for i in around {
                        let want = if (d..d + n).contains(&i) { bytes[s + i - d] } else { 0xA5 };
                        assert_eq!(to.all()[i], want, "{n} bytes from {s} to {d}: byte {i}");
                    }
                }
            }
        }
    }
}

#[test]
fn copies_onto_itself_both_ways() {
    let (m, bytes) = (Fenced::new(), noise(1000));
    for n in 0..LENGTHS {
        for s in [100, 101, 131] {
            for d in (20..=s + 80).step_by(STEP) {
                m.all()[..1000].copy_from_slice(&bytes);
                let mut want = bytes.clone();
                want.copy_within(s..s + n, d);
                unsafe { copy(m.0.add(d), m.0.add(s), n) };
                assert!(m.all()[..1000] == want, "{n} bytes from {s} to {d}");
            }
        }
    }
}

#[test]
fn fills() {
    let m = Fenced::new();
    for n in 0..LENGTHS {
        for off in (0..65).step_by(STEP) {
            for end in [false, true] {
                let at = m.at(end, off, n);
                let around = at.saturating_sub(64)..(at + n + 64).min(LEN);
                m.all()[around.clone()].fill(0xA5);
                unsafe { fill(m.0.add(at), n as u8, n) };
                for i in around {
                    let want = if (at..at + n).contains(&i) { n as u8 } else { 0xA5 };
                    assert_eq!(m.all()[i], want, "{n} bytes at {at}: byte {i}");
                }
            }
        }
    }
}

#[test]
fn compares() {
    let (x, y, bytes) = (Fenced::new(), Fenced::new(), noise(LEN));
    for n in 0..if cfg!(miri) { 140 } else { 300 } {
        for off in (0..33).step_by(if cfg!(miri) { 13 } else { 3 }) {
            for end in [false, true] {
                let (a, b) = (x.at(end, 0, n), y.at(end, off, n));
                x.all()[a..a + n].copy_from_slice(&bytes[..n]);
                y.all()[b..b + n].copy_from_slice(&bytes[..n]);
                let ask = || unsafe { (compare(x.0.add(a), y.0.add(b), n).signum(), equal(x.0.add(a), y.0.add(b), n)) };
                assert_eq!(ask(), (0, true), "{n} bytes at {a} and {b}");
                for i in (0..n).step_by(STEP) {
                    for d in [1, 0x80, 0xFF] {
                        let was = bytes[i];
                        y.all()[b + i] = was ^ d;
                        y.all()[b + i + 1..b + n].fill(if was ^ d > was { 0 } else { 0xFF });
                        assert_eq!(ask(), (was.cmp(&(was ^ d)) as i32, false), "{n} bytes at {a} and {b}, byte {i}");
                        y.all()[b + i..b + n].copy_from_slice(&bytes[i..n]);
                    }
                }
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "reads beside the bytes, which Miri knows no page of")]
fn finds() {
    let m = Fenced::new();
    let bytes: Vec<u8> = noise(400).iter().map(|b| b % 7).collect();
    for n in 0..300 {
        for off in 0..65 {
            for end in [false, true] {
                let at = m.at(end, off, n);
                for byte in [0, 1, 0x80, 0xFF] {
                    m.all()[at.saturating_sub(40)..(at + n + 40).min(LEN)].fill(byte);
                    for (to, b) in m.all()[at..at + n].iter_mut().zip(&bytes) {
                        *to = if *b == 0 { byte ^ 1 } else { byte.wrapping_add(*b) };
                    }
                    let ask = || unsafe { find(m.0.add(at), byte, n) };
                    assert_eq!(ask(), None, "{n} bytes at {at}");
                    for i in (0..n).rev().step_by(1 + n / 25) {
                        m.all()[at + i] = byte;
                        assert_eq!(ask(), Some(i), "{n} bytes at {at}");
                    }
                }
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "reads beside the bytes, which Miri knows no page of")]
fn finds_without_reading_past_the_page() {
    let m = Fenced::new();
    m.all().fill(1);
    m.all()[LEN - 1] = 7;
    for n in 1..300 {
        for more in [0, 1, 100, 1 << 40, usize::MAX - n] {
            assert_eq!(unsafe { find(m.0.add(LEN - n), 7, n + more) }, Some(n - 1), "{n} bytes and {more}");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "reads beside the string, which Miri knows no page of")]
fn measures() {
    let m = Fenced::new();
    for n in 0..500 {
        for off in 0..130 {
            for end in [false, true] {
                let at = m.at(end, off, n + 1);
                m.all()[at.saturating_sub(40)..(at + n + 40).min(LEN)].fill(0);
                m.all()[at..at + n].fill(1 + (n % 255) as u8);
                assert_eq!(unsafe { find(m.0.add(at), 0, usize::MAX) }, Some(n), "at {at}");
            }
        }
    }
}
