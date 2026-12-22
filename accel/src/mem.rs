//! What C calls `memmove`, `memset`, `memcmp`, `memchr` and `strlen`, in the
//! architecture's vectors (`Bytes`: 32 bytes, which AVX2 has in one
//! register and NEON in two). The runtime and the C library both give
//! programs these, so there is one of each on a machine.
//!
//! The shape is the same in all: a size below a vector's is two pieces
//! that overlap or meet, one from each end, so no size loops over bytes; a
//! long one goes four vectors at a time, and what is left at its end is
//! done by a vector that ends there. Nothing outside the bytes given is
//! written, or read but by [`find`], which is told of bytes there may not be.
//!
//! What C and Rust code calls for these is these: a loop here that the
//! compiler took for a copy and replaced by a call to one would call
//! itself. `apart` in each loop keeps it from that.
#![allow(unsafe_code)]

use crate::arch::{Bytes, Half};

#[cfg(target_os = "silica")]
mod c;

/// Bytes in a vector.
const V: usize = size_of::<Bytes>();

/// Keeps the compiler from seeing one operation in the steps of a loop. No
/// instruction comes of it.
#[inline(always)]
fn apart() {
    // SAFETY: there is no code in it.
    unsafe { core::arch::asm!("", options(nostack, preserves_flags)) }
}

/// The first and the last `T` of `n` bytes (at least one `T`).
///
/// # Safety
/// `p` is readable for `n` bytes.
#[inline(always)]
unsafe fn ends<T: Copy>(p: *const u8, n: usize) -> (T, T) {
    // SAFETY: the caller's contract; neither needs alignment.
    unsafe { (p.cast::<T>().read_unaligned(), p.add(n - size_of::<T>()).cast::<T>().read_unaligned()) }
}

/// Write what [`ends`] read.
///
/// # Safety
/// `p` is writable for `n` bytes.
#[inline(always)]
unsafe fn put_ends<T: Copy>(p: *mut u8, n: usize, (first, last): (T, T)) {
    // SAFETY: the caller's contract; neither needs alignment.
    unsafe {
        p.cast::<T>().write_unaligned(first);
        p.add(n - size_of::<T>()).cast::<T>().write_unaligned(last);
    }
}

/// Four vectors from `p` on. Written out, here and where they are used: a
/// loop over them stays a loop where the size of code counts.
///
/// # Safety
/// `p` is readable for as many bytes.
#[inline(always)]
unsafe fn four(p: *const u8) -> (Bytes, Bytes, Bytes, Bytes) {
    // SAFETY: the caller's contract.
    unsafe { (Bytes::load(p), Bytes::load(p.add(V)), Bytes::load(p.add(2 * V)), Bytes::load(p.add(3 * V))) }
}

/// Write four vectors from `p` on.
///
/// # Safety
/// `p` is writable for as many bytes.
#[inline(always)]
unsafe fn put_four(p: *mut u8, v: (Bytes, Bytes, Bytes, Bytes)) {
    // SAFETY: the caller's contract.
    unsafe {
        v.0.store(p);
        v.1.store(p.add(V));
        v.2.store(p.add(2 * V));
        v.3.store(p.add(3 * V));
    }
}

/// Copy `n` bytes from `src` to `dest`, which may overlap.
///
/// Everything a step stores it has loaded before, so either direction is
/// right for a short one. A long one goes the way that reads bytes before
/// it writes them.
///
/// # Safety
/// `src` is readable and `dest` writable for `n` bytes.
#[inline(always)]
pub unsafe fn copy(dest: *mut u8, src: *const u8, n: usize) {
    // SAFETY: the caller's contract; each size has the pieces it takes.
    unsafe {
        if n < 16 {
            match n {
                8.. => put_ends(dest, n, ends::<u64>(src, n)),
                4.. => put_ends(dest, n, ends::<u32>(src, n)),
                2.. => put_ends(dest, n, ends::<u16>(src, n)),
                1 => *dest = *src,
                0 => {}
            }
        } else if n < V {
            put_ends(dest, n, ends::<Half>(src, n));
        } else if n <= 2 * V {
            put_ends(dest, n, ends::<Bytes>(src, n));
        } else if n <= 4 * V {
            put_ends(dest, n, ends::<(Bytes, Bytes)>(src, n));
        } else if (dest as usize).wrapping_sub(src as usize) >= n {
            copy_up(dest, src, n);
        } else {
            copy_down(dest, src, n);
        }
    }
}

/// [`copy`] of more than four vectors from the first aligned one of the
/// destination up, the ends last.
///
/// # Safety
/// As [`copy`]'s, and `dest` is not above `src` by less than `n`.
#[inline(always)]
unsafe fn copy_up(dest: *mut u8, src: *const u8, n: usize) {
    // SAFETY: the caller's contract: `left` bytes lie from `d` and `s` on.
    unsafe {
        let whole = ends::<Bytes>(src, n);
        let skip = V - dest as usize % V;
        let (mut d, mut s, mut left) = (dest.add(skip), src.add(skip), n - skip);
        while left >= 4 * V {
            let v = four(s);
            put_four(d, v);
            (d, s, left) = (d.add(4 * V), s.add(4 * V), left - 4 * V);
            apart();
        }
        while left >= V {
            Bytes::load(s).store(d);
            (d, s, left) = (d.add(V), s.add(V), left - V);
            apart();
        }
        put_ends(dest, n, whole);
    }
}

/// [`copy`] of more than four vectors from the last aligned one of the
/// destination down, the ends last.
///
/// # Safety
/// As [`copy`]'s, and `dest` is not below `src` by less than `n`.
#[inline(always)]
unsafe fn copy_down(dest: *mut u8, src: *const u8, n: usize) {
    // SAFETY: the caller's contract: `left` bytes lie below `d` and `s`.
    unsafe {
        let whole = ends::<Bytes>(src, n);
        let mut left = n - dest.wrapping_add(n) as usize % V;
        let (mut d, mut s) = (dest.add(left), src.add(left));
        while left >= 4 * V {
            (d, s, left) = (d.sub(4 * V), s.sub(4 * V), left - 4 * V);
            // Each four downwards too, which the smaller cores follow best.
            let v3 = Bytes::load(s.add(3 * V));
            apart();
            let v2 = Bytes::load(s.add(2 * V));
            apart();
            let v1 = Bytes::load(s.add(V));
            apart();
            let v0 = Bytes::load(s);
            v3.store(d.add(3 * V));
            v2.store(d.add(2 * V));
            v1.store(d.add(V));
            v0.store(d);
            apart();
        }
        while left >= V {
            (d, s, left) = (d.sub(V), s.sub(V), left - V);
            Bytes::load(s).store(d);
            apart();
        }
        put_ends(dest, n, whole);
    }
}

/// Set `n` bytes at `dest` to `byte`.
///
/// # Safety
/// `dest` is writable for `n` bytes.
#[inline(always)]
pub unsafe fn fill(dest: *mut u8, byte: u8, n: usize) {
    let word = u64::from_ne_bytes([byte; 8]);
    // SAFETY: the caller's contract; each size has the pieces it takes.
    unsafe {
        if n < 16 {
            return match n {
                8.. => put_ends(dest, n, (word, word)),
                4.. => put_ends(dest, n, (word as u32, word as u32)),
                2.. => put_ends(dest, n, (word as u16, word as u16)),
                1 => *dest = byte,
                0 => {}
            };
        }
        let v = Bytes::splat(byte);
        if n < V {
            return put_ends(dest, n, (v.half(), v.half()));
        }
        if n > 2 * V && n <= 4 * V {
            return put_ends(dest, n, ((v, v), (v, v)));
        }
        if n > 4 * V {
            let skip = V - dest as usize % V;
            let (mut d, mut left) = (dest.add(skip), n - skip);
            while left >= 4 * V {
                put_four(d, (v, v, v, v));
                (d, left) = (d.add(4 * V), left - 4 * V);
                apart();
            }
            while left >= V {
                v.store(d);
                (d, left) = (d.add(V), left - V);
                apart();
            }
        }
        put_ends(dest, n, (v, v));
    }
}

/// Bytes as a number that compares as they do.
///
/// # Safety
/// `p` is readable for `n` bytes, at most eight.
#[inline(always)]
unsafe fn number(p: *const u8, n: usize) -> u64 {
    // SAFETY: the caller's contract; each size has the pieces it takes.
    unsafe {
        match n {
            8 => u64::from_be(p.cast::<u64>().read_unaligned()),
            4.. => {
                let (first, last) = ends::<u32>(p, n);
                u64::from(u32::from_be(first)) << 32 | u64::from(u32::from_be(last))
            }
            // One, two or three: the first, the middle and the last.
            1.. => u64::from(*p) << 16 | u64::from(*p.add(n / 2)) << 8 | u64::from(*p.add(n - 1)),
            0 => 0,
        }
    }
}

/// How the `n` bytes at `a` compare to those at `b`, the first that differ
/// deciding: below zero, zero or above.
///
/// # Safety
/// `a` and `b` are readable for `n` bytes.
#[inline(always)]
pub unsafe fn compare(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: the caller's contract; every vector lies within `n`.
    unsafe {
        let numbers = |at: usize, n: usize| {
            let (a, b) = (number(a.add(at), n), number(b.add(at), n));
            i32::from(a > b) - i32::from(a < b)
        };
        if n <= 8 {
            return numbers(0, n);
        }
        if n < V {
            let mut at = 0;
            while at < n - 8 {
                let r = numbers(at, 8);
                if r != 0 {
                    return r;
                }
                at += 8;
            }
            return numbers(n - 8, 8);
        }
        let decide = |a: *const u8, b: *const u8, d: Bytes| {
            let at = d.first();
            i32::from(*a.add(at)) - i32::from(*b.add(at))
        };
        let (mut p, mut q, mut left) = (a, b, n);
        while left >= 4 * V {
            let d = differ_four(p, q);
            if d.0.or(d.1).or(d.2.or(d.3)).any() {
                // One of the next four finds it.
                break;
            }
            (p, q, left) = (p.add(4 * V), q.add(4 * V), left - 4 * V);
        }
        while left >= V {
            let d = differ(p, q);
            if d.any() {
                return decide(p, q, d);
            }
            (p, q, left) = (p.add(V), q.add(V), left - V);
        }
        if left > 0 {
            let (p, q) = (a.add(n - V), b.add(n - V));
            let d = differ(p, q);
            if d.any() {
                return decide(p, q, d);
            }
        }
        0
    }
}

/// Where the vectors at `a` and `b` differ.
///
/// # Safety
/// Both are readable for a vector.
#[inline(always)]
unsafe fn differ(a: *const u8, b: *const u8) -> Bytes {
    // SAFETY: the caller's contract.
    unsafe { Bytes::load(a).differ(Bytes::load(b)) }
}

/// [`differ`] of four vectors.
///
/// # Safety
/// Both are readable for as many bytes.
#[inline(always)]
unsafe fn differ_four(a: *const u8, b: *const u8) -> (Bytes, Bytes, Bytes, Bytes) {
    // SAFETY: the caller's contract.
    unsafe {
        let (a, b) = (four(a), four(b));
        (a.0.differ(b.0), a.1.differ(b.1), a.2.differ(b.2), a.3.differ(b.3))
    }
}

/// Whether the `n` bytes at `a` are those at `b`: [`compare`] for who
/// does not ask which is first.
///
/// # Safety
/// `a` and `b` are readable for `n` bytes.
#[inline(always)]
pub unsafe fn equal(a: *const u8, b: *const u8, n: usize) -> bool {
    // SAFETY: the caller's contract; each size has the pieces it takes.
    unsafe {
        macro_rules! ends_equal {
            ($t:ty) => {{
                let ((a, x), (b, y)) = (ends::<$t>(a, n), ends::<$t>(b, n));
                (a ^ b) | (x ^ y) == 0
            }};
        }
        if n >= V {
            let (mut p, mut q, mut left) = (a, b, n);
            while left >= 4 * V {
                let d = differ_four(p, q);
                if d.0.or(d.1).or(d.2.or(d.3)).any() {
                    return false;
                }
                (p, q, left) = (p.add(4 * V), q.add(4 * V), left - 4 * V);
            }
            while left >= V {
                if differ(p, q).any() {
                    return false;
                }
                (p, q, left) = (p.add(V), q.add(V), left - V);
            }
            return !differ(a.add(n - V), b.add(n - V)).any();
        }
        match n {
            16.. => ends_equal!(u128),
            8.. => ends_equal!(u64),
            4.. => ends_equal!(u32),
            2.. => ends_equal!(u16),
            1 => *a == *b,
            0 => true,
        }
    }
}

/// The lanes from `V - beside` of these on are those of a vector from
/// `beside` on.
const FROM: [u8; 2 * V] = {
    let mut lanes = [0; 2 * V];
    let mut i = V;
    while i < 2 * V {
        lanes[i] = 0xFF;
        i += 1;
    }
    lanes
};

/// Where the first `byte` of the `n` at `p` is.
///
/// Reads whole aligned vectors, the first and the last of which may hold
/// bytes beside these: they lie in a page one of these lies in, so they can
/// be read, and nothing is done with them. It reads no further than the
/// page the byte is found in, so `n` may be more than can be read.
///
/// # Safety
/// `p` is readable for `n` bytes, or up to and with the first `byte`.
#[inline(always)]
pub unsafe fn find(p: *const u8, byte: u8, n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let beside = p as usize % V;
    let v = Bytes::splat(byte);
    let within = |at: usize| (at < n).then_some(at);
    // SAFETY: the caller's contract, and above: `q` is below the end, and
    // no `byte` was before it.
    unsafe {
        let mut q = p.wrapping_sub(beside);
        let first = Bytes::load_whole(q).same(v).and(Bytes::load(FROM.as_ptr().add(V - beside)));
        if first.any() {
            return within(first.first() - beside);
        }
        // Bytes from `q` on to look at.
        let mut left = n.saturating_sub(V - beside);
        q = q.wrapping_add(V);
        while left > 0 {
            // Four only where they lie in one page.
            if (q as usize).is_multiple_of(4 * V) {
                loop {
                    let (a, b) = (Bytes::load_whole(q), Bytes::load_whole(q.wrapping_add(V)));
                    let (c, d) = (Bytes::load_whole(q.wrapping_add(2 * V)), Bytes::load_whole(q.wrapping_add(3 * V)));
                    if a.same(v).or(b.same(v)).or(c.same(v).or(d.same(v))).any() {
                        // One of the next four finds it.
                        break;
                    }
                    if left <= 4 * V {
                        return None;
                    }
                    (q, left) = (q.wrapping_add(4 * V), left - 4 * V);
                }
            }
            let s = Bytes::load_whole(q).same(v);
            if s.any() {
                return within((q as usize).wrapping_sub(p as usize) + s.first());
            }
            (q, left) = (q.wrapping_add(V), left.saturating_sub(V));
        }
        None
    }
}

/// How many bytes lie before the first zero.
///
/// # Safety
/// `p` is readable up to and with a zero byte.
#[inline(always)]
pub unsafe fn length(p: *const u8) -> usize {
    // SAFETY: the caller's contract. There is a zero.
    unsafe { find(p, 0, usize::MAX).unwrap_or(usize::MAX) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Memory with a page on either side that cannot be read or written.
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
            // SAFETY: new memory of this test's alone, kept until it ends.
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
            // SAFETY: the memory `new` made, which nothing else uses.
            unsafe { core::slice::from_raw_parts_mut(self.0, LEN) }
        }
        /// `n` bytes `off` from the start, or that far from the end.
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

    /// Lengths and offsets: all that take another way through the code, and
    /// fewer of them where each step is slow.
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
                        // SAFETY: both lie in their memory.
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
                    // SAFETY: both lie in the memory.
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
                    // SAFETY: it lies in the memory.
                    unsafe { fill(m.0.add(at), n as u8, n) };
                    for i in around {
                        let want = if (at..at + n).contains(&i) { n as u8 } else { 0xA5 };
                        assert_eq!(m.all()[i], want, "{n} bytes at {at}: byte {i}");
                    }
                }
            }
        }
    }

    /// One byte differs and all after it differ the other way, or none does.
    #[test]
    fn compares() {
        let (x, y, bytes) = (Fenced::new(), Fenced::new(), noise(LEN));
        for n in 0..if cfg!(miri) { 140 } else { 300 } {
            for off in (0..33).step_by(if cfg!(miri) { 13 } else { 3 }) {
                for end in [false, true] {
                    let (a, b) = (x.at(end, 0, n), y.at(end, off, n));
                    x.all()[a..a + n].copy_from_slice(&bytes[..n]);
                    y.all()[b..b + n].copy_from_slice(&bytes[..n]);
                    // SAFETY: both lie in their memory.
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
                        // It is just before and just after.
                        m.all()[at.saturating_sub(40)..(at + n + 40).min(LEN)].fill(byte);
                        for (to, b) in m.all()[at..at + n].iter_mut().zip(&bytes) {
                            // Bytes one apart from it too: a borrow is no hit.
                            *to = if *b == 0 { byte ^ 1 } else { byte.wrapping_add(*b) };
                        }
                        // SAFETY: it lies in the memory.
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

    /// It ends at the byte, however many are asked for: C's `memchr` does.
    #[test]
    #[cfg_attr(miri, ignore = "reads beside the bytes, which Miri knows no page of")]
    fn finds_without_reading_past_the_page() {
        let m = Fenced::new();
        m.all().fill(1);
        m.all()[LEN - 1] = 7;
        for n in 1..300 {
            for more in [0, 1, 100, 1 << 40, usize::MAX - n] {
                // SAFETY: the byte is the last before the fence.
                assert_eq!(unsafe { find(m.0.add(LEN - n), 7, n + more) }, Some(n - 1), "{n} bytes and {more}");
            }
        }
    }

    /// Up to the last byte of a page, with zeros before the string.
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
                    // SAFETY: a zero follows the bytes.
                    assert_eq!(unsafe { length(m.0.add(at)) }, n, "at {at}");
                }
            }
        }
    }
}
