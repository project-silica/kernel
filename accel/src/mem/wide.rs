use crate::arch::{Bytes, Half};

const V: usize = size_of::<Bytes>();

#[inline(always)]
fn apart() {
    unsafe { core::arch::asm!("", options(nostack, preserves_flags)) }
}

#[inline(always)]
unsafe fn ends<T: Copy>(p: *const u8, n: usize) -> (T, T) {
    unsafe { (p.cast::<T>().read_unaligned(), p.add(n - size_of::<T>()).cast::<T>().read_unaligned()) }
}

#[inline(always)]
unsafe fn put_ends<T: Copy>(p: *mut u8, n: usize, (first, last): (T, T)) {
    unsafe {
        p.cast::<T>().write_unaligned(first);
        p.add(n - size_of::<T>()).cast::<T>().write_unaligned(last);
    }
}

#[inline(always)]
unsafe fn four(p: *const u8) -> (Bytes, Bytes, Bytes, Bytes) {
    unsafe { (Bytes::load(p), Bytes::load(p.add(V)), Bytes::load(p.add(2 * V)), Bytes::load(p.add(3 * V))) }
}

#[inline(always)]
unsafe fn put_four(p: *mut u8, v: (Bytes, Bytes, Bytes, Bytes)) {
    unsafe {
        v.0.store(p);
        v.1.store(p.add(V));
        v.2.store(p.add(2 * V));
        v.3.store(p.add(3 * V));
    }
}

#[inline(always)]
pub unsafe fn copy(dest: *mut u8, src: *const u8, n: usize) {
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

#[inline(always)]
unsafe fn copy_up(dest: *mut u8, src: *const u8, n: usize) {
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

#[inline(always)]
unsafe fn copy_down(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        let whole = ends::<Bytes>(src, n);
        let mut left = n - dest.wrapping_add(n) as usize % V;
        let (mut d, mut s) = (dest.add(left), src.add(left));
        while left >= 4 * V {
            (d, s, left) = (d.sub(4 * V), s.sub(4 * V), left - 4 * V);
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

#[inline(always)]
pub unsafe fn fill(dest: *mut u8, byte: u8, n: usize) {
    let word = u64::from_ne_bytes([byte; 8]);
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

#[inline(always)]
unsafe fn number(p: *const u8, n: usize) -> u64 {
    unsafe {
        match n {
            8 => u64::from_be(p.cast::<u64>().read_unaligned()),
            4.. => {
                let (first, last) = ends::<u32>(p, n);
                u64::from(u32::from_be(first)) << 32 | u64::from(u32::from_be(last))
            }
            1.. => u64::from(*p) << 16 | u64::from(*p.add(n / 2)) << 8 | u64::from(*p.add(n - 1)),
            0 => 0,
        }
    }
}

#[inline(always)]
pub unsafe fn compare(a: *const u8, b: *const u8, n: usize) -> i32 {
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

#[inline(always)]
unsafe fn differ(a: *const u8, b: *const u8) -> Bytes {
    unsafe { Bytes::load(a).differ(Bytes::load(b)) }
}

#[inline(always)]
unsafe fn differ_four(a: *const u8, b: *const u8) -> (Bytes, Bytes, Bytes, Bytes) {
    unsafe {
        let (a, b) = (four(a), four(b));
        (a.0.differ(b.0), a.1.differ(b.1), a.2.differ(b.2), a.3.differ(b.3))
    }
}

#[inline(always)]
pub unsafe fn equal(a: *const u8, b: *const u8, n: usize) -> bool {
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

const FROM: [u8; 2 * V] = {
    let mut lanes = [0; 2 * V];
    let mut i = V;
    while i < 2 * V {
        lanes[i] = 0xFF;
        i += 1;
    }
    lanes
};

#[inline(always)]
pub unsafe fn find(p: *const u8, byte: u8, n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let beside = p as usize % V;
    let v = Bytes::splat(byte);
    let within = |at: usize| (at < n).then_some(at);
    unsafe {
        let mut q = p.wrapping_sub(beside);
        let first = Bytes::load_whole(q).same(v).and(Bytes::load(FROM.as_ptr().add(V - beside)));
        if first.any() {
            return within(first.first() - beside);
        }
        let mut left = n.saturating_sub(V - beside);
        q = q.wrapping_add(V);
        while left > 0 {
            if (q as usize).is_multiple_of(4 * V) {
                loop {
                    let (a, b) = (Bytes::load_whole(q), Bytes::load_whole(q.wrapping_add(V)));
                    let (c, d) = (Bytes::load_whole(q.wrapping_add(2 * V)), Bytes::load_whole(q.wrapping_add(3 * V)));
                    if a.same(v).or(b.same(v)).or(c.same(v).or(d.same(v))).any() {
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
