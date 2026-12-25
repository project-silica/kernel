const W: usize = size_of::<u64>();
const ONES: u64 = u64::from_ne_bytes([1; W]);
const HIGHS: u64 = ONES << 7;

#[inline(always)]
unsafe fn word(p: *const u8) -> u64 {
    u64::from_le(unsafe { p.cast::<u64>().read_volatile() })
}

#[inline(always)]
unsafe fn put_word(p: *mut u8, v: u64) {
    unsafe { p.cast::<u64>().write_volatile(v.to_le()) }
}

#[inline(always)]
unsafe fn copy_bytes_up(dest: *mut u8, src: *const u8, n: usize) {
    for i in 0..n {
        unsafe { dest.add(i).write_volatile(src.add(i).read_volatile()) }
    }
}

#[inline(always)]
unsafe fn copy_bytes_down(dest: *mut u8, src: *const u8, n: usize) {
    for i in (0..n).rev() {
        unsafe { dest.add(i).write_volatile(src.add(i).read_volatile()) }
    }
}

#[inline(always)]
pub unsafe fn copy(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        if (dest as usize).wrapping_sub(src as usize) >= n {
            if n < 2 * W { copy_bytes_up(dest, src, n) } else { copy_up(dest, src, n) }
        } else if n < 2 * W {
            copy_bytes_down(dest, src, n);
        } else {
            copy_down(dest, src, n);
        }
    }
}

#[inline(always)]
unsafe fn copy_up(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        let head = dest.align_offset(W);
        copy_bytes_up(dest, src, head);
        let (mut d, mut s, mut left) = (dest.add(head), src.add(head), n - head);
        let beside = s as usize % W;
        if beside == 0 {
            while left >= 8 * W {
                let (a, b, c, e) = (word(s), word(s.add(W)), word(s.add(2 * W)), word(s.add(3 * W)));
                let (f, g, h, i) = (word(s.add(4 * W)), word(s.add(5 * W)), word(s.add(6 * W)), word(s.add(7 * W)));
                put_word(d, a);
                put_word(d.add(W), b);
                put_word(d.add(2 * W), c);
                put_word(d.add(3 * W), e);
                put_word(d.add(4 * W), f);
                put_word(d.add(5 * W), g);
                put_word(d.add(6 * W), h);
                put_word(d.add(7 * W), i);
                (d, s, left) = (d.add(8 * W), s.add(8 * W), left - 8 * W);
            }
            while left >= W {
                put_word(d, word(s));
                (d, s, left) = (d.add(W), s.add(W), left - W);
            }
        } else {
            let by = 8 * beside as u32;
            let mut q = s.wrapping_sub(beside);
            let mut low = word(q);
            while left >= W {
                q = q.wrapping_add(W);
                let high = word(q);
                put_word(d, low >> by | high << (64 - by));
                low = high;
                (d, s, left) = (d.add(W), s.add(W), left - W);
            }
        }
        copy_bytes_up(d, s, left);
    }
}

#[inline(always)]
unsafe fn copy_down(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        let tail = dest.add(n) as usize % W;
        let mut left = n - tail;
        copy_bytes_down(dest.add(left), src.add(left), tail);
        let beside = src.add(left) as usize % W;
        if beside == 0 {
            while left >= 8 * W {
                left -= 8 * W;
                let (d, s) = (dest.add(left), src.add(left));
                let (a, b, c, e) = (word(s.add(7 * W)), word(s.add(6 * W)), word(s.add(5 * W)), word(s.add(4 * W)));
                let (f, g, h, i) = (word(s.add(3 * W)), word(s.add(2 * W)), word(s.add(W)), word(s));
                put_word(d.add(7 * W), a);
                put_word(d.add(6 * W), b);
                put_word(d.add(5 * W), c);
                put_word(d.add(4 * W), e);
                put_word(d.add(3 * W), f);
                put_word(d.add(2 * W), g);
                put_word(d.add(W), h);
                put_word(d, i);
            }
            while left >= W {
                left -= W;
                put_word(dest.add(left), word(src.add(left)));
            }
        } else {
            let by = 8 * beside as u32;
            let mut q = src.add(left).wrapping_sub(beside);
            let mut high = word(q);
            while left >= W {
                q = q.wrapping_sub(W);
                left -= W;
                let low = word(q);
                put_word(dest.add(left), low >> by | high << (64 - by));
                high = low;
            }
        }
        copy_bytes_down(dest, src, left);
    }
}

#[inline(always)]
pub unsafe fn fill(dest: *mut u8, byte: u8, n: usize) {
    unsafe {
        let v = u64::from_ne_bytes([byte; W]);
        let head = dest.align_offset(W).min(n);
        for i in 0..head {
            dest.add(i).write_volatile(byte);
        }
        let mut at = head;
        while n - at >= 8 * W {
            for i in 0..8 {
                put_word(dest.add(at + i * W), v);
            }
            at += 8 * W;
        }
        while n - at >= W {
            put_word(dest.add(at), v);
            at += W;
        }
        while at < n {
            dest.add(at).write_volatile(byte);
            at += 1;
        }
    }
}

#[inline(always)]
unsafe fn anywhere(p: *const u8) -> u64 {
    let beside = p as usize % W;
    let q = p.wrapping_sub(beside);
    unsafe {
        if beside == 0 {
            return word(q);
        }
        let by = 8 * beside as u32;
        word(q) >> by | word(q.wrapping_add(W)) << (64 - by)
    }
}

#[inline(always)]
unsafe fn short(p: *const u8, n: usize) -> u64 {
    (0..n).fold(0, |all, i| all << 8 | u64::from(unsafe { p.add(i).read_volatile() }))
}

#[inline(always)]
unsafe fn differing(a: *const u8, b: *const u8, n: usize) -> Option<(u64, u64)> {
    unsafe {
        if n < W {
            let (x, y) = (short(a, n), short(b, n));
            return (x != y).then_some((x, y));
        }
        let mut at = 0;
        loop {
            let (x, y) = (anywhere(a.add(at)), anywhere(b.add(at)));
            if x != y {
                return Some((x.swap_bytes(), y.swap_bytes()));
            }
            if at == n - W {
                return None;
            }
            at = (at + W).min(n - W);
        }
    }
}

#[inline(always)]
pub unsafe fn compare(a: *const u8, b: *const u8, n: usize) -> i32 {
    unsafe { differing(a, b, n) }.map_or(0, |(x, y)| if x > y { 1 } else { -1 })
}

#[inline(always)]
pub unsafe fn equal(a: *const u8, b: *const u8, n: usize) -> bool {
    unsafe { differing(a, b, n) }.is_none()
}

#[inline(always)]
pub unsafe fn find(p: *const u8, byte: u8, n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let beside = p as usize % W;
    let v = u64::from_ne_bytes([byte; W]);
    let hits = |x: u64| x.wrapping_sub(ONES) & !x & HIGHS;
    let mut q = p.wrapping_sub(beside);
    let mut x = (unsafe { word(q) } ^ v) | ((1 << (8 * beside)) - 1);
    loop {
        let hit = hits(x);
        let from = (q as usize).wrapping_sub(p as usize);
        if hit != 0 {
            let at = from.wrapping_add(hit.trailing_zeros() as usize / 8);
            return (at < n).then_some(at);
        }
        q = q.wrapping_add(W);
        if from.wrapping_add(W) >= n {
            return None;
        }
        x = unsafe { word(q) } ^ v;
    }
}
