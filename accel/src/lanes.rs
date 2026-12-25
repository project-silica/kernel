//! 32 bytes, eight words and four double words worked on at once, in arrays: what an
//! architecture without its own (`arch/`) uses, and what the others are
//! tested against. Arithmetic wraps.

/// Thirty-two bytes. What is asked of lanes (`or`, `any`, `first`) is
/// asked of those that are not zero.
#[derive(Clone, Copy)]
pub struct Bytes([u8; 32]);

/// The first or the second sixteen of them.
pub type Half = [u64; 2];

impl Bytes {
    fn each(self, o: Bytes, f: impl Fn(u8, u8) -> u8) -> Bytes {
        Bytes(core::array::from_fn(|i| f(self.0[i], o.0[i])))
    }
    #[inline(always)]
    pub fn splat(b: u8) -> Bytes {
        Bytes([b; 32])
    }
    /// The first sixteen.
    #[inline(always)]
    pub fn half(self) -> Half {
        let word = |i: usize| u64::from_ne_bytes(core::array::from_fn(|b| self.0[i * 8 + b]));
        [word(0), word(1)]
    }
    /// # Safety
    /// `p` is readable for 32 bytes.
    #[inline(always)]
    pub unsafe fn load(p: *const u8) -> Bytes {
        // SAFETY: the caller's contract; bytes need no alignment.
        unsafe { Bytes(p.cast::<[u8; 32]>().read()) }
    }
    /// [`Bytes::load`] of a whole aligned vector only some of which is the
    /// program's.
    ///
    /// # Safety
    /// `p` is a multiple of 32, and one of the bytes can be read.
    #[inline(always)]
    pub unsafe fn load_whole(p: *const u8) -> Bytes {
        // SAFETY: the page that holds one of them holds all.
        unsafe { Bytes(p.cast::<[u8; 32]>().read_volatile()) }
    }
    /// # Safety
    /// `p` is writable for 32 bytes.
    #[inline(always)]
    pub unsafe fn store(self, p: *mut u8) {
        // SAFETY: the caller's contract; bytes need no alignment.
        unsafe { p.cast::<[u8; 32]>().write(self.0) }
    }
    #[inline(always)]
    pub fn or(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| a | b)
    }
    #[inline(always)]
    pub fn and(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| a & b)
    }
    /// All ones where the two are the same, zero elsewhere.
    #[inline(always)]
    pub fn same(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| if a == b { 0xFF } else { 0 })
    }
    /// Zero where the two are the same, and nowhere else.
    #[inline(always)]
    pub fn differ(self, o: Bytes) -> Bytes {
        self.each(o, |a, b| a ^ b)
    }
    #[inline(always)]
    pub fn any(self) -> bool {
        self.0.iter().any(|b| *b != 0)
    }
    /// The first lane that is not zero. One is.
    #[inline(always)]
    pub fn first(self) -> usize {
        self.0.iter().position(|b| *b != 0).unwrap_or(32)
    }
}

/// Eight 32-bit words.
#[derive(Clone, Copy)]
pub struct Words([u32; 8]);

/// Four 64-bit words.
#[derive(Clone, Copy)]
pub struct Doubles([u64; 4]);

impl Words {
    #[inline(always)]
    pub fn new(w: [u32; 8]) -> Words {
        Words(w)
    }
    #[inline(always)]
    pub fn add(self, o: Words) -> Words {
        Words(core::array::from_fn(|i| self.0[i].wrapping_add(o.0[i])))
    }
    #[inline(always)]
    pub fn xor(self, o: Words) -> Words {
        Words(core::array::from_fn(|i| self.0[i] ^ o.0[i]))
    }
    /// Every word rotated left by `LEFT`, which with `RIGHT` makes 32.
    #[inline(always)]
    pub fn rotate<const LEFT: i32, const RIGHT: i32>(self) -> Words {
        Words(self.0.map(|w| w.rotate_left(LEFT as u32)))
    }
    /// Rows to columns.
    #[inline(always)]
    pub fn transpose(r: [Words; 8]) -> [Words; 8] {
        core::array::from_fn(|i| Words(core::array::from_fn(|j| r[j].0[i])))
    }
    /// Add the words, least significant byte first, on to `b`.
    #[inline(always)]
    pub fn add_to(self, b: &mut [u8; 32]) {
        for (b, w) in b.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            *b = (u32::from_le_bytes(*b) ^ w).to_le_bytes();
        }
    }
}

impl Doubles {
    #[inline(always)]
    pub fn new(w: [u64; 4]) -> Doubles {
        Doubles(w)
    }
    #[inline(always)]
    pub fn get(self) -> [u64; 4] {
        self.0
    }
    #[inline(always)]
    pub fn add(self, o: Doubles) -> Doubles {
        Doubles(core::array::from_fn(|i| self.0[i].wrapping_add(o.0[i])))
    }
    #[inline(always)]
    pub fn and(self, o: Doubles) -> Doubles {
        Doubles(core::array::from_fn(|i| self.0[i] & o.0[i]))
    }
    #[inline(always)]
    pub fn or(self, o: Doubles) -> Doubles {
        Doubles(core::array::from_fn(|i| self.0[i] | o.0[i]))
    }
    #[inline(always)]
    pub fn left<const BY: i32>(self) -> Doubles {
        Doubles(self.0.map(|w| w << BY))
    }
    #[inline(always)]
    pub fn right<const BY: i32>(self) -> Doubles {
        Doubles(self.0.map(|w| w >> BY))
    }
    /// The low 32 bits of each multiplied to 64.
    #[inline(always)]
    pub fn mul_low(self, o: Doubles) -> Doubles {
        Doubles(core::array::from_fn(|i| u64::from(self.0[i] as u32) * u64::from(o.0[i] as u32)))
    }
    /// Four blocks of 16 bytes, least significant byte first: the low
    /// halves and the high halves, of the blocks 0, 2, 1, 3. (The order
    /// that stays within the halves of a 256-bit vector.)
    #[inline(always)]
    pub fn blocks(b: &[[u8; 16]; 4]) -> (Doubles, Doubles) {
        let b = [b[0], b[2], b[1], b[3]].map(u128::from_le_bytes);
        (Doubles(b.map(|b| b as u64)), Doubles(b.map(|b| (b >> 64) as u64)))
    }
}

#[cfg(test)]
mod tests {
    use crate::arch;

    /// The architecture's lanes do what the arrays do.
    #[test]
    fn the_architectures_lanes_are_these() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let words = |w: arch::Words| {
            let mut b = [0; 32];
            w.add_to(&mut b);
            b
        };
        let plain = |w: super::Words| {
            let mut b = [0; 32];
            w.add_to(&mut b);
            b
        };
        for _ in 0..200 {
            let rows: [[u32; 8]; 8] = core::array::from_fn(|_| core::array::from_fn(|_| next() as u32));
            let (a, b) = (rows.map(arch::Words::new), rows.map(super::Words::new));
            assert_eq!(words(a[0].add(a[1]).xor(a[2])), plain(b[0].add(b[1]).xor(b[2])));
            assert_eq!(words(a[0].rotate::<16, 16>()), plain(b[0].rotate::<16, 16>()));
            assert_eq!(words(a[0].rotate::<12, 20>()), plain(b[0].rotate::<12, 20>()));
            assert_eq!(words(a[0].rotate::<8, 24>()), plain(b[0].rotate::<8, 24>()));
            assert_eq!(words(a[0].rotate::<7, 25>()), plain(b[0].rotate::<7, 25>()));
            assert_eq!(arch::Words::transpose(a).map(words), super::Words::transpose(b).map(plain));

            let d: [[u64; 4]; 3] = core::array::from_fn(|_| core::array::from_fn(|_| next()));
            let (a, b) = (d.map(arch::Doubles::new), d.map(super::Doubles::new));
            assert_eq!(a[0].add(a[1]).and(a[2]).get(), b[0].add(b[1]).and(b[2]).get());
            assert_eq!(a[0].left::<12>().or(a[1].right::<52>()).get(), b[0].left::<12>().or(b[1].right::<52>()).get());
            assert_eq!(a[0].mul_low(a[1]).get(), b[0].mul_low(b[1]).get());
            let bytes: [[u8; 16]; 4] = core::array::from_fn(|_| (u128::from(next()) << 64 | u128::from(next())).to_le_bytes());
            let ((lo, hi), (l, h)) = (arch::Doubles::blocks(&bytes), super::Doubles::blocks(&bytes));
            assert_eq!((lo.get(), hi.get()), (l.get(), h.get()));
        }
    }
}
