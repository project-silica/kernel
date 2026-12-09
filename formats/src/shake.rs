//! SHAKE128 and SHAKE256 (FIPS 202): the extendable-output functions
//! ML-DSA is built on.

const ROUNDS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const ROTATE: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const LANE: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

/// Keccak-f[1600].
fn permute(a: &mut [u64; 25]) {
    for rc in ROUNDS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut last = a[1];
        for i in 0..24 {
            let next = a[LANE[i]];
            a[LANE[i]] = last.rotate_left(ROTATE[i]);
            last = next;
        }
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

/// An extendable-output function: absorb, then squeeze as much as wanted.
#[derive(Clone)]
pub struct Shake {
    a: [u64; 25],
    /// Bytes of the state taken in or given out a block: 168 (SHAKE128)
    /// or 136 (SHAKE256).
    rate: usize,
    at: usize,
    squeezing: bool,
}

impl Shake {
    pub fn shake128() -> Shake {
        Shake { a: [0; 25], rate: 168, at: 0, squeezing: false }
    }

    pub fn shake256() -> Shake {
        Shake { a: [0; 25], rate: 136, at: 0, squeezing: false }
    }

    fn xor(&mut self, at: usize, b: u8) {
        self.a[at / 8] ^= u64::from(b) << (8 * (at % 8));
    }

    /// Take in `data`. Only before the first [`Shake::squeeze`].
    pub fn absorb(&mut self, data: &[u8]) -> &mut Shake {
        debug_assert!(!self.squeezing);
        for b in data {
            self.xor(self.at, *b);
            self.at += 1;
            if self.at == self.rate {
                permute(&mut self.a);
                self.at = 0;
            }
        }
        self
    }

    /// Fill `out` with the next bytes of output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.xor(self.at, 0x1f);
            self.xor(self.rate - 1, 0x80);
            self.at = self.rate;
            self.squeezing = true;
        }
        for o in out {
            if self.at == self.rate {
                permute(&mut self.a);
                self.at = 0;
            }
            *o = (self.a[self.at / 8] >> (8 * (self.at % 8))) as u8;
            self.at += 1;
        }
    }
}
