pub const LEN: usize = 64;
const BLOCK: usize = 128;

const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

#[derive(Clone)]
pub struct Sha512 {
    h: [u64; 8],
    buf: [u8; BLOCK],
    filled: usize,
    bytes: u128,
}

impl Default for Sha512 {
    fn default() -> Sha512 {
        Sha512::new()
    }
}

impl Sha512 {
    pub fn new() -> Sha512 {
        Sha512 {
            h: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0; BLOCK],
            filled: 0,
            bytes: 0,
        }
    }

    pub fn sha384() -> Sha512 {
        Sha512 {
            h: [
                0xcbbb9d5dc1059ed8,
                0x629a292a367cd507,
                0x9159015a3070dd17,
                0x152fecd8f70e5939,
                0x67332667ffc00b31,
                0x8eb44a8768581511,
                0xdb0c2e0d64f98fa7,
                0x47b5481dbefa4fa4,
            ],
            ..Sha512::new()
        }
    }

    fn block(h: &mut [u64; 8], block: &[u8; BLOCK]) {
        let mut w = [0u64; 80];
        for (i, word) in block.as_chunks::<8>().0.iter().enumerate() {
            w[i] = u64::from_be_bytes(*word);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
        for x in w.iter_mut() {
            *x = 0;
        }
        core::hint::black_box(&w);
    }

    fn absorb(&mut self, mut data: &[u8]) {
        if self.filled > 0 {
            let n = data.len().min(BLOCK - self.filled);
            self.buf[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled < BLOCK {
                return;
            }
            Sha512::block(&mut self.h, &self.buf);
            self.filled = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        for b in blocks {
            Sha512::block(&mut self.h, b);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Sha512 {
        self.bytes = self.bytes.wrapping_add(data.len() as u128);
        self.absorb(data);
        self
    }

    pub fn finish(mut self) -> [u8; LEN] {
        let bits = self.bytes.wrapping_mul(8);
        let mut pad = [0u8; BLOCK];
        pad[0] = 0x80;
        let zeros = (BLOCK + 112 - 1 - self.filled) % BLOCK;
        self.absorb(&pad[..1 + zeros]);
        self.absorb(&bits.to_be_bytes());
        let mut out = [0u8; LEN];
        for (o, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.h) {
            *o = w.to_be_bytes();
        }
        self.buf = [0; BLOCK];
        self.h = [0; 8];
        core::hint::black_box(&self.buf);
        core::hint::black_box(&self.h);
        out
    }

    fn forget(&mut self) {
        self.buf = [0; BLOCK];
        self.h = [0; 8];
        self.filled = 0;
        self.bytes = 0;
        core::hint::black_box(&self.buf);
        core::hint::black_box(&self.h);
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        self.forget();
    }
}

pub fn hash(parts: &[&[u8]]) -> [u8; LEN] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

pub const LEN_384: usize = 48;

pub fn hash384(parts: &[&[u8]]) -> [u8; LEN_384] {
    let mut h = Sha512::sha384();
    for p in parts {
        h.update(p);
    }
    let mut out = [0; LEN_384];
    out.copy_from_slice(&h.finish()[..LEN_384]);
    out
}

#[cfg(test)]
mod tests {
    use super::{Sha512, hash384};

    #[test]
    fn sha384_of_known_messages() {
        let hex = |d: [u8; 48]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(hash384(&[b"a", b"bc"])),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(hash384(&[&[0; 1000]])),
            "aae017d4ae5b6346dd60a19d52130fb55194b6327dd40b89c11efc8222292de81e1a23c9b59f9f58b7f6ad463fa108ca"
        );
    }

    #[test]
    fn state_and_buffer_are_zeroed_on_forget() {
        let mut h = Sha512::new();
        h.update(b"secret signing material");
        assert!(h.buf.iter().any(|&b| b != 0));
        assert!(h.h.iter().any(|&w| w != 0));
        h.forget();
        assert!(h.buf.iter().all(|&b| b == 0));
        assert!(h.h.iter().all(|&w| w == 0));
        assert_eq!((h.filled, h.bytes), (0, 0));
    }
}
