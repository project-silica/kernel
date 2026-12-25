pub(crate) mod portable;

pub use crate::arch::AES_NATIVE as NATIVE;

pub const KEY: usize = 16;
pub const NONCE: usize = 12;
pub const TAG: usize = 16;
pub const WIDE: usize = 8;

const LONGEST: u64 = ((1 << 32) - 2) * 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Seal,
    Open,
}

pub struct Key {
    pub(crate) round: [[u8; 16]; 11],
    pub(crate) powers: [[u8; 16]; WIDE],
}

impl Drop for Key {
    fn drop(&mut self) {
        self.round = [[0; 16]; 11];
        self.powers = [[0; 16]; WIDE];
        core::hint::black_box(self);
    }
}

impl Key {
    pub fn new(key: &[u8; KEY]) -> Key {
        if crate::features().has(crate::Features::AES) {
            #[allow(unsafe_code)]
            unsafe {
                return crate::arch::gcm::expand(key);
            }
        }
        portable::expand(key)
    }

    pub fn apply(&self, direction: Direction, nonce: &[u8; NONCE], ad: &[u8], text: &mut [u8]) -> [u8; TAG] {
        assert!(text.len() as u64 <= LONGEST, "a counter would repeat");
        if crate::features().has(crate::Features::AES) {
            #[allow(unsafe_code)]
            unsafe {
                return match direction {
                    Direction::Seal => crate::arch::gcm::apply::<true>(self, nonce, ad, text),
                    Direction::Open => crate::arch::gcm::apply::<false>(self, nonce, ad, text),
                };
            }
        }
        match direction {
            Direction::Seal => portable::apply::<true>(self, nonce, ad, text),
            Direction::Open => portable::apply::<false>(self, nonce, ad, text),
        }
    }
}

pub(crate) fn hash_key(block: [u8; 16]) -> [u8; 16] {
    let h = u128::from_be_bytes(block);
    let carry = 0u128.wrapping_sub(h >> 127);
    ((h << 1) ^ (carry & 0xc200_0000_0000_0000_0000_0000_0000_0001)).to_le_bytes()
}

macro_rules! algorithm {
    ($(#[$attribute:meta])*) => {
        $(#[$attribute])*
        pub fn expand(key: &[u8; 16]) -> crate::gcm::Key {
            let mut words = [0u32; 44];
            for (word, bytes) in words.iter_mut().zip(key.as_chunks::<4>().0) {
                *word = u32::from_le_bytes(*bytes);
            }
            let mut constant = 1u32;
            for i in 4..44 {
                let mut word = words[i - 1];
                if i % 4 == 0 {
                    word = substitute(word.rotate_right(8)) ^ constant;
                    constant = constant << 1 ^ (constant >> 7) * 0x11b;
                }
                words[i] = words[i - 4] ^ word;
            }
            let mut made = crate::gcm::Key { round: [[0; 16]; 11], powers: [[0; 16]; crate::gcm::WIDE] };
            for (bytes, word) in made.round.as_flattened_mut().as_chunks_mut::<4>().0.iter_mut().zip(&words) {
                *bytes = word.to_le_bytes();
            }
            words.fill(0);
            core::hint::black_box(&mut words);
            let mut zero = [0; 16];
            let [block] = encrypt(&keys(&made.round), [load(&zero)]);
            store(&mut zero, block);
            let first = load(&crate::gcm::hash_key(zero));
            let mut power = first;
            for bytes in &mut made.powers {
                store(bytes, power);
                let mut sum = [load(&[0; 16]); 3];
                multiply(&mut sum, power, first);
                power = reduce(sum);
            }
            made
        }

        $(#[$attribute])*
        #[inline]
        fn absorb<const N: usize>(hash: Block, powers: &[Block; crate::gcm::WIDE], mut blocks: [Block; N]) -> Block {
            blocks[0] = xor(blocks[0], hash);
            let mut sum = [load(&[0; 16]); 3];
            for (block, power) in blocks.iter().zip(powers[..N].iter().rev()) {
                multiply(&mut sum, *block, *power);
            }
            reduce(sum)
        }

        $(#[$attribute])*
        pub fn apply<const SEAL: bool>(key: &crate::gcm::Key, nonce: &[u8; 12], ad: &[u8], text: &mut [u8]) -> [u8; 16] {
            let mut round = keys(&key.round);
            let mut powers = [load(&[0; 16]); crate::gcm::WIDE];
            for (power, bytes) in powers.iter_mut().zip(&key.powers) {
                *power = load(bytes);
            }
            let mut start = [0; 16];
            start[..12].copy_from_slice(nonce);
            let start = load(&start);
            let mut hash = load(&[0; 16]);
            for part in ad.chunks(16) {
                let mut block = [0; 16];
                block[..part.len()].copy_from_slice(part);
                hash = absorb(hash, &powers, [reverse(load(&block))]);
            }
            let lengths = u128::from(ad.len() as u64) << 67 | u128::from(text.len() as u64) << 3;
            let mut count = 2u32;
            let (wide, rest) = text.as_chunks_mut::<{ 16 * crate::gcm::WIDE }>();
            for part in wide {
                let mut pad = [start; crate::gcm::WIDE];
                for (i, pad) in pad.iter_mut().enumerate() {
                    *pad = counter(start, count.wrapping_add(i as u32));
                }
                count = count.wrapping_add(crate::gcm::WIDE as u32);
                let mut blocks = encrypt(&round, pad);
                for (block, bytes) in blocks.iter_mut().zip(part.as_chunks_mut::<16>().0) {
                    let input = load(bytes);
                    let output = xor(input, *block);
                    store(bytes, output);
                    *block = reverse(if SEAL { output } else { input });
                }
                hash = absorb(hash, &powers, blocks);
            }
            for part in rest.chunks_mut(16) {
                let mut input = [0; 16];
                input[..part.len()].copy_from_slice(part);
                let mut output = [0; 16];
                store(&mut output, xor(load(&input), encrypt(&round, [counter(start, count)])[0]));
                count = count.wrapping_add(1);
                output[part.len()..].fill(0);
                part.copy_from_slice(&output[..part.len()]);
                hash = absorb(hash, &powers, [reverse(load(if SEAL { &output } else { &input }))]);
            }
            hash = absorb(hash, &powers, [load(&lengths.to_le_bytes())]);
            let mut tag = [0; 16];
            store(&mut tag, xor(reverse(hash), encrypt(&round, [counter(start, 1)])[0]));
            round = keys(&[[0; 16]; 11]);
            powers = [load(&[0; 16]); crate::gcm::WIDE];
            core::hint::black_box((&mut round, &mut powers));
            tag
        }
    };
}
pub(crate) use algorithm;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let v = bytes(s);
        v.try_into().unwrap()
    }

    fn bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    const KEY3: &str = "feffe9928665731c6d6a8f9467308308";
    const PLAIN3: &str =
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    const SEALED3: &str =
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";

    #[test]
    fn known_answers() {
        let (zero, none) = ([0; 16], [0; 12]);
        let nonce = hex("cafebabefacedbaddecaf888");
        let ad = bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let cases: [(_, _, &[u8], &str, &str, &str); 4] = [
            (zero, none, &[], "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
            (zero, none, &[], "00000000000000000000000000000000", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
            (hex(KEY3), nonce, &[], PLAIN3, SEALED3, "4d5c2af327cd64a62cf35abd2ba6fab4"),
            (hex(KEY3), nonce, &ad, &PLAIN3[..120], &SEALED3[..120], "5bc94fbc3221a5db94fae95ae7121a47"),
        ];
        for (key, nonce, ad, plain, sealed, tag) in cases {
            let key = portable::expand(&key);
            let mut text = bytes(plain);
            assert_eq!(portable::apply::<true>(&key, &nonce, ad, &mut text), hex(tag));
            assert_eq!(text, bytes(sealed));
            assert_eq!(portable::apply::<false>(&key, &nonce, ad, &mut text), hex(tag));
            assert_eq!(text, bytes(plain));
        }
    }

    #[test]
    fn native_agrees_with_portable() {
        if !crate::arch::host_has(crate::Features::AES) {
            return;
        }
        let mut x = 1u32;
        let mut next = || {
            x = x.wrapping_mul(0x9E37_79B1).wrapping_add(0x7F4A_7C15);
            (x >> 24) as u8
        };
        for n in (0..300).chain([1024, 4095, 16401]) {
            let key: [u8; 16] = core::array::from_fn(|_| next());
            let nonce: [u8; 12] = core::array::from_fn(|_| next());
            let ad: Vec<u8> = (0..n % 37).map(|_| next()).collect();
            let plain: Vec<u8> = (0..n).map(|_| next()).collect();
            let (mut a, mut b) = (plain.clone(), plain.clone());
            let ours = portable::expand(&key);
            let tag = portable::apply::<true>(&ours, &nonce, &ad, &mut a);
            #[allow(unsafe_code)]
            unsafe {
                let theirs = crate::arch::gcm::expand(&key);
                assert_eq!((ours.round, ours.powers), (theirs.round, theirs.powers));
                assert_eq!(crate::arch::gcm::apply::<true>(&theirs, &nonce, &ad, &mut b), tag, "{n} bytes");
                assert_eq!(a, b, "{n} bytes");
                assert_eq!(crate::arch::gcm::apply::<false>(&theirs, &nonce, &ad, &mut b), tag, "{n} bytes");
            }
            assert_eq!(b, plain, "{n} bytes");
        }
    }
}
