use crate::hal::Hal;
use crate::kernel::Kernel;

pub fn siphash(k: [u64; 2], m: u64) -> u64 {
    let mut v = [k[0] ^ 0x736f_6d65_7073_6575, k[1] ^ 0x646f_7261_6e64_6f6d, k[0] ^ 0x6c79_6765_6e65_7261, k[1] ^ 0x7465_6462_7974_6573];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    for b in [m, 8u64 << 56] {
        v[3] ^= b;
        round(&mut v);
        round(&mut v);
        v[0] ^= b;
    }
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

pub fn permute(k: [u64; 2], x: u64) -> u64 {
    let (mut l, mut r) = (x >> 32, x & 0xFFFF_FFFF);
    for i in 0..8u64 {
        (l, r) = (r, l ^ (siphash(k, i << 32 | r) & 0xFFFF_FFFF));
    }
    l << 32 | r
}

fn derive(entropy: &[u8; 32], label: u64, i: u64) -> u64 {
    let w = |j: usize| u64::from_le_bytes(entropy[j * 8..j * 8 + 8].try_into().unwrap_or([0; 8]));
    siphash([w(0), w(1)], label ^ i) ^ siphash([w(2), w(3)], label.rotate_left(32) ^ i)
}

const IDENTITY: u64 = 0x7974_6974_6e65_6469;
const ROOT: u64 = 0x7263_6573_746f_6f72;

pub fn key_from(entropy: &[u8; 32]) -> [u64; 2] {
    [derive(entropy, IDENTITY, 0), derive(entropy, IDENTITY, 1)]
}

pub fn root_secret(entropy: &[u8; 32]) -> [u64; 4] {
    core::array::from_fn(|i| derive(entropy, ROOT, i as u64))
}

impl<H: Hal> Kernel<H> {
    pub(crate) fn identity(&self, p: u64) -> u64 {
        if p == 0 { 0 } else { permute([self.ident_key[0].get(), self.ident_key[1].get()], p) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::assert_eq;

    #[test]
    fn siphash_matches_the_reference_vector() {
        let k = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        assert_eq!(siphash(k, 0x0706_0504_0302_0100), 0x93f5_f579_9a93_2462);
    }

    #[test]
    fn permute_is_one_to_one_and_hides_the_address() {
        let k = key_from(&[7; 32]);
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..if cfg!(miri) { 100u64 } else { 10_000 } {
            let p = 0x10_0000 + i * 64;
            let id = permute(k, p);
            assert!(seen.insert(id), "two addresses share an identity");
            assert!(id != p);
        }
    }
}
