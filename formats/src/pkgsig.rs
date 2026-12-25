use crate::{ed25519, mldsa};

pub const CONTEXT: &[u8] = b"silica package v1";
pub const LEN: usize = ed25519::SIGNATURE + mldsa::SIGNATURE;
pub const KEYS: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;

pub fn verify(keys: &[u8; KEYS], digest: &[u8; 32], signature: &[u8; LEN]) -> bool {
    let (classical, lattice) = signature.split_at(ed25519::SIGNATURE);
    let (key, lattice_key) = keys.split_at(ed25519::PUBLIC_KEY);
    let a = ed25519::verify(key.try_into().expect("split at its length"), &[CONTEXT, digest], classical.try_into().expect("split"));
    let b = mldsa::verify(lattice_key.try_into().expect("the rest"), CONTEXT, &[digest], lattice.try_into().expect("the rest"));
    a & b
}

#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;
    use crate::blake2s::Blake2s;

    pub const SEED: usize = 32;

    fn seeds(seed: &[u8; SEED]) -> ([u8; 32], [u8; 32]) {
        (
            Blake2s::keyed(seed).update(b"silica package: ed25519").finish(),
            Blake2s::keyed(seed).update(b"silica package: ml-dsa-87").finish(),
        )
    }

    pub fn keys(seed: &[u8; SEED]) -> [u8; KEYS] {
        let (a, b) = seeds(seed);
        let mut keys = [0u8; KEYS];
        keys[..ed25519::PUBLIC_KEY].copy_from_slice(&ed25519::sign::public_key(&a));
        keys[ed25519::PUBLIC_KEY..].copy_from_slice(&mldsa::sign::public_key(&b));
        keys
    }

    pub fn sign(seed: &[u8; SEED], digest: &[u8; 32]) -> [u8; LEN] {
        let (a, b) = seeds(seed);
        let mut signature = [0u8; LEN];
        let (classical, lattice) = signature.split_at_mut(ed25519::SIGNATURE);
        classical.copy_from_slice(&ed25519::sign::sign(&a, &[CONTEXT, digest]));
        lattice.copy_from_slice(&mldsa::sign::sign(&b, CONTEXT, &[digest]).expect("the context is short"));
        signature
    }
}
