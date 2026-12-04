//! A package's signature: what the package store checks before it takes a
//! bundle in.
//!
//! ```text
//! 0  Ed25519 signature (64 bytes) over "silica package v1" then the digest
//! 64 ML-DSA-87 signature (4627 bytes) over the digest, context "silica package v1"
//! ```
//!
//! The digest is the BLAKE2s-256 of the bundle's manifest, which names
//! every file of the bundle by its own digest: the bundle's identity. Both
//! signatures must verify, each under its own key, as for what boots
//! ([`crate::bootsig`]): neither a quantum computer nor a flaw found in
//! the younger scheme is enough alone. The context keeps a signature made
//! for one purpose from standing for another: a boot signature is no
//! package's, nor the other way round, even by one signer.

use crate::{ed25519, mldsa};

/// What both signatures are bound to.
pub const CONTEXT: &[u8] = b"silica package v1";
/// Bytes in a package's signature.
pub const LEN: usize = ed25519::SIGNATURE + mldsa::SIGNATURE;
/// Bytes in a signer's public keys: the Ed25519 key, then the ML-DSA-87 key.
pub const KEYS: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;

/// Whether `signature` is the signature by `keys` of the bundle whose
/// manifest has `digest`.
pub fn verify(keys: &[u8; KEYS], digest: &[u8; 32], signature: &[u8; LEN]) -> bool {
    let (classical, lattice) = signature.split_at(ed25519::SIGNATURE);
    let (key, lattice_key) = keys.split_at(ed25519::PUBLIC_KEY);
    // Both are checked whatever the first says: which one failed is no
    // one's to learn.
    let a = ed25519::verify(key.try_into().expect("split at its length"), &[CONTEXT, digest], classical.try_into().expect("split"));
    let b = mldsa::verify(lattice_key.try_into().expect("the rest"), CONTEXT, &[digest], lattice.try_into().expect("the rest"));
    a & b
}

/// Signing: for the tool that makes bundles.
#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;
    use crate::blake2s::Blake2s;

    /// What a signer's keys are made from: 32 secret bytes.
    pub const SEED: usize = 32;

    fn seeds(seed: &[u8; SEED]) -> ([u8; 32], [u8; 32]) {
        (
            Blake2s::keyed(seed).update(b"silica package: ed25519").finish(),
            Blake2s::keyed(seed).update(b"silica package: ml-dsa-87").finish(),
        )
    }

    /// The public keys of `seed`: what a machine is given to check with.
    pub fn keys(seed: &[u8; SEED]) -> [u8; KEYS] {
        let (a, b) = seeds(seed);
        let mut keys = [0u8; KEYS];
        keys[..ed25519::PUBLIC_KEY].copy_from_slice(&ed25519::sign::public_key(&a));
        keys[ed25519::PUBLIC_KEY..].copy_from_slice(&mldsa::sign::public_key(&b));
        keys
    }

    /// The signature, by `seed`, of the bundle whose manifest has `digest`.
    pub fn sign(seed: &[u8; SEED], digest: &[u8; 32]) -> [u8; LEN] {
        let (a, b) = seeds(seed);
        let mut signature = [0u8; LEN];
        let (classical, lattice) = signature.split_at_mut(ed25519::SIGNATURE);
        classical.copy_from_slice(&ed25519::sign::sign(&a, &[CONTEXT, digest]));
        lattice.copy_from_slice(&mldsa::sign::sign(&b, CONTEXT, &[digest]).expect("the context is short"));
        signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_these_keys_signed_as_a_package_is_one() {
        let seed = [7u8; 32];
        let keys = sign::keys(&seed);
        let digest = [0x5Au8; 32];
        let signature = sign::sign(&seed, &digest);
        assert!(verify(&keys, &digest, &signature));
        let mut other = digest;
        other[31] ^= 1;
        assert!(!verify(&keys, &other, &signature));
        // Another signer; and each key alone replaced.
        let theirs = sign::keys(&[8u8; 32]);
        assert!(!verify(&theirs, &digest, &signature));
        for half in [0..ed25519::PUBLIC_KEY, ed25519::PUBLIC_KEY..KEYS] {
            let mut mixed = keys;
            mixed[half.clone()].copy_from_slice(&theirs[half]);
            assert!(!verify(&mixed, &digest, &signature));
        }
        for at in (0..LEN).step_by(41) {
            let mut bad = signature;
            bad[at] ^= 1 << (at % 8);
            assert!(!verify(&keys, &digest, &bad), "byte {at}");
        }
        // A boot signer's signatures over the same bytes are not a
        // package's: the seed is the same, the purpose is not.
        let boot = crate::bootsig::sign::keys(&seed);
        assert_ne!(boot[..], keys[..]);
    }
}
