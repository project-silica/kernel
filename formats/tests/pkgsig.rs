#[cfg(test)]
mod tests {
    use silica_formats::ed25519;
    use silica_formats::pkgsig::{sign, *};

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
        let boot = silica_formats::bootsig::sign::keys(&seed);
        assert_ne!(boot[..], keys[..]);
    }
}
