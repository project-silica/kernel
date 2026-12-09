#[cfg(test)]
mod tests {
    use silica_formats::bootsig::{sign, *};

    #[test]
    fn only_what_was_signed_by_these_keys_boots() {
        let seed = [7u8; 32];
        let keys = sign::keys(&seed);
        let (kernel, archive, cmdline) = (&[1u8; 5000][..], &[2u8; 9000][..], &b"console=serial"[..]);
        let file = sign::sign(&seed, 3, kernel, archive, cmdline);
        assert_eq!(verify(&keys, &file, kernel, archive, cmdline), Ok(3));
        assert_eq!(verify(&keys, &file, &kernel[1..], archive, cmdline), Err(Refused::Kernel));
        assert_eq!(verify(&keys, &file, kernel, &[2u8; 9001], cmdline), Err(Refused::Archive));
        assert_eq!(verify(&keys, &file, kernel, archive, b"console=serial iommu=off"), Err(Refused::CommandLine));
        assert_eq!(verify(&keys, &file, kernel, archive, b""), Err(Refused::CommandLine));
        assert_eq!(verify(&keys, &file[..LEN - 1], kernel, archive, cmdline), Err(Refused::Format));
        assert_eq!(verify(&keys, &[], kernel, archive, cmdline), Err(Refused::Format));
        // Another signer; and each key alone replaced (one scheme broken
        // is not enough).
        let other = sign::keys(&[8u8; 32]);
        assert_eq!(verify(&other, &file, kernel, archive, cmdline), Err(Refused::Signature));
        let mut half = keys;
        half[..32].copy_from_slice(&other[..32]);
        assert_eq!(verify(&half, &file, kernel, archive, cmdline), Err(Refused::Signature));
        let mut half = keys;
        half[32..].copy_from_slice(&other[32..]);
        assert_eq!(verify(&half, &file, kernel, archive, cmdline), Err(Refused::Signature));
        // Any bit of the file.
        for at in (0..LEN).step_by(53).chain(0..STATEMENT) {
            let mut bad = file;
            bad[at] ^= 1 << (at % 8);
            assert!(verify(&keys, &bad, kernel, archive, cmdline).is_err(), "byte {at}");
        }
        // The epoch is signed: an old statement cannot be given a new one.
        let mut bad = file;
        bad[16] = 9;
        assert_eq!(verify(&keys, &bad, kernel, archive, cmdline), Err(Refused::Signature));
    }
}
