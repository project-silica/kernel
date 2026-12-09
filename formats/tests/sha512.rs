#[cfg(test)]
mod tests {
    use silica_formats::sha512::*;
    extern crate std;
    use std::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// FIPS 180-4's examples.
    #[test]
    fn fips_180_4_vectors() {
        assert_eq!(
            hash(&[b"abc"])[..],
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
        assert_eq!(
            hash(&[b""])[..],
            hex(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
        assert_eq!(
            hash(&[b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"])[..],
            hex(
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            )
        );
    }

    /// However the input is cut into updates, the hash is the same.
    #[test]
    fn updates_in_any_pieces() {
        let data: Vec<u8> = (0..600u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in (0..data.len()).step_by(3) {
            let whole = hash(&[&data[..len]]);
            for cut in [0, 1.min(len), len / 2, 111.min(len), 112.min(len), 127.min(len), 128.min(len)] {
                assert_eq!(hash(&[&data[..cut], &data[cut..len]]), whole, "{len} cut at {cut}");
            }
        }
    }
}
