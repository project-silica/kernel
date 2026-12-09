#[cfg(test)]
mod tests {
    use silica_formats::shake::*;
    extern crate std;
    use std::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn empty_input_vectors() {
        let mut out = [0u8; 32];
        Shake::shake128().squeeze(&mut out);
        assert_eq!(out[..], hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
        Shake::shake256().squeeze(&mut out);
        assert_eq!(out[..], hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"));
    }

    /// Output taken in pieces is the output taken at once, across blocks.
    #[test]
    fn squeezed_in_any_pieces() {
        let mut whole = [0u8; 500];
        Shake::shake256().absorb(b"abc").squeeze(&mut whole);
        let mut s = Shake::shake256();
        s.absorb(b"a").absorb(b"bc");
        let mut parts = [0u8; 500];
        let mut at = 0;
        for n in [1, 135, 1, 136, 137, 90] {
            s.squeeze(&mut parts[at..at + n]);
            at += n;
        }
        assert_eq!(parts, whole);
    }
}
