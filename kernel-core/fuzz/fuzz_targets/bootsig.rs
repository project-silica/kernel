//! The boot signature (`silica_formats::bootsig`): the loader reads
//! `SILICA\BOOT.SIG` from a volume anyone with the disk can write, so
//! whatever the bytes are, `verify` decides without panicking, and what
//! it accepts is exactly what was signed.
//!
//! Random bytes fall at the first check, so the input is also read as a
//! list of changes to a file that does verify: the lattice signature's
//! decoders (hints, the range of z) and the curve's (the point, the
//! scalar's range) are reached with everything else in order.
#![no_main]

use std::sync::OnceLock;

use silica_formats::bootsig::{self, sign};
use silica_formats::{ed25519, mldsa};

const KERNEL: &[u8] = b"a kernel image";
const ARCHIVE: &[u8] = b"a boot archive";
const CMDLINE: &[u8] = b"console=serial";

struct Signed {
    keys: [u8; bootsig::KEYS],
    file: [u8; bootsig::LEN],
}

fn signed() -> &'static Signed {
    static SIGNED: OnceLock<Signed> = OnceLock::new();
    SIGNED.get_or_init(|| {
        let seed = [0x51; sign::SEED];
        Signed { keys: sign::keys(&seed), file: sign::sign(&seed, 7, KERNEL, ARCHIVE, CMDLINE) }
    })
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = signed();
    // The bytes as they are, as the file and as each scheme's signature.
    assert!(bootsig::verify(&s.keys, data, KERNEL, ARCHIVE, CMDLINE).is_err() || data == s.file);
    if let Some((sig, rest)) = data.split_first_chunk::<{ ed25519::SIGNATURE }>() {
        if let Some((key, message)) = rest.split_first_chunk::<{ ed25519::PUBLIC_KEY }>() {
            let _ = ed25519::verify(key, &[message], sig);
        }
    }
    // The bytes as changes to the file that verifies: (where, what) pairs.
    let mut file = s.file;
    for change in data.chunks_exact(3).take(8) {
        let at = u16::from_le_bytes([change[0], change[1]]) as usize % bootsig::LEN;
        file[at] = change[2];
    }
    match bootsig::verify(&s.keys, &file, KERNEL, ARCHIVE, CMDLINE) {
        // Both schemes are strongly unforgeable: no other file is these
        // keys' word, not even another encoding of the same signatures.
        Ok(epoch) => assert!(epoch == 7 && file == s.file, "a file that was not signed verifies"),
        Err(_) => assert!(file != s.file, "the signed file does not verify"),
    }
    // The same changes to the lattice signature under a key of the input's
    // choosing: the key's decoder, with a signature in order.
    if data.len() >= 4 {
        let mut key = [0u8; mldsa::PUBLIC_KEY];
        key.copy_from_slice(&s.keys[ed25519::PUBLIC_KEY..]);
        for change in data.chunks_exact(3).skip(8).take(4) {
            let at = u16::from_le_bytes([change[0], change[1]]) as usize % mldsa::PUBLIC_KEY;
            key[at] = change[2];
        }
        let sig: &[u8; mldsa::SIGNATURE] = file[bootsig::STATEMENT + ed25519::SIGNATURE..].try_into().expect("its length");
        let _ = mldsa::verify(&key, bootsig::CONTEXT, &[&file[..bootsig::STATEMENT]], sig);
    }
});
