//! The boot signature (`SILICA\BOOT.SIG` on the boot volume): what the
//! loader checks before it hands the machine to a kernel.
//!
//! A statement of exactly what boots, and two signatures over it:
//!
//! ```text
//! statement (144 bytes)
//!   0   "SILICA BOOT\0"
//!   12  version, u32 (1)
//!   16  epoch, u64: a machine that has booted epoch n boots none below n
//!   24  kernel image:  length u64, BLAKE2s-256
//!   64  boot archive:  length u64, BLAKE2s-256
//!   104 command line:  length u64, BLAKE2s-256
//! 144 Ed25519 signature (64 bytes) over "silica boot v1" then the statement
//! 208 ML-DSA-87 signature (4627 bytes) over the statement, context "silica boot v1"
//! ```
//!
//! Integers are little-endian. Both signatures must verify, each under
//! its own key: forging a boot takes breaking both an elliptic curve and
//! a lattice problem, so neither a quantum computer nor a flaw found in
//! the younger scheme is enough alone. The command line is signed because
//! it decides what the kernel does (`iommu=off`); a missing file is the
//! empty one, and is signed as such.
use crate::blake2s::Blake2s;
use crate::{ed25519, mldsa};

/// What both signatures name as their purpose.
pub const CONTEXT: &[u8] = b"silica boot v1";
const MAGIC: &[u8; 12] = b"SILICA BOOT\0";
const VERSION: u32 = 1;
/// The statement's length.
pub const STATEMENT: usize = 144;
/// The file's length.
pub const LEN: usize = STATEMENT + ed25519::SIGNATURE + mldsa::SIGNATURE;
/// The two public keys a loader is built with: Ed25519's, then ML-DSA-87's.
pub const KEYS: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;

/// Why a boot is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No signature, or not one of this format and version.
    Format,
    /// A signature is not this loader's keys' over the statement.
    Signature,
    /// The kernel image is not the one signed.
    Kernel,
    /// The boot archive is not the one signed.
    Archive,
    /// The command line is not the one signed.
    CommandLine,
}

impl Refused {
    /// The refusal, for whoever reads the console.
    pub fn text(self) -> &'static str {
        match self {
            Refused::Format => "the boot volume has no boot signature of this loader's format",
            Refused::Signature => "the boot signature is not by this loader's keys",
            Refused::Kernel => "the kernel image is not the one that was signed",
            Refused::Archive => "the boot archive is not the one that was signed",
            Refused::CommandLine => "the command line is not the one that was signed",
        }
    }
}

#[cfg(any(test, feature = "sign"))]
fn entry(bytes: &[u8]) -> [u8; 40] {
    let mut e = [0u8; 40];
    e[..8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    e[8..].copy_from_slice(&Blake2s::new().update(bytes).finish());
    e
}

/// One of the three things a statement names: its length and its
/// BLAKE2s-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub len: u64,
    pub hash: [u8; 32],
}

/// What a boot signature states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub epoch: u64,
    pub kernel: Piece,
    pub archive: Piece,
    pub cmdline: Piece,
}

/// The epoch of the statement in `file`, when `file` is a boot signature
/// by `keys` of exactly this kernel image, boot archive and command line.
pub fn verify(keys: &[u8; KEYS], file: &[u8], kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> Result<u64, Refused> {
    let s = statement(keys, file)?;
    for (piece, bytes, what) in
        [(s.kernel, kernel, Refused::Kernel), (s.archive, archive, Refused::Archive), (s.cmdline, cmdline, Refused::CommandLine)]
    {
        if piece.len != bytes.len() as u64 || piece.hash != Blake2s::new().update(bytes).finish() {
            return Err(what);
        }
    }
    Ok(s.epoch)
}

/// What `file` states, when it is a boot signature by `keys`: for whoever
/// has the three pieces somewhere other than in memory at once (a slot
/// just written, hashed as it is read back) and compares each with what
/// is stated here.
pub fn statement(keys: &[u8; KEYS], file: &[u8]) -> Result<Statement, Refused> {
    let file: &[u8; LEN] = file.try_into().map_err(|_| Refused::Format)?;
    let (statement, signatures) = file.split_at(STATEMENT);
    if statement[..12] != *MAGIC || statement[12..16] != VERSION.to_le_bytes() {
        return Err(Refused::Format);
    }
    let (classical, lattice) = signatures.split_at(ed25519::SIGNATURE);
    let (key, lattice_key) = keys.split_at(ed25519::PUBLIC_KEY);
    // Both are checked whatever the first says: which one failed is no
    // one's to learn.
    let a = ed25519::verify(key.try_into().expect("split at its length"), &[CONTEXT, statement], classical.try_into().expect("split"));
    let b = mldsa::verify(lattice_key.try_into().expect("the rest"), CONTEXT, &[statement], lattice.try_into().expect("the rest"));
    if !(a & b) {
        return Err(Refused::Signature);
    }
    let n = |at: usize| u64::from_le_bytes(statement[at..at + 8].try_into().expect("8 bytes"));
    let piece = |at: usize| Piece { len: n(at), hash: statement[at + 8..at + 40].try_into().expect("32 bytes") };
    Ok(Statement { epoch: n(16), kernel: piece(24), archive: piece(64), cmdline: piece(104) })
}

/// Signing: for the tool that builds an image.
#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;

    /// What an image's signing key is made from: 32 secret bytes, from
    /// which the key of each scheme is derived.
    pub const SEED: usize = 32;

    fn seeds(seed: &[u8; SEED]) -> ([u8; 32], [u8; 32]) {
        (Blake2s::keyed(seed).update(b"silica boot: ed25519").finish(), Blake2s::keyed(seed).update(b"silica boot: ml-dsa-87").finish())
    }

    /// The public keys of `seed`: what a loader is built with.
    pub fn keys(seed: &[u8; SEED]) -> [u8; KEYS] {
        let (a, b) = seeds(seed);
        let mut keys = [0u8; KEYS];
        keys[..ed25519::PUBLIC_KEY].copy_from_slice(&ed25519::sign::public_key(&a));
        keys[ed25519::PUBLIC_KEY..].copy_from_slice(&mldsa::sign::public_key(&b));
        keys
    }

    /// The boot signature, by `seed`, of this kernel image, boot archive
    /// and command line at `epoch`.
    pub fn sign(seed: &[u8; SEED], epoch: u64, kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> [u8; LEN] {
        let (a, b) = seeds(seed);
        let mut file = [0u8; LEN];
        let (statement, signatures) = file.split_at_mut(STATEMENT);
        statement[..12].copy_from_slice(MAGIC);
        statement[12..16].copy_from_slice(&VERSION.to_le_bytes());
        statement[16..24].copy_from_slice(&epoch.to_le_bytes());
        statement[24..64].copy_from_slice(&entry(kernel));
        statement[64..104].copy_from_slice(&entry(archive));
        statement[104..144].copy_from_slice(&entry(cmdline));
        let (classical, lattice) = signatures.split_at_mut(ed25519::SIGNATURE);
        classical.copy_from_slice(&ed25519::sign::sign(&a, &[CONTEXT, statement]));
        lattice.copy_from_slice(&mldsa::sign::sign(&b, CONTEXT, &[statement]).expect("the context is short"));
        file
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
