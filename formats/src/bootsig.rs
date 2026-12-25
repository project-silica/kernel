use crate::blake2s::Blake2s;
use crate::{ed25519, mldsa};

pub const CONTEXT: &[u8] = b"silica boot v1";
const MAGIC: &[u8; 12] = b"SILICA BOOT\0";
const VERSION: u32 = 1;
pub const STATEMENT: usize = 144;
pub const LEN: usize = STATEMENT + ed25519::SIGNATURE + mldsa::SIGNATURE;
pub const KEYS: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Format,
    Signature,
    Kernel,
    Archive,
    CommandLine,
}

impl Refused {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub len: u64,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub epoch: u64,
    pub kernel: Piece,
    pub archive: Piece,
    pub cmdline: Piece,
}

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

pub fn statement(keys: &[u8; KEYS], file: &[u8]) -> Result<Statement, Refused> {
    let file: &[u8; LEN] = file.try_into().map_err(|_| Refused::Format)?;
    let (statement, signatures) = file.split_at(STATEMENT);
    if statement[..12] != *MAGIC || statement[12..16] != VERSION.to_le_bytes() {
        return Err(Refused::Format);
    }
    let (classical, lattice) = signatures.split_at(ed25519::SIGNATURE);
    let (key, lattice_key) = keys.split_at(ed25519::PUBLIC_KEY);
    let a = ed25519::verify(key.try_into().expect("split at its length"), &[CONTEXT, statement], classical.try_into().expect("split"));
    let b = mldsa::verify(lattice_key.try_into().expect("the rest"), CONTEXT, &[statement], lattice.try_into().expect("the rest"));
    if !(a & b) {
        return Err(Refused::Signature);
    }
    let n = |at: usize| u64::from_le_bytes(statement[at..at + 8].try_into().expect("8 bytes"));
    let piece = |at: usize| Piece { len: n(at), hash: statement[at + 8..at + 40].try_into().expect("32 bytes") };
    Ok(Statement { epoch: n(16), kernel: piece(24), archive: piece(64), cmdline: piece(104) })
}

#[cfg(any(test, feature = "sign"))]
pub mod sign {
    use super::*;

    pub const SEED: usize = 32;

    fn seeds(seed: &[u8; SEED]) -> ([u8; 32], [u8; 32]) {
        (Blake2s::keyed(seed).update(b"silica boot: ed25519").finish(), Blake2s::keyed(seed).update(b"silica boot: ml-dsa-87").finish())
    }

    pub fn keys(seed: &[u8; SEED]) -> [u8; KEYS] {
        let (a, b) = seeds(seed);
        let mut keys = [0u8; KEYS];
        keys[..ed25519::PUBLIC_KEY].copy_from_slice(&ed25519::sign::public_key(&a));
        keys[ed25519::PUBLIC_KEY..].copy_from_slice(&mldsa::sign::public_key(&b));
        keys
    }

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
