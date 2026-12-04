//! Signed boot manifest (`SILICA\BOOT.SIG`) verified by `boot-uefi`.
//!
//! Layout (136 bytes, little-endian):
//! - `0..8`:   magic `b"SILSIG01"`
//! - `8..40`:  BLAKE2s-256 of `KERNEL.ELF`
//! - `40..72`: BLAKE2s-256 of `RAMDISK.IMG` (or BLAKE2s-256 of empty slice)
//! - `72..136`: Ed25519 signature over `b"silica-boot-v1" || kernel_hash || ramdisk_hash`

use crate::blake2s::Blake2s;
use crate::ed25519;

/// Magic header for `SILICA\BOOT.SIG`.
pub const MAGIC: [u8; 8] = *b"SILSIG01";
/// Total size of a `SILICA\BOOT.SIG` file.
pub const BYTES: usize = 8 + 32 + 32 + 64;

/// Domain separation prefix for boot signatures.
const DOMAIN: &[u8; 14] = b"silica-boot-v1";

/// Deterministic development/CI signing seed. Production builds override
/// the trusted verification key via `SILICA_BOOT_PUBKEY` at compile time.
pub const DEV_SEED: [u8; 32] = *b"silica-dev-boot-signing-key-0001";

/// Build the 78-byte signed message from kernel and ramdisk images.
pub fn payload(kernel: &[u8], ramdisk: &[u8]) -> ([u8; 32], [u8; 32], [u8; 78]) {
    let kh = Blake2s::new().update(kernel).finish();
    let rh = Blake2s::new().update(ramdisk).finish();
    let mut msg = [0u8; 78];
    msg[..14].copy_from_slice(DOMAIN);
    msg[14..46].copy_from_slice(&kh);
    msg[46..78].copy_from_slice(&rh);
    (kh, rh, msg)
}

/// Sign a `(kernel, ramdisk)` pair into a 136-byte `SILICA\BOOT.SIG` blob.
pub fn sign(seed: &[u8; 32], kernel: &[u8], ramdisk: &[u8]) -> [u8; BYTES] {
    let (kh, rh, msg) = payload(kernel, ramdisk);
    let sig = ed25519::sign(seed, &msg);
    let mut out = [0u8; BYTES];
    out[..8].copy_from_slice(&MAGIC);
    out[8..40].copy_from_slice(&kh);
    out[40..72].copy_from_slice(&rh);
    out[72..136].copy_from_slice(&sig);
    out
}

/// Verify a `SILICA\BOOT.SIG` blob against `pubkey`, `kernel`, and `ramdisk`.
/// Fails closed on any length mismatch, magic mismatch, hash mismatch, or
/// invalid Ed25519 signature.
pub fn verify(pubkey: &[u8; 32], kernel: &[u8], ramdisk: &[u8], blob: &[u8]) -> bool {
    if blob.len() != BYTES || blob[..8] != MAGIC {
        return false;
    }
    let (kh, rh, msg) = payload(kernel, ramdisk);
    if blob[8..40] != kh || blob[40..72] != rh {
        return false;
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&blob[72..136]);
    ed25519::verify(pubkey, &msg, &sig)
}

/// Parse a 64-hex-character Ed25519 public key (for `SILICA_BOOT_PUBKEY`).
pub const fn parse_hex_pubkey(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let Some(hi) = hex_nibble(b[i * 2]) else { return None };
        let Some(lo) = hex_nibble(b[i * 2 + 1]) else { return None };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_rejects_tamper() {
        let pk = ed25519::public_key(&DEV_SEED);
        let kernel = b"fake-kernel-elf-bytes";
        let ramdisk = b"fake-ramdisk-bytes";
        let sig = sign(&DEV_SEED, kernel, ramdisk);
        assert!(verify(&pk, kernel, ramdisk, &sig));

        // 1-bit flip in kernel fails closed.
        let mut bad_k = kernel.to_vec();
        bad_k[5] ^= 1;
        assert!(!verify(&pk, &bad_k, ramdisk, &sig));

        // 1-bit flip in ramdisk fails closed.
        let mut bad_r = ramdisk.to_vec();
        bad_r[0] ^= 1;
        assert!(!verify(&pk, kernel, &bad_r, &sig));

        // 1-bit flip in signature fails closed.
        let mut bad_s = sig;
        bad_s[100] ^= 1;
        assert!(!verify(&pk, kernel, ramdisk, &bad_s));

        // Wrong key fails closed.
        let wrong_pk = ed25519::public_key(&[0x99; 32]);
        assert!(!verify(&wrong_pk, kernel, ramdisk, &sig));

        // Truncated blob fails closed.
        assert!(!verify(&pk, kernel, ramdisk, &sig[..BYTES - 1]));
    }
}
