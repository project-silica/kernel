//! What the loader refuses, measures and seals.
//!
//! - **Verified boot.** The kernel image, the boot archive and the command
//!   line boot only when `SILICA\BOOT.SIG` states exactly them and carries
//!   both signatures (Ed25519 and ML-DSA-87) of the keys this loader was
//!   built with (`silica_formats::bootsig`). There is no unsigned boot and
//!   no switch that allows one: a loader without keys boots nothing.
//! - **No going back.** A statement has an epoch; the machine keeps the
//!   highest it has booted (a variable only a loader reads) and boots none
//!   below it, so an old image with a known hole, still validly signed,
//!   does not come back.
//! - **Measured boot.** On a machine with a TPM the command line (PCR 8)
//!   and the statement (PCR 9) are measured through the firmware, after
//!   the firmware measured this loader (PCR 4) and its own state (PCR 7):
//!   a quote from the running system says what booted.
//! - **The machine's secret, sealed.** On a machine with a TPM the secret
//!   is an object of the TPM, opened only while PCRs 4, 7 and 11 are what
//!   they were when it was sealed: this loader, on this firmware, with
//!   these secure-boot settings, before anything else ran. The loader then
//!   extends PCR 11, so nothing after it this boot (the system's own TPM
//!   driver included) can open it again. Another loader, another
//!   operating system started from a stick, or the disk and the firmware's
//!   variables carried to another machine get nothing.

use crate::{efi, fail, print, print_u64};
use core::ffi::c_void;
use core::ptr;
use silica_formats::blake2s::{Blake2s, zero};
use silica_formats::{bootsig, tpm2};

/// The public keys of whoever may sign what this loader boots (`build.rs`).
pub static KEYS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/boot.keys"));

/// The PCRs the machine's secret is sealed to.
const SEALED_TO: u32 = 1 << 4 | 1 << 7 | 1 << 11;
/// The PCR that says whether the secret can still be opened this boot.
const DOOR: u32 = 11;
/// The longest sealed blob kept (a P-256 parent's are about 250 bytes).
const BLOB: usize = 512;

/// A variable's name: UCS-2, NUL-terminated.
const fn wide<const N: usize>(name: &[u8]) -> [u16; N] {
    assert!(name.len() < N);
    let mut w = [0u16; N];
    let mut i = 0;
    while i < name.len() {
        w[i] = name[i] as u16;
        i += 1;
    }
    w
}

const EPOCH: [u16; 16] = wide(b"SilicaBootEpoch");
const SEALED: [u16; 19] = wide(b"SilicaSealedSecret");
const SEALED_BEFORE: [u16; 25] = wide(b"SilicaSealedSecretBefore");
/// What a loader alone reads and writes: kept across boots, answered only
/// while boot services run.
const LOADER_ONLY: u32 = efi::VARIABLE_NON_VOLATILE | efi::VARIABLE_BOOTSERVICE_ACCESS;

/// What the firmware keeps under a name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// This many bytes, as only a loader keeps them.
    Ours(usize),
    /// Something a running system could have written, or too long.
    Other,
    Nothing,
    /// The firmware could not say.
    Unreadable,
}

fn get(rt: *const efi::RuntimeServices, name: &[u16], out: &mut [u8]) -> Kept {
    let (mut size, mut attrs) = (out.len(), 0u32);
    // SAFETY: runtime services are valid while boot services run; the name
    // is NUL-terminated, and `out` holds `size` bytes.
    let st = unsafe { ((*rt).get_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, &mut attrs, &mut size, out.as_mut_ptr().cast()) };
    match st {
        efi::SUCCESS if attrs == LOADER_ONLY && size > 0 => Kept::Ours(size),
        efi::SUCCESS | efi::BUFFER_TOO_SMALL => Kept::Other,
        efi::NOT_FOUND => Kept::Nothing,
        _ => Kept::Unreadable,
    }
}

/// Keep `data` under `name` (none: keep nothing), whatever was there.
fn set(rt: *const efi::RuntimeServices, name: &[u16], data: &[u8]) -> bool {
    // SAFETY: as in `get`. What is there is deleted first (size 0):
    // SetVariable cannot change a variable's attributes.
    unsafe {
        let _ = ((*rt).set_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, 0, 0, ptr::null());
        data.is_empty()
            || ((*rt).set_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, LOADER_ONLY, data.len(), data.as_ptr().cast::<c_void>())
                == efi::SUCCESS
    }
}

/// The epoch of the boot signature `file`, when it is this loader's keys'
/// statement of exactly `kernel`, `archive` and `cmdline`; and the
/// statement. Anything else ends the boot, with the reason.
pub fn verify<'a>(file: &'a [u8], kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> (u64, &'a [u8]) {
    check(file, kernel, archive, cmdline).unwrap_or_else(|why| fail(why))
}

/// [`verify`], saying why instead of stopping: for a system slot, whose
/// refusal leaves the other one to boot.
pub fn check<'a>(file: &'a [u8], kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> Result<(u64, &'a [u8]), &'static str> {
    let Ok(keys) = <&[u8; bootsig::KEYS]>::try_from(KEYS) else {
        return Err("this loader was built without keys, and boots nothing");
    };
    match bootsig::verify(keys, file, kernel, archive, cmdline) {
        Ok(epoch) => Ok((epoch, &file[..bootsig::STATEMENT])),
        Err(e) => Err(e.text()),
    }
}

/// Refuse an epoch below the highest this machine has booted; keep a
/// higher one. A firmware that cannot say what it keeps is believed to
/// keep nothing: the signature still stands, and a machine whose variable
/// store fails must still start.
pub fn not_before(rt: *const efi::RuntimeServices, epoch: u64) {
    if too_old(rt, epoch) {
        crate::stop()
    }
    keep_epoch(rt, epoch);
}

/// Whether `epoch` is below the highest this machine has booted (said).
pub fn too_old(rt: *const efi::RuntimeServices, epoch: u64) -> bool {
    let mut kept = [0u8; 8];
    match get(rt, &EPOCH, &mut kept) {
        Kept::Ours(8) if epoch < u64::from_le_bytes(kept) => {
            print("ERROR: loader: this image is of epoch ");
            print_u64(epoch);
            print(", and this machine has booted epoch ");
            print_u64(u64::from_le_bytes(kept));
            print(": an image that old is not booted again\r\n");
            true
        }
        _ => false,
    }
}

/// Keep `epoch` as the highest this machine has booted, when it is higher
/// than what is kept. Not done for a system slot on trial: a trial that
/// never comes up leaves the machine able to boot the one before it.
pub fn keep_epoch(rt: *const efi::RuntimeServices, epoch: u64) {
    let mut kept = [0u8; 8];
    match get(rt, &EPOCH, &mut kept) {
        Kept::Ours(8) if epoch <= u64::from_le_bytes(kept) => return,
        Kept::Unreadable => {
            print("WARNING: loader: the firmware could not say which epoch this machine has booted\r\n");
            return;
        }
        _ => {}
    }
    // Epoch 0 is where every machine starts: nothing to keep.
    if epoch != 0 && !set(rt, &EPOCH, &epoch.to_le_bytes()) {
        print("WARNING: loader: the firmware cannot keep the epoch this machine has booted\r\n");
    }
}

/// The machine's TPM, through the firmware.
pub struct Firmware(*mut efi::Tcg2);

impl tpm2::Transport for Firmware {
    fn run(&mut self, command: &[u8], answer: &mut [u8; tpm2::MAX]) -> Result<usize, tpm2::Error> {
        // SAFETY: the protocol is valid while boot services run; both
        // buffers are as long as said.
        let st =
            unsafe { ((*self.0).submit_command)(self.0, command.len() as u32, command.as_ptr(), answer.len() as u32, answer.as_mut_ptr()) };
        if st != efi::SUCCESS {
            return Err(tpm2::Error::Malformed);
        }
        // The answer says how long it is; no more than the buffer is read.
        let n = u32::from_be_bytes([answer[2], answer[3], answer[4], answer[5]]) as usize;
        if (10..=answer.len()).contains(&n) { Ok(n) } else { Err(tpm2::Error::Malformed) }
    }
}

/// Where the machine's secret came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    /// The TPM opened what it keeps, or keeps what was just made.
    Kept,
    /// Nothing could be kept: it is this boot's alone (said).
    ThisBoot,
}

/// The machine's TPM, when it has one the firmware speaks to with a
/// SHA-256 bank of PCRs.
pub fn tpm(boot: &crate::Boot) -> Option<tpm2::Tpm<Firmware>> {
    let proto: *mut efi::Tcg2 = boot.locate(&efi::TCG2)?;
    // EFI_TCG2_BOOT_SERVICE_CAPABILITY: its size first; TPMPresentFlag at
    // 16; ActivePcrBanks at 32 (structure version 1.1, 36 bytes).
    let mut capability = [0u8; 64];
    capability[0] = capability.len() as u8;
    // SAFETY: the protocol is valid while boot services run; the buffer is
    // as long as its first byte says.
    if unsafe { ((*proto).get_capability)(proto, capability.as_mut_ptr()) } != efi::SUCCESS || capability[16] == 0 {
        return None;
    }
    let banks = u32::from_le_bytes([capability[32], capability[33], capability[34], capability[35]]);
    if capability[0] < 36 || banks & efi::TCG2_SHA256 == 0 {
        print("WARNING: loader: this machine's TPM has no SHA-256 PCRs in use: nothing is measured or sealed\r\n");
        return None;
    }
    Some(tpm2::Tpm::new(Firmware(proto)))
}

/// Measure `data` into `pcr` (every bank in use), logged as `what`.
pub fn measure(tpm: &mut tpm2::Tpm<Firmware>, pcr: u32, data: &[u8], what: &str) {
    // EFI_TCG2_EVENT, packed: its size, the header's size (14), the
    // header's version (1), the PCR, the event's type, the event.
    let mut event = [0u8; 18 + 48];
    let text = &what.as_bytes()[..what.len().min(48)];
    let size = 18 + text.len();
    event[..4].copy_from_slice(&(size as u32).to_le_bytes());
    event[4..8].copy_from_slice(&14u32.to_le_bytes());
    event[8..10].copy_from_slice(&1u16.to_le_bytes());
    event[10..14].copy_from_slice(&pcr.to_le_bytes());
    event[14..18].copy_from_slice(&efi::EV_IPL.to_le_bytes());
    event[18..size].copy_from_slice(text);
    let proto = tpm.transport.0;
    // SAFETY: the protocol is valid while boot services run; `data` and
    // the event are as long as said.
    let st = unsafe { ((*proto).hash_log_extend_event)(proto, 0, data.as_ptr() as u64, data.len() as u64, event.as_ptr()) };
    if st != efi::SUCCESS {
        // What is not measured must not look measured: the secret sealed
        // to the door's PCR stays shut when the door cannot be closed.
        print("ERROR: loader: the firmware did not measure ");
        print(what);
        print("\r\n");
        crate::stop()
    }
}

/// The machine's secret from its TPM, into `out`: what the TPM keeps for
/// this loader on this firmware, else one made now and sealed. Then the
/// door is closed (PCR 11 extended), whatever happened.
///
/// When the TPM does not open what is kept (the firmware, the loader or
/// the secure-boot settings changed, or the variables came from another
/// machine), a new secret is made and what was kept is kept one more
/// generation: when the state it was sealed to returns, it opens again
/// and takes its place back. What was sealed to the old secret meanwhile
/// opens with its own recovery key, not with anything here.
///
/// `trusted`: whether a source of randomness the loader trusts went into
/// `seed`. The TPM's own generator is one more; with neither, a secret
/// made now would be guessable for good, and is this boot's alone.
pub fn machine_secret(
    tpm: &mut tpm2::Tpm<Firmware>,
    rt: *const efi::RuntimeServices,
    seed: &[u8; 32],
    trusted: bool,
    out: &mut [u8; 32],
) -> Secret {
    let got = sealed_secret(tpm, rt, seed, trusted, out);
    measure(tpm, DOOR, b"silica: the machine's secret is released", "silica: machine secret released");
    got
}

fn sealed_secret(
    tpm: &mut tpm2::Tpm<Firmware>,
    rt: *const efi::RuntimeServices,
    seed: &[u8; 32],
    mut trusted: bool,
    out: &mut [u8; 32],
) -> Secret {
    let nonce = |n: u8| -> [u8; 16] {
        let h = Blake2s::keyed(seed).update(b"tpm session").update(&[n]).finish();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&h[..16]);
        nonce
    };
    let mut opened = [0u8; tpm2::SECRET_MAX];
    let mut opens = |tpm: &mut tpm2::Tpm<Firmware>, blob: &[u8], n: u8, out: &mut [u8; 32]| {
        if tpm2::sealed_blob_pcr_mask(blob) != Some(SEALED_TO) {
            return false;
        }
        let ok = tpm.unseal(blob, &nonce(n), &mut opened) == Ok(32);
        if ok {
            out.copy_from_slice(&opened[..32]);
        }
        zero(&mut opened);
        ok
    };
    let (mut now, mut before) = ([0u8; BLOB], [0u8; BLOB]);
    let kept = get(rt, &SEALED, &mut now);
    if let Kept::Ours(n) = kept
        && opens(tpm, &now[..n], 1, out)
    {
        return Secret::Kept;
    }
    if let Kept::Ours(m) = get(rt, &SEALED_BEFORE, &mut before)
        && opens(tpm, &before[..m], 2, out)
    {
        print("loader: this machine is as it was when its earlier secret was sealed: that secret is its secret again\r\n");
        let swapped = set(rt, &SEALED, &before[..m]) && set(rt, &SEALED_BEFORE, if let Kept::Ours(n) = kept { &now[..n] } else { &[] });
        if !swapped {
            print("WARNING: loader: the firmware did not keep that exchange\r\n");
        }
        return Secret::Kept;
    }
    // A new one: the boot's seed and the TPM's own random bits.
    let mut made = Blake2s::keyed(seed);
    made.update(b"machine secret");
    if let Ok(n) = tpm.run(tpm2::get_random(32))
        && let Ok(random) = tpm2::parse_get_random(&tpm.answer[..n])
    {
        made.update(random);
        trusted |= random.len() == 32;
    }
    let mut made = made.finish();
    out.copy_from_slice(&made);
    zero(&mut made);
    if !trusted {
        print("WARNING: loader: no source of randomness the loader trusts: this machine's secret is not made to last; keys made from it last this boot only\r
");
        return Secret::ThisBoot;
    }
    if kept == Kept::Unreadable {
        print(
            "WARNING: loader: the firmware could not say what it keeps of this machine's secret: keys made from it last this boot only\r\n",
        );
        return Secret::ThisBoot;
    }
    if let Kept::Ours(_) = kept {
        print(
            "WARNING: loader: this machine's TPM does not open its secret: the firmware, the loader or the secure-boot settings changed, or it is another machine's. A new secret is made; what was sealed to the old one opens with its recovery key, or when the machine is as it was\r\n",
        );
    }
    let mut blob = [0u8; BLOB];
    let Ok(len) = tpm.seal(SEALED_TO, out, &nonce(3), &mut blob) else {
        print("WARNING: loader: this machine's TPM did not seal its secret: keys made from it last this boot only\r\n");
        return Secret::ThisBoot;
    };
    if let Kept::Ours(n) = kept {
        let _ = set(rt, &SEALED_BEFORE, &now[..n]);
    }
    if !set(rt, &SEALED, &blob[..len]) {
        print("WARNING: loader: the firmware cannot keep this machine's sealed secret: keys made from it last this boot only\r\n");
        return Secret::ThisBoot;
    }
    print("loader: made this machine's secret; its TPM opens it for this loader on this firmware alone\r\n");
    Secret::Kept
}
