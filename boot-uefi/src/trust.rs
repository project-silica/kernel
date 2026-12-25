use crate::{efi, fail, print, print_u64};
use core::ffi::c_void;
use core::ptr;
use silica_formats::blake2s::{Blake2s, zero};
use silica_formats::{bootsig, tpm2};

pub static KEYS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/boot.keys"));

const SEALED_TO: u32 = 1 << 4 | 1 << 7 | 1 << 11;
const DOOR: u32 = 11;
const BLOB: usize = 512;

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
const LOADER_ONLY: u32 = efi::VARIABLE_NON_VOLATILE | efi::VARIABLE_BOOTSERVICE_ACCESS;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kept {
    Ours(usize),
    Other,
    Nothing,
    Unreadable,
}

fn get(rt: *const efi::RuntimeServices, name: &[u16], out: &mut [u8]) -> Kept {
    let (mut size, mut attrs) = (out.len(), 0u32);
    let st = unsafe { ((*rt).get_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, &mut attrs, &mut size, out.as_mut_ptr().cast()) };
    match st {
        efi::SUCCESS if attrs == LOADER_ONLY && size > 0 => Kept::Ours(size),
        efi::SUCCESS | efi::BUFFER_TOO_SMALL => Kept::Other,
        efi::NOT_FOUND => Kept::Nothing,
        _ => Kept::Unreadable,
    }
}

fn set(rt: *const efi::RuntimeServices, name: &[u16], data: &[u8]) -> bool {
    unsafe {
        let _ = ((*rt).set_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, 0, 0, ptr::null());
        data.is_empty()
            || ((*rt).set_variable)(name.as_ptr(), &efi::SILICA_VARIABLES, LOADER_ONLY, data.len(), data.as_ptr().cast::<c_void>())
                == efi::SUCCESS
    }
}

pub fn verify<'a>(file: &'a [u8], kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> (u64, &'a [u8]) {
    check(file, kernel, archive, cmdline).unwrap_or_else(|why| fail(why))
}

pub fn check<'a>(file: &'a [u8], kernel: &[u8], archive: &[u8], cmdline: &[u8]) -> Result<(u64, &'a [u8]), &'static str> {
    let Ok(keys) = <&[u8; bootsig::KEYS]>::try_from(KEYS) else {
        return Err("this loader was built without keys, and boots nothing");
    };
    match bootsig::verify(keys, file, kernel, archive, cmdline) {
        Ok(epoch) => Ok((epoch, &file[..bootsig::STATEMENT])),
        Err(e) => Err(e.text()),
    }
}

pub fn not_before(rt: *const efi::RuntimeServices, epoch: u64) {
    if too_old(rt, epoch) {
        crate::stop()
    }
    keep_epoch(rt, epoch);
}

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
    if epoch != 0 && !set(rt, &EPOCH, &epoch.to_le_bytes()) {
        print("WARNING: loader: the firmware cannot keep the epoch this machine has booted\r\n");
    }
}

pub struct Firmware(*mut efi::Tcg2);

impl tpm2::Transport for Firmware {
    fn run(&mut self, command: &[u8], answer: &mut [u8; tpm2::MAX]) -> Result<usize, tpm2::Error> {
        let st =
            unsafe { ((*self.0).submit_command)(self.0, command.len() as u32, command.as_ptr(), answer.len() as u32, answer.as_mut_ptr()) };
        if st != efi::SUCCESS {
            return Err(tpm2::Error::Malformed);
        }
        let n = u32::from_be_bytes([answer[2], answer[3], answer[4], answer[5]]) as usize;
        if (10..=answer.len()).contains(&n) { Ok(n) } else { Err(tpm2::Error::Malformed) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    Kept,
    ThisBoot,
}

pub fn tpm(boot: &crate::Boot) -> Option<tpm2::Tpm<Firmware>> {
    let proto: *mut efi::Tcg2 = boot.locate(&efi::TCG2)?;
    let mut capability = [0u8; 64];
    capability[0] = capability.len() as u8;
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

pub fn measure(tpm: &mut tpm2::Tpm<Firmware>, pcr: u32, data: &[u8], what: &str) {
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
    let st = unsafe { ((*proto).hash_log_extend_event)(proto, 0, data.as_ptr() as u64, data.len() as u64, event.as_ptr()) };
    if st != efi::SUCCESS {
        print("ERROR: loader: the firmware did not measure ");
        print(what);
        print("\r\n");
        crate::stop()
    }
}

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
