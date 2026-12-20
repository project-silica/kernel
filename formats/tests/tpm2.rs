//! Every command against a TPM. The host prerequisite check requires
//! `swtpm`, and a failed launch must not count as a successful test.
use silica_formats::tpm2::{self as cmd, Command, Error};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command as Process, Stdio};

struct Tpm {
    child: Child,
    sock: UnixStream,
    dir: std::path::PathBuf,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Tpm {
    fn start(name: &str) -> Self {
        // Pass an already connected endpoint to swtpm. There is no
        // filesystem socket name, address length limit or listen race.
        let (sock, peer) = UnixStream::pair().unwrap();
        let dir = std::env::temp_dir().join(format!("silica-tpm2-{name}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // Command maps only standard I/O, while swtpm reserves descriptors
        // 0..=2. Move the socket to fd 3 in the child at exec, never by
        // clearing CLOEXEC in this multithreaded process. The shell handles
        // only constant redirections. No test data is interpreted as code.
        let child = Process::new("sh")
            .current_dir(&dir)
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "tpm2"])
            .args(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=.", "--fd", "3", "--flags", "not-need-init"])
            .spawn()
            .unwrap_or_else(|e| {
                let _ = std::fs::remove_dir(&dir);
                panic!("cannot start swtpm: {e}");
            });
        Self { child, sock, dir }
    }

    fn run(&mut self, mut c: Command) -> Vec<u8> {
        self.sock.write_all(c.finish().unwrap()).unwrap();
        let mut head = [0u8; 10];
        self.sock.read_exact(&mut head).unwrap();
        let n = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
        let mut all = head.to_vec();
        all.resize(n, 0);
        self.sock.read_exact(&mut all[10..]).unwrap();
        // What a real TPM answers is what the fuzzer starts from
        // (`TPM2_SEEDS=<directory>`: one file per answer).
        if let Some(dir) = std::env::var_os("TPM2_SEEDS") {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::fs::write(std::path::Path::new(&dir).join(format!("answer-{n:03}")), &all).unwrap();
        }
        all
    }

    fn ok(&mut self, c: Command, tag: u16) {
        let r = self.run(c);
        cmd::Response::new(&r, tag, 0).unwrap();
    }
}

#[test]
fn tpm_channel_survives_a_long_state_path() {
    let mut t = Tpm::start(&"deep".repeat(32));
    let state = t.dir.clone();
    t.ok(cmd::startup(), cmd::ST_NO_SESSIONS);
    drop(t);
    assert!(!state.exists());
}

#[test]
fn seal_unseal_and_quote_are_the_tpms_own() {
    let mut t = Tpm::start("a");
    t.ok(cmd::startup(), cmd::ST_NO_SESSIONS);
    assert_eq!(cmd::parse_get_random(&t.run(cmd::get_random(16))).unwrap().len(), 16);
    cmd::parse_get_property(&t.run(cmd::get_property(cmd::PT_MANUFACTURER))).unwrap();
    assert_eq!(cmd::parse_pcr_read(&t.run(cmd::pcr_read(16))).unwrap(), [0; 32]);
    t.ok(cmd::pcr_extend(16, &[1; 32]), cmd::ST_SESSIONS);
    // A PCR is extended as the specification says: SHA-256(old || new).
    let extended = cmd::parse_pcr_read(&t.run(cmd::pcr_read(16))).unwrap();
    // SHA-256 of 32 zero bytes, then 32 of 1 (by OpenSSL).
    let expected = [
        0x5c, 0x85, 0x95, 0x5f, 0x70, 0x92, 0x83, 0xec, 0xce, 0x2b, 0x74, 0xf1, 0xb1, 0x55, 0x29, 0x18, 0x81, 0x9f, 0x39, 0x09, 0x11, 0x81,
        0x6e, 0x7b, 0xb4, 0x66, 0x80, 0x5a, 0x38, 0xab, 0x87, 0xf3,
    ];
    assert_eq!(extended, expected);

    let (srk, x) = {
        let r = t.run(cmd::create_primary(cmd::RH_OWNER, false));
        let (h, public) = cmd::parse_create_primary(&r).unwrap();
        (h, cmd::ecc_point(public).unwrap().0)
    };
    let mask = 1 << 16 | 1 << 0;
    let trial = cmd::parse_start_session(&t.run(cmd::start_session(true, &[3; 16]))).unwrap();
    t.ok(cmd::policy_pcr(trial, mask), cmd::ST_NO_SESSIONS);
    let digest = cmd::parse_policy_get_digest(&t.run(cmd::policy_get_digest(trial))).unwrap();
    t.ok(cmd::flush_context(trial), cmd::ST_NO_SESSIONS);
    let secret = b"the volume's key, thirty-two b.!";
    let (private, public) = {
        let r = t.run(cmd::create_sealed(srk, &digest, secret));
        let (a, b) = cmd::parse_create(&r).unwrap();
        (a.to_vec(), b.to_vec())
    };
    assert!(!private.windows(8).any(|w| w == &secret[..8]), "the blob holds the secret in the clear");

    let unseal = |t: &mut Tpm, private: &[u8]| -> Result<Vec<u8>, Error> {
        let object = cmd::parse_load(&t.run(cmd::load(srk, private, &public)))?;
        let session = cmd::parse_start_session(&t.run(cmd::start_session(false, &[4; 16])))?;
        t.ok(cmd::policy_pcr(session, mask), cmd::ST_NO_SESSIONS);
        let r = t.run(cmd::unseal(object, session));
        let out = cmd::parse_unseal(&r).map(<[u8]>::to_vec);
        if out.is_err() {
            t.ok(cmd::flush_context(session), cmd::ST_NO_SESSIONS);
        }
        t.ok(cmd::flush_context(object), cmd::ST_NO_SESSIONS);
        out
    };
    assert_eq!(unseal(&mut t, &private).unwrap(), secret);
    // Changed anywhere, the TPM does not take the blob.
    for at in [0, private.len() / 2, private.len() - 1] {
        let mut bad = private.clone();
        bad[at] ^= 1;
        assert!(unseal(&mut t, &bad).is_err(), "byte {at}");
    }
    // Without the policy there is no way in: the object has no password.
    let object = cmd::parse_load(&t.run(cmd::load(srk, &private, &public))).unwrap();
    let mut c = Command::new(cmd::ST_SESSIONS, cmd::CC_UNSEAL);
    c.u32(object).auth(&[None]);
    assert!(matches!(cmd::parse_unseal(&t.run(c)), Err(Error::Tpm(_))));
    t.ok(cmd::flush_context(object), cmd::ST_NO_SESSIONS);
    // The PCR moves on: the policy no longer holds.
    t.ok(cmd::pcr_extend(16, &[2; 32]), cmd::ST_SESSIONS);
    let e = unseal(&mut t, &private).unwrap_err();
    assert!(e.policy(), "{e:x?}");

    // A quote, by a key that is the same every time it is derived.
    let (ak, ax) = {
        let r = t.run(cmd::create_primary(cmd::RH_ENDORSEMENT, true));
        let (h, public) = cmd::parse_create_primary(&r).unwrap();
        (h, cmd::ecc_point(public).unwrap().0)
    };
    assert_ne!(ax, x);
    let r = t.run(cmd::quote(ak, b"a verifier's nonce", mask));
    let q = cmd::parse_quote(&r).unwrap();
    assert_eq!(&q.attest[..4], &[0xff, b'T', b'C', b'G']);
    assert!(q.attest.windows(18).any(|w| w == b"a verifier's nonce"));
    assert!(q.r.len() <= 32 && q.s.len() <= 32);
    let r = t.run(cmd::create_primary(cmd::RH_ENDORSEMENT, true));
    let (again, public) = cmd::parse_create_primary(&r).unwrap();
    assert_eq!(cmd::ecc_point(public).unwrap().0, ax);
    t.ok(cmd::flush_context(again), cmd::ST_NO_SESSIONS);

    // What a driver ended in the middle leaves loaded, its successor finds.
    let (h, n) = cmd::parse_handles(&t.run(cmd::handles(cmd::HT_TRANSIENT))).unwrap();
    assert_eq!(n, 2, "{h:x?}");
    for h in &h[..n] {
        t.ok(cmd::flush_context(*h), cmd::ST_NO_SESSIONS);
    }
    assert_eq!(cmd::parse_handles(&t.run(cmd::handles(cmd::HT_TRANSIENT))).unwrap().1, 0);
    cmd::parse_start_session(&t.run(cmd::start_session(false, &[4; 16]))).unwrap();
    let (h, n) = cmd::parse_handles(&t.run(cmd::handles(cmd::HT_LOADED_SESSION))).unwrap();
    assert_eq!(n, 1);
    t.ok(cmd::flush_context(h[0]), cmd::ST_NO_SESSIONS);
}

/// A blob sealed by one TPM is nothing to another.
#[test]
fn another_tpm_does_not_open_it() {
    let (mut a, mut b) = (Tpm::start("b"), Tpm::start("c"));
    let mut sealed = Vec::new();
    for t in [&mut a, &mut b] {
        t.ok(cmd::startup(), cmd::ST_NO_SESSIONS);
        let r = t.run(cmd::create_primary(cmd::RH_OWNER, false));
        let srk = cmd::parse_create_primary(&r).unwrap().0;
        if sealed.is_empty() {
            let trial = cmd::parse_start_session(&t.run(cmd::start_session(true, &[3; 16]))).unwrap();
            t.ok(cmd::policy_pcr(trial, 1), cmd::ST_NO_SESSIONS);
            let digest = cmd::parse_policy_get_digest(&t.run(cmd::policy_get_digest(trial))).unwrap();
            let r = t.run(cmd::create_sealed(srk, &digest, b"secret"));
            let (private, public) = cmd::parse_create(&r).unwrap();
            sealed = [private.to_vec(), public.to_vec()].to_vec();
            cmd::parse_load(&t.run(cmd::load(srk, &sealed[0], &sealed[1]))).unwrap();
        } else {
            assert!(cmd::parse_load(&t.run(cmd::load(srk, &sealed[0], &sealed[1]))).is_err());
        }
    }
}

/// Whatever answers, no parser reads past it or takes it for more than
/// it is.
#[test]
fn responses_are_read_within_their_bounds() {
    let mut ok = [0u8; 64];
    ok[..2].copy_from_slice(&cmd::ST_NO_SESSIONS.to_be_bytes());
    for len in 0..ok.len() {
        ok[2..6].copy_from_slice(&(len as u32).to_be_bytes());
        // A size field of 0xffff in every place a length can be.
        for fill in [0u8, 0xff] {
            let mut r = ok;
            r[10..].fill(fill);
            let r = &r[..len];
            let _ = cmd::parse_get_random(r);
            let _ = cmd::parse_get_property(r);
            let _ = cmd::parse_pcr_read(r);
            let _ = cmd::parse_create_primary(r);
            let _ = cmd::parse_start_session(r);
            let _ = cmd::parse_policy_get_digest(r);
            let _ = cmd::parse_create(r);
            let _ = cmd::parse_load(r);
            let _ = cmd::parse_unseal(r);
            let _ = cmd::parse_quote(r);
            let _ = cmd::parse_handles(r);
            let _ = cmd::ecc_point(r);
        }
    }
    // A command that would not fit says so instead of being cut.
    let mut c = Command::new(cmd::ST_NO_SESSIONS, cmd::CC_GET_RANDOM);
    c.bytes(&[0; cmd::MAX]);
    assert_eq!(c.finish().err(), Some(Error::TooLarge));
}

impl cmd::Transport for Tpm {
    fn run(&mut self, command: &[u8], answer: &mut [u8; cmd::MAX]) -> Result<usize, Error> {
        self.sock.write_all(command).map_err(|_| Error::Malformed)?;
        let mut head = [0u8; 10];
        self.sock.read_exact(&mut head).map_err(|_| Error::Malformed)?;
        let n = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
        let rest = answer.get_mut(..n).ok_or(Error::Malformed)?;
        rest[..10].copy_from_slice(&head);
        self.sock.read_exact(&mut rest[10..]).map_err(|_| Error::Malformed)?;
        Ok(n)
    }
}

/// What the loader and the driver both do, whole: a secret sealed to PCRs
/// opens while they stand, never after, never changed, never elsewhere,
/// and the TPM is left with nothing loaded each time.
#[test]
fn sealed_to_the_machine_as_it_is() {
    let (mut a, mut b) = (Tpm::start("seal-a"), Tpm::start("seal-b"));
    a.ok(cmd::startup(), cmd::ST_NO_SESSIONS);
    b.ok(cmd::startup(), cmd::ST_NO_SESSIONS);
    let (mut a, mut b) = (cmd::Tpm::new(a), cmd::Tpm::new(b));
    let mask = 1 << 4 | 1 << 7 | 1 << 11;
    let secret = [0xa5u8; 32];
    let (mut blob, mut out) = ([0u8; 512], [0u8; cmd::SECRET_MAX]);
    let n = a.seal(mask, &secret, &[1; 16], &mut blob).unwrap();
    let blob = &blob[..n];
    assert_eq!(cmd::sealed_blob_pcr_mask(blob), Some(mask));
    // A blob sealed to a weaker PCR mask reports that mask and fails a check
    // against the required boot mask.
    let mut weak_buf = [0u8; 512];
    let wn = a.seal(1 << 4, &secret, &[9; 16], &mut weak_buf).unwrap();
    assert_eq!(cmd::sealed_blob_pcr_mask(&weak_buf[..wn]), Some(1 << 4));
    assert_ne!(cmd::sealed_blob_pcr_mask(&weak_buf[..wn]), Some(mask));
    assert!(!blob.windows(8).any(|w| w == &secret[..8]));
    assert_eq!(a.unseal(blob, &[2; 16], &mut out), Ok(32));
    assert_eq!(out[..32], secret);
    let loaded = |t: &mut cmd::Tpm<Tpm>| {
        [cmd::HT_TRANSIENT, cmd::HT_LOADED_SESSION].map(|kind| {
            let n = t.run(cmd::handles(kind)).unwrap();
            cmd::parse_handles(&t.answer[..n]).unwrap().1
        })
    };
    assert_eq!(loaded(&mut a), [0, 0], "keys or sessions were left in the TPM");
    // No room for the secret, no room for the blob, no secret, no PCR.
    assert_eq!(a.unseal(blob, &[2; 16], &mut out[..31]), Err(Error::TooLarge));
    assert_eq!(a.seal(mask, &secret, &[1; 16], &mut [0; 64]), Err(Error::TooLarge));
    assert_eq!(a.seal(mask, &[], &[1; 16], &mut [0; 512]), Err(Error::TooLarge));
    assert_eq!(a.seal(0, &secret, &[1; 16], &mut [0; 512]), Err(Error::TooLarge));
    assert_eq!(a.seal(1 << 24, &secret, &[1; 16], &mut [0; 512]), Err(Error::TooLarge));
    // Changed anywhere, cut anywhere: never the secret.
    for at in 0..blob.len() {
        let mut bad = blob.to_vec();
        bad[at] ^= 1 << (at % 8);
        assert!(a.unseal(&bad, &[2; 16], &mut out).is_err(), "byte {at} changed");
        assert!(a.unseal(&blob[..at], &[2; 16], &mut out).is_err(), "cut at {at}");
    }
    assert_eq!(loaded(&mut a), [0, 0], "refused blobs left keys or sessions in the TPM");
    // Another machine's TPM.
    assert!(b.unseal(blob, &[2; 16], &mut out).is_err());
    // Once the loader has closed the door (PCR 11 extended), not this boot.
    assert_eq!(a.unseal(blob, &[2; 16], &mut out), Ok(32));
    a.done(cmd::pcr_extend(11, &[7; 32]), cmd::ST_SESSIONS).unwrap();
    let after = a.unseal(blob, &[2; 16], &mut out);
    assert!(after.is_err_and(|e| e.policy()), "{after:?}");
    assert_eq!(loaded(&mut a), [0, 0]);
}

/// `sealed_blob_pcr_mask` extracts the PCR mask of well-formed blobs, rejects
/// malformed blobs, and lets callers reject any blob sealed to a weaker mask.
#[test]
fn sealed_blob_pcr_mask_validates_and_rejects_mismatch() {
    let make_blob = |magic: [u8; 4], mask: u32, priv_part: &[u8], pub_part: &[u8]| {
        let mut b = Vec::new();
        b.extend_from_slice(&magic);
        b.extend_from_slice(&mask.to_le_bytes());
        b.extend_from_slice(&(priv_part.len() as u16).to_le_bytes());
        b.extend_from_slice(priv_part);
        b.extend_from_slice(&(pub_part.len() as u16).to_le_bytes());
        b.extend_from_slice(pub_part);
        b
    };
    let expected = 1 << 4 | 1 << 7 | 1 << 11;
    let good = make_blob(cmd::BLOB_MAGIC, expected, &[1, 2, 3], &[4, 5]);
    assert_eq!(cmd::sealed_blob_pcr_mask(&good), Some(expected));

    // Weaker mask (e.g. missing PCR 7 or PCR 11) must not match expected.
    for weak_mask in [1 << 4, 1 << 7, 1 << 4 | 1 << 7, 1 << 4 | 1 << 11] {
        let weak = make_blob(cmd::BLOB_MAGIC, weak_mask, &[1, 2, 3], &[4, 5]);
        assert_eq!(cmd::sealed_blob_pcr_mask(&weak), Some(weak_mask));
        assert_ne!(cmd::sealed_blob_pcr_mask(&weak), Some(expected));
    }

    // Wrong magic, zero mask, out-of-range mask, truncated, or trailing bytes.
    assert_eq!(cmd::sealed_blob_pcr_mask(&make_blob(*b"TPM1", expected, &[1], &[2])), None);
    assert_eq!(cmd::sealed_blob_pcr_mask(&make_blob(cmd::BLOB_MAGIC, 0, &[1], &[2])), None);
    assert_eq!(cmd::sealed_blob_pcr_mask(&make_blob(cmd::BLOB_MAGIC, 1 << cmd::PCRS, &[1], &[2])), None);
    for cut in 0..good.len() {
        assert_eq!(cmd::sealed_blob_pcr_mask(&good[..cut]), None, "cut at {cut}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(cmd::sealed_blob_pcr_mask(&trailing), None);
}

#[test]
fn seal_auth_enforces_tpm_da_lockout() {
    let mut raw = Tpm::start("da");
    raw.ok(cmd::startup(), cmd::ST_NO_SESSIONS);

    struct Sock(Tpm);
    impl cmd::Transport for Sock {
        fn run(&mut self, command: &[u8], answer: &mut [u8; cmd::MAX]) -> Result<usize, Error> {
            self.0.sock.write_all(command).unwrap();
            let mut head = [0u8; 10];
            self.0.sock.read_exact(&mut head).unwrap();
            let n = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
            answer[..10].copy_from_slice(&head);
            self.0.sock.read_exact(&mut answer[10..n]).unwrap();
            Ok(n)
        }
    }

    let mut tpm = cmd::Tpm::new(Sock(raw));
    let auth = b"correct-passphrase-digest-32byte";
    let wrong = b"wrong---passphrase-digest-32byte";
    let secret = b"session-verify-token-32-bytes!!!";
    let mut blob = [0u8; cmd::MAX];
    let blob_len = tpm.seal_auth(auth, secret, &mut blob).expect("seal_auth succeeds");
    assert!(!blob[..blob_len].windows(8).any(|w| w == &secret[..8]), "secret must not appear in clear");

    let mut out = [0u8; cmd::SECRET_MAX];
    let n = tpm.unseal_auth(&blob[..blob_len], auth, &mut out).expect("correct auth unseals");
    assert_eq!(&out[..n], secret);

    // Wrong auth fails with auth_failed and increments the TPM's hardware DA counter
    // until the TPM itself returns TPM_RC_LOCKOUT (default maxTries is 32 in swtpm).
    let mut saw_auth_fail = false;
    let mut saw_lockout = false;
    for _ in 0..40 {
        match tpm.unseal_auth(&blob[..blob_len], wrong, &mut out) {
            Err(e) if e.auth_failed() => saw_auth_fail = true,
            Err(e) if e.lockout() => {
                saw_lockout = true;
                break;
            }
            other => panic!("unexpected result on wrong auth: {other:?}"),
        }
    }
    assert!(saw_auth_fail, "expected TPM_RC_AUTH_FAIL before lockout");
    assert!(saw_lockout, "expected TPM_RC_LOCKOUT from TPM DA protection");

    // Even the right passphrase is refused by the TPM while DA lockout is active!
    let locked = tpm.unseal_auth(&blob[..blob_len], auth, &mut out);
    assert!(matches!(locked, Err(e) if e.lockout()), "TPM must enforce lockout even on right auth: {locked:?}");
}
