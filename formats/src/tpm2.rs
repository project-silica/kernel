//! TPM 2.0 commands, as bytes (TCG TPM 2.0 Library, Part 2: structures,
//! Part 3: commands): what the driver sends and how it reads what comes
//! back. No device and no allocation here: the loader speaks these through
//! the firmware, the TPM's driver through its registers. The tests beside this
//! module run every command against a TPM (`swtpm`) on the host; the
//! driver's fuzz target (system: `drivers/tpm2/fuzz`) reads hostile answers.
//!
//! Everything a TPM returns is read with bounds: a TPM is hardware on a
//! bus, and what answers may not be one.

pub const ST_NO_SESSIONS: u16 = 0x8001;
pub const ST_SESSIONS: u16 = 0x8002;

pub const CC_CREATE_PRIMARY: u32 = 0x131;
pub const CC_STARTUP: u32 = 0x144;
pub const CC_CREATE: u32 = 0x153;
pub const CC_LOAD: u32 = 0x157;
pub const CC_QUOTE: u32 = 0x158;
pub const CC_UNSEAL: u32 = 0x15E;
pub const CC_FLUSH_CONTEXT: u32 = 0x165;
pub const CC_START_AUTH_SESSION: u32 = 0x176;
pub const CC_GET_CAPABILITY: u32 = 0x17A;
pub const CC_GET_RANDOM: u32 = 0x17B;
pub const CC_PCR_READ: u32 = 0x17E;
pub const CC_POLICY_PCR: u32 = 0x17F;
pub const CC_PCR_EXTEND: u32 = 0x182;
pub const CC_POLICY_GET_DIGEST: u32 = 0x189;

pub const RH_OWNER: u32 = 0x4000_0001;
pub const RH_NULL: u32 = 0x4000_0007;
pub const RS_PW: u32 = 0x4000_0009;
pub const RH_ENDORSEMENT: u32 = 0x4000_000B;

pub const ALG_AES: u16 = 0x0006;
pub const ALG_KEYEDHASH: u16 = 0x0008;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_ECDSA: u16 = 0x0018;
pub const ALG_ECC: u16 = 0x0023;
pub const ALG_CFB: u16 = 0x0043;
pub const ECC_NIST_P256: u16 = 0x0003;

pub const SE_POLICY: u8 = 0x01;
pub const SE_TRIAL: u8 = 0x03;

pub const RC_SUCCESS: u32 = 0;
/// `TPM_RC_INITIALIZE`: Startup was already done (by the firmware).
pub const RC_INITIALIZE: u32 = 0x100;
/// `TPM_RC_POLICY_FAIL`, whatever session it names: the PCRs are not what
/// the object was sealed to.
pub const RC_POLICY_FAIL: u32 = 0x09D;
/// `TPM_RC_PCR_CHANGED`: a PCR changed between the policy and its use.
pub const RC_PCR_CHANGED: u32 = 0x128;
/// `TPM_RC_AUTH_FAIL` (format-1 low bits): wrong authorization value; the TPM
/// increments its hardware dictionary-attack failure counter.
pub const RC_AUTH_FAIL: u32 = 0x08E;
/// `TPM_RC_BAD_AUTH` (format-1 low bits): wrong authorization value (no DA).
pub const RC_BAD_AUTH: u32 = 0x0A2;
/// `TPM_RC_LOCKOUT`: hardware dictionary-attack lockout is active.
pub const RC_LOCKOUT: u32 = 0x921;

/// Object attributes (`TPMA_OBJECT`).
const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const NO_DA: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;

pub const PCRS: u32 = 24;
pub const DIGEST: usize = 32;
/// The largest command or response this driver handles.
pub const MAX: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// What came back is not a TPM's response to the command.
    Malformed,
    /// The TPM answered with this response code.
    Tpm(u32),
    /// A command would be larger than [`MAX`].
    TooLarge,
}

impl Error {
    /// Whether the TPM refused because the PCRs are not what a policy asks.
    pub fn policy(&self) -> bool {
        // Format-one codes carry the parameter, handle or session in bits
        // 8 to 11 and the error in the low 6 bits with bit 7 set.
        matches!(self, Error::Tpm(rc) if (rc & 0x80 != 0 && rc & 0xBF == RC_POLICY_FAIL) || *rc == RC_PCR_CHANGED)
    }

    /// Whether the TPM refused because the authorization value did not match
    /// (`TPM_RC_AUTH_FAIL` or `TPM_RC_BAD_AUTH`).
    pub fn auth_failed(&self) -> bool {
        matches!(self, Error::Tpm(rc) if rc & 0x80 != 0 && (rc & 0xBF == RC_AUTH_FAIL || rc & 0xBF == RC_BAD_AUTH))
    }

    /// Whether the TPM refused because hardware dictionary-attack lockout is active.
    pub fn lockout(&self) -> bool {
        matches!(self, Error::Tpm(rc) if *rc == RC_LOCKOUT)
    }
}

/// A command being written.
pub struct Command {
    buf: [u8; MAX],
    len: usize,
    over: bool,
}

impl Command {
    pub fn new(tag: u16, code: u32) -> Command {
        let mut c = Command { buf: [0; MAX], len: 0, over: false };
        c.u16(tag);
        c.u32(0);
        c.u32(code);
        c
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Command {
        match self.buf.get_mut(self.len..self.len + b.len()) {
            Some(room) => {
                room.copy_from_slice(b);
                self.len += b.len();
            }
            None => self.over = true,
        }
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Command {
        self.bytes(&[v])
    }

    pub fn u16(&mut self, v: u16) -> &mut Command {
        self.bytes(&v.to_be_bytes())
    }

    pub fn u32(&mut self, v: u32) -> &mut Command {
        self.bytes(&v.to_be_bytes())
    }

    /// A `TPM2B`: a length and that many bytes.
    pub fn sized(&mut self, b: &[u8]) -> &mut Command {
        match u16::try_from(b.len()) {
            Ok(n) => self.u16(n).bytes(b),
            Err(_) => {
                self.over = true;
                self
            }
        }
    }

    /// A `TPM2B` whose content `f` writes.
    pub fn sized_with(&mut self, f: impl FnOnce(&mut Command)) -> &mut Command {
        let at = self.len;
        self.u16(0);
        f(self);
        if !self.over {
            let n = (self.len - at - 2) as u16;
            self.buf[at..at + 2].copy_from_slice(&n.to_be_bytes());
        }
        self
    }

    /// The authorization area: one session per handle that needs one. A
    /// password session with the empty password (`None`), or a policy
    /// session, which ends with this command.
    pub fn auth(&mut self, sessions: &[Option<u32>]) -> &mut Command {
        self.u32(9 * sessions.len() as u32);
        for s in sessions {
            // Handle, no nonce, attributes (not continued), no HMAC.
            self.u32(s.unwrap_or(RS_PW)).u16(0).u8(0).u16(0);
        }
        self
    }

    /// One PCR bank selection (`TPML_PCR_SELECTION`): SHA-256, the PCRs
    /// in `mask`.
    pub fn pcrs(&mut self, mask: u32) -> &mut Command {
        self.u32(1).u16(ALG_SHA256).u8(3).bytes(&mask.to_le_bytes()[..3])
    }

    /// The command, its size filled in.
    pub fn finish(&mut self) -> Result<&[u8], Error> {
        if self.over {
            return Err(Error::TooLarge);
        }
        let n = self.len as u32;
        self.buf[2..6].copy_from_slice(&n.to_be_bytes());
        Ok(&self.buf[..self.len])
    }
}

impl Drop for Command {
    fn drop(&mut self) {
        // A command may carry what is being sealed.
        crate::blake2s::zero(&mut self.buf);
    }
}

/// A response being read.
pub struct Response<'a> {
    rest: &'a [u8],
}

impl<'a> Response<'a> {
    /// The parameters of a successful response to a command sent with
    /// `tag`, after `handles` handles (returned first). With sessions the
    /// parameters are delimited by their size; the authorization area
    /// after them is not read (no session of this driver's has a key).
    pub fn new(buf: &'a [u8], tag: u16, handles: usize) -> Result<(Response<'a>, [u32; 1]), Error> {
        let mut r = Response { rest: buf };
        let got = r.u16()?;
        let size = r.u32()? as usize;
        let rc = r.u32()?;
        if size != buf.len() || size < 10 {
            return Err(Error::Malformed);
        }
        if rc != RC_SUCCESS {
            return Err(Error::Tpm(rc));
        }
        if got != tag {
            return Err(Error::Malformed);
        }
        let mut handle = [0u32; 1];
        for h in handle.iter_mut().take(handles) {
            *h = r.u32()?;
        }
        if tag == ST_SESSIONS {
            let n = r.u32()? as usize;
            r.rest = r.rest.get(..n).ok_or(Error::Malformed)?;
        }
        Ok((r, handle))
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Malformed)?;
        self.rest = tail;
        Ok(head)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A `TPM2B`'s bytes.
    pub fn sized(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

pub fn startup() -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_STARTUP);
    c.u16(0); // TPM_SU_CLEAR
    c
}

pub fn get_random(count: u16) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_GET_RANDOM);
    c.u16(count);
    c
}

pub fn parse_get_random(buf: &[u8]) -> Result<&[u8], Error> {
    Response::new(buf, ST_NO_SESSIONS, 0)?.0.sized()
}

/// One property (`TPM_CAP_TPM_PROPERTIES`).
pub fn get_property(property: u32) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_GET_CAPABILITY);
    c.u32(6).u32(property).u32(1);
    c
}

pub fn parse_get_property(buf: &[u8]) -> Result<u32, Error> {
    let mut r = Response::new(buf, ST_NO_SESSIONS, 0)?.0;
    r.take(1)?; // moreData
    if r.u32()? != 6 || r.u32()? < 1 {
        return Err(Error::Malformed);
    }
    r.u32()?; // the property
    r.u32()
}

pub fn pcr_read(pcr: u32) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_PCR_READ);
    c.pcrs(1 << pcr);
    c
}

/// The SHA-256 value of the one PCR asked for.
pub fn parse_pcr_read(buf: &[u8]) -> Result<[u8; DIGEST], Error> {
    let mut r = Response::new(buf, ST_NO_SESSIONS, 0)?.0;
    r.u32()?; // pcrUpdateCounter
    // The selection, as the TPM saw it.
    if r.u32()? != 1 {
        return Err(Error::Malformed);
    }
    r.u16()?;
    let n = r.take(1)?[0] as usize;
    r.take(n)?;
    if r.u32()? != 1 {
        return Err(Error::Malformed);
    }
    r.sized()?.try_into().map_err(|_| Error::Malformed)
}

pub fn pcr_extend(pcr: u32, digest: &[u8; DIGEST]) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_PCR_EXTEND);
    c.u32(pcr).auth(&[None]).u32(1).u16(ALG_SHA256).bytes(digest);
    c
}

/// `TPM2_CreatePrimary` of an ECC P-256 key in `hierarchy`. The same
/// template gives the same key at every boot (it is derived from the
/// hierarchy's seed), so nothing is stored. `sign`: a restricted signing
/// key (ECDSA, SHA-256), for quotes; else a restricted decryption key
/// (AES-128-CFB), the parent of sealed objects.
pub fn create_primary(hierarchy: u32, sign: bool) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_CREATE_PRIMARY);
    c.u32(hierarchy).auth(&[None]);
    // inSensitive: no password, no data.
    c.sized_with(|c| {
        c.u16(0).u16(0);
    });
    c.sized_with(|c| {
        let common = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | RESTRICTED;
        c.u16(ALG_ECC).u16(ALG_SHA256).u32(common | if sign { SIGN } else { DECRYPT }).u16(0);
        if sign {
            c.u16(ALG_NULL).u16(ALG_ECDSA).u16(ALG_SHA256);
        } else {
            c.u16(ALG_AES).u16(128).u16(ALG_CFB).u16(ALG_NULL);
        }
        // Curve, no KDF, and an empty point (the TPM makes the key).
        c.u16(ECC_NIST_P256).u16(ALG_NULL).u16(0).u16(0);
    });
    // outsideInfo, creationPCR.
    c.u16(0).u32(0);
    c
}

/// The key's handle and its public area (`TPMT_PUBLIC`).
pub fn parse_create_primary(buf: &[u8]) -> Result<(u32, &[u8]), Error> {
    let (mut r, handle) = Response::new(buf, ST_SESSIONS, 1)?;
    Ok((handle[0], r.sized()?))
}

/// The point of an ECC public area: `(x, y)`, 32 bytes each.
pub fn ecc_point(public: &[u8]) -> Result<([u8; 32], [u8; 32]), Error> {
    let mut r = Response { rest: public };
    if r.u16()? != ALG_ECC {
        return Err(Error::Malformed);
    }
    r.u16()?;
    r.u32()?;
    r.sized()?;
    // Symmetric: an algorithm, and for one that is not null its key bits
    // and mode. Then the scheme, with its hash unless null.
    if r.u16()? != ALG_NULL {
        r.take(4)?;
    }
    if r.u16()? != ALG_NULL {
        r.u16()?;
    }
    r.u16()?;
    if r.u16()? != ALG_NULL {
        r.u16()?;
    }
    let x = r.sized()?.try_into().map_err(|_| Error::Malformed)?;
    let y = r.sized()?.try_into().map_err(|_| Error::Malformed)?;
    Ok((x, y))
}

/// `TPM2_StartAuthSession`: a policy session (or a trial one, which only
/// computes a policy's digest), not salted, not bound.
pub fn start_session(trial: bool, nonce: &[u8; 16]) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_START_AUTH_SESSION);
    c.u32(RH_NULL).u32(RH_NULL).sized(nonce).u16(0).u8(if trial { SE_TRIAL } else { SE_POLICY }).u16(ALG_NULL).u16(ALG_SHA256);
    c
}

pub fn parse_start_session(buf: &[u8]) -> Result<u32, Error> {
    Ok(Response::new(buf, ST_NO_SESSIONS, 1)?.1[0])
}

/// `TPM2_PolicyPCR`: the session's policy now includes "the PCRs in
/// `mask` are what they are at this moment".
pub fn policy_pcr(session: u32, mask: u32) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_POLICY_PCR);
    c.u32(session).u16(0).pcrs(mask);
    c
}

pub fn policy_get_digest(session: u32) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_POLICY_GET_DIGEST);
    c.u32(session);
    c
}

pub fn parse_policy_get_digest(buf: &[u8]) -> Result<[u8; DIGEST], Error> {
    Response::new(buf, ST_NO_SESSIONS, 0)?.0.sized()?.try_into().map_err(|_| Error::Malformed)
}

pub fn flush_context(handle: u32) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_FLUSH_CONTEXT);
    c.u32(handle);
    c
}

/// `TPM2_Create` under `parent`: an object holding `secret` that the TPM
/// gives back only to a session whose policy has the digest `policy`. It
/// has no password, and no other way in.
pub fn create_sealed(parent: u32, policy: &[u8; DIGEST], secret: &[u8]) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_CREATE);
    c.u32(parent).auth(&[None]);
    c.sized_with(|c| {
        c.u16(0).sized(secret);
    });
    c.sized_with(|c| {
        c.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(FIXED_TPM | FIXED_PARENT | NO_DA).sized(policy).u16(ALG_NULL).u16(0);
    });
    c.u16(0).u32(0);
    c
}

/// The sealed object: its private part (encrypted by the TPM under the
/// parent) and its public part, each as the `TPM2B` it arrived as.
pub fn parse_create(buf: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut r = Response::new(buf, ST_SESSIONS, 0)?.0;
    Ok((r.sized()?, r.sized()?))
}

pub fn load(parent: u32, private: &[u8], public: &[u8]) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_LOAD);
    c.u32(parent).auth(&[None]).sized(private).sized(public);
    c
}

pub fn parse_load(buf: &[u8]) -> Result<u32, Error> {
    Ok(Response::new(buf, ST_SESSIONS, 1)?.1[0])
}

/// `TPM2_Unseal` of `object`, authorized by the policy session `session`
/// (which ends with the command).
pub fn unseal(object: u32, session: u32) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_UNSEAL);
    c.u32(object).auth(&[Some(session)]);
    c
}

/// `TPM2_Create` under `parent`: a sealed object holding `secret` protected by
/// `auth` (`USER_WITH_AUTH`, explicitly without `NO_DA`), so the TPM hardware
/// enforces dictionary-attack lockout on wrong `auth` attempts.
pub fn create_sealed_auth(parent: u32, auth: &[u8], secret: &[u8]) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_CREATE);
    c.u32(parent).auth(&[None]);
    c.sized_with(|c| {
        c.sized(auth).sized(secret);
    });
    c.sized_with(|c| {
        c.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(FIXED_TPM | FIXED_PARENT | USER_WITH_AUTH).u16(0).u16(ALG_NULL).u16(0);
    });
    c.u16(0).u32(0);
    c
}

/// `TPM2_Unseal` of `object`, authorized by a password session carrying `auth`.
pub fn unseal_auth(object: u32, auth: &[u8]) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_UNSEAL);
    c.u32(object).u32(9 + auth.len() as u32).u32(RS_PW).u16(0).u8(0).sized(auth);
    c
}

pub fn parse_unseal(buf: &[u8]) -> Result<&[u8], Error> {
    Response::new(buf, ST_SESSIONS, 0)?.0.sized()
}

/// `TPM2_Quote`: the PCRs in `mask` and `nonce`, signed by `key`.
pub fn quote(key: u32, nonce: &[u8], mask: u32) -> Command {
    let mut c = Command::new(ST_SESSIONS, CC_QUOTE);
    c.u32(key).auth(&[None]).sized(nonce).u16(ALG_NULL).pcrs(mask);
    c
}

/// A quote: what was signed (`TPMS_ATTEST`) and the signature.
pub struct Quote<'a> {
    pub attest: &'a [u8],
    pub r: &'a [u8],
    pub s: &'a [u8],
}

pub fn parse_quote(buf: &[u8]) -> Result<Quote<'_>, Error> {
    let mut r = Response::new(buf, ST_SESSIONS, 0)?.0;
    let attest = r.sized()?;
    if r.u16()? != ALG_ECDSA || r.u16()? != ALG_SHA256 {
        return Err(Error::Malformed);
    }
    Ok(Quote { attest, r: r.sized()?, s: r.sized()? })
}

pub const PT_MANUFACTURER: u32 = 0x105;
/// Handle types (`TPM_HT`): objects loaded for a time, and sessions.
pub const HT_LOADED_SESSION: u8 = 0x02;
pub const HT_TRANSIENT: u8 = 0x80;

/// The handles of one type the TPM holds (`TPM_CAP_HANDLES`), eight at a
/// time.
pub fn handles(kind: u8) -> Command {
    let mut c = Command::new(ST_NO_SESSIONS, CC_GET_CAPABILITY);
    c.u32(1).u32(u32::from(kind) << 24).u32(8);
    c
}

/// The handles, and how many of the eight places are filled.
pub fn parse_handles(buf: &[u8]) -> Result<([u32; 8], usize), Error> {
    let mut r = Response::new(buf, ST_NO_SESSIONS, 0)?.0;
    r.take(1)?;
    if r.u32()? != 1 {
        return Err(Error::Malformed);
    }
    let n = r.u32()? as usize;
    let mut out = [0u32; 8];
    for h in out.iter_mut().take(n.min(8)) {
        *h = r.u32()?;
    }
    Ok((out, n.min(8)))
}

/// How commands reach a TPM: its registers (the driver), the firmware
/// (the loader), a socket (the tests).
pub trait Transport {
    /// Send `command` and wait for its answer, read into `answer`; its
    /// length. An answer longer than `answer`, or none, is
    /// [`Error::Malformed`].
    fn run(&mut self, command: &[u8], answer: &mut [u8; MAX]) -> Result<usize, Error>;
}

/// A sealed secret outside the TPM: `"TPM2"`, the PCR mask (u32,
/// little-endian), then the object's private and public parts, each after
/// its length (u16, little-endian). Nothing in it is secret in the clear.
pub const BLOB_MAGIC: [u8; 4] = *b"TPM2";
/// An auth-sealed secret outside the TPM (DA-protected): `"TPMA"`, then the
/// object's private and public parts, each after its length (u16, little-endian).
pub const BLOB_AUTH_MAGIC: [u8; 4] = *b"TPMA";
/// The longest secret sealed.
pub const SECRET_MAX: usize = 128;
/// The longest authorization value accepted by [`Tpm::seal_auth`] / [`Tpm::unseal_auth`].
pub const AUTH_MAX: usize = 32;

/// Parse an auth-sealed blob into its private and public parts.
fn parse_auth_blob(blob: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    fn sized<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
        let (n, tail) = rest.split_first_chunk::<2>().ok_or(Error::Malformed)?;
        let (part, tail) = tail.split_at_checked(u16::from_le_bytes(*n) as usize).ok_or(Error::Malformed)?;
        *rest = tail;
        Ok(part)
    }
    let (head, mut rest) = blob.split_first_chunk::<4>().ok_or(Error::Malformed)?;
    let (private, public) = (sized(&mut rest)?, sized(&mut rest)?);
    if *head != BLOB_AUTH_MAGIC || !rest.is_empty() {
        return Err(Error::Malformed);
    }
    Ok((private, public))
}

/// Parse a sealed blob into its PCR mask, private part, and public part.
fn parse_sealed_blob(blob: &[u8]) -> Result<(u32, &[u8], &[u8]), Error> {
    fn sized<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
        let (n, tail) = rest.split_first_chunk::<2>().ok_or(Error::Malformed)?;
        let (part, tail) = tail.split_at_checked(u16::from_le_bytes(*n) as usize).ok_or(Error::Malformed)?;
        *rest = tail;
        Ok(part)
    }
    let (head, mut rest) = blob.split_first_chunk::<8>().ok_or(Error::Malformed)?;
    let mask = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let (private, public) = (sized(&mut rest)?, sized(&mut rest)?);
    if head[..4] != BLOB_MAGIC || !rest.is_empty() || mask == 0 || mask >> PCRS != 0 {
        return Err(Error::Malformed);
    }
    Ok((mask, private, public))
}

/// The PCR mask recorded in a well-formed sealed `blob`, or `None` when
/// `blob` is malformed (wrong magic, invalid mask, truncated, or trailing
/// bytes). Callers that require a specific policy mask must verify this
/// matches before calling [`Tpm::unseal`].
pub fn sealed_blob_pcr_mask(blob: &[u8]) -> Option<u32> {
    parse_sealed_blob(blob).ok().map(|(mask, _, _)| mask)
}

/// A TPM behind a transport, with the one buffer its answers are read
/// into (wiped when it goes).
pub struct Tpm<T: Transport> {
    /// How it is reached.
    pub transport: T,
    /// The last answer.
    pub answer: [u8; MAX],
}

impl<T: Transport> Drop for Tpm<T> {
    fn drop(&mut self) {
        crate::blake2s::zero(&mut self.answer);
    }
}

impl<T: Transport> Tpm<T> {
    /// A TPM reached through `transport`.
    pub fn new(transport: T) -> Tpm<T> {
        Tpm { transport, answer: [0; MAX] }
    }

    /// Send `command`; the answer is `self.answer[..n]`.
    pub fn run(&mut self, mut command: Command) -> Result<usize, Error> {
        let bytes = command.finish()?;
        let n = self.transport.run(bytes, &mut self.answer)?;
        if n > MAX { Err(Error::Malformed) } else { Ok(n) }
    }

    /// A command whose answer has nothing to read but its success.
    pub fn done(&mut self, command: Command, tag: u16) -> Result<(), Error> {
        let n = self.run(command)?;
        Response::new(&self.answer[..n], tag, 0).map(|_| ())
    }

    /// Unload `handle`; a TPM that will not is left with it.
    pub fn flush(&mut self, handle: u32) {
        let _ = self.done(flush_context(handle), ST_NO_SESSIONS);
    }

    /// The storage key, loaded: the parent of sealed objects, the same at
    /// every boot of this TPM.
    fn storage_key(&mut self) -> Result<u32, Error> {
        let n = self.run(create_primary(RH_OWNER, false))?;
        Ok(parse_create_primary(&self.answer[..n])?.0)
    }

    /// A session whose policy is "the PCRs in `mask` are as they are now".
    fn session(&mut self, trial: bool, mask: u32, nonce: &[u8; 16]) -> Result<u32, Error> {
        let n = self.run(start_session(trial, nonce))?;
        let session = parse_start_session(&self.answer[..n])?;
        if let Err(e) = self.done(policy_pcr(session, mask), ST_NO_SESSIONS) {
            self.flush(session);
            return Err(e);
        }
        Ok(session)
    }

    /// Seal `secret` (1 to [`SECRET_MAX`] bytes) to the values the PCRs in
    /// `mask` have now: the blob, written to `blob`; its length.
    /// `nonce` need not be secret, only not reused.
    pub fn seal(&mut self, mask: u32, secret: &[u8], nonce: &[u8; 16], blob: &mut [u8]) -> Result<usize, Error> {
        if secret.is_empty() || secret.len() > SECRET_MAX || mask == 0 || mask >> PCRS != 0 {
            return Err(Error::TooLarge);
        }
        let trial = self.session(true, mask, nonce)?;
        let digest = self.run(policy_get_digest(trial)).and_then(|n| parse_policy_get_digest(&self.answer[..n]));
        self.flush(trial);
        let digest = digest?;
        let parent = self.storage_key()?;
        // The answer is copied out before the next command overwrites it.
        let made = self.run(create_sealed(parent, &digest, secret)).and_then(|n| {
            let (private, public) = parse_create(&self.answer[..n])?;
            let len = 8 + 2 + private.len() + 2 + public.len();
            let out = blob.get_mut(..len).ok_or(Error::TooLarge)?;
            out[..4].copy_from_slice(&BLOB_MAGIC);
            out[4..8].copy_from_slice(&mask.to_le_bytes());
            let mut at = 8;
            for part in [private, public] {
                out[at..at + 2].copy_from_slice(&(part.len() as u16).to_le_bytes());
                out[at + 2..at + 2 + part.len()].copy_from_slice(part);
                at += 2 + part.len();
            }
            Ok(len)
        });
        self.flush(parent);
        made
    }

    /// The secret of `blob`, into `secret`; its length. Refused by the
    /// TPM ([`Error::policy`], or its refusal to load the object) when the
    /// PCRs are not those sealed to, the blob was changed, or it is
    /// another TPM's. A blob that is not one is [`Error::Malformed`].
    pub fn unseal(&mut self, blob: &[u8], nonce: &[u8; 16], secret: &mut [u8]) -> Result<usize, Error> {
        let (mask, private, public) = parse_sealed_blob(blob)?;
        let parent = self.storage_key()?;
        let loaded = self.run(load(parent, private, public)).and_then(|n| parse_load(&self.answer[..n]));
        self.flush(parent);
        let object = loaded?;
        let r = self.session(false, mask, nonce).and_then(|session| {
            let r = self.run(unseal(object, session)).and_then(|n| {
                let s = parse_unseal(&self.answer[..n])?;
                secret.get_mut(..s.len()).ok_or(Error::TooLarge)?.copy_from_slice(s);
                Ok(s.len())
            });
            // The session ended with a command that used it; one that was
            // refused left it.
            if r.is_err() {
                self.flush(session);
            }
            r
        });
        self.flush(object);
        crate::blake2s::zero(&mut self.answer);
        r
    }

    /// Seal `secret` (1..=[`SECRET_MAX`]) under `auth` (1..=[`AUTH_MAX`]) with
    /// hardware dictionary-attack protection enabled (no `NO_DA`).
    pub fn seal_auth(&mut self, auth: &[u8], secret: &[u8], blob: &mut [u8]) -> Result<usize, Error> {
        if secret.is_empty() || secret.len() > SECRET_MAX || auth.is_empty() || auth.len() > AUTH_MAX {
            return Err(Error::TooLarge);
        }
        let parent = self.storage_key()?;
        let made = self.run(create_sealed_auth(parent, auth, secret)).and_then(|n| {
            let (private, public) = parse_create(&self.answer[..n])?;
            let len = 4 + 2 + private.len() + 2 + public.len();
            let out = blob.get_mut(..len).ok_or(Error::TooLarge)?;
            out[..4].copy_from_slice(&BLOB_AUTH_MAGIC);
            let mut at = 4;
            for part in [private, public] {
                out[at..at + 2].copy_from_slice(&(part.len() as u16).to_le_bytes());
                out[at + 2..at + 2 + part.len()].copy_from_slice(part);
                at += 2 + part.len();
            }
            Ok(len)
        });
        self.flush(parent);
        crate::blake2s::zero(&mut self.answer);
        made
    }

    /// Unseal an auth-protected `blob` produced by [`Tpm::seal_auth`].
    /// Returns [`Error::auth_failed`] on wrong `auth` (incrementing the TPM's
    /// DA failure counter) or [`Error::lockout`] when DA lockout is active.
    pub fn unseal_auth(&mut self, blob: &[u8], auth: &[u8], secret: &mut [u8]) -> Result<usize, Error> {
        if auth.is_empty() || auth.len() > AUTH_MAX {
            return Err(Error::TooLarge);
        }
        let (private, public) = parse_auth_blob(blob)?;
        let parent = self.storage_key()?;
        let loaded = self.run(load(parent, private, public)).and_then(|n| parse_load(&self.answer[..n]));
        self.flush(parent);
        let object = loaded?;
        let r = self.run(unseal_auth(object, auth)).and_then(|n| {
            let s = parse_unseal(&self.answer[..n])?;
            secret.get_mut(..s.len()).ok_or(Error::TooLarge)?.copy_from_slice(s);
            Ok(s.len())
        });
        self.flush(object);
        crate::blake2s::zero(&mut self.answer);
        r
    }
}
