//! What the aarch64 kernel decides from a processor's syndrome, as pure
//! functions the host can test.

use silica_abi::{FAULT_FETCH, FAULT_PRESENT, FAULT_WRITE, Fault};

/// Fault kind, address and detail for a synchronous exception from EL0.
/// Read FAR_EL1 only if this exception defines its value.
#[inline]
pub fn user_fault(esr: u64, read_far: impl FnOnce() -> u64) -> (Fault, u64, u64) {
    let class = esr >> 26 & 0x3F;
    match class {
        // ISS.FnV invalidates FAR_EL1 on external aborts and watchpoints.
        // Preserve the syndrome. A pager must never map a guessed address.
        0x20 | 0x24 | 0x34 if esr & (1 << 10) != 0 => (Fault::Exception, 0, esr),
        // Instruction abort (0x20) or data abort (0x24) from EL0. Fault
        // status 0x0C-0x0F is a permission fault: something is mapped.
        0x20 | 0x24 => {
            let far = read_far();
            let status = esr & 0x3F;
            let access = if (0x0C..=0x0F).contains(&status) { FAULT_PRESENT } else { 0 }
                | if class == 0x24 && esr >> 6 & 1 != 0 { FAULT_WRITE } else { 0 }
                | if class == 0x20 { FAULT_FETCH } else { 0 };
            (Fault::Page, far, access)
        }
        // Undefined instruction, illegal execution state, a trapped system
        // register access: an instruction EL0 may not run. FAR_EL1 is
        // architecturally UNKNOWN here and must not be disclosed.
        0x00 | 0x0E | 0x18 => (Fault::Instruction, 0, esr),
        // PC alignment fault (0x22) and watchpoint (0x34) update FAR_EL1;
        // other exceptions (BRK, SP alignment, FP, etc.) leave FAR_EL1 stale.
        0x22 | 0x34 => (Fault::Exception, read_far(), esr),
        _ => (Fault::Exception, 0, esr),
    }
}

/// What an SError taken from a program means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SError {
    /// Corrected by the hardware: said, and the program goes on.
    Corrected,
    /// An uncorrected error the processor says was contained (the RAS
    /// extension's unrecoverable, restartable or recoverable kinds): the
    /// program consumed it, so it is the program's fault, as an amd64 machine
    /// check in user mode is.
    Contained,
    /// Nothing says it was contained (a processor without the RAS
    /// extension reports every SError so, or the error was uncontainable):
    /// the machine's state may be lost, and it stops.
    Uncontainable,
}

/// The verdict on an SError taken from EL0 with syndrome `esr` (ESR_EL1,
/// exception class 0x2F). Only an architected syndrome (IDS 0) of an
/// asynchronous SError (DFSC 0x11) carries the error's kind (AET).
pub fn serror(esr: u64) -> SError {
    let (ids, aet, dfsc) = (esr >> 24 & 1, esr >> 10 & 7, esr & 0x3F);
    if ids != 0 || dfsc != 0x11 {
        return SError::Uncontainable;
    }
    match aet {
        0b110 => SError::Corrected,
        0b001..=0b011 => SError::Contained,
        _ => SError::Uncontainable,
    }
}

/// User-visible nibble masks for `[ID_AA64ISAR0_EL1, ID_AA64ISAR1_EL1, ID_AA64PFR0_EL1, ID_AA64PFR1_EL1]`.
///
/// - ISAR0: AES(7:4), SHA1(11:8), SHA2(15:12), CRC32(19:16), Atomic/LSE(23:20),
///   RDM(31:28), SHA3(35:32), SM3(39:36), SM4(43:40), DP(47:44), FHM(51:48),
///   TS(55:52), RNDR(63:60).
/// - ISAR1: DPB(3:0), APA(7:4), API(11:8), JSCVT(15:12), FCMA(19:16),
///   LRCPC(23:20), GPA(27:24), GPI(31:28), FRINTTS(35:32), SB(39:36),
///   BF16(47:44), I8MM(55:52).
/// - PFR0: FP(19:16), AdvSIMD(23:20), SVE(35:32), DIT(51:48).
/// - PFR1: BT/BTI(3:0), SSBS(7:4), MTE(11:8), RNDR_TRAP(27:24).
const ID_MASKS: [u64; 4] = [0xF0FF_FFFF_F0FF_FFF0, 0x00F0_F0FF_FFFF_FFFF, 0x000F_000F_00FF_0000, 0x0F00_0000_0000_0FFF];

/// Mask raw AArch64 ID registers to their user-visible architectural ISA nibbles.
pub const fn sanitize_id_regs(raw: [u64; 4]) -> [u64; 4] {
    [raw[0] & ID_MASKS[0], raw[1] & ID_MASKS[1], raw[2] & ID_MASKS[2], raw[3] & ID_MASKS[3]]
}

/// Intersect two sanitized AArch64 ID register blocks across potentially
/// heterogeneous (big.LITTLE) cores by taking the per-nibble minimum.
///
/// Handles the signed 4-bit `FP` (`PFR0[19:16]`) and `AdvSIMD` (`PFR0[23:20]`)
/// fields where `0xF` means "not implemented" (`-1`), `0x0` means standard, and
/// `0x1` means FP16.
pub const fn intersect_id_regs(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let a = sanitize_id_regs(a);
    let b = sanitize_id_regs(b);
    let mut out = [0u64; 4];
    let mut r = 0usize;
    while r < 4 {
        let mut word = 0u64;
        let mut nib = 0u32;
        while nib < 16 {
            let shift = nib * 4;
            let fa = (a[r] >> shift) & 0xF;
            let fb = (b[r] >> shift) & 0xF;
            let signed_fp = r == 2 && (nib == 4 || nib == 5);
            let m = if signed_fp {
                // Signed 4-bit field: 0xF (-1) means absent; otherwise smaller non-negative value.
                let sa = if fa >= 8 { fa as i8 - 16 } else { fa as i8 };
                let sb = if fb >= 8 { fb as i8 - 16 } else { fb as i8 };
                let sm = if sa < sb { sa } else { sb };
                (sm as u8 & 0xF) as u64
            } else if fa < fb {
                fa
            } else {
                fb
            };
            word |= m << shift;
            nib += 1;
        }
        out[r] = word;
        r += 1;
    }
    out
}
