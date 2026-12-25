use silica_abi::{FAULT_FETCH, FAULT_PRESENT, FAULT_WRITE, Fault};

#[inline]
pub fn user_fault(esr: u64, read_far: impl FnOnce() -> u64) -> (Fault, u64, u64) {
    let class = esr >> 26 & 0x3F;
    match class {
        0x20 | 0x24 | 0x34 if esr & (1 << 10) != 0 => (Fault::Exception, 0, esr),
        0x20 | 0x24 => {
            let far = read_far();
            let status = esr & 0x3F;
            let access = if (0x0C..=0x0F).contains(&status) { FAULT_PRESENT } else { 0 }
                | if class == 0x24 && esr >> 6 & 1 != 0 { FAULT_WRITE } else { 0 }
                | if class == 0x20 { FAULT_FETCH } else { 0 };
            (Fault::Page, far, access)
        }
        0x00 | 0x0E | 0x18 => (Fault::Instruction, 0, esr),
        0x22 | 0x34 => (Fault::Exception, read_far(), esr),
        _ => (Fault::Exception, 0, esr),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SError {
    Corrected,
    Contained,
    Uncontainable,
}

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

const ID_MASKS: [u64; 4] = [0xF0FF_FFFF_F0FF_FFF0, 0x00F0_F0FF_FFFF_FFFF, 0x000F_000F_00FF_0000, 0x0F00_0000_0000_0FFF];

pub const fn sanitize_id_regs(raw: [u64; 4]) -> [u64; 4] {
    [raw[0] & ID_MASKS[0], raw[1] & ID_MASKS[1], raw[2] & ID_MASKS[2], raw[3] & ID_MASKS[3]]
}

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
