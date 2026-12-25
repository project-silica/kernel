#[cfg(test)]
mod tests {
    use kernel_core::arm::*;

    use silica_abi::{FAULT_FETCH, FAULT_PRESENT, FAULT_WRITE, Fault};

    const CLASS: u64 = 0x2F << 26;

    #[test]
    fn user_fault_never_reads_an_undefined_address() {
        let stale = || panic!("FAR_EL1 was read without a valid address");
        for class in 0..64u64 {
            let esr = class << 26;
            match class {
                0x20 | 0x22 | 0x24 | 0x34 => continue,
                0x00 | 0x0E | 0x18 => assert_eq!(user_fault(esr, stale), (Fault::Instruction, 0, esr)),
                _ => assert_eq!(user_fault(esr, stale), (Fault::Exception, 0, esr)),
            }
        }
        for class in [0x34u64, 0x20, 0x24] {
            let status = if class == 0x34 { 0x22 } else { 0x10 };
            let esr = class << 26 | 1 << 10 | status;
            assert_eq!(user_fault(esr, stale), (Fault::Exception, 0, esr));
        }
    }

    #[test]
    fn user_fault_preserves_valid_addresses_and_access_bits() {
        let far = || 0x12340;
        for esr in [0x22 << 26, 0x34 << 26 | 0x22] {
            assert_eq!(user_fault(esr, far), (Fault::Exception, far(), esr));
        }
        assert_eq!(user_fault(0x20 << 26 | 0x0F, far), (Fault::Page, far(), FAULT_FETCH | FAULT_PRESENT));
        assert_eq!(user_fault(0x24 << 26 | 0x47, far), (Fault::Page, far(), FAULT_WRITE));
        assert_eq!(user_fault(0x24 << 26 | 0x07, far), (Fault::Page, far(), 0));
    }

    #[test]
    fn an_serror_is_the_programs_only_when_the_processor_says_it_was_contained() {
        let with = |aet: u64| CLASS | aet << 10 | 0x11;
        assert_eq!(serror(with(0b110)), SError::Corrected);
        for aet in [0b001, 0b010, 0b011] {
            assert_eq!(serror(with(aet)), SError::Contained, "AET {aet:#b}");
        }
        assert_eq!(serror(with(0b000)), SError::Uncontainable, "uncontainable");
        assert_eq!(serror(CLASS | 1 << 24 | 0b011 << 10 | 0x11), SError::Uncontainable);
        assert_eq!(serror(CLASS | 0b011 << 10), SError::Uncontainable);
        assert_eq!(serror(CLASS), SError::Uncontainable);
    }

    #[test]
    fn aarch64_id_reg_intersection_handles_big_little_and_signed_fp_fields() {
        let big = [
            (2 << 4) | (1 << 8) | (2 << 12) | (1 << 16) | (3 << 20) | (1 << 44) | 0xF,
            (3 << 4) | (1 << 44) | (1 << 52),
            (1 << 16) | (1 << 20) | (1 << 32) | 0xFFFF,
            (1 << 0) | (2 << 4) | (1u64 << 60),
        ];
        let little = [(1 << 4) | (1 << 8) | (1 << 12) | (1 << 16) | (2 << 20), 1 << 4, 0, 1 << 4];
        let common = intersect_id_regs(big, little);
        assert_eq!((common[0] >> 20) & 0xF, 2);
        assert_eq!((common[0] >> 4) & 0xF, 1);
        assert_eq!((common[0] >> 12) & 0xF, 1);
        assert_eq!((common[0] >> 16) & 0xF, 1);
        assert_eq!((common[0] >> 44) & 0xF, 0);
        assert_eq!(common[0] & 0xF, 0);
        assert_eq!((common[1] >> 4) & 0xF, 1);
        assert_eq!((common[2] >> 16) & 0xF, 0);
        assert_eq!((common[2] >> 20) & 0xF, 0);
        assert_eq!(common[2] & 0xFFFF, 0);
        assert_eq!(common[3] & 0xF, 0);
        assert_eq!((common[3] >> 4) & 0xF, 1);

        let no_fp = [0, 0, (0xF << 16) | (0xF << 20), 0];
        let res = intersect_id_regs(big, no_fp);
        assert_eq!((res[2] >> 16) & 0xF, 0xF);
        assert_eq!((res[2] >> 20) & 0xF, 0xF);
    }
}
