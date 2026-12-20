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
        // No RAS extension: an implementation-defined syndrome, or one that
        // is not an asynchronous SError's, says nothing about containment.
        assert_eq!(serror(CLASS | 1 << 24 | 0b011 << 10 | 0x11), SError::Uncontainable);
        assert_eq!(serror(CLASS | 0b011 << 10), SError::Uncontainable);
        assert_eq!(serror(CLASS), SError::Uncontainable);
    }

    #[test]
    fn aarch64_id_reg_intersection_handles_big_little_and_signed_fp_fields() {
        // Core 0 (big): LSE2 (Atomic=3), AES+PMULL (2), SHA2+SHA512 (2), FP16 (FP=1, AdvSIMD=1), BTI=1, PAC APA=3.
        let big = [
            (2 << 4) | (1 << 8) | (2 << 12) | (1 << 16) | (3 << 20) | (1 << 44) | 0xF, // low nibble masked out
            (3 << 4) | (1 << 44) | (1 << 52),
            (1 << 16) | (1 << 20) | (1 << 32) | 0xFFFF, // EL0..EL3 fields masked out
            (1 << 0) | (2 << 4) | (1u64 << 60),         // reserved high nibble masked out
        ];
        // Core 1 (little): LSE (Atomic=2), AES only (1), SHA256 only (1), standard FP (FP=0, AdvSIMD=0), BTI=0, PAC APA=1.
        let little = [(1 << 4) | (1 << 8) | (1 << 12) | (1 << 16) | (2 << 20), 1 << 4, 0, 1 << 4];
        let common = intersect_id_regs(big, little);
        // Atomic nibble must be min(3, 2) = 2 (LSE preserved!), NOT bitwise AND 3 & 2!
        assert_eq!((common[0] >> 20) & 0xF, 2);
        assert_eq!((common[0] >> 4) & 0xF, 1); // AES only
        assert_eq!((common[0] >> 12) & 0xF, 1); // SHA256 only
        assert_eq!((common[0] >> 16) & 0xF, 1); // CRC32
        assert_eq!((common[0] >> 44) & 0xF, 0); // DotProd absent on little
        assert_eq!(common[0] & 0xF, 0); // reserved low nibble masked
        assert_eq!((common[1] >> 4) & 0xF, 1); // PAC APA=1
        assert_eq!((common[2] >> 16) & 0xF, 0); // standard FP
        assert_eq!((common[2] >> 20) & 0xF, 0); // standard AdvSIMD
        assert_eq!(common[2] & 0xFFFF, 0); // EL fields masked
        assert_eq!(common[3] & 0xF, 0); // BTI absent on little
        assert_eq!((common[3] >> 4) & 0xF, 1); // SSBS=1

        // Signed FP field: 0xF (-1, absent) intersecting with 0x1 (FP16) must yield 0xF (absent)!
        let no_fp = [0, 0, (0xF << 16) | (0xF << 20), 0];
        let res = intersect_id_regs(big, no_fp);
        assert_eq!((res[2] >> 16) & 0xF, 0xF);
        assert_eq!((res[2] >> 20) & 0xF, 0xF);
    }
}
