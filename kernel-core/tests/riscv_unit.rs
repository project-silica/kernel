#[cfg(test)]
mod tests {
    use kernel_core::riscv::*;
    use silica_abi::{FAULT_FETCH, FAULT_PRESENT, FAULT_WRITE, Fault};

    const PAGE: u64 = PTE_V | PTE_R | PTE_U | PTE_A;

    #[test]
    fn a_page_fault_says_what_the_table_held_and_what_was_tried() {
        let nothing = |_| 0;
        assert_eq!(user_fault(13, 0x10, nothing), Some((Fault::Page, 0x10, 0)));
        assert_eq!(user_fault(15, 0x10, nothing), Some((Fault::Page, 0x10, FAULT_WRITE)));
        assert_eq!(user_fault(12, 0x10, nothing), Some((Fault::Page, 0x10, FAULT_FETCH)));
        let read_only = |_| PAGE;
        assert_eq!(user_fault(15, 0x10, read_only), Some((Fault::Page, 0x10, FAULT_PRESENT | FAULT_WRITE)));
        assert_eq!(user_fault(12, 0x10, read_only), Some((Fault::Page, 0x10, FAULT_PRESENT | FAULT_FETCH)));
        let withdrawn = |_| PAGE & !PTE_U;
        assert_eq!(user_fault(13, 0x10, withdrawn), Some((Fault::Page, 0x10, FAULT_PRESENT)));
    }

    #[test]
    fn an_access_the_table_allows_is_tried_again() {
        assert_eq!(user_fault(13, 0x10, |_| PAGE), None);
        assert_eq!(user_fault(12, 0x10, |_| PAGE | PTE_X), None);
        assert_eq!(user_fault(15, 0x10, |_| PAGE | PTE_W | PTE_D), None);
        assert!(user_fault(15, 0x10, |_| PAGE | PTE_W).is_some());
        assert!(user_fault(13, 0x10, |_| PAGE & !PTE_A).is_some());
    }

    #[test]
    fn only_a_fault_with_an_address_discloses_one() {
        let table = |_| panic!("the page table was read for a fault that has no page");
        assert_eq!(user_fault(2, 0xDEAD, table), Some((Fault::Instruction, 0, 2)));
        for cause in [3, 9, 10, 11, 18, 19, 24, 1 << 63 | 40] {
            assert_eq!(user_fault(cause, 0xDEAD, table), Some((Fault::Exception, 0, cause)));
        }
        for cause in [0, 1, 4, 5, 6, 7] {
            assert_eq!(user_fault(cause, 0xDEAD, table), Some((Fault::Exception, 0xDEAD, cause)));
        }
    }

    #[test]
    fn the_firmware_names_extensions_in_one_string() {
        let list = Isa::from_string(b"rv64imafdc_zba_zbb_zca_sstc_svpbmt_unheard\0");
        assert!(list.runs_the_kernel() && list.sstc && list.svpbmt);
        assert_eq!(list.user, [1 | 1 << 2 | 1 << 3 | 1 << 5 | 1 << 8 | 1 << 12 | 1 << 27 | 1 << 28, 1 << 2, 0, 0]);
        assert!(Isa::from_string(b"rv64gcsu\0").runs_the_kernel());
        assert!(!Isa::from_string(b"rv64imac\0").runs_the_kernel());
        assert_eq!(Isa::from_string(b"rv32imafdc\0"), Isa::NONE);
        assert_eq!(Isa::from_string(b""), Isa::NONE);
    }

    #[test]
    fn what_a_program_cannot_use_is_not_published() {
        assert_eq!(Isa::from_string(b"rv64h_zicboz_zicbom_zicntr_zihpm_zicfiss\0"), Isa::NONE);
    }

    #[test]
    fn vectors_are_published_together_or_not_at_all() {
        let isa = Isa::from_string(b"rv64imafdcv_zba_zvbb_zvfbfmin\0");
        assert!(isa.has_vectors());
        assert_eq!((isa.user[0] >> 60, isa.user[1]), (0xF, 1 | 1 << 18));
        assert_eq!(isa.without_vectors(), Isa::from_string(b"rv64imafdc_zba\0"));
        assert!(!Isa::from_string(b"rv64imafdc_zve64x\0").has_vectors());
    }

    #[test]
    fn a_machine_has_what_all_its_processors_have() {
        let (big, small) = (Isa::from_string(b"rv64i_zba_zbs_sstc\0"), Isa::from_string(b"rv64i_zba_svpbmt\0"));
        assert_eq!(big.and(small), Isa::from_string(b"rv64i_zba\0"));
    }
}
