#[cfg(test)]
mod tests {
    use silica_formats::elf::*;
    const PHENT: usize = 56;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;

    /// A position-independent image for `machine` with one relocation of
    /// type `ty`: one PT_LOAD over the whole file at 0x1000, a PT_DYNAMIC
    /// naming the relocation table.
    fn image(machine: u16, ty: u64) -> [u8; 256] {
        let mut f = [0u8; 256];
        let put = |f: &mut [u8; 256], o: usize, v: &[u8]| f[o..o + v.len()].copy_from_slice(v);
        put(&mut f, 0, b"\x7fELF\x02\x01\x01");
        put(&mut f, 16, &3u16.to_le_bytes()); // ET_DYN
        put(&mut f, 18, &machine.to_le_bytes());
        put(&mut f, 32, &64u64.to_le_bytes()); // program headers
        put(&mut f, 54, &(PHENT as u16).to_le_bytes());
        put(&mut f, 56, &2u16.to_le_bytes());
        // PT_LOAD: offset 0, vaddr 0x1000, the whole file, readable.
        put(&mut f, 64, &PT_LOAD.to_le_bytes());
        put(&mut f, 68, &4u32.to_le_bytes());
        put(&mut f, 64 + 16, &0x1000u64.to_le_bytes());
        put(&mut f, 64 + 32, &256u64.to_le_bytes());
        put(&mut f, 64 + 40, &256u64.to_le_bytes());
        // PT_DYNAMIC at file offset 176: DT_RELA (vaddr of offset 224), DT_RELASZ, DT_NULL.
        put(&mut f, 120, &PT_DYNAMIC.to_le_bytes());
        put(&mut f, 120 + 8, &176u64.to_le_bytes());
        put(&mut f, 120 + 32, &48u64.to_le_bytes());
        put(&mut f, 176, &7u64.to_le_bytes());
        put(&mut f, 184, &(0x1000u64 + 224).to_le_bytes());
        put(&mut f, 192, &8u64.to_le_bytes());
        put(&mut f, 200, &24u64.to_le_bytes());
        // The relocation: patch 0x1008 with 0x42.
        put(&mut f, 224, &0x1008u64.to_le_bytes());
        put(&mut f, 232, &ty.to_le_bytes());
        put(&mut f, 240, &0x42u64.to_le_bytes());
        f
    }

    fn relocs(machine: u16, ty: u64) -> Vec<Result<(u64, u64), ElfError>> {
        let f = image(machine, ty);
        Elf::parse(&f, machine).unwrap().relative_relocs().collect()
    }

    #[test]
    fn only_the_images_own_relative_relocation_is_accepted() {
        assert_eq!(relocs(EM_X86_64, 8), [Ok((0x1008, 0x42))]);
        assert_eq!(relocs(EM_AARCH64, 1027), [Ok((0x1008, 0x42))]);
        assert_eq!(relocs(EM_RISCV, 3), [Ok((0x1008, 0x42))]);
        // 3 is R_RISCV_RELATIVE but R_X86_64_PC32; 8 is R_X86_64_RELATIVE
        // but something else on aarch64.
        assert_eq!(relocs(EM_X86_64, 3), [Err(ElfError::BadSegment)]);
        assert_eq!(relocs(EM_AARCH64, 8), [Err(ElfError::BadSegment)]);
    }

    #[test]
    fn out_of_bounds_pt_dynamic_is_truncated() {
        let mut f = image(EM_X86_64, 8);
        // Point PT_DYNAMIC past the end of the 256-byte file.
        f[120 + 8..120 + 16].copy_from_slice(&240u64.to_le_bytes());
        f[120 + 32..120 + 40].copy_from_slice(&48u64.to_le_bytes());
        let res: Vec<_> = Elf::parse(&f, EM_X86_64).unwrap().relative_relocs().collect();
        assert_eq!(res, [Err(ElfError::Truncated)]);

        // Overflowing offset + filesz in PT_DYNAMIC is also Truncated.
        f[120 + 8..120 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        f[120 + 32..120 + 40].copy_from_slice(&16u64.to_le_bytes());
        let res: Vec<_> = Elf::parse(&f, EM_X86_64).unwrap().relative_relocs().collect();
        assert_eq!(res, [Err(ElfError::Truncated)]);
    }

    #[test]
    fn non_multiple_of_24_relasz_is_rejected() {
        for bad_sz in [1u64, 12, 23, 25, 47] {
            let mut f = image(EM_X86_64, 8);
            f[200..208].copy_from_slice(&bad_sz.to_le_bytes());
            let res: Vec<_> = Elf::parse(&f, EM_X86_64).unwrap().relative_relocs().collect();
            assert_eq!(res, [Err(ElfError::BadSegment)], "relasz={bad_sz}");
        }
    }

    /// Build a PIE image with room for four dynamic entries (including DT_NULL)
    /// at offset 160..224 and one RELA relocation at offset 224..248.
    fn image_with_extra_dyn(tag: u64, val: u64) -> [u8; 256] {
        let mut f = image(EM_X86_64, 8);
        let put = |f: &mut [u8; 256], o: usize, v: &[u8]| f[o..o + v.len()].copy_from_slice(v);
        // PT_DYNAMIC at offset 160, length 64 (4 entries: DT_RELA, DT_RELASZ, extra, DT_NULL).
        put(&mut f, 120 + 8, &160u64.to_le_bytes());
        put(&mut f, 120 + 32, &64u64.to_le_bytes());
        put(&mut f, 160, &7u64.to_le_bytes());
        put(&mut f, 168, &(0x1000u64 + 224).to_le_bytes());
        put(&mut f, 176, &8u64.to_le_bytes());
        put(&mut f, 184, &24u64.to_le_bytes());
        put(&mut f, 192, &tag.to_le_bytes());
        put(&mut f, 200, &val.to_le_bytes());
        put(&mut f, 208, &0u64.to_le_bytes());
        put(&mut f, 216, &0u64.to_le_bytes());
        f
    }

    #[test]
    fn unsupported_dynamic_relocation_tags_and_bad_relaent_are_rejected() {
        // Non-zero DT_REL (17) and DT_RELR (36) are rejected.
        for (tag, val) in [(17, 0x1000), (36, 0x1000), (9, 0), (9, 16), (9, 32)] {
            let f = image_with_extra_dyn(tag, val);
            let res: Vec<_> = Elf::parse(&f, EM_X86_64).unwrap().relative_relocs().collect();
            assert_eq!(res, [Err(ElfError::BadSegment)], "tag={tag} val={val}");
        }
        // Zero DT_REL / DT_RELR and valid DT_RELAENT == 24 are accepted.
        for (tag, val) in [(17, 0), (36, 0), (9, 24)] {
            let f = image_with_extra_dyn(tag, val);
            let res: Vec<_> = Elf::parse(&f, EM_X86_64).unwrap().relative_relocs().collect();
            assert_eq!(res, [Ok((0x1008, 0x42))], "tag={tag} val={val}");
        }
    }
}
