#[cfg(test)]
mod tests {
    use kernel_core::riscv_acpi::*;
    use kernel_core::smp::MAX_CPUS;

    const ISA: &[u8] = b"rv64imafdc_sstc_svpbmt\0";
    const MHZ_10: u64 = 10_000_000;

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    fn hart(id: u64, uid: u32, flags: u32, wire: u32) -> Vec<u8> {
        let mut e = vec![0u8; 36];
        put(&mut e, 0, &[0x18, 36, 1, 0]);
        put(&mut e, 4, &flags.to_le_bytes());
        put(&mut e, 8, &id.to_le_bytes());
        put(&mut e, 16, &uid.to_le_bytes());
        put(&mut e, 20, &wire.to_le_bytes());
        e
    }

    fn plic(id: u8, sources: u16, len: u32, base: u64, first: u32) -> Vec<u8> {
        let mut e = vec![0u8; 36];
        put(&mut e, 0, &[0x1B, 36, 1, id]);
        put(&mut e, 12, &sources.to_le_bytes());
        put(&mut e, 20, &len.to_le_bytes());
        put(&mut e, 24, &base.to_le_bytes());
        put(&mut e, 32, &first.to_le_bytes());
        e
    }

    fn madt(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut t = vec![0u8; 44];
        t.extend(entries.concat());
        t
    }

    fn rhct(frequency: u64, isa: &[u8], mode: u8, uids: &[u32]) -> Vec<u8> {
        let mut t = vec![0u8; 56];
        put(&mut t, 40, &frequency.to_le_bytes());
        put(&mut t, 48, &(2 + uids.len() as u32).to_le_bytes());
        put(&mut t, 52, &56u32.to_le_bytes());
        let len = (8 + isa.len()).next_multiple_of(2);
        let mut n = vec![0u8; len];
        put(&mut n, 2, &(len as u16).to_le_bytes());
        put(&mut n, 6, &(isa.len() as u16).to_le_bytes());
        put(&mut n, 8, isa);
        let mmu = (56 + len) as u32;
        t.extend(n);
        t.extend([2, 0, 8, 0, 1, 0, 0, mode]);
        for uid in uids {
            t.extend([0xFF, 0xFF, 20, 0, 1, 0, 2, 0]);
            t.extend(uid.to_le_bytes());
            t.extend(56u32.to_le_bytes());
            t.extend(mmu.to_le_bytes());
        }
        t
    }

    fn read(madt: &[u8], rhct: &[u8], spcr: Option<&[u8]>, boot: u64) -> Result<Box<Machine>, &'static str> {
        let mut m = Box::new(Machine::NONE);
        m.read(madt, rhct, spcr, boot).map(|()| m)
    }

    fn two() -> Vec<u8> {
        madt(&[hart(4, 0, 1, 1), hart(7, 1, 1, 3), plic(0, 95, 0x60_0000, 0xC00_0000, 0)])
    }

    #[test]
    fn a_machine_is_read_and_its_boot_processor_comes_first() {
        let m = read(&two(), &rhct(MHZ_10, ISA, 1, &[0, 1]), None, 7).unwrap();
        assert_eq!(m.frequency, MHZ_10);
        assert_eq!(m.plic, Some(Plic { base: 0xC00_0000, len: 0x60_0000, sources: 95 }));
        assert_eq!(m.harts().iter().map(|h| (h.id, h.context)).collect::<Vec<_>>(), [(7, 3), (4, 1)]);
        assert!(m.harts().iter().all(|h| h.isa.sstc && h.isa.svpbmt));
        assert_eq!(m.kept(), [(0xC00_0000, 0xC60_0000)]);
    }

    #[test]
    fn a_processor_this_kernel_cannot_run_on_is_left_out() {
        let two = two();
        for broken in [rhct(MHZ_10, ISA, 0, &[0, 1]), rhct(MHZ_10, b"rv64imac\0", 1, &[0, 1]), rhct(MHZ_10, ISA, 1, &[0])] {
            assert!(read(&two, &broken, None, 7).is_err());
        }
        assert_eq!(read(&two, &rhct(MHZ_10, ISA, 1, &[0]), None, 4).unwrap().harts().len(), 1);
        let off = madt(&[hart(4, 0, 1, 1), hart(7, 1, 0, 3)]);
        assert_eq!(read(&off, &rhct(MHZ_10, ISA, 1, &[0, 1]), None, 4).unwrap().harts().len(), 1);
        assert!(read(&two, &rhct(MHZ_10, ISA, 1, &[0, 1]), None, 5).is_err());
    }

    #[test]
    fn one_processor_named_twice_is_one_processor() {
        let twice = madt(&[hart(4, 0, 1, 1), hart(4, 1, 1, 3)]);
        assert_eq!(read(&twice, &rhct(MHZ_10, ISA, 1, &[0, 1]), None, 4).unwrap().harts().len(), 1);
    }

    #[test]
    fn a_counter_without_a_believable_rate_stops_the_boot() {
        for rate in [0, 999, 10_000_000_001, u64::MAX] {
            assert!(read(&two(), &rhct(rate, ISA, 1, &[0, 1]), None, 4).is_err());
        }
    }

    #[test]
    fn no_controller_reaches_a_program() {
        let mut aplic = vec![0u8; 36];
        put(&mut aplic, 0, &[0x1A, 36]);
        put(&mut aplic, 24, &0xD00_0800u64.to_le_bytes());
        put(&mut aplic, 32, &0x1000u32.to_le_bytes());
        let mut messages = hart(4, 0, 1, 0);
        put(&mut messages, 24, &0x2800_0000u64.to_le_bytes());
        put(&mut messages, 32, &0x1000u32.to_le_bytes());
        let mut spcr = vec![0u8; 80];
        put(&mut spcr, 44, &0x1000_0000u64.to_le_bytes());
        let later = plic(1, 10, 0x1000, 0xE00_0000, 96);
        let m = read(&madt(&[aplic, messages, later]), &rhct(MHZ_10, ISA, 1, &[0]), Some(&spcr), 4).unwrap();
        assert_eq!(m.kept(), [(0xD00_0000, 0xD00_2000), (0x2800_0000, 0x2800_1000), (0xE00_0000, 0xE00_1000), (0x1000_0000, 0x1000_1000)]);
        assert_eq!((m.plic, m.harts()[0].context), (None, NO_CONTEXT));
    }

    #[test]
    fn a_controller_that_cannot_be_kept_from_programs_stops_the_boot() {
        let rhct = rhct(MHZ_10, ISA, 1, &[0]);
        let wraps = madt(&[hart(4, 0, 1, 1), plic(0, 9, 0x1000, u64::MAX - 0xFF, 0)]);
        assert!(read(&wraps, &rhct, None, 4).is_err());
        let mut cut = plic(0, 9, 0x1000, 0xC00_0000, 0);
        cut.truncate(20);
        cut[1] = 20;
        assert!(read(&madt(&[hart(4, 0, 1, 1), cut]), &rhct, None, 4).is_err());
        let many = vec![plic(0, 9, 0x1000, 0xC00_0000, 0); 2 * MAX_CPUS + 17];
        assert!(read(&madt(&many), &rhct, None, 4).is_err());
    }

    #[test]
    fn damaged_tables_are_survived() {
        let (madt, rhct) = (two(), rhct(MHZ_10, ISA, 1, &[0, 1]));
        for n in 0..madt.len() {
            let _ = read(&madt[..n], &rhct, None, 4);
        }
        for n in 0..rhct.len() {
            assert!(read(&madt, &rhct[..n], None, 7).is_err());
            for v in [0, 1, 0x7F, 0xFF] {
                let mut broken = rhct.clone();
                broken[n] = v;
                let _ = read(&madt, &broken, None, 4);
            }
        }
    }
}
