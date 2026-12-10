#[cfg(test)]
mod mcfg {
    use silica_formats::acpi::{mcfg_buses, mcfg_windows};

    #[test]
    fn a_segments_windows_are_its_entries() {
        let mut t = std::vec![0u8; 44];
        for (base, seg, start, end) in [(0xB000_0000u64, 1u16, 0u8, 7u8), (0xE000_0000, 0, 0, 255), (0xF000_0000, 0, 0, 3)] {
            let mut e = std::vec![0u8; 16];
            e[..8].copy_from_slice(&base.to_le_bytes());
            e[8..10].copy_from_slice(&seg.to_le_bytes());
            (e[10], e[11]) = (start, end);
            t.extend(e);
        }
        let all = |s: u16| mcfg_windows(&t, s).collect::<std::vec::Vec<_>>();
        assert_eq!(all(0), [(0xE000_0000, 0, 255), (0xF000_0000, 0, 3)]);
        assert_eq!(all(1), [(0xB000_0000, 0, 7)]);
        assert!(all(2).is_empty());
        assert_eq!(mcfg_windows(&t[..50], 0).count(), 0, "a truncated entry is none");
    }
    extern crate std;

    #[test]
    fn the_buses_of_a_segment_come_from_its_highest_bus() {
        let mut t = std::vec![0u8; 44];
        let entry = |seg: u16, start: u8, end: u8| {
            let mut e = std::vec![0u8; 16];
            e[8..10].copy_from_slice(&seg.to_le_bytes());
            (e[10], e[11]) = (start, end);
            e
        };
        assert_eq!(mcfg_buses(&t, 0), None);
        t.extend(entry(0, 0, 255));
        assert_eq!(mcfg_buses(&t, 0), Some(256));
        t.extend(entry(1, 0, 15));
        t.extend(entry(0, 0x80, 0x40)); // malformed: ignored
        assert_eq!(mcfg_buses(&t, 1), Some(16));
        assert_eq!(mcfg_buses(&t, 0), Some(256));
        assert_eq!(mcfg_buses(&t[..50], 0), None, "a truncated entry is not one");
    }
}

#[cfg(test)]
mod tests {
    use silica_formats::acpi::*;

    /// A table with a header of 36 bytes and `body` after it.
    fn table(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; 36];
        t[..4].copy_from_slice(sig);
        t[4..8].copy_from_slice(&((36 + body.len()) as u32).to_le_bytes());
        t.extend_from_slice(body);
        t
    }

    /// A device as firmware describes a UART: `_HID`, then a `_CRS`
    /// buffer with a Memory32Fixed and an Extended Interrupt.
    fn uart(base: u32, gsi: u32) -> Vec<u8> {
        let mut tpl = vec![0x86, 9, 0, 1];
        tpl.extend_from_slice(&base.to_le_bytes());
        tpl.extend_from_slice(&0x1000u32.to_le_bytes());
        tpl.extend_from_slice(&[0x89, 6, 0, 0x01, 1]);
        tpl.extend_from_slice(&gsi.to_le_bytes());
        tpl.extend_from_slice(&[0x79, 0]);
        let mut buf = vec![0x0A, tpl.len() as u8];
        buf.extend_from_slice(&tpl);
        let mut d = b"\x08_HID\x0DARMH0011\x00".to_vec();
        d.extend_from_slice(b"\x08_UID\x0A\x01");
        d.extend_from_slice(b"\x08_CRS\x11");
        d.push((buf.len() + 1) as u8);
        d.extend_from_slice(&buf);
        d
    }

    #[test]
    fn finds_each_device_with_the_id_and_its_resources() {
        let mut body = uart(0x0900_0000, 33);
        body.extend_from_slice(b"\x08_HID\x0DQEMU0002\x00\x08_CRS\x11\x05\x0A\x02\x79\x00");
        body.extend_from_slice(&uart(0x0904_0000, 40));
        let dsdt = table(b"DSDT", &body);
        let found: Vec<_> = devices(&dsdt, b"ARMH0011").collect();
        assert_eq!(
            found,
            [Resources { mem: (0x0900_0000, 0x1000), irq: Some(33) }, Resources { mem: (0x0904_0000, 0x1000), irq: Some(40) }]
        );
        assert_eq!(devices(&dsdt, b"ARMH0061").count(), 0);
    }

    #[test]
    fn malformed_templates_yield_nothing_and_never_panic() {
        let good = table(b"DSDT", &uart(0x0900_0000, 33));
        for cut in 0..good.len() {
            let _ = devices(&good[..cut], b"ARMH0011").count();
        }
        let mut bad = good.clone();
        for i in 36..bad.len() {
            for v in [0x00, 0x7F, 0x80, 0xFF] {
                bad[i] = v;
                let _ = devices(&bad, b"ARMH0011").count();
                bad[i] = good[i];
            }
        }
    }

    #[test]
    fn the_soft_off_sleep_type_is_read_from_its_package() {
        // Name (_S5, Package (0x04) { 0x05, Zero, Zero, Zero }), as OVMF has it,
        // after an unrelated _S4 declared with a word constant.
        let mut body = b"\x08_S4_\x12\x08\x04\x0B\x06\x00\x00\x00\x00".to_vec();
        body.extend_from_slice(b"\x08\\_S5_\x12\x06\x04\x0A\x05\x00\x00\x00");
        let dsdt = table(b"DSDT", &body);
        assert_eq!(sleep_type(&dsdt, b"_S5_"), Some((5, 0)));
        assert_eq!(sleep_type(&dsdt, b"_S4_"), Some((6, 0)));
        assert_eq!(sleep_type(&dsdt, b"_S3_"), None);
        // A method computing it, or a name that is not a declaration, is not understood.
        let odd = table(b"DSDT", b"\x14\x0A_S5_\x00\xA4\x0A\x05xx\x08_S5_\x0A\x05");
        assert_eq!(sleep_type(&odd, b"_S5_"), None);
        for cut in 0..dsdt.len() {
            let _ = sleep_type(&dsdt[..cut], b"_S5_");
        }
    }

    #[test]
    fn the_power_registers_are_read_from_the_fadt() {
        let mut f = table(b"FACP", &[0; 244 - 36]);
        f[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        f[52] = 0xF1;
        f[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        f[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        f[88] = 4;
        f[80..84].copy_from_slice(&0x620u32.to_le_bytes());
        f[92] = 16;
        f[46..48].copy_from_slice(&9u16.to_le_bytes());
        f[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        f[116] = 1;
        f[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        f[128] = 6;
        let p = power(&f).unwrap();
        assert_eq!(
            p,
            Power {
                pm1_control: [0x604, 0],
                smi_command: 0xB2,
                acpi_enable: 0xF1,
                reset: Some((0xCF9, 6)),
                pm1_event: [0x600, 0],
                pm1_event_len: 4,
                gpe0: (0x620, 16),
                sci: 9,
            }
        );
        // No reset register offered: none used, whatever the address says.
        f[112..116].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(power(&f).unwrap().reset, None);
        assert_eq!(power(&f[..100]), None);
    }

    #[test]
    fn pm_timer_port_prefers_legacy_and_falls_back_to_x_pm_tmr_blk() {
        let mut f = table(b"FACP", &[0; 244 - 36]);
        // Neither legacy nor extended populated.
        assert_eq!(pm_timer_port(&f), None);
        // X_PM_TMR_BLK in System I/O space (space_id == 1) at offset 208.
        f[208] = 1;
        f[212..220].copy_from_slice(&0x1808u64.to_le_bytes());
        assert_eq!(pm_timer_port(&f), Some(0x1808));
        // Non-I/O GAS (System Memory = 0) is rejected.
        f[208] = 0;
        assert_eq!(pm_timer_port(&f), None);
        // Legacy PM_TMR_BLK (offset 76) takes precedence when non-zero.
        f[76..80].copy_from_slice(&0x608u32.to_le_bytes());
        f[208] = 1;
        assert_eq!(pm_timer_port(&f), Some(0x608));
        // Out-of-range port rejected.
        f[76..80].copy_from_slice(&0xFFFCu32.to_le_bytes());
        f[212..220].copy_from_slice(&0x1_0000u64.to_le_bytes());
        assert_eq!(pm_timer_port(&f), None);
        assert_eq!(pm_timer_port(&f[..79]), None);
    }

    #[test]
    fn walks_from_the_rsdp_to_a_table() {
        // Memory: RSDP at 0x100, XSDT at 0x200 naming FACP at 0x300 and
        // SPCR at 0x500; the FACP names the DSDT at 0x600.
        let mut mem = vec![0u8; 0x1000];
        let mut rsdp = b"RSD PTR ".to_vec();
        rsdp.resize(36, 0);
        rsdp[15] = 2;
        rsdp[24..32].copy_from_slice(&0x200u64.to_le_bytes());
        mem[0x100..0x124].copy_from_slice(&rsdp);
        let mut x = Vec::new();
        x.extend_from_slice(&0x300u64.to_le_bytes());
        x.extend_from_slice(&0x500u64.to_le_bytes());
        let xsdt = table(b"XSDT", &x);
        mem[0x200..0x200 + xsdt.len()].copy_from_slice(&xsdt);
        let mut f = vec![0u8; 112];
        f[104..112].copy_from_slice(&0x600u64.to_le_bytes());
        let facp = table(b"FACP", &f);
        mem[0x300..0x300 + facp.len()].copy_from_slice(&facp);
        let spcr = table(b"SPCR", &[0; 44]);
        mem[0x500..0x500 + spcr.len()].copy_from_slice(&spcr);
        let d = table(b"DSDT", &uart(0x0904_0000, 40));
        mem[0x600..0x600 + d.len()].copy_from_slice(&d);
        let mut read = |a: u64, b: &mut [u8]| match mem.get(a as usize..a as usize + b.len()) {
            Some(s) => {
                b.copy_from_slice(s);
                true
            }
            None => false,
        };
        assert_eq!(find_table(&mut read, 0x100, b"SPCR"), Some((0x500, 80)));
        assert_eq!(find_table(&mut read, 0x100, b"MCFG"), None);
        assert_eq!(dsdt(&mut read, 0x100), Some((0x600, d.len() as u32)));
        assert_eq!(find_table(&mut read, 0x101, b"SPCR"), None);
    }

    #[test]
    fn find_table_near_u64_max_xsdt_never_overflows() {
        let rsdp_addr = 0x1000u64;
        for xsdt_addr in [u64::MAX, u64::MAX - 10, u64::MAX - 35, u64::MAX - 36, u64::MAX - 40, u64::MAX - 43, u64::MAX - 44] {
            let mut rsdp = [0u8; 36];
            rsdp[..8].copy_from_slice(b"RSD PTR ");
            rsdp[15] = 2;
            rsdp[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());

            let mut xsdt = [0u8; 36];
            xsdt[..4].copy_from_slice(b"XSDT");
            // Claim two 8-byte table pointers (52 bytes total).
            xsdt[4..8].copy_from_slice(&52u32.to_le_bytes());

            let mut read = |addr: u64, buf: &mut [u8]| -> bool {
                if addr == rsdp_addr && buf.len() == 36 {
                    buf.copy_from_slice(&rsdp);
                    true
                } else if addr == xsdt_addr && buf.len() == 36 {
                    buf.copy_from_slice(&xsdt);
                    true
                } else if buf.len() == 8 && addr >= xsdt_addr {
                    // Return a non-matching entry (0) so loop advances to i=1 and hits overflow.
                    buf.fill(0);
                    true
                } else {
                    false
                }
            };
            assert_eq!(find_table(&mut read, rsdp_addr, b"FACP"), None, "xsdt={xsdt_addr:#x}");
        }
    }
}

#[cfg(test)]
mod iort_tests {
    use silica_formats::acpi::iort_its_device;

    /// An IORT: (offset, bytes) nodes appended after the 48-byte header.
    fn iort(nodes: &[std::vec::Vec<u8>]) -> std::vec::Vec<u8> {
        let mut t = std::vec![0u8; 48];
        t[..4].copy_from_slice(b"IORT");
        t[36..40].copy_from_slice(&(nodes.len() as u32).to_le_bytes());
        t[40..44].copy_from_slice(&48u32.to_le_bytes());
        for n in nodes {
            t.extend_from_slice(n);
        }
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t
    }

    /// A node of type `ty`, `data` bytes of its own from 16, then mappings
    /// (input base, count less one, output base, output node, flags).
    fn node(ty: u8, data: &[u8], maps: &[(u32, u32, u32, u32, u32)]) -> std::vec::Vec<u8> {
        let maps_at = 16 + data.len();
        let len = maps_at + 20 * maps.len();
        let mut n = std::vec![0u8; 16];
        n[0] = ty;
        n[1..3].copy_from_slice(&(len as u16).to_le_bytes());
        n[8..12].copy_from_slice(&(maps.len() as u32).to_le_bytes());
        n[12..16].copy_from_slice(&(maps_at as u32).to_le_bytes());
        n.extend_from_slice(data);
        for m in maps {
            for v in [m.0, m.1, m.2, m.3, m.4] {
                n.extend_from_slice(&v.to_le_bytes());
            }
        }
        n
    }

    fn rc_data(segment: u32) -> std::vec::Vec<u8> {
        let mut d = std::vec![0u8; 20];
        d[12..16].copy_from_slice(&segment.to_le_bytes()); // at 28 in the node
        d
    }

    #[test]
    fn a_requester_id_is_mapped_through_the_root_complex_and_an_smmu() {
        // ITS group at 48 (20 bytes: one ITS), SMMUv3 after it, root complex last.
        let its = node(0, &[1, 0, 0, 0], &[]);
        let its_at = 48u32;
        let smmu_at = its_at + its.len() as u32;
        let smmu = node(4, &[0; 52], &[(0x1_0000, 0xFFFF, 0x20_0000, its_at, 0)]);
        let rc_at = smmu_at + smmu.len() as u32;
        // Segment 0: requester IDs 0 to 0xFF through the SMMU (offset by
        // 0x1_0000), 0x100 up directly to the ITS (offset by 0x4000).
        let rc = node(2, &rc_data(0), &[(0, 0xFF, 0x1_0000, smmu_at, 0), (0x100, 0xFEFF, 0x4100, its_at, 0)]);
        let _ = rc_at;
        let t = iort(&[its, smmu, rc]);
        assert_eq!(iort_its_device(&t, 0, 0x18), Some(0x20_0018), "through the SMMU");
        assert_eq!(iort_its_device(&t, 0, 0x100), Some(0x4100), "directly");
        assert_eq!(iort_its_device(&t, 0, 0x1_0000), None, "a requester ID the table does not map");
        assert_eq!(iort_its_device(&t, 1, 0x18), None, "a segment with no root complex node");
    }

    #[test]
    fn a_malformed_table_maps_nothing() {
        let its = node(0, &[1, 0, 0, 0], &[]);
        let rc = node(2, &rc_data(0), &[(0, 0xFFFF, 0, 48, 0)]);
        let good = iort(&[its.clone(), rc.clone()]);
        assert_eq!(iort_its_device(&good, 0, 7), Some(7));
        for cut in 0..good.len() {
            let _ = iort_its_device(&good[..cut], 0, 7); // never a panic
        }
        // A mapping pointing outside the table, and a node that loops.
        let bad = iort(&[its, node(2, &rc_data(0), &[(0, 0xFFFF, 0, 0xFFFF_FFF0, 0)])]);
        assert_eq!(iort_its_device(&bad, 0, 7), None);
        let rc_at = 48 + 20;
        let looping = iort(&[node(0, &[1, 0, 0, 0], &[]), node(4, &[0; 52], &[(0, 0xFFFF, 0, rc_at as u32, 0)])]);
        assert_eq!(iort_its_device(&looping, 0, 7), None);
    }
}

#[cfg(test)]
mod dmar_tests {
    use silica_formats::acpi::{DmarRmrr, dmar_rmrr};

    fn rmrr_entry(seg: u16, base: u64, limit: u64) -> Vec<u8> {
        let mut e = vec![0u8; 24];
        e[0..2].copy_from_slice(&1u16.to_le_bytes()); // Type 1: RMRR
        e[2..4].copy_from_slice(&24u16.to_le_bytes());
        e[6..8].copy_from_slice(&seg.to_le_bytes());
        e[8..16].copy_from_slice(&base.to_le_bytes());
        e[16..24].copy_from_slice(&limit.to_le_bytes());
        e
    }

    #[test]
    fn parses_rmrr_regions_by_segment_and_ignores_malformed() {
        let mut t = vec![0u8; 48];
        t[0..4].copy_from_slice(b"DMAR");
        // Type 0 DRHD entry (skipped by dmar_rmrr)
        let mut drhd = vec![0u8; 16];
        drhd[2..4].copy_from_slice(&16u16.to_le_bytes());
        t.extend_from_slice(&drhd);
        // Valid segment 0 RMRR
        t.extend_from_slice(&rmrr_entry(0, 0x7A00_0000, 0x7A0F_FFFF));
        // Different segment (filtered out)
        t.extend_from_slice(&rmrr_entry(1, 0x8000_0000, 0x8001_FFFF));
        // Inverted range (ignored)
        t.extend_from_slice(&rmrr_entry(0, 0x9000_0000, 0x8FFF_FFFF));
        // Second valid segment 0 RMRR
        t.extend_from_slice(&rmrr_entry(0, 0xB000_0000, 0xB000_3FFF));
        let got: Vec<_> = dmar_rmrr(&t, 0).collect();
        assert_eq!(
            got,
            [
                DmarRmrr { segment: 0, base: 0x7A00_0000, limit: 0x7A0F_FFFF },
                DmarRmrr { segment: 0, base: 0xB000_0000, limit: 0xB000_3FFF },
            ]
        );
        let all: Vec<_> = silica_formats::acpi::dmar_rmrr_all(&t).collect();
        assert_eq!(
            all,
            [
                DmarRmrr { segment: 0, base: 0x7A00_0000, limit: 0x7A0F_FFFF },
                DmarRmrr { segment: 1, base: 0x8000_0000, limit: 0x8001_FFFF },
                DmarRmrr { segment: 0, base: 0xB000_0000, limit: 0xB000_3FFF },
            ]
        );
        for cut in 0..t.len() {
            let _ = dmar_rmrr(&t[..cut], 0).count();
        }
    }

    #[test]
    fn parses_rmrr_device_scopes_and_drhd_size() {
        use silica_formats::acpi::{
            DMAR_SCOPE_MAX_PATH, DmarDeviceScope, DmarScopeError, dmar_device_scopes, dmar_drhd_size, dmar_rmrr_with_scopes,
        };
        assert_eq!(dmar_drhd_size(0), 4096);
        assert_eq!(dmar_drhd_size(1), 8192);
        assert_eq!(dmar_drhd_size(4), 65536);
        assert_eq!(dmar_drhd_size(0xF0), 4096); // upper nibble masked

        let mut t = vec![0u8; 48];
        t[0..4].copy_from_slice(b"DMAR");
        // RMRR for segment 0 with two Device Scopes:
        // 1) Type 1 PCI Endpoint 00:14.0 (xHCI)
        // 2) Type 1 PCI Endpoint via bridge 00:1c.0 -> 00.0 (multi-hop)
        let mut e = rmrr_entry(0, 0x7A00_0000, 0x7A01_FFFF);
        // Scope 1: type=1, len=8, reserved=0, enum_id=0, start_bus=0, path=[(0x14, 0)]
        e.extend_from_slice(&[1, 8, 0, 0, 0, 0, 0x14, 0]);
        // Scope 2: type=1, len=10, reserved=0, enum_id=0, start_bus=0, path=[(0x1c, 0), (0, 0)]
        e.extend_from_slice(&[1, 10, 0, 0, 0, 0, 0x1c, 0, 0, 0]);
        let elen = e.len() as u16;
        e[2..4].copy_from_slice(&elen.to_le_bytes());
        t.extend_from_slice(&e);

        let entries: Vec<_> = dmar_rmrr_with_scopes(&t, 0).collect();
        assert_eq!(entries.len(), 1);
        let (rmrr, scope_bytes) = entries[0];
        assert_eq!(rmrr, DmarRmrr { segment: 0, base: 0x7A00_0000, limit: 0x7A01_FFFF });
        let scopes: Vec<_> = dmar_device_scopes(scope_bytes).collect();
        let mut p1 = [(0u8, 0u8); DMAR_SCOPE_MAX_PATH];
        p1[0] = (0x14, 0);
        let mut p2 = [(0u8, 0u8); DMAR_SCOPE_MAX_PATH];
        p2[0] = (0x1c, 0);
        p2[1] = (0, 0);
        assert_eq!(
            scopes,
            [
                Ok(DmarDeviceScope { kind: 1, enum_id: 0, start_bus: 0, path: p1, path_len: 1 }),
                Ok(DmarDeviceScope { kind: 1, enum_id: 0, start_bus: 0, path: p2, path_len: 2 }),
            ]
        );
        // Truncated prefixes of valid scope_bytes yield Err(Truncated) whenever
        // cut falls inside an entry (and never panic).
        for cut in 1..scope_bytes.len() {
            let items: Vec<_> = dmar_device_scopes(&scope_bytes[..cut]).collect();
            if cut == 8 {
                assert_eq!(items.len(), 1);
                assert!(items[0].is_ok());
            } else {
                assert_eq!(items.last(), Some(&Err(DmarScopeError::Truncated)), "cut={cut}");
            }
        }
    }

    #[test]
    fn malformed_or_oversize_dmar_device_scopes_return_err() {
        use silica_formats::acpi::{DMAR_SCOPE_MAX_PATH, DmarDeviceScope, DmarScopeError, dmar_device_scopes};

        // Empty byte slice yields no entries and no errors.
        assert_eq!(dmar_device_scopes(&[]).collect::<Vec<_>>(), []);

        // Truncated: 1 trailing byte, len < 6, len == 0, and len past slice end.
        assert_eq!(dmar_device_scopes(&[1]).collect::<Vec<_>>(), [Err(DmarScopeError::Truncated)]);
        assert_eq!(dmar_device_scopes(&[1, 0, 0, 0, 0, 0]).collect::<Vec<_>>(), [Err(DmarScopeError::Truncated)]);
        assert_eq!(dmar_device_scopes(&[1, 5, 0, 0, 0]).collect::<Vec<_>>(), [Err(DmarScopeError::Truncated)]);
        assert_eq!(dmar_device_scopes(&[1, 10, 0, 0, 0, 0, 1, 0]).collect::<Vec<_>>(), [Err(DmarScopeError::Truncated)]);

        // Odd path byte count (len == 7 -> path_bytes == 1; len == 9 -> path_bytes == 3).
        assert_eq!(dmar_device_scopes(&[1, 7, 0, 0, 0, 0, 1]).collect::<Vec<_>>(), [Err(DmarScopeError::OddPathLength)]);
        assert_eq!(dmar_device_scopes(&[1, 9, 0, 0, 0, 0, 1, 0, 2]).collect::<Vec<_>>(), [Err(DmarScopeError::OddPathLength)]);

        // Zero-path scope (len == 6 -> elems == 0).
        assert_eq!(dmar_device_scopes(&[1, 6, 0, 0, 0, 0]).collect::<Vec<_>>(), [Err(DmarScopeError::EmptyPath)]);

        // Exactly DMAR_SCOPE_MAX_PATH (8) hops succeeds.
        let mut exact = vec![1u8, (6 + 2 * DMAR_SCOPE_MAX_PATH) as u8, 0, 0, 0, 0];
        let mut expected_path = [(0u8, 0u8); DMAR_SCOPE_MAX_PATH];
        for (i, slot) in expected_path.iter_mut().enumerate() {
            let pair = (i as u8, (i as u8) & 7);
            *slot = pair;
            exact.extend_from_slice(&[pair.0, pair.1]);
        }
        assert_eq!(
            dmar_device_scopes(&exact).collect::<Vec<_>>(),
            [Ok(DmarDeviceScope { kind: 1, enum_id: 0, start_bus: 0, path: expected_path, path_len: DMAR_SCOPE_MAX_PATH as u8 })]
        );

        // Oversize (>8 hops, e.g., 9 hops = 24 bytes) yields Err(PathTooLong),
        // and parsing continues to any subsequent well-formed entry.
        let mut oversize = vec![1u8, (6 + 2 * (DMAR_SCOPE_MAX_PATH + 1)) as u8, 0, 0, 0, 0];
        oversize.resize(6 + 2 * (DMAR_SCOPE_MAX_PATH + 1), 0);
        oversize.extend_from_slice(&[1, 8, 0, 0, 0, 0, 0x14, 0]);
        let mut p1 = [(0u8, 0u8); DMAR_SCOPE_MAX_PATH];
        p1[0] = (0x14, 0);
        assert_eq!(
            dmar_device_scopes(&oversize).collect::<Vec<_>>(),
            [Err(DmarScopeError::PathTooLong), Ok(DmarDeviceScope { kind: 1, enum_id: 0, start_bus: 0, path: p1, path_len: 1 }),]
        );

        // Out-of-range PCI device (>= 32) or function (>= 8) yields Err(InvalidPciAddress).
        assert_eq!(dmar_device_scopes(&[1, 8, 0, 0, 0, 0, 32, 0]).collect::<Vec<_>>(), [Err(DmarScopeError::InvalidPciAddress)]);
        assert_eq!(dmar_device_scopes(&[1, 8, 0, 0, 0, 0, 0, 8]).collect::<Vec<_>>(), [Err(DmarScopeError::InvalidPciAddress)]);
        assert_eq!(dmar_device_scopes(&[1, 10, 0, 0, 0, 0, 1, 0, 31, 8]).collect::<Vec<_>>(), [Err(DmarScopeError::InvalidPciAddress)]);
    }
}
