#![no_main]

use kernel_core::riscv_acpi::Machine;
use silica_formats::acpi;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    const BASE: u64 = 0x1000;
    let mut read = |at: u64, buf: &mut [u8]| {
        let got = at.checked_sub(BASE).and_then(|o| data.get(o as usize..)).and_then(|s| s.get(..buf.len()));
        match got {
            Some(s) => {
                buf.copy_from_slice(s);
                true
            }
            None => false,
        }
    };
    let rsdp = BASE + data.first().map_or(0, |&b| b as u64) + (data.get(1).map_or(0, |&b| b as u64) << 8);
    for sig in [b"SPCR", b"APIC", b"FACP", b"MCFG", b"RHCT"] {
        if let Some((at, len)) = acpi::find_table(&mut read, rsdp, sig) {
            assert!(at >= BASE && len >= 36);
        }
    }
    if let Some((at, _)) = acpi::dsdt(&mut read, rsdp) {
        assert!(at >= BASE);
    }
    for (segment, rid) in [(0, 0), (0, 0x0008), (0, 0xFFFF), (1, 0x0100), (u32::MAX, u32::MAX)] {
        let _ = acpi::iort_its_device(data, segment, rid);
    }
    for unit in acpi::iort_smmuv3_nodes(data) {
        assert!(unit.base != 0);
    }
    for m in acpi::iort_streams(data).take(64) {
        assert!(m.first <= m.last);
        let _ = acpi::iort_stream_of(data, m.segment, m.last);
        let _ = acpi::iort_device_of(data, m.base, m.stream);
    }
    for unit in acpi::rimt_units(data) {
        assert!(unit != acpi::RimtUnit::At(0));
    }
    for m in acpi::rimt_streams(data).take(64) {
        assert!(m.first <= m.last);
        let _ = acpi::rimt_stream_of(data, m.segment, m.last);
        let _ = acpi::rimt_device_of(data, m.base, m.stream);
    }
    for seg in [0u16, 1] {
        for r in acpi::dmar_rmrr(data, seg).take(64) {
            assert!(r.base <= r.limit && r.segment == seg);
        }
    }
    for (unit, entries) in acpi::ivrs_ivhds(data).take(64) {
        assert!(unit.base != 0);
        for d in acpi::ivhd_devices(entries) {
            if let acpi::IvhdDevice::Own { first, last, .. } | acpi::IvhdDevice::Alias { first, last, .. } = d {
                assert!(first <= last);
            }
        }
    }
    for m in acpi::ivrs_ivmds(data) {
        assert!(m.first <= m.last && m.start.checked_add(m.len).is_some());
    }
    for hid in [&b"ARMH0011"[..], b"PNP0A08", b"A"] {
        for r in acpi::devices(data, hid).take(256) {
            let _ = r;
        }
    }
    let (first, rest) = data.split_at(data.len() / 2);
    let mut machine = Box::new(Machine::NONE);
    if machine.read(first, rest, Some(data), u64::from(data.len() as u8)).is_ok() {
        assert!(!machine.harts().is_empty() && machine.kept().iter().all(|(base, end)| base < end));
    }
});
