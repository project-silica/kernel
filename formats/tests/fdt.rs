#[cfg(test)]
mod tests {
    use silica_formats::fdt::*;
    use std::vec::Vec;

    #[derive(Default)]
    struct Blob {
        structure: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Blob {
        fn word(&mut self, w: u32) {
            self.structure.extend(w.to_be_bytes());
        }
        fn pad(&mut self) {
            self.structure.resize(self.structure.len().next_multiple_of(4), 0);
        }
        fn open(&mut self, name: &str) -> &mut Blob {
            self.word(1);
            self.structure.extend(name.as_bytes());
            self.structure.push(0);
            self.pad();
            self
        }
        fn close(&mut self) -> &mut Blob {
            self.word(2);
            self
        }
        fn prop(&mut self, name: &str, value: &[u8]) -> &mut Blob {
            self.word(3);
            self.word(value.len() as u32);
            self.word(self.strings.len() as u32);
            self.strings.extend(name.as_bytes());
            self.strings.push(0);
            self.structure.extend(value);
            self.pad();
            self
        }
        fn cells(&mut self, name: &str, value: &[u32]) -> &mut Blob {
            let bytes: Vec<u8> = value.iter().flat_map(|w| w.to_be_bytes()).collect();
            self.prop(name, &bytes)
        }
        fn finish(&mut self, reserved: &[(u64, u64)]) -> Vec<u8> {
            self.word(9);
            let mut table: Vec<u8> = reserved.iter().flat_map(|&(b, l)| [b.to_be_bytes(), l.to_be_bytes()].concat()).collect();
            table.extend([0u8; 16]);
            let structure = HEADER + table.len();
            let strings = structure + self.structure.len();
            let total = strings + self.strings.len();
            let mut out = Vec::new();
            for w in [
                MAGIC,
                total as u32,
                structure as u32,
                strings as u32,
                HEADER as u32,
                17,
                16,
                0,
                self.strings.len() as u32,
                self.structure.len() as u32,
            ] {
                out.extend(w.to_be_bytes());
            }
            out.extend(table);
            out.extend(&self.structure);
            out.extend(&self.strings);
            out
        }
    }

    fn machine() -> Vec<u8> {
        let mut b = Blob::default();
        b.open("").cells("#address-cells", &[2]).cells("#size-cells", &[2]);
        b.open("memory@80000000").prop("device_type", b"memory\0").cells("reg", &[0, 0x8000_0000, 0, 0x2000_0000, 1, 0, 0, 0x1000]).close();
        b.open("cpus").cells("#address-cells", &[1]).cells("#size-cells", &[0]);
        b.open("cpu@0").cells("reg", &[0]).close();
        b.open("cpu@3").cells("reg", &[3]).prop("status", b"disabled\0").close();
        b.close();
        b.open("soc").cells("#address-cells", &[2]).cells("#size-cells", &[2]).prop("ranges", &[]);
        b.open("serial@10000000").prop("compatible", b"vendor,uart\0ns16550a\0").cells("reg", &[0, 0x1000_0000, 0, 0x100]).close();
        b.close();
        b.open("bridge").cells("#address-cells", &[1]).cells("#size-cells", &[1]).cells("ranges", &[0, 0, 0x4000_0000, 0x100]);
        b.open("device@0").cells("reg", &[0, 0x100]).close();
        b.close();
        b.open("chosen").prop("bootargs", b"test=x\0").cells("linux,initrd-start", &[0, 0x8800_0000]).close();
        b.close();
        b.finish(&[(0x8000_0000, 0x4_0000)])
    }

    #[test]
    fn registers_are_read_with_their_parents_cells() {
        let blob = machine();
        let t = Tree::new(&blob).unwrap();
        let memory = t.nodes().find(|n| n.prop("device_type") == Some(b"memory\0")).unwrap();
        assert_eq!(memory.reg().collect::<Vec<_>>(), [(0x8000_0000, 0x2000_0000), (1 << 32, 0x1000)]);
        let cpus: Vec<_> = t.children("/cpus").map(|c| (c.reg().next().unwrap().0, c.enabled())).collect();
        assert_eq!(cpus, [(0, true), (3, false)]);
        assert_eq!(t.reserved().collect::<Vec<_>>(), [(0x8000_0000, 0x4_0000)]);
    }

    #[test]
    fn a_device_behind_a_translating_bus_has_no_physical_registers() {
        let blob = machine();
        let t = Tree::new(&blob).unwrap();
        assert_eq!(t.nodes().find(|n| n.name == b"device@0").unwrap().reg().count(), 0);
        let uart = t.nodes().find(|n| n.is("ns16550a")).unwrap();
        assert_eq!(uart.reg().next(), Some((0x1000_0000, 0x100)));
        assert!(!uart.is("ns16550"));
    }

    #[test]
    fn reserved_memory_is_read_whole_or_not_at_all() {
        let reserving = |ranges: Option<&[u8]>, reg: &[u32]| {
            let mut b = Blob::default();
            b.open("").cells("#address-cells", &[2]).cells("#size-cells", &[2]);
            b.open("reserved-memory").cells("#address-cells", &[2]).cells("#size-cells", &[2]);
            if let Some(ranges) = ranges {
                b.prop("ranges", ranges);
            }
            b.open("firmware").cells("reg", reg).close();
            b.open("pool").cells("size", &[0, 0x10_0000]).close();
            b.close().close();
            let blob = b.finish(&[]);
            let t = Tree::new(&blob).unwrap();
            t.children("/reserved-memory").map(|n| n.whole_reg().map(Iterator::collect::<Vec<_>>)).collect::<Vec<_>>()
        };
        let one = [0, 0x8000_0000, 0, 0x4_0000];
        let read = [Some(Vec::from([(0x8000_0000, 0x4_0000)])), Some(Vec::new())];
        assert_eq!(reserving(Some(&[]), &one), read);
        assert_eq!(reserving(None, &one), read, "without ranges it is still memory that is reserved");
        assert_eq!(reserving(Some(&[0; 24]), &one)[0], None, "behind a translation");
        assert_eq!(reserving(None, &one[..3])[0], None, "cut short");
        assert_eq!(reserving(None, &[one, one].concat()[..5])[0], None, "one whole and one cut short");
    }

    #[test]
    fn a_path_names_one_node() {
        let blob = machine();
        let t = Tree::new(&blob).unwrap();
        assert_eq!(t.find(b"/soc/serial@10000000").unwrap().name, b"serial@10000000");
        assert_eq!(t.find(b"/").unwrap().depth, 0);
        assert!(t.find(b"/cpus/serial@10000000").is_none());
        assert!(t.find(b"/soc/serial").is_none());
        assert_eq!(number(t.find(b"/chosen").unwrap().prop("linux,initrd-start").unwrap()), Some(0x8800_0000));
        assert_eq!(t.children("/nothing").count(), 0);
    }

    #[test]
    fn a_damaged_tree_is_refused_or_read_to_its_end() {
        let blob = machine();
        for len in 0..blob.len() {
            assert!(Tree::new(&blob[..len]).is_none(), "a tree cut to {len} bytes was accepted");
        }
        for at in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[at] ^= 1 << bit;
                if let Some(t) = Tree::new(&bad) {
                    let seen = t.nodes().map(|n| n.reg().count() + n.is("x") as usize).sum::<usize>() + t.reserved().count();
                    assert!(seen < blob.len());
                    let _ = t.find(b"/soc/serial@10000000").map(|n| n.reg().count());
                    let _ = t.children("/cpus").count();
                }
            }
        }
    }

    #[test]
    fn nesting_beyond_the_limit_is_refused() {
        let nested = |depth: usize| {
            let mut b = Blob::default();
            (0..depth).for_each(|_| {
                b.open("n");
            });
            (0..depth).for_each(|_| {
                b.close();
            });
            b.finish(&[])
        };
        assert_eq!(Tree::new(&nested(16)).unwrap().nodes().count(), 16);
        assert!(Tree::new(&nested(17)).is_none());
    }
}
