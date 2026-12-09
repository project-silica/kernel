#[cfg(test)]
mod tests {
    use silica_formats::blake2s::Blake2s;
    use silica_formats::slots::*;

    #[test]
    fn the_type_guids_are_their_text() {
        fn text(g: &[u8; 16]) -> std::string::String {
            let h = |b: &[u8]| b.iter().map(|b| std::format!("{b:02x}")).collect::<std::string::String>();
            let rev = |b: &[u8]| h(&b.iter().rev().copied().collect::<std::vec::Vec<_>>());
            std::format!("{}-{}-{}-{}-{}", rev(&g[..4]), rev(&g[4..6]), rev(&g[6..8]), h(&g[8..10]), h(&g[10..]))
        }
        assert_eq!(text(&SLOT_GUID), SLOT_TYPE);
        assert_eq!(text(&STATE_GUID), STATE_TYPE);
        assert_eq!(text(&DATA_GUID), DATA_TYPE);
    }

    #[test]
    fn a_plan_keeps_its_partitions_apart_aligned_and_on_the_disk() {
        for block in [512u64, 4096] {
            let disk = Plan::disk_blocks(block, 64 * MIB / block, 300 * MIB + 1, MIN_DATA);
            let p = Plan::new(block, disk, 64 * MIB / block, 300 * MIB + 1).unwrap();
            let parts = [p.esp, p.state, p.slots[0], p.slots[1], p.data];
            for w in parts.windows(2) {
                assert!(w[0].1 < w[1].0);
            }
            for (first, last) in parts {
                assert!(first <= last && (first * block).is_multiple_of(MIB));
            }
            assert!((p.slots[0].1 - p.slots[0].0 + 1) * block > 300 * MIB);
            assert!((p.data.1 - p.data.0 + 1) * block >= MIN_DATA);
            assert_eq!(Some(p.data.1), silica_formats::gpt::usable(block as usize, disk).map(|u| u.1));
            assert_eq!(Plan::new(block, disk - 1, 64 * MIB / block, 300 * MIB + 1), None);
        }
        assert_eq!(Plan::new(512, 10, 1, 1), None);
        assert_eq!(Plan::new(512, u64::MAX, u64::MAX, 1), None);
    }

    #[test]
    fn what_booted_round_trips_and_nothing_else_is_it() {
        let b = Booted { slot: 1, trial: true, disk: *b"0123456789abcdef" };
        assert_eq!(Booted::decode(&b.encode()), Some(b));
        let mut e = b.encode();
        e[0] = 2;
        assert_eq!(Booted::decode(&e), None);
        assert_eq!(Booted::decode(&b.encode()[..17]), None);
    }

    #[test]
    fn a_layout_round_trips_and_keeps_its_pieces_apart() {
        let sig = silica_formats::bootsig::LEN as u64;
        let l = Layout::new(sig, 300_000, 5_000_001, 17).unwrap();
        assert_eq!(Layout::parse(&l.header()), Some(l));
        let pieces = [l.signature, l.kernel, l.archive, l.cmdline];
        for w in pieces.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0 && w[1].0 % ALIGN == 0);
        }
        assert!(l.cmdline.0 + l.cmdline.1 <= l.total);
        // An archive and a command line may be empty; a kernel may not.
        assert!(Layout::new(sig, 1, 0, 0).is_some());
        assert_eq!(Layout::new(sig, 0, 0, 0), None);
        assert_eq!(Layout::new(sig - 1, 1, 0, 0), None);
        assert_eq!(Layout::new(sig, MAX_KERNEL + 1, 0, 0), None);
        assert_eq!(Layout::new(sig, 1, MAX_ARCHIVE + 1, 0), None);
        assert_eq!(Layout::new(sig, 1, 0, MAX_CMDLINE + 1), None);
        let mut h = l.header();
        h[0] ^= 1;
        assert_eq!(Layout::parse(&h), None);
        assert_eq!(Layout::parse(&l.header()[..HEADER - 1]), None);
    }

    #[test]
    fn a_state_round_trips_and_a_changed_bit_is_no_state() {
        for s in [State::FIRST, State { generation: u64::MAX, active: 1, trial: Some(0), tries: 2 }] {
            let c = s.encode();
            assert_eq!(State::decode(&c), Some(s));
            for bit in 0..STATE * 8 {
                let mut d = c;
                d[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(State::decode(&d), None, "bit {bit}");
            }
        }
        // A trial of the active slot is no state, whoever summed it.
        let mut c = State { generation: 1, active: 1, trial: None, tries: 0 }.encode();
        c[25] = 1;
        let sum = Blake2s::new().update(&c[..32]).finish();
        c[32..].copy_from_slice(&sum);
        assert_eq!(State::decode(&c), None);
    }

    #[test]
    fn the_newer_copy_is_the_state_and_the_other_is_written() {
        let s = |g| Some(State { generation: g, ..State::FIRST });
        assert_eq!(State::pick([s(4), s(5)]), (s(5), 0));
        assert_eq!(State::pick([s(6), s(5)]), (s(6), 1));
        assert_eq!(State::pick([None, s(5)]), (s(5), 0));
        assert_eq!(State::pick([s(5), None]), (s(5), 1));
        assert_eq!(State::pick([None, None]), (None, 0));
    }

    /// Boot after boot of a trial that never says it is healthy: it gets
    /// its boots, then the active slot boots for good.
    #[test]
    fn a_trial_that_never_comes_up_is_given_up() {
        let mut s = State::FIRST.try_other();
        assert_eq!((s.active, s.trial, s.tries), (0, Some(1), TRIES));
        for left in (0..TRIES).rev() {
            let b = s.boot();
            assert_eq!((b.slot, b.trial, b.gave_up), (1, true, None));
            s = b.write.unwrap();
            assert_eq!((s.tries, s.running()), (left, 1));
        }
        let b = s.boot();
        assert_eq!((b.slot, b.trial, b.gave_up), (0, false, Some(1)));
        s = b.write.unwrap();
        assert_eq!((s.active, s.trial, s.running()), (0, None, 0));
        let b = s.boot();
        assert_eq!((b.slot, b.trial, b.gave_up, b.write), (0, false, None, None));
    }

    #[test]
    fn a_healthy_trial_becomes_the_active_slot() {
        let s = State::FIRST.try_other().boot().write.unwrap();
        let h = s.healthy().unwrap();
        assert_eq!((h.active, h.trial), (1, None));
        assert!(h.generation > s.generation);
        assert_eq!(h.healthy(), None);
        assert_eq!(h.boot().slot, 1);
    }

    #[test]
    fn a_refused_slot_leaves_the_other_and_two_refused_leave_none() {
        // The trial does not verify: the active slot boots, the trial is over.
        let s = State::FIRST.try_other().boot().write.unwrap();
        let (after, slot) = s.refused(1, None).unwrap();
        assert_eq!((slot, after.active, after.trial), (0, 0, None));
        assert_eq!(after.refused(0, Some(1)), None);
        // The active slot does not verify: the other one is what there is.
        let (after, slot) = State::FIRST.refused(0, None).unwrap();
        assert_eq!((slot, after.active, after.trial), (1, 1, None));
        assert_eq!(after.refused(1, Some(0)), None);
    }
}
