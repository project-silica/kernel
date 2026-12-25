use kernel_core::crash::{Recorder, read};

#[test]
fn a_panic_is_recorded_once_and_the_next_boot_takes_it_once() {
    let mut region = vec![0u8; 4096];
    let mut kept = [0u8; 64];
    let r = Recorder::new();
    assert_eq!(r.start(&mut region, &mut kept, |_, _| panic!("no record yet")), b"");
    r.say(|| panic!("the region is not asked for before a panic"), b"ordinary line\r\n");
    r.begin(Some(&mut region), |last| {
        last[..6].copy_from_slice(b"tail\r\n");
        6
    });
    r.begin(Some(&mut region), |_| panic!("only the first panic takes the console's lines"));
    r.say(|| Some(&mut region), b"PANIC: deliberate\r\n");
    assert_eq!(read(&region), None, "unsealed");
    r.seal(Some(&mut region));
    let next = Recorder::new();
    let mut said = Vec::new();
    let got = next.start(&mut region, &mut kept, |was, text| {
        assert_eq!(was, 1);
        said.extend_from_slice(text);
    });
    assert_eq!(said, b"tail\r\nPANIC: deliberate\r\n");
    assert_eq!(got, b"tail\r\nPANIC: deliberate\r\n");
    let third = Recorder::new();
    assert_eq!(third.start(&mut region, &mut kept, |_, _| panic!("the record was cleared")), b"");
}

#[test]
fn a_machine_with_no_region_records_nothing() {
    let none = Recorder::new();
    none.begin(None, |_| panic!("no region, no record"));
    none.say(|| None, b"x");
    none.seal(None);
}
