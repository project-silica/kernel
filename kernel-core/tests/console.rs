mod support;

use kernel_core::log::write;
use support::Machine;

#[test]
fn a_line_cut_short_by_another_writer_is_shown_again_after_it() {
    let m = Machine::new(16);
    let hal = &m.k.hal;
    let out = || String::from_utf8_lossy(&hal.console.borrow()).into_owned();
    let (shell, service) = (1, 3);

    write(hal, shell, b"silica> ");
    write(hal, service, b"partitions: 1\n");
    write(hal, shell, b"services\n");
    assert_eq!(out(), "silica> \r\npartitions: 1\nsilica> services\n");

    hal.console.borrow_mut().clear();
    write(hal, service, b"done\n");
    write(hal, shell, b"x\n");
    assert_eq!(out(), "done\nx\n");

    hal.console.borrow_mut().clear();
    write(hal, shell, b"silica> ser");
    write(hal, service, b"a");
    write(hal, service, b"b\n");
    write(hal, shell, b"vices\n");
    assert_eq!(out(), "silica> ser\r\nab\nsilica> services\n");

    hal.console.borrow_mut().clear();
    write(hal, shell, b"p> ");
    write(hal, service, b"half");
    write(hal, shell, b"q\n");
    assert_eq!(out(), "p> \r\nhalf\r\np> q\n");
    write(hal, service, b"next\n");

    hal.console.borrow_mut().clear();
    let long = [b'x'; 300];
    write(hal, shell, &long);
    write(hal, service, b"z\n");
    write(hal, shell, b"\n");
    let want = format!("{}\r\nz\n\n", "x".repeat(300));
    assert_eq!(out(), want);
}
