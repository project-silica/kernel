use core::arch::asm;

const BASE: u64 = 0x10;
pub const TIME: u64 = 0x5449_4D45;
pub const IPI: u64 = 0x73_5049;
pub const RFENCE: u64 = 0x5246_4E43;
pub const HSM: u64 = 0x48_534D;
pub const SRST: u64 = 0x5352_5354;
pub const DBCN: u64 = 0x4442_434E;

const EVERY_HART: u64 = u64::MAX;

fn call(extension: u64, function: u64, a: [u64; 4]) -> Result<u64, i64> {
    let (error, value): (i64, u64);
    unsafe {
        asm!(
            "ecall",
            inout("a0") a[0] => error,
            inout("a1") a[1] => value,
            in("a2") a[2],
            in("a3") a[3],
            in("a6") function,
            in("a7") extension,
            options(nostack),
        )
    }
    if error == 0 { Ok(value) } else { Err(error) }
}

pub fn version() -> (u64, u64) {
    let v = call(BASE, 0, [0; 4]).unwrap_or(0);
    (v >> 24 & 0x7F, v & 0xFF_FFFF)
}

pub fn has(extension: u64) -> bool {
    call(BASE, 3, [extension, 0, 0, 0]).is_ok_and(|v| v != 0)
}

pub fn put(byte: u8) {
    let _ = call(DBCN, 2, [byte as u64, 0, 0, 0]);
}

pub fn set_timer(at: u64) {
    let _ = call(TIME, 0, [at, 0, 0, 0]);
}

pub fn interrupt(hart: u64) {
    let _ = call(IPI, 0, [1, hart, 0, 0]);
}

pub fn fence_code_everywhere() {
    if let Err(why) = call(RFENCE, 0, [0, EVERY_HART, 0, 0]) {
        panic!("the firmware did not synchronise the other processors' instructions: {why}");
    }
}

pub fn fence_memory_everywhere(start: u64, len: u64) {
    if let Err(why) = call(RFENCE, 1, [0, EVERY_HART, start, len]) {
        panic!("the firmware did not flush the other processors' translations: {why}");
    }
}

pub fn start(hart: u64, entry: u64, argument: u64) -> Result<u64, i64> {
    call(HSM, 0, [hart, entry, argument, 0])
}

pub fn power_off(failed: bool) {
    let _ = call(SRST, 0, [0, failed as u64, 0, 0]);
}

pub fn reset() {
    let _ = call(SRST, 0, [1, 0, 0, 0]);
}
