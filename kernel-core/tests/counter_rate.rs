use kernel_core::amd64::{PM_TIMER_HZ, counter_hz};
use std::cell::Cell;

const TSC_HZ: u64 = 2_595_000_000;
const MASK: u32 = 0xFF_FFFF;
const SPAN: u32 = 35_795;

struct Machine<P: Fn(u64) -> (u64, u8)> {
    now: Cell<u64>,
    n: Cell<u64>,
    pm0: u64,
    cost: u64,
    pause: P,
}

impl<P: Fn(u64) -> (u64, u8)> Machine<P> {
    fn tsc(&self) -> u64 {
        (self.now.get() as u128 * TSC_HZ as u128 / 1_000_000_000_000) as u64 + 1_000_000_007
    }
    fn pm(&self) -> u32 {
        ((self.now.get() as u128 * PM_TIMER_HZ as u128 / 1_000_000_000_000) as u64 + self.pm0) as u32 & MASK
    }
    fn read(&self) -> (u64, u32, u64) {
        let n = self.n.get();
        self.n.set(n + 1);
        let (p, at) = (self.pause)(n);
        let step = |d: u64| self.now.set(self.now.get() + d);
        if at == 0 {
            step(p);
        }
        let before = self.tsc();
        step(self.cost + if at == 1 { p } else { 0 });
        let v = self.pm();
        step(self.cost + if at == 2 { p } else { 0 });
        (before, v, self.tsc())
    }
}

fn measure<P: Fn(u64) -> (u64, u8)>(pm0: u64, cost: u64, pause: P) -> Option<u64> {
    let machine = Machine { now: Cell::new(0), n: Cell::new(0), pm0, cost, pause };
    counter_hz(PM_TIMER_HZ, MASK, SPAN, 1 << 33, || machine.read())
}

fn ppm(hz: u64) -> u64 {
    hz.abs_diff(TSC_HZ) * 1_000_000 / TSC_HZ
}

#[test]
fn an_undisturbed_machine_measures_its_counter_to_within_the_timers_tick() {
    let hz = measure(0, 1_000_000, |_| (0, 0)).unwrap();
    assert!(ppm(hz) <= 60, "{hz}");
}

#[test]
fn a_pause_after_the_timer_is_read_is_not_counted_as_time() {
    let hz = measure(0, 1_000_000, |n| if n % 50 == 49 { (2_000_000_000, 2) } else { (0, 0) }).unwrap();
    assert!(ppm(hz) <= 500, "measured {hz} Hz for {TSC_HZ}");
    for at in 0..3 {
        let hz = measure(0, 1_000_000, |n| if n % 7 == 3 { (2_000_000_000, at) } else { (0, 0) }).unwrap();
        assert!(ppm(hz) <= 500, "pause at {at}: measured {hz} Hz for {TSC_HZ}");
    }
}

#[test]
fn a_slow_reference_costs_only_its_brackets_width() {
    let hz = measure(0, 30_000_000, |_| (0, 0)).unwrap();
    assert!(ppm(hz) <= 60, "{hz}");
    let hz = measure(0, 30_000_000, |n| if n % 3 == 0 { (500_000_000, 2) } else { (0, 0) }).unwrap();
    assert!(ppm(hz) <= 500, "{hz}");
}

#[test]
fn the_timer_wrapping_mid_sample_is_counted_through() {
    let hz = measure(MASK as u64 - 20_000, 1_000_000, |_| (0, 0)).unwrap();
    assert!(ppm(hz) <= 60, "{hz}");
}

#[test]
fn a_timer_that_does_not_count_is_given_up_on() {
    let m = Cell::new(0u64);
    let r = counter_hz(PM_TIMER_HZ, MASK, SPAN, 1 << 33, || {
        let t = m.get();
        m.set(t + 1_000_000);
        (t, 5, t + 10)
    });
    assert_eq!(r, None);
}
