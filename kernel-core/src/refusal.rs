use crate::hal::Hal;
use crate::kernel::Kernel;
use crate::klog;
use crate::log::Rate;
use core::fmt;

#[derive(Default)]
pub struct Refused {
    devices: [u32; 8],
    n: usize,
}

impl Refused {
    pub fn add(&mut self, id: u32) {
        if !self.devices().contains(&id) && self.n < self.devices.len() {
            self.devices[self.n] = id;
            self.n += 1;
        }
    }
    pub fn devices(&self) -> &[u32] {
        &self.devices[..self.n]
    }
}

pub struct Bdf(pub u16);
impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.0 >> 8, self.0 >> 3 & 31, self.0 & 7)
    }
}

static RATE: Rate = Rate::new();

pub fn report<H: Hal>(k: &Kernel<H>, now: u64, line: fmt::Arguments<'_>) {
    if let Some(missed) = RATE.allow(now) {
        if missed != 0 {
            klog!(k, "kernel: {missed} refused device accesses were not reported (more than ten a second)");
        }
        klog!(k, "kernel: {line}");
    }
}
