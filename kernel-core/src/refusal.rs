//! What an IOMMU refused a device, said the same way whichever it is.

use crate::hal::Hal;
use crate::kernel::Kernel;
use crate::klog;
use crate::log::Rate;
use core::fmt;

/// The devices refused something since the last time, each once
/// (`segment << 16 | bus << 8 | devfn`). More than there is room for are
/// reported when they are refused again.
#[derive(Default)]
pub struct Refused {
    devices: [u32; 8],
    n: usize,
}

impl Refused {
    /// Device `id` was refused something: once, however often.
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

/// A PCI device's bus, device and function, as they are written.
pub struct Bdf(pub u16);
impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.0 >> 8, self.0 >> 3 & 31, self.0 & 7)
    }
}

static RATE: Rate = Rate::new();

/// A line about a refused access, unless there were too many in this second:
/// then how many went unsaid comes before the next.
pub fn report<H: Hal>(k: &Kernel<H>, now: u64, line: fmt::Arguments<'_>) {
    if let Some(missed) = RATE.allow(now) {
        if missed != 0 {
            klog!(k, "kernel: {missed} refused device accesses were not reported (more than ten a second)");
        }
        klog!(k, "kernel: {line}");
    }
}
