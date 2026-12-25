#![allow(unsafe_code)]

#[cfg(target_os = "silica")]
mod c;
#[allow(dead_code, reason = "an architecture uses one of the two")]
pub(crate) mod wide;
#[allow(dead_code, reason = "an architecture uses one of the two")]
pub(crate) mod words;

pub use crate::arch::memory::*;

#[inline(always)]
pub unsafe fn length(p: *const u8) -> usize {
    unsafe { find(p, 0, usize::MAX).unwrap_or(usize::MAX) }
}

#[cfg(test)]
mod wide_tests {
    use super::wide::*;
    include!("mem/tests.rs");
}

#[cfg(test)]
mod word_tests {
    use super::words::*;
    include!("mem/tests.rs");
}
